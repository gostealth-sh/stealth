// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {PrivateVault} from "../PrivateVault.sol";
import {NoteHash} from "./NoteHash.sol";
import {SwapLib} from "./SwapLib.sol";

/// @notice The token side of the vault outside it, for its code size (docs/bnb/trading-terminal.md): the token admin
///         setters' bodies, the token fee sweep, a token shield's checks and transfer, and a token exit's books. The vault
///         keeps the role checks, the guard, the tree and the proof.
library AdminLib {
    using SafeERC20 for IERC20;

    /// @notice See PrivateVault.LARGE_EXIT_DELAY.
    uint256 internal constant LARGE_EXIT_DELAY = 24 hours;
    /// @notice See PrivateVault.TOKEN_WINDOW.
    uint256 internal constant TOKEN_WINDOW = 24 hours;
    /// @notice The range the admin can set the vault's BNB large-exit threshold and window cap in.
    uint256 internal constant MIN_LARGE_EXIT_THRESHOLD = 0.14 ether;
    uint256 internal constant MAX_LARGE_EXIT_THRESHOLD = 140_000 ether;

    /// @dev See PrivateVault.shieldToken: everything but the note. Takes `amount` of `token` from the caller, refused
    ///      unless the vault's balance grows by exactly that much, so that a fee-on-transfer token cannot back notes with
    ///      less than they claim, or below the token's `minShield`, and adds it to the token's backing.
    function takeToken(
        mapping(address => PrivateVault.TokenConfig) storage configs,
        mapping(address => PrivateVault.TokenBook) storage books,
        address token,
        uint256 amount,
        uint256 stub,
        bool entriesPaused
    ) external {
        PrivateVault.TokenConfig storage c = configs[token];
        if (!c.listed) revert PrivateVault.TokenNotListed();
        if (entriesPaused || c.entriesPaused) revert PrivateVault.EntriesArePaused();
        if (stub >= NoteHash.FIELD) revert PrivateVault.NotAFieldElement();
        if (amount == 0) revert PrivateVault.ZeroAmount();
        if (amount < c.minShield) revert PrivateVault.AmountBelowMinimum();
        if (amount >= SwapLib.MAX_AMOUNT) revert PrivateVault.AmountTooLarge();

        uint256 before = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
        if (IERC20(token).balanceOf(address(this)) != before + amount) revert PrivateVault.TokenAmountMismatch();

        PrivateVault.TokenBook storage b = books[token];
        b.backing += amount;
        emit PrivateVault.TokenBookUpdated(token, b.backing, b.pendingExits);
    }

    /// @dev See PrivateVault._tokenExit: records the exit `id` of `amount` of `token` to `recipient`, out of the token's
    ///      backing. The fee accrues in the token; the net waits for its payout, held above the token's threshold or its
    ///      window's cap.
    function tokenExit(
        mapping(address => PrivateVault.TokenConfig) storage configs,
        mapping(address => PrivateVault.TokenBook) storage books,
        mapping(uint256 => PrivateVault.Exit) storage exits,
        uint256 id,
        address token,
        uint256 amount,
        address recipient,
        uint256 gasFee
    ) external returns (bool held) {
        PrivateVault.TokenBook storage b = books[token];
        // The proof shows the spent notes of this token held at least amount, so its backing covers it.
        b.backing -= amount;
        (uint256 fee, uint256 net) = SwapLib.feeOf(amount);
        b.feesAccrued += fee;

        PrivateVault.TokenConfig storage c = configs[token];
        if (block.timestamp >= uint256(b.windowStart) + TOKEN_WINDOW) {
            b.windowStart = uint64(block.timestamp);
            b.windowOut = 0;
        }
        held = net > c.largeExitThreshold || b.windowOut + net > c.windowCap;
        uint64 payableAt = uint64(block.timestamp);
        if (held) payableAt = uint64(block.timestamp + LARGE_EXIT_DELAY);
        else b.windowOut += net;

        exits[id] = PrivateVault.Exit(uint128(net), payableAt, 0, recipient, token);
        b.pendingExits += net;
        emit PrivateVault.TokenExitCreated(id, token, recipient, net, fee, gasFee, payableAt);
        emit PrivateVault.TokenBookUpdated(token, b.backing, b.pendingExits);
    }

    /// @dev See PrivateVault.sweepTokenFees.
    function sweepTokenFees(PrivateVault.TokenBook storage b, address token, address to) external {
        if (to == address(0)) revert PrivateVault.ZeroAddress();
        uint256 amount = b.feesAccrued;
        if (amount == 0) return;
        b.feesAccrued = 0;
        IERC20(token).safeTransfer(to, amount);
        emit PrivateVault.TokenFeesSwept(token, to, amount);
    }

    /// @dev See PrivateVault.listToken.
    function listToken(
        mapping(address => PrivateVault.TokenConfig) storage configs,
        address token,
        uint256 threshold,
        uint256 windowCap
    ) external {
        if (token == address(0)) revert PrivateVault.ZeroAddress();
        if (token.code.length == 0) revert PrivateVault.NotAToken();
        PrivateVault.TokenConfig storage c = configs[token];
        if (c.listed) revert PrivateVault.TokenAlreadyListed();
        _checkLimits(threshold, windowCap);
        c.listed = true;
        c.largeExitThreshold = threshold;
        c.windowCap = windowCap;
        emit PrivateVault.TokenListed(token, threshold, windowCap);
    }

    /// @dev See PrivateVault.setTokenLimits.
    function setTokenLimits(
        mapping(address => PrivateVault.TokenConfig) storage configs,
        address token,
        uint256 threshold,
        uint256 windowCap
    ) external {
        PrivateVault.TokenConfig storage c = configs[token];
        if (!c.listed) revert PrivateVault.TokenNotListed();
        _checkLimits(threshold, windowCap);
        if (threshold < c.minShield) revert PrivateVault.MinShieldAboveThreshold();
        c.largeExitThreshold = threshold;
        c.windowCap = windowCap;
        emit PrivateVault.TokenLimitsSet(token, threshold, windowCap);
    }

    /// @dev See PrivateVault.setTokenMinShield: never above the token's threshold, so the admin cannot close a
    ///      token's entries with it, which is the guardian's power (`setTokenEntriesPaused`). A token is listed with no
    ///      minimum, so its listing needs no such check.
    function setTokenMinShield(
        mapping(address => PrivateVault.TokenConfig) storage configs,
        address token,
        uint256 minShield
    ) external {
        PrivateVault.TokenConfig storage c = configs[token];
        if (!c.listed) revert PrivateVault.TokenNotListed();
        if (minShield > c.largeExitThreshold) revert PrivateVault.MinShieldAboveThreshold();
        c.minShield = minShield;
        emit PrivateVault.TokenMinShieldSet(token, minShield);
    }

    /// @notice Whether a BNB exit paying `net` waits: above `threshold`, or above what is left of the window's cap. One
    ///         paid at once counts in the window.
    function nativeHeld(PrivateVault.NativeWindow storage w, uint256 net, uint256 threshold)
        external
        returns (bool held)
    {
        if (block.timestamp >= uint256(w.start) + TOKEN_WINDOW) {
            w.start = uint64(block.timestamp);
            w.out = 0;
        }
        held = net > threshold || w.out + net > w.cap;
        if (!held) w.out += net;
    }

    /// @notice See PrivateVault.setNativeLimits. Returns `threshold`, which the vault keeps as `largeExitThreshold`.
    function setNativeLimits(
        PrivateVault.NativeWindow storage w,
        uint256 threshold,
        uint256 windowCap,
        uint256 minShield
    ) external returns (uint256) {
        if (
            threshold < MIN_LARGE_EXIT_THRESHOLD || threshold > MAX_LARGE_EXIT_THRESHOLD || windowCap < threshold
                || windowCap > MAX_LARGE_EXIT_THRESHOLD
        ) revert PrivateVault.ThresholdOutOfRange();
        if (threshold < minShield) revert PrivateVault.MinShieldAboveThreshold();
        w.cap = windowCap;
        emit PrivateVault.NativeLimitsSet(threshold, windowCap);
        return threshold;
    }

    /// @dev A threshold of zero would hold every exit, and a window cap below the threshold would hold exits the
    ///      threshold lets through: both are configuration mistakes.
    function _checkLimits(uint256 threshold, uint256 windowCap) private pure {
        if (threshold == 0 || windowCap < threshold) revert PrivateVault.TokenLimitsOutOfRange();
    }
}
