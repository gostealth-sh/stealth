// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

import {IEntryPoint, PackedUserOperation} from "../../src/interfaces/IERC4337.sol";
import {PrivateVault} from "../../src/PrivateVault.sol";
import {ITerminalRouter} from "../../src/terminal/ITerminalRouter.sol";
import {MockERC20} from "./MockTokens.sol";

/// @dev A router after a bad upgrade: each mode is one way to cheat the vault. It lists whatever it is told.
contract HostileRouter is ITerminalRouter {
    enum Mode {
        Honest, // pays minOut exactly, for the tests that compare
        PaysNothing, // keeps the input, answers as if it paid
        PaysLess, // pays minOut - 1
        PaysWrongToken, // pays minOut, in a token nobody asked for
        ClaimsWithoutPaying, // answers with a huge output and pays nothing
        Reverts,
        BurnsGas,
        ReentersCarefully, // tries every way back in, survives the refusals, then pays
        ReentersCarelessly, // tries one way back in and lets the refusal revert the swap
        DonatesExtraHype, // pays minOut and sends the vault more HYPE than asked
        ReturnBomb // reverts with far more data than the frame's gas can copy
    }

    PrivateVault public immutable vault;
    Mode public mode;
    MockERC20 public wrongToken = new MockERC20();
    bool public listingOk = true;
    uint256 public threshold = 5_000_000 ether;
    uint256 public windowCap = 25_000_000 ether;

    /// @dev What the careful reentry saw.
    uint256 public attempts;
    uint256 public guardHits;
    uint256 public succeeded;
    bytes public lastReason;
    uint256 public anExit;

    constructor(PrivateVault vault_) {
        vault = vault_;
    }

    function setMode(Mode mode_) external {
        mode = mode_;
    }

    function setListing(bool ok, uint256 threshold_, uint256 windowCap_) external {
        listingOk = ok;
        threshold = threshold_;
        windowCap = windowCap_;
    }

    function setAnExit(uint256 id) external {
        anExit = id;
    }

    function listing(address) external view returns (bool, uint256, uint256) {
        return (listingOk, threshold, windowCap);
    }

    function swap(address assetIn, uint256, address assetOut, uint256 minOut) external payable returns (uint256) {
        Mode m = mode;
        if (m == Mode.Reverts) revert("no");
        if (m == Mode.BurnsGas) {
            while (true) {}
        }
        if (m == Mode.ReturnBomb) {
            assembly ("memory-safe") {
                revert(0, 100000000)
            }
        }
        if (m == Mode.PaysNothing) return minOut;
        if (m == Mode.ClaimsWithoutPaying) return type(uint256).max;
        if (m == Mode.ReentersCarefully) _tryEverything();
        if (m == Mode.ReentersCarelessly) vault.sweepFees();
        if (m == Mode.PaysWrongToken) {
            wrongToken.mint(address(vault), minOut);
            return minOut;
        }
        uint256 pay = m == Mode.PaysLess ? minOut - 1 : minOut;
        if (assetOut == address(0)) {
            (bool ok,) = address(vault).call{value: pay}("");
            require(ok, "the vault refused its payment");
        } else {
            MockERC20(assetOut).mint(address(vault), pay);
        }
        if (m == Mode.DonatesExtraHype && assetIn != address(0)) {
            (bool ok,) = address(vault).call{value: 1}("");
            require(ok, "the vault refused the extra");
        }
        return pay;
    }

    function _note(bool ok, bytes memory reason) internal {
        ++attempts;
        if (ok) {
            ++succeeded;
        } else {
            lastReason = reason;
            if (bytes4(reason) == ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector) ++guardHits;
        }
    }

    function _tryEverything() internal {
        PrivateVault.Transaction memory t;
        (bool ok, bytes memory reason) = address(vault).call(abi.encodeCall(PrivateVault.transact, (t, "")));
        _note(ok, reason);
        (ok, reason) = address(vault).call(abi.encodeCall(PrivateVault.releaseExit, (anExit)));
        _note(ok, reason);
        (ok, reason) = address(vault).call(abi.encodeCall(PrivateVault.refundSwap, (anExit)));
        _note(ok, reason);
        (ok, reason) = address(vault).call(abi.encodeCall(PrivateVault.sweepFees, ()));
        _note(ok, reason);
        (ok, reason) = address(vault).call(abi.encodeCall(PrivateVault.sweepTokenFees, (address(wrongToken))));
        _note(ok, reason);
        (ok, reason) = address(vault).call{value: 1}(abi.encodeCall(PrivateVault.shield, (1, "")));
        _note(ok, reason);
        (ok, reason) = address(vault).call(abi.encodeCall(PrivateVault.execute4337, (anExit)));
        _note(ok, reason);
        PackedUserOperation[] memory none;
        (ok, reason) =
            address(vault.entryPoint()).call(abi.encodeCall(IEntryPoint.handleOps, (none, payable(address(this)))));
        _note(ok, reason);
    }

    receive() external payable {}
}
