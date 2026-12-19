// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

import {PrivateVault} from "../PrivateVault.sol";
import {ITerminalRouter} from "../terminal/ITerminalRouter.sol";
import {NoteHash} from "./NoteHash.sol";

/// @notice The private swap's logic, outside the vault: order decoding, limits, and the books of a swap's settlement
///         and refund. An external library, called by delegatecall and linked at deploy, because the vault would not
///         otherwise fit BNB Chain's 24,576-byte code limit. The vault keeps the hooks and the tree insertion.
/// @dev A swap is an exit and a shield in one operation (docs/bnb/trading-terminal.md). Its validation spends the
///      notes and records it here; its execution settles it, measuring the vault's own balance, or refunds it. Nothing
///      here is read from another contract in validation: `record` takes everything from the vault's storage and the
///      proof-bound order, and this library's code cannot change.
library SwapLib {
    using SafeERC20 for IERC20;

    /// @notice The exit fee: 1% of what an exit or a swap's input pays out, after the gas fee.
    uint256 internal constant EXIT_FEE_BPS = 100;
    uint256 internal constant BPS = 10_000;
    /// @notice A note holds less than 2^120 base units: the circuit range-checks every amount to 120 bits.
    uint256 internal constant MAX_AMOUNT = 1 << 120;
    /// @notice See PrivateVault.NOTE_CIPHERTEXT_LENGTH: an order's ciphertext is exactly this long.
    uint256 internal constant NOTE_CIPHERTEXT_LENGTH = 306;

    /// @notice The range the admin can set `maxSwapIn` in. Buys have no window over time (decided on 2026-12-01): the
    ///         owner accepts that BNB leaving through private buys has no cap per window, only this one per swap.
    uint256 internal constant MIN_MAX_SWAP_IN = 0.14 ether;
    uint256 internal constant MAX_MAX_SWAP_IN = 140 ether;
    /// @notice The furthest a swap's deadline may be: a swap whose execution never ends is refunded after it.
    uint256 internal constant MAX_DEADLINE = 1 days;
    /// @notice The range the admin can set the gas fee's ceiling in (decided on 2026-11-08: settable, not a constant). The
    ///         EntryPoint charges preVerificationGas as gas used, so without a ceiling a submitter paying itself could take a
    ///         note out whole as "gas": no exit fee, no hold, nothing for the guardian to stop. The upper bound keeps one, small
    ///         whatever is set. The bundler's own limits, 16M gas at 1 gwei, come to 0.016 BNB; at BNB Chain's usual 0.05
    ///         gwei, to 0.0008.
    ///         There is no default: the admin sets it right after the deploy (script/ConfigureVault.s.sol), and until it is
    ///         set every operation is refused, which stops funds rather than lets them out.
    uint256 internal constant MIN_MAX_GAS_FEE = 0.0007 ether;
    uint256 internal constant MAX_MAX_GAS_FEE = 0.07 ether;
    /// @dev keccak256("stealth.vault.settling") - 1: a transient flag, set only around the router call, the one time BNB
    ///      may reach the vault from anyone but the EntryPoint. A revert of `settle` clears it with everything else.
    bytes32 private constant SETTLING_SLOT = 0x92a2cab68e72f1cb5fd4c8f0efb14ccb46014e2686528bcd27f2ff90c5d16a49;

    /// @notice The order a proof binds, in `ext.data` after the first word: `abi.encode(minCallGasLimit, SwapOrder)`.
    struct SwapOrder {
        address assetOut; // 0 = BNB; exactly one of assetIn, assetOut is BNB
        uint256 minOut; // in assetOut base units, after every fee
        uint48 deadline; // unix seconds
        uint256 stub; // H(opk, rho, r) of the note that comes back, output or refund
        bytes ciphertext; // that note's, of NOTE_CIPHERTEXT_LENGTH; amount 0, asset assetOut: the events give both
    }

    /// @notice A swap between its validation and its execution. It stays here if execution never completes, until
    ///         anyone refunds it after its deadline.
    struct Swap {
        address assetIn;
        uint48 deadline;
        address assetOut;
        uint128 amountIn; // what left the notes, before the exit fee; the circuit and the limits keep it below 2^121
        uint128 minOut;
        uint256 stub;
    }

    /// @notice The vault's swap state, appended to its storage. Each member sits where a plain variable of the same type
    ///         would; it is a struct only so that the library can take it as one storage pointer.
    struct State {
        address router;
        bool paused;
        uint256 maxSwapIn;
        uint256 pendingTotal; // BNB recorded in swaps and not yet settled or refunded
        mapping(uint256 => Swap) swaps;
        uint256 maxGasFee; // the gas fee's ceiling: set with the limits, in the upgrade's own call
    }

    /// @notice A swap's order, bound to its proof. `ciphertext` belongs to the note `SwapSettled` or `SwapRefunded` will
    ///         name by the same `id`, the transaction's first nullifier: the record keeps no ciphertext, so this is where
    ///         a wallet reads it.
    event SwapRecorded(
        uint256 indexed id,
        address indexed assetIn,
        address indexed assetOut,
        uint256 amountIn,
        uint256 minOut,
        uint48 deadline,
        bytes ciphertext
    );
    /// @notice The swap went through: `index` is the leaf of the new note, of `out` of `assetOut`.
    event SwapSettled(uint256 indexed id, uint256 indexed index, address indexed assetOut, uint256 out);
    /// @notice The swap did not go through: `index` is the leaf of the note giving back all of `amountIn` of `assetIn`.
    event SwapRefunded(uint256 indexed id, uint256 indexed index, address indexed assetIn, uint256 amountIn);
    event SwapRouterSet(address indexed router);
    event SwapLimitsSet(uint256 maxSwapIn, uint256 maxGasFee);
    event SwapsPausedSet(bool paused);

    error SwapsArePaused();
    error NoRouter();
    error NotOneNativeSide();
    error InvalidMinOut();
    error InvalidDeadline();
    error SwapTooLarge();
    error SwapExpired();
    error SwapNotExpired();
    error NoSuchSwap();
    error SwapLimitsOutOfRange();
    error TokenNotAccepted();
    error OutputBelowMinimum(uint256 out, uint256 minOut);
    error OutputTooLarge();

    /// @notice Whether a swap's router call is running: the vault's `receive` asks.
    function isSettling() internal view returns (bool settling) {
        assembly ("memory-safe") {
            settling := tload(SETTLING_SLOT)
        }
    }

    /// @notice The exit fee on `amount`, and what is left of it.
    function feeOf(uint256 amount) internal pure returns (uint256 fee, uint256 net) {
        fee = amount * EXIT_FEE_BPS / BPS;
        net = amount - fee;
    }

    // ------------------------------------------------------------------
    // Validation
    // ------------------------------------------------------------------

    /// @notice Records the swap the proof-bound `data` orders, after the notes were spent. Above the limit per swap it
    ///         reverts: a swap cannot wait 24 hours as an exit can. The BNB books are the caller's: it took `amountIn` out
    ///         of `totalBacking` with the gas fee.
    /// @param assetIn What leaves the main pair, which the circuit ties to the spent notes.
    /// @param amountIn What leaves for the swap: for BNB, net of the gas fee, as for an exit.
    function record(
        State storage s,
        mapping(address => PrivateVault.TokenBook) storage books,
        uint256 id,
        address assetIn,
        uint256 amountIn,
        bytes calldata data
    ) external {
        if (s.paused) revert SwapsArePaused();
        if (s.router == address(0)) revert NoRouter();
        if (amountIn == 0) revert PrivateVault.ZeroAmount();
        (, SwapOrder memory o) = abi.decode(data, (uint256, SwapOrder));
        if ((assetIn == address(0)) == (o.assetOut == address(0))) revert NotOneNativeSide();
        if (o.stub >= NoteHash.FIELD) revert PrivateVault.NotAFieldElement();
        if (o.ciphertext.length != NOTE_CIPHERTEXT_LENGTH) revert PrivateVault.BadCiphertextLength();
        // Nothing can come out as a note at or above MAX_AMOUNT, and a zero minimum would allow a note of nothing.
        if (o.minOut == 0 || o.minOut >= MAX_AMOUNT) revert InvalidMinOut();
        // The EntryPoint reads a validUntil of 0 as "no expiry".
        // The EntryPoint reads 0 as "no expiry"; and a far deadline would hold a stuck swap's input that long, so a day at most.
        if (o.deadline == 0 || o.deadline > block.timestamp + MAX_DEADLINE) revert InvalidDeadline();

        if (assetIn == address(0)) {
            if (amountIn > s.maxSwapIn) revert SwapTooLarge();
            s.pendingTotal += amountIn;
        } else {
            // A sale has no limit of its own (decided on 2026-11-08): the token's threshold and window apply to exits only.
            PrivateVault.TokenBook storage b = books[assetIn];
            // The proof shows the spent notes of this token held at least amountIn, so its backing covers it.
            b.backing -= amountIn;
            b.pendingSwaps += amountIn;
            emit PrivateVault.TokenBookUpdated(assetIn, b.backing, b.pendingExits);
        }

        s.swaps[id] = Swap({
            assetIn: assetIn,
            deadline: o.deadline,
            assetOut: o.assetOut,
            // Below 2^128: the limits above bound a BNB input, and `_check` a token's to MAX_AMOUNT.
            amountIn: uint128(amountIn),
            minOut: uint128(o.minOut),
            stub: o.stub
        });
        emit SwapRecorded(id, assetIn, o.assetOut, amountIn, o.minOut, o.deadline, o.ciphertext);
    }

    // ------------------------------------------------------------------
    // Execution
    // ------------------------------------------------------------------

    /// @notice Takes the exit fee, sends the rest through the router, and books what the vault's own balance of the asset
    ///         out grew by, which must be at least `minOut`. Any failure reverts it all, and the vault refunds instead.
    /// @dev Runs under the vault's reentrancy guard and the EntryPoint's. Only the input ever leaves: the vault grants no
    ///      allowance, so the router can take nothing more, and it cannot pay with the vault's own funds, since every
    ///      path out of the vault holds the guard, and validation refuses to run inside it. Whatever it answers is ignored.
    /// @param entriesClosed The vault's `entriesPaused`: a swap's output enters the notes, as a shield's input does.
    /// @return asset The asset of the note to create.
    /// @return amount What the vault measured: the note's amount.
    /// @return stub The note's stub.
    /// @return fee The BNB exit fee, for the vault's `feesAccrued`.
    function settle(
        State storage s,
        mapping(address => PrivateVault.TokenConfig) storage configs,
        mapping(address => PrivateVault.TokenBook) storage books,
        uint256 id,
        bool entriesClosed
    ) external returns (address asset, uint256 amount, uint256 stub, uint256 fee) {
        Swap memory w = s.swaps[id];
        if (s.paused) revert SwapsArePaused();
        if (block.timestamp > w.deadline) revert SwapExpired();
        if (entriesClosed) revert PrivateVault.EntriesArePaused();

        address router = s.router;
        asset = w.assetOut;
        stub = w.stub;
        if (asset != address(0)) _admit(configs, ITerminalRouter(router), asset);

        (uint256 exitFee, uint256 net) = feeOf(w.amountIn);
        uint256 before = _balanceOf(asset);
        _setSettling(1);
        if (w.assetIn == address(0)) {
            s.pendingTotal -= w.amountIn;
            fee = exitFee;
            ITerminalRouter(router).swap{value: net}(address(0), net, asset, w.minOut);
        } else {
            // A sale counts in no token window: the token's window caps its exits only.
            PrivateVault.TokenBook storage b = books[w.assetIn];
            b.pendingSwaps -= w.amountIn;
            b.feesAccrued += exitFee;
            IERC20(w.assetIn).safeTransfer(router, net);
            ITerminalRouter(router).swap(w.assetIn, net, address(0), w.minOut);
            emit PrivateVault.TokenBookUpdated(w.assetIn, b.backing, b.pendingExits);
        }
        _setSettling(0);
        amount = _balanceOf(asset) - before;
        if (amount < w.minOut) revert OutputBelowMinimum(amount, w.minOut);
        if (amount >= MAX_AMOUNT) revert OutputTooLarge();

        if (asset != address(0)) {
            PrivateVault.TokenBook storage b = books[asset];
            b.backing += amount;
            emit PrivateVault.TokenBookUpdated(asset, b.backing, b.pendingExits);
        }
        delete s.swaps[id];
    }

    /// @notice Gives back a swap that did not go through: the input returns to its backing, with no fee.
    /// @param late `refundSwap`: the swap must exist and its deadline must have passed. In execution neither is in
    ///        question.
    /// @return asset The asset of the note to create.
    /// @return amount The note's amount.
    /// @return stub The note's stub.
    function refund(State storage s, mapping(address => PrivateVault.TokenBook) storage books, uint256 id, bool late)
        external
        returns (address asset, uint256 amount, uint256 stub)
    {
        Swap memory w = s.swaps[id];
        if (late) {
            if (w.deadline == 0) revert NoSuchSwap();
            if (block.timestamp <= w.deadline) revert SwapNotExpired();
        }
        asset = w.assetIn;
        amount = w.amountIn;
        stub = w.stub;
        if (asset == address(0)) {
            s.pendingTotal -= amount;
        } else {
            PrivateVault.TokenBook storage b = books[asset];
            b.pendingSwaps -= amount;
            b.backing += amount;
            emit PrivateVault.TokenBookUpdated(asset, b.backing, b.pendingExits);
        }
        delete s.swaps[id];
    }

    // ------------------------------------------------------------------
    // Admin
    // ------------------------------------------------------------------

    /// @notice `maxSwapIn` from 0.14 to 140 BNB, and the gas fee's ceiling from 0.0007 to 0.07 BNB.
    function setLimits(State storage s, uint256 maxSwapIn, uint256 maxGasFee_) external {
        if (
            maxSwapIn < MIN_MAX_SWAP_IN || maxSwapIn > MAX_MAX_SWAP_IN || maxGasFee_ < MIN_MAX_GAS_FEE
                || maxGasFee_ > MAX_MAX_GAS_FEE
        ) revert SwapLimitsOutOfRange();
        s.maxSwapIn = maxSwapIn;
        s.maxGasFee = maxGasFee_;
        emit SwapLimitsSet(maxSwapIn, maxGasFee_);
    }

    // ------------------------------------------------------------------
    // Internal
    // ------------------------------------------------------------------

    /// @dev A token not yet listed lists itself here, with its launchpad's limits, the first time a swap buys it, if a
    ///      whitelisted launchpad launched it. A token closed to entries stays closed to swaps.
    function _admit(mapping(address => PrivateVault.TokenConfig) storage configs, ITerminalRouter router, address token)
        private
    {
        PrivateVault.TokenConfig storage c = configs[token];
        if (!c.listed) {
            (bool ok, uint256 threshold, uint256 windowCap) = router.listing(token);
            if (!ok || threshold == 0 || windowCap < threshold) revert TokenNotAccepted();
            c.listed = true;
            c.largeExitThreshold = threshold;
            c.windowCap = windowCap;
            emit PrivateVault.TokenListed(token, threshold, windowCap);
        } else if (c.entriesPaused) {
            revert PrivateVault.EntriesArePaused();
        }
    }

    function _setSettling(uint256 value) private {
        assembly ("memory-safe") {
            tstore(SETTLING_SLOT, value)
        }
    }

    function _balanceOf(address asset) private view returns (uint256) {
        return asset == address(0) ? address(this).balance : IERC20(asset).balanceOf(address(this));
    }
}
