// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {PrivateVault} from "../../src/PrivateVault.sol";
import {IEntryPoint, PackedUserOperation} from "../../src/interfaces/IERC4337.sol";
import {SwapLib} from "../../src/libraries/SwapLib.sol";
import {MockAdapter} from "../mocks/MockAdapter.sol";
import {VaultFixture} from "../utils/VaultFixture.sol";
import {RefusingRecipient} from "../utils/VaultTestBase.sol";
import {BlocklistToken} from "../mocks/MockTokens.sol";

/// @dev Drives the vault through random sequences of every path that moves HYPE: shields, direct exits, ERC-4337
///      operations through the real EntryPoint (paid in execution, held, or kept for a recipient refusing HYPE),
///      releases, the guardian's stops, resumes and pause, fee sweeps and the passing of time; and the same for a listed
///      token (shields, direct and ERC-4337 exits paying their gas from a HYPE fee note, exits the token refuses while
///      its blocklist names the recipient, the token's entries pause and fee sweeps), and private swaps both ways through
///      a par launchpad: settled, refunded for an unmet minimum or closed entries, refused above a limit, and left recorded
///      by a starved execution until a late refund. It keeps ghost totals for the invariants. Proofs are mocked, so exits never ask for more than the notes of their asset hold, as a sound
///      circuit guarantees.
///      Step properties (an exit paid before its time, or while stopped) are recorded as violation counters,
///      because a failed assertion inside a handler call would only be discarded as a revert.
contract VaultHandler is Test {
    uint128 constant VERIFICATION_GAS = 2_000_000;
    uint128 constant CALL_GAS = 200_000;
    uint256 constant PRE_VERIFICATION_GAS = 50_000;
    uint128 constant GAS_PRICE = 1 gwei;
    uint256 constant MAX_COST = (uint256(VERIFICATION_GAS) + CALL_GAS + PRE_VERIFICATION_GAS) * GAS_PRICE;

    PrivateVault public immutable vault;
    IEntryPoint public immutable entryPoint;
    RefusingRecipient public immutable refusing;
    BlocklistToken public immutable token;
    address public immutable team;

    address public immutable depositor = makeAddr("depositor");
    address public immutable relayer = makeAddr("relayer");
    address public immutable bundler = makeAddr("bundler");
    address payable public immutable beneficiary = payable(makeAddr("beneficiary"));
    address[3] internal recipients = [makeAddr("r0"), makeAddr("r1"), makeAddr("r2")];

    // Ghosts.
    uint256 public shielded;
    uint256 public exited; // sum of exitAmount over every spend
    uint256 public pendingSum; // net of HYPE exits created and not yet seen paid
    uint256 public tokenShielded;
    uint256 public tokenExited; // sum of exitAmount over every token spend
    uint256 public tokenPendingSum; // net of token exits not yet paid
    uint256 public hypeFromSwaps; // what swaps brought into HYPE notes: sales' outputs and buys' refunds
    uint256 public tokenFromSwaps; // what swaps brought into token notes: buys' outputs and sales' refunds
    uint256 public tokenBought; // what the launchpad minted to the vault: settled buys' outputs only
    uint256[] public pendingIds;
    /// @dev Swaps recorded by a starved execution, not yet refunded.
    uint256[] public stuckIds;
    mapping(uint256 => StuckSwap) public stuck;
    mapping(uint256 => uint64) public ghostPayableAt;
    /// @dev When the guardian's stop on an exit ends: 0 for none.
    mapping(uint256 => uint64) public ghostStoppedUntil;
    uint256 internal nextNullifier = 1;

    // Violations of step properties.
    uint256 public paidEarly;
    uint256 public paidWhileStopped;
    uint256 public directGasFeesAccepted;

    // Coverage: how often the interesting branches were reached.
    uint256 public heldCreated;
    uint256 public keptForRefusing;
    uint256 public releasesPaid;
    uint256 public tokenHeldCreated;
    uint256 public tokenKeptForBlocked;
    uint256 public swapsSettled;
    uint256 public swapsRefunded;
    uint256 public swapsRefused;
    uint256 public swapsStuck;
    uint256 public swapsLateRefunded;
    uint256 public swapsSkipped;

    mapping(bytes32 => uint256) public calls;

    MockAdapter public adapter;
    uint256 public adapterStart;
    uint128 constant SWAP_CALL_GAS = 3_000_000;
    uint256 constant SWAP_MAX_COST = (uint256(VERIFICATION_GAS) + SWAP_CALL_GAS + PRE_VERIFICATION_GAS) * GAS_PRICE;

    struct StuckSwap {
        address assetIn;
        uint256 amountIn;
        uint48 deadline;
    }

    /// @dev The gas fee's ceiling the vault applies now.
    function _maxGasFee() internal view returns (uint256 m) {
        (,,,, m) = vault.swapState();
    }

    constructor(PrivateVault vault_, IEntryPoint entryPoint_, BlocklistToken token_, address team_) {
        vault = vault_;
        entryPoint = entryPoint_;
        refusing = new RefusingRecipient();
        token = token_;
        team = team_;
    }

    function setAdapter(MockAdapter adapter_) external {
        adapter = adapter_;
        adapterStart = address(adapter_).balance;
    }

    /// @dev After every action, any tracked exit that disappeared was paid: check it was due and not stopped.
    modifier tracked(bytes32 name) {
        _;
        _settle();
        calls[name]++;
    }

    function _settle() internal {
        for (uint256 i; i < pendingIds.length;) {
            uint256 id = pendingIds[i];
            (uint128 amount,,,,) = vault.exits(id);
            if (amount != 0) {
                ++i;
                continue;
            }
            if (block.timestamp < ghostPayableAt[id]) paidEarly++;
            if (block.timestamp < ghostStoppedUntil[id]) paidWhileStopped++;
            pendingIds[i] = pendingIds[pendingIds.length - 1];
            pendingIds.pop();
        }
        // Recompute the ghost from what is still pending, and what was paid.
        uint256 sum;
        uint256 tokenSum;
        for (uint256 i; i < pendingIds.length; ++i) {
            (uint128 amount,,,, address asset) = vault.exits(pendingIds[i]);
            if (asset == address(0)) sum += amount;
            else tokenSum += amount;
        }
        pendingSum = sum;
        tokenPendingSum = tokenSum;
    }

    function _nullifier() internal returns (uint256 nf) {
        nf = nextNullifier;
        nextNullifier += 3;
    }

    function _track(uint256 id) internal {
        (uint128 amount, uint64 payableAt,,, address asset) = vault.exits(id);
        if (amount == 0) return;
        pendingIds.push(id);
        ghostPayableAt[id] = payableAt;
        if (asset == address(0)) {
            if (payableAt > block.timestamp) heldCreated++;
            else keptForRefusing++;
        } else {
            if (payableAt > block.timestamp) tokenHeldCreated++;
            else tokenKeptForBlocked++;
        }
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------

    function shield(uint256 amount, uint256 stub) external tracked("shield") {
        amount = bound(amount, 1, 1_000 ether);
        vm.deal(depositor, amount);
        if (vault.entriesPaused()) {
            vm.prank(depositor);
            try vault.shield{value: amount}(stub % 7, VaultFixture.noteCiphertext()) {
                revert("shield while entries paused");
            } catch {}
            return;
        }
        vm.prank(depositor);
        vault.shield{value: amount}(stub % 7, VaultFixture.noteCiphertext());
        shielded += amount;
    }

    /// @dev A spend submitted straight to the vault by the relayer, to an address that accepts HYPE.
    function directExit(uint256 who, uint256 amountSeed, uint256 gasSeed) external tracked("directExit") {
        if (vault.paused()) return;
        uint256 exitAmount = bound(amountSeed, 0, vault.totalBacking());
        address recipient = exitAmount == 0 ? address(0) : recipients[who % 3];
        uint256 nf = _nullifier();
        // A direct transaction never carries a gas fee: one that does must be refused.
        if (exitAmount != 0 && gasSeed % 4 == 0) {
            uint256 gasFee = bound(gasSeed, 1, exitAmount);
            PrivateVault.Transaction memory paid =
                VaultFixture.exitTx(vault, nf, exitAmount, gasFee, recipient, address(0), "");
            vm.prank(relayer);
            try vault.transact(paid, "") {
                directGasFeesAccepted++;
            } catch {}
        }
        PrivateVault.Transaction memory t = VaultFixture.exitTx(vault, nf, exitAmount, 0, recipient, address(0), "");
        vm.prank(relayer);
        vault.transact(t, "");
        exited += exitAmount;
        _track(nf);
    }

    /// @dev A spend as a UserOperation in a bundle through the real EntryPoint, possibly to a recipient refusing HYPE.
    function userOpExit(uint256 who, uint256 amountSeed, uint256 gasSeed, bool toRefusing)
        external
        tracked("userOpExit")
    {
        if (vault.paused() || vault.totalBacking() < MAX_COST) return;
        uint256 exitAmount = bound(amountSeed, MAX_COST, vault.totalBacking());
        uint256 gasFee = bound(gasSeed, MAX_COST, _min(exitAmount, _maxGasFee()));
        address recipient = exitAmount == gasFee ? address(0) : toRefusing ? address(refusing) : recipients[who % 3];
        uint256 nf = _nullifier();
        PrivateVault.Transaction memory t = VaultFixture.exitTx(
            vault, nf, exitAmount, gasFee, recipient, address(vault), abi.encode(uint256(CALL_GAS))
        );
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = VaultFixture.userOp(vault, t, VERIFICATION_GAS, CALL_GAS, PRE_VERIFICATION_GAS, GAS_PRICE);
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        exited += exitAmount;
        _track(nf);
    }

    /// @dev Anyone releases a pending exit; refused unless due, not stopped, not paused and accepted.
    function release(uint256 idx) external tracked("release") {
        if (pendingIds.length == 0) return;
        uint256 id = pendingIds[idx % pendingIds.length];
        try vault.releaseExit(id) {
            releasesPaid++;
        } catch {}
    }

    /// @dev Once per exit: the vault refuses a second stop.
    function stop(uint256 idx) external tracked("stop") {
        if (pendingIds.length == 0) return;
        uint256 id = pendingIds[idx % pendingIds.length];
        if (ghostStoppedUntil[id] != 0) return;
        vault.stopExit(id);
        ghostStoppedUntil[id] = uint64(block.timestamp + vault.STOP_LIMIT());
    }

    function resume(uint256 idx) external tracked("resume") {
        if (pendingIds.length == 0) return;
        uint256 id = pendingIds[idx % pendingIds.length];
        if (block.timestamp >= ghostStoppedUntil[id]) return;
        vault.resumeExit(id);
        ghostStoppedUntil[id] = uint64(block.timestamp);
    }

    function warp(uint256 seconds_) external tracked("warp") {
        vm.warp(vm.getBlockTimestamp() + bound(seconds_, 0, 2 days));
    }

    function sweep() external tracked("sweep") {
        vault.sweepFees();
    }

    /// @dev Pauses one time in four, so spends get through most of the time. Not on 0: the fuzzer favours it, and the
    ///      vault would then sit paused for most of a run.
    function setPaused(uint8 seed) external tracked("setPaused") {
        bool paused_ = seed % 4 == 1;
        if (paused_ == vault.paused()) return;
        if (paused_) vault.pause();
        else vault.unpause();
    }

    function setEntriesPaused(bool paused_) external tracked("setEntriesPaused") {
        vault.setEntriesPaused(paused_);
    }

    function setRefusing(bool accepting) external tracked("setRefusing") {
        refusing.setAccepting(accepting);
        // The token's blocklist follows: a refusing recipient also refuses the token.
        token.setBlocked(address(refusing), !accepting);
    }

    // ------------------------------------------------------------------
    // Token actions
    // ------------------------------------------------------------------

    function _tokenBacking() internal view returns (uint256 backing) {
        (backing,,,,,) = vault.tokenBook(address(token));
    }

    function shieldToken(uint256 amount, uint256 stub) external tracked("shieldToken") {
        amount = bound(amount, 1, 1_000e18);
        token.mint(depositor, amount);
        vm.startPrank(depositor);
        token.approve(address(vault), amount);
        (, bool paused_,,,) = vault.tokenConfig(address(token));
        // The global entries pause closes tokens too.
        if (paused_ || vault.entriesPaused()) {
            try vault.shieldToken(address(token), amount, stub % 7, VaultFixture.noteCiphertext()) {
                revert("token shield while its entries are paused");
            } catch {}
            vm.stopPrank();
            return;
        }
        vault.shieldToken(address(token), amount, stub % 7, VaultFixture.noteCiphertext());
        vm.stopPrank();
        tokenShielded += amount;
    }

    /// @dev A token spend submitted straight to the vault, to a recipient the token accepts.
    function tokenDirectExit(uint256 who, uint256 amountSeed) external tracked("tokenDirectExit") {
        if (vault.paused() || _tokenBacking() == 0) return;
        uint256 exitAmount = bound(amountSeed, 1, _tokenBacking());
        uint256 nf = _nullifier();
        PrivateVault.Transaction memory t =
            VaultFixture.tokenTx(vault, nf, address(token), exitAmount, 0, recipients[who % 3], address(0), "");
        vm.prank(relayer);
        vault.transact(t, "");
        tokenExited += exitAmount;
        _track(nf);
    }

    /// @dev A token spend as a UserOperation, its gas out of a HYPE fee note, possibly to a recipient the token
    ///      refuses: the exit then stays for a release.
    function tokenUserOpExit(uint256 who, uint256 amountSeed, uint256 gasSeed, bool toRefusing)
        external
        tracked("tokenUserOpExit")
    {
        if (vault.paused() || _tokenBacking() == 0 || vault.totalBacking() < MAX_COST) return;
        uint256 exitAmount = bound(amountSeed, 1, _tokenBacking());
        uint256 gasFee = bound(gasSeed, MAX_COST, _min(vault.totalBacking(), _maxGasFee()));
        address recipient = toRefusing ? address(refusing) : recipients[who % 3];
        uint256 nf = _nullifier();
        PrivateVault.Transaction memory t = VaultFixture.tokenTx(
            vault, nf, address(token), exitAmount, gasFee, recipient, address(vault), abi.encode(uint256(CALL_GAS))
        );
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = VaultFixture.userOp(vault, t, VERIFICATION_GAS, CALL_GAS, PRE_VERIFICATION_GAS, GAS_PRICE);
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        tokenExited += exitAmount;
        exited += gasFee; // HYPE out of the fee note
        _track(nf);
    }

    // ------------------------------------------------------------------
    // Swap actions
    // ------------------------------------------------------------------

    /// @dev `kind` 0, 1: through a bundle, settled or refunded; 2: validation only, as a starved execution leaves it.
    function _swap(
        PrivateVault.Transaction memory t,
        address assetIn,
        uint256 amountIn,
        uint256 gasFee,
        uint48 deadline,
        uint8 kind
    ) internal {
        uint256 id = t.nullifiers[0];
        PackedUserOperation memory op =
            VaultFixture.userOp(vault, t, VERIFICATION_GAS, SWAP_CALL_GAS, PRE_VERIFICATION_GAS, GAS_PRICE);
        if (kind % 3 == 2) {
            vm.prank(address(entryPoint));
            try vault.validateUserOp(op, bytes32(0), 0) {}
            catch {
                swapsRefused++;
                return;
            }
            stuckIds.push(id);
            stuck[id] = StuckSwap(assetIn, amountIn, deadline);
            swapsStuck++;
        } else {
            PackedUserOperation[] memory ops = new PackedUserOperation[](1);
            ops[0] = op;
            vm.recordLogs();
            vm.prank(bundler, bundler);
            try entryPoint.handleOps(ops, beneficiary) {}
            catch {
                swapsRefused++;
                return;
            }
            _book(vm.getRecordedLogs());
        }
        exited += gasFee;
        if (assetIn == address(0)) exited += amountIn;
        else tokenExited += amountIn;
    }

    /// @dev Credits what a swap's end brought into notes.
    function _book(Vm.Log[] memory logs) internal {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != address(vault)) continue;
            bytes32 topic = logs[i].topics[0];
            if (topic != SwapLib.SwapSettled.selector && topic != SwapLib.SwapRefunded.selector) continue;
            address asset = address(uint160(uint256(logs[i].topics[3])));
            uint256 amount = abi.decode(logs[i].data, (uint256));
            if (asset == address(0)) hypeFromSwaps += amount;
            else tokenFromSwaps += amount;
            if (topic == SwapLib.SwapSettled.selector) {
                swapsSettled++;
                if (asset != address(0)) tokenBought += amount;
            } else {
                swapsRefunded++;
            }
        }
    }

    function _min(uint256 a, uint256 b) internal pure returns (uint256) {
        return a < b ? a : b;
    }

    function _swapOrder(address assetOut, uint256 minOut, uint48 deadline) internal pure returns (bytes memory) {
        SwapLib.SwapOrder memory o = SwapLib.SwapOrder(assetOut, minOut, deadline, 123, VaultFixture.noteCiphertext());
        return abi.encode(uint256(SWAP_CALL_GAS), o);
    }

    /// @dev The minimum is somewhere up to twice what the par launchpad pays, so about half of these refund.
    function swapBuy(uint256 amountSeed, uint256 minSeed, uint8 kind) external tracked("swapBuy") {
        if (vault.paused() || vault.totalBacking() <= SWAP_MAX_COST) {
            swapsSkipped++;
            return;
        }
        uint256 gasFee = SWAP_MAX_COST;
        // Most of them inside the limits of 50 and 400 HYPE (VaultInvariant.setUp), a few above.
        uint256 amountIn = bound(amountSeed, 1, _min(vault.totalBacking() - gasFee, 60 ether));
        uint256 minOut = bound(minSeed, 1, amountIn * 2);
        uint48 deadline = uint48(block.timestamp + 1 hours);
        uint256 nf = _nullifier();
        PrivateVault.Transaction memory t = VaultFixture.exitTx(
            vault,
            nf,
            amountIn + gasFee,
            gasFee,
            address(vault),
            address(vault),
            _swapOrder(address(token), minOut, deadline)
        );
        _swap(t, address(0), amountIn, gasFee, deadline, kind);
    }

    function swapSell(uint256 amountSeed, uint256 minSeed, uint8 kind) external tracked("swapSell") {
        if (vault.paused() || _tokenBacking() == 0 || vault.totalBacking() < SWAP_MAX_COST) {
            swapsSkipped++;
            return;
        }
        uint256 gasFee = SWAP_MAX_COST;
        // Most of them inside the token's threshold of 100 and cap of 300, a few above.
        uint256 amountIn = bound(amountSeed, 1, _min(_tokenBacking(), 120e18));
        uint256 minOut = bound(minSeed, 1, amountIn * 2);
        uint48 deadline = uint48(block.timestamp + 1 hours);
        uint256 nf = _nullifier();
        PrivateVault.Transaction memory t = VaultFixture.tokenTx(
            vault,
            nf,
            address(token),
            amountIn,
            gasFee,
            address(vault),
            address(vault),
            _swapOrder(address(0), minOut, deadline)
        );
        _swap(t, address(token), amountIn, gasFee, deadline, kind);
    }

    /// @dev Anyone, after the deadline. Before it, or while paused, it must be refused.
    function lateRefund(uint256 idx) external tracked("lateRefund") {
        if (stuckIds.length == 0) return;
        uint256 at = idx % stuckIds.length;
        uint256 id = stuckIds[at];
        StuckSwap memory w = stuck[id];
        if (vm.getBlockTimestamp() <= w.deadline || vault.paused()) {
            try vault.refundSwap(id) {
                revert("a refund before its time, or while paused");
            } catch {}
            return;
        }
        vm.prank(relayer);
        vault.refundSwap(id);
        if (w.assetIn == address(0)) hypeFromSwaps += w.amountIn;
        else tokenFromSwaps += w.amountIn;
        stuckIds[at] = stuckIds[stuckIds.length - 1];
        stuckIds.pop();
        delete stuck[id];
        swapsLateRefunded++;
    }

    /// @dev As `setPaused`: one time in four, and not on the fuzzer's favourite 0.
    function setSwapsPaused(uint8 seed) external tracked("setSwapsPaused") {
        vault.setSwapsPaused(seed % 4 == 1);
    }

    function stuckCount() external view returns (uint256) {
        return stuckIds.length;
    }

    /// @dev What the records still pending hold, in HYPE and in the token.
    function stuckSums() external view returns (uint256 hype, uint256 tokens) {
        for (uint256 i; i < stuckIds.length; ++i) {
            StuckSwap memory w = stuck[stuckIds[i]];
            if (w.assetIn == address(0)) hype += w.amountIn;
            else tokens += w.amountIn;
        }
    }

    function sweepToken() external tracked("sweepToken") {
        vault.sweepTokenFees(address(token));
    }

    function setTokenEntriesPaused(bool paused_) external tracked("setTokenEntriesPaused") {
        vault.setTokenEntriesPaused(address(token), paused_);
    }

    /// @dev Every unit of the token that left the vault, by where it went.
    function tokenPaidOut() external view returns (uint256 total) {
        total = token.balanceOf(team) + token.balanceOf(address(refusing)) + token.balanceOf(relayer)
            + token.balanceOf(address(adapter));
        for (uint256 i; i < 3; ++i) {
            total += token.balanceOf(recipients[i]);
        }
    }

    // ------------------------------------------------------------------
    // Views for the invariants
    // ------------------------------------------------------------------

    function pendingCount() external view returns (uint256) {
        return pendingIds.length;
    }

    /// @dev Every wei that left the vault, by where it went.
    function paidOut() external view returns (uint256 total) {
        total = relayer.balance + beneficiary.balance + address(refusing).balance;
        for (uint256 i; i < 3; ++i) {
            total += recipients[i].balance;
        }
    }
}
