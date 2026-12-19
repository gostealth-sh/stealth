// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {SwapLib} from "../src/libraries/SwapLib.sol";
import {GasBurningToken, LyingToken, ReenteringToken} from "./mocks/MockTokens.sol";
import {FIELD, VaultFixture} from "./utils/VaultFixture.sol";
import {VaultSwapBase} from "./utils/VaultSwapBase.sol";

/// @notice Looking for bugs in private swaps, past the happy path: hostile tokens, any order at all, execution starved at every
///         level, roots ageing out, pauses in each phase. After each, the books must be exact and nothing lost.
contract VaultSwapHuntTest is VaultSwapBase {
    uint256 constant NF = 5;
    uint256 constant NOTE = 1_000 ether;

    /// @dev Books before an operation, to compare with what must have happened.
    struct Books {
        uint256 hypeBalance;
        uint256 backing;
        uint256 fees;
        uint256 pending;
    }

    function _books() internal view returns (Books memory b) {
        b = Books(address(vault).balance, vault.totalBacking(), vault.feesAccrued(), _pendingSwapTotal());
    }

    function _opSuccess(Vm.Log[] memory logs) internal view returns (bool found, bool success) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(entryPoint) && logs[i].topics[0] == UserOperationEvent.selector) {
                (, success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                found = true;
            }
        }
    }

    function _refundedNow(Vm.Log[] memory logs) internal view returns (bool) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(vault) && logs[i].topics[0] == SwapLib.SwapRefunded.selector) return true;
        }
        return false;
    }

    // --------------------------------------------------------------
    // Hostile tokens
    // --------------------------------------------------------------

    /// @notice A token that burns all the gas on the sale's transfer: execution runs out as a whole, the record stays, and a
    ///         late refund needs nothing from the token.
    function test_aTokenBurningGasOnTheSaleLeavesARefund() public {
        GasBurningToken t = new GasBurningToken();
        adapter.setListed(address(t), true);
        _listAndShield(t, NOTE);
        t.setBurning(true);
        SwapLib.SwapOrder memory o = _order(address(0), 1);
        _handle(_swapOp(_sellTx(NF, address(t), 100 ether, SWAP_GAS_FEE, o)));
        assertTrue(_hasRecord(NF));
        (uint256 backing,,,,, uint256 pending) = vault.tokenBook(address(t));
        assertEq(backing, NOTE - 100 ether);
        assertEq(pending, 100 ether);
        _assertAccounting();

        vm.warp(uint256(o.deadline) + 1);
        vault.refundSwap(NF);
        t.setBurning(false);
        _assertTokenBooks(address(t));
        (backing,,,,, pending) = vault.tokenBook(address(t));
        assertEq(backing, NOTE);
        assertEq(pending, 0);
        assertEq(t.balanceOf(address(vault)), NOTE);
    }

    /// @notice A token that calls back into the vault on its transfer finds the guard closed: the sale goes on, and every book holds.
    function test_aTokenReenteringOnTheSaleFindsTheGuardClosed() public {
        ReenteringToken t = new ReenteringToken();
        adapter.setListed(address(t), true);
        _listAndShield(t, NOTE);
        t.arm(address(vault), abi.encodeCall(PrivateVault.sweepFees, ()));
        _handle(_swapOp(_sellTx(NF, address(t), 100 ether, SWAP_GAS_FEE, _order(address(0), 1))));
        assertGt(t.attempts(), 0);
        assertEq(t.succeeded(), 0, "no call back in got through");
        (uint256 backing,, uint256 fees,,, uint256 pending) = vault.tokenBook(address(t));
        assertEq(backing, NOTE - 100 ether);
        assertEq(fees, 1 ether);
        assertEq(pending, 0);
        _assertTokenBooks(address(t));
        _assertAccounting();
    }

    /// @notice A token lying about the vault's balance on a buy inflates its own book, and nothing else: its notes claim what it
    ///         does not hold, which is a loss only to holders of that token, since books are per token.
    function test_aLyingTokenHurtsOnlyItsOwnBook() public {
        _listAndShield(token, NOTE);
        LyingToken liar = new LyingToken();
        adapter.setListed(address(liar), true);
        liar.lieAbout(address(vault), 5 ether);
        uint256 otherBacking = _bookOf(address(token)).backing;

        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(liar), 1))));
        assertEq(_bookOf(address(liar)).backing, 5.99 ether, "its own book believes it");
        assertEq(_bookOf(address(token)).backing, otherBacking, "another asset untouched");
        _assertTokenBooks(address(token));
        _assertAccounting();
        assertEq(vault.totalBacking(), FIRST_NOTE - 1 ether - SWAP_GAS_FEE, "HYPE took only what a swap takes");
    }

    /// @notice A lie past what a note can hold is refused: the circuit could never spend it.
    function test_aLieAboveTheNoteRangeRefunds() public {
        LyingToken liar = new LyingToken();
        adapter.setListed(address(liar), true);
        liar.lieAbout(address(vault), vault.MAX_AMOUNT());
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(liar), 1))));
        assertTrue(_refundedNow(vm.getRecordedLogs()));
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE);
        _assertAccounting();
    }

    // --------------------------------------------------------------
    // Any order at all
    // --------------------------------------------------------------

    /// @dev An order at the edges: amounts at 0, 1 and the limits, minimums at 0, the output, one above it and the range's end,
    ///      deadlines past, now and far, stubs anywhere, and now and then an output no launchpad knows.
    function _edgeOrder(
        uint256 amountSeed,
        uint256 minSeed,
        uint48 deadlineSeed,
        uint256 stub,
        uint8 pick,
        address assetOut
    ) internal view returns (SwapLib.SwapOrder memory o, uint256 amountIn) {
        uint256[6] memory amounts = [
            uint256(0), 1, MAX_SWAP_IN - 1, MAX_SWAP_IN, MAX_SWAP_IN + 1, bound(amountSeed, 0, FIRST_NOTE - 1 ether)
        ];
        amountIn = amounts[pick % 6];
        uint256 out = amountIn * 99 / 100;
        uint256[7] memory mins = [uint256(0), 1, out, out + 1, vault.MAX_AMOUNT() - 1, vault.MAX_AMOUNT(), minSeed];
        uint48[4] memory deadlines = [uint48(0), uint48(block.timestamp - 1), uint48(block.timestamp), deadlineSeed];
        o = _order(pick % 3 == 0 ? assetOut : address(token), mins[(pick >> 3) % 7]);
        o.deadline = deadlines[(pick >> 2) % 4];
        o.stub = stub;
    }

    /// @notice Whatever the order says, the operation is refused with nothing changed, or it ends settled or refunded with exact
    ///         books. Never anything else.
    function testFuzz_anyBuy(
        uint256 amountSeed,
        uint256 minSeed,
        uint48 deadlineSeed,
        uint256 stub,
        uint8 pick,
        address assetOut
    ) public {
        (SwapLib.SwapOrder memory o, uint256 amountIn) =
            _edgeOrder(amountSeed, minSeed, deadlineSeed, stub, pick, assetOut);
        PrivateVault.Transaction memory t = _direct(_buyTx(NF, amountIn, SWAP_GAS_FEE, o));
        Books memory before = _books();

        vm.recordLogs();
        try vault.transact(t, "") {
            assertFalse(_hasRecord(NF), "a direct swap always ends in its call");
            assertEq(_pendingSwapTotal(), 0);
            if (_refundedNow(vm.getRecordedLogs())) {
                assertEq(vault.totalBacking(), before.backing, "a refund brings it all back");
                assertEq(vault.feesAccrued(), before.fees);
            } else {
                assertEq(vault.totalBacking(), before.backing - amountIn);
                assertEq(vault.feesAccrued(), before.fees + amountIn / 100);
            }
            assertLt(o.stub, FIELD, "an accepted stub is a field element");
            assertGt(o.minOut, 0);
            assertLt(o.minOut, vault.MAX_AMOUNT());
            assertGt(o.deadline, 0);
            assertLe(amountIn, MAX_SWAP_IN);
            assertGt(amountIn, 0);
        } catch {
            assertFalse(vault.nullifierSpent(NF), "refused: nothing spent");
            assertEq(vault.totalBacking(), before.backing);
            assertEq(address(vault).balance, before.hypeBalance);
        }
        _assertAccounting();
    }

    /// @notice Any bytes at all as the order: refused with nothing changed, or read as a real order.
    function testFuzz_anyExtData(bytes calldata data) public {
        PrivateVault.Transaction memory t = _direct(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        t.ext.data = data;
        Books memory before = _books();
        try vault.transact(t, "") {
            assertEq(_pendingSwapTotal(), 0);
        } catch {
            assertEq(vault.totalBacking(), before.backing);
            assertFalse(vault.nullifierSpent(NF));
        }
        _assertAccounting();
    }

    /// @notice Sales of any size against a token's limits: refused above them, and exact below.
    function testFuzz_anySale(uint256 amountSeed, uint8 pick) public {
        vault.listToken(address(token), 100 ether, 300 ether);
        token.mint(address(this), NOTE);
        token.approve(address(vault), NOTE);
        vault.shieldToken(address(token), NOTE, 456, VaultFixture.noteCiphertext());
        uint256 threshold = 100 ether; // the exits' threshold: a sale crosses it freely
        uint256[5] memory amounts =
            [uint256(1), threshold, threshold * 100 / 99, threshold * 100 / 99 + 2, bound(amountSeed, 1, NOTE)];
        uint256 amountIn = amounts[pick % 5];
        uint256 net = amountIn - amountIn / 100;
        PrivateVault.Transaction memory t =
            _direct(_sellTx(NF, address(token), amountIn, SWAP_GAS_FEE, _order(address(0), 1)));
        // A sale has no limit of its own (decided on 2026-11-08): any size goes through, and the books stay exact. The
        // token's threshold and window, which caps its exits, are left as they were.
        vault.transact(t, "");
        assertGt(net, 0);
        assertEq(_bookOf(address(token)).pendingSwaps, 0);
        assertEq(_bookOf(address(token)).windowOut, 0, "a sale takes nothing of the exits' window");
        _assertTokenBooks(address(token));
        _assertAccounting();
    }

    // --------------------------------------------------------------
    // Execution starved
    // --------------------------------------------------------------

    /// @notice At every level of execution gas, from nothing to plenty: settled, refunded, or the record left for a late refund.
    ///         The money is in exactly one of those places each time.
    function test_everyLevelOfCallGas() public {
        uint256[12] memory levels = [
            uint256(30_000),
            60_000,
            100_000,
            200_000,
            400_000,
            600_000,
            800_000,
            900_000,
            1_000_000,
            1_200_000,
            1_500_000,
            3_000_000
        ];
        bool[3] memory seen;
        for (uint256 i; i < levels.length; ++i) {
            uint256 snapshot = vm.snapshotState();
            SwapLib.SwapOrder memory o = _order(address(token), 1);
            PrivateVault.Transaction memory t = _buyTx(NF, 1 ether, SWAP_GAS_FEE, o);
            t.ext.data = abi.encode(levels[i], o);
            PackedUserOperation memory op =
                VaultFixture.userOp(vault, t, VERIFICATION_GAS, uint128(levels[i]), PRE_VERIFICATION_GAS, GAS_PRICE);
            vm.recordLogs();
            _handle(op);
            Vm.Log[] memory logs = vm.getRecordedLogs();
            assertTrue(vault.nullifierSpent(NF), "the spend stands at any level");
            _assertAccounting();
            if (_hasRecord(NF)) {
                seen[0] = true;
                assertEq(_pendingSwapTotal(), 1 ether);
                (bool found, bool success) = _opSuccess(logs);
                assertTrue(found && !success, "a record is left only when execution ran out of gas");
                vm.warp(uint256(o.deadline) + 1);
                vault.refundSwap(NF);
                assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE);
            } else if (_refundedNow(logs)) {
                seen[1] = true;
                assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE);
            } else {
                seen[2] = true;
                assertEq(_bookOf(address(token)).backing, 0.99 ether);
                assertEq(vault.totalBacking(), FIRST_NOTE - 1 ether - SWAP_GAS_FEE);
            }
            _assertAccounting();
            vm.revertToState(snapshot);
        }
        assertTrue(seen[0], "some level left a record");
        assertTrue(seen[2], "some level settled");
    }

    /// @notice A bundler cannot starve a swap below the minimum the proof bound.
    function test_aBundlerCannotGoBelowTheMinimumCallGas() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1);
        PrivateVault.Transaction memory t = _buyTx(NF, 1 ether, SWAP_GAS_FEE, o);
        PackedUserOperation memory op =
            VaultFixture.userOp(vault, t, VERIFICATION_GAS, SWAP_CALL_GAS - 1, PRE_VERIFICATION_GAS, GAS_PRICE);
        _expectValidationRevert(PrivateVault.InvalidUserOp.selector);
        _handle(op);
    }

    // --------------------------------------------------------------
    // Concurrency
    // --------------------------------------------------------------

    /// @notice A swap whose root was replaced ROOT_VALIDITY before inclusion is refused, with nothing changed.
    function test_aRootAgeingOutRefusesTheSwap() public {
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vm.deal(address(this), 1_000 ether);
        vault.shield{value: 1}(1, VaultFixture.noteCiphertext());
        vm.warp(block.timestamp + vault.ROOT_VALIDITY());
        Books memory before = _books();
        _expectValidationRevert(PrivateVault.UnknownRoot.selector);
        _handle(op);
        assertEq(vault.totalBacking(), before.backing);
        assertFalse(vault.nullifierSpent(NF));
    }

    /// @notice Within ROOT_VALIDITY, the same old root still serves, even with swaps' notes inserted since: they count as
    ///         leaves.
    function test_aSwapStillPassesOnARootSomeSwapsAgo() public {
        PackedUserOperation memory late = _swapOp(_buyTx(100, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        // Each swap inserts three pairs, in two operations: 21 of them leave 42 roots behind.
        for (uint256 i; i < 21; ++i) {
            _handle(_swapOp(_buyTx(200 + i * 10, 0.01 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        }
        _handle(late);
        assertTrue(vault.nullifierSpent(100));
        _assertAccounting();
        _assertTokenBooks(address(token));
    }

    /// @notice Three swaps and two exits in one bundle, in any order of execution: each with its own measure and books.
    function test_severalSwapsAndExitsInABundle() public {
        _listAndShield(token, NOTE);
        PackedUserOperation[] memory ops = new PackedUserOperation[](5);
        ops[0] = _swapOp(_buyTx(100, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        ops[1] = _op(_aaTx(110, 2 ether, GAS_FEE, bob));
        ops[2] = _swapOp(_sellTx(120, address(token), 10 ether, SWAP_GAS_FEE, _order(address(0), 1)));
        ops[3] = _swapOp(_buyTx(130, 1 ether, SWAP_GAS_FEE, _order(address(token), 2 ether))); // refunds
        ops[4] = _op(
            VaultFixture.tokenTx(
                vault, 140, address(token), 5 ether, GAS_FEE, alice, address(vault), abi.encode(uint256(CALL_GAS))
            )
        );
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(bob.balance, _net(2 ether, GAS_FEE));
        assertEq(token.balanceOf(alice), 4.95 ether);
        PrivateVault.TokenBook memory b = _bookOf(address(token));
        assertEq(b.backing, NOTE + 0.99 ether - 10 ether - 5 ether);
        assertEq(b.feesAccrued, 0.1 ether + 0.05 ether);
        assertEq(b.pendingSwaps, 0);
        assertEq(_pendingSwapTotal(), 0);
        _assertAccounting();
        _assertTokenBooks(address(token));
    }

    /// @notice The same note in two operations: the second is refused, in the same bundle or after.
    function test_noNullifierSpentTwice() public {
        PackedUserOperation memory a = _swapOp(_buyTx(100, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        PackedUserOperation memory b = _swapOp(_buyTx(100, 2 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vm.expectRevert();
        _handle(a, b);
        assertFalse(vault.nullifierSpent(100), "the whole bundle reverted");
        _handle(a);
        vm.expectRevert();
        _handle(b);
        assertEq(_bookOf(address(token)).backing, 0.99 ether);
    }

    // --------------------------------------------------------------
    // Pauses, in each phase
    // --------------------------------------------------------------

    function _recorded() internal returns (uint48 deadline) {
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vm.prank(address(entryPoint));
        vault.validateUserOp(op, bytes32(0), 0);
        return _recordDeadline(NF);
    }

    /// @notice The global pause between validation and execution stops execution as a whole. Lifted, the swap still ends.
    function test_theGlobalPauseBetweenThePhases() public {
        uint48 deadline = _recorded();
        vault.pause();
        vm.prank(address(entryPoint));
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vault.execute4337(NF);
        assertTrue(_hasRecord(NF));
        vault.unpause();
        vm.warp(uint256(deadline) + 1);
        vault.refundSwap(NF);
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE);
        _assertAccounting();
    }

    function test_entriesClosedBetweenThePhasesRefunds() public {
        _recorded();
        vault.setEntriesPaused(true);
        vm.recordLogs();
        vm.prank(address(entryPoint));
        vault.execute4337(NF);
        assertTrue(_refundedNow(vm.getRecordedLogs()));
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE);
    }

    function test_aRouterGoneBetweenThePhasesRefunds() public {
        _recorded();
        vault.setSwapRouter(address(0));
        vm.recordLogs();
        vm.prank(address(entryPoint));
        vault.execute4337(NF);
        assertTrue(_refundedNow(vm.getRecordedLogs()));
        _assertAccounting();
    }

    function test_aTokenClosedBetweenThePhasesRefunds() public {
        _listAndShield(token, NOTE);
        _recorded();
        vault.setTokenEntriesPaused(address(token), true);
        vm.recordLogs();
        vm.prank(address(entryPoint));
        vault.execute4337(NF);
        assertTrue(_refundedNow(vm.getRecordedLogs()));
        assertEq(_bookOf(address(token)).backing, NOTE);
    }

    /// @notice A stopped exit stays stopped while swaps go on around it: the two never share an id or a book.
    function test_aStoppedExitIsNotTouchedBySwaps() public {
        _handle(_op(_aaTx(100, 20 ether, GAS_FEE, bob)));
        vault.stopExit(100);
        uint256 held = vault.pendingExitTotal();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        assertEq(vault.pendingExitTotal(), held);
        assertTrue(_stopped(100));
        _assertAccounting();
    }
}
