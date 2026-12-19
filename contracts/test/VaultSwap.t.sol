// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {SwapLib} from "../src/libraries/SwapLib.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {FIELD, VaultFixture} from "./utils/VaultFixture.sol";
import {VaultSwapBase} from "./utils/VaultSwapBase.sol";
import {HostileRouter} from "./mocks/HostileRouter.sol";
import {BlocklistToken, FalseReturningToken, MockERC20} from "./mocks/MockTokens.sol";

/// @notice A private swap in the vault: recorded in validation within its limits, then settled on the vault's own
///         measure or refunded, against the real EntryPoint v0.8. Proofs are mocked: TransactE2E.t.sol and
///         VaultSwapFork.t.sol cover real ones.
contract VaultSwapTest is VaultSwapBase {
    uint256 constant NF = 5;
    uint256 constant TOKEN_NOTE = 1_000 ether;

    // --------------------------------------------------------------
    // Task 4: recording
    // --------------------------------------------------------------

    function _validate(PrivateVault.Transaction memory t) internal returns (uint256) {
        vm.prank(address(entryPoint));
        return vault.validateUserOp(_swapOp(t), bytes32(0), 0);
    }

    /// @notice In validation a buy spends its notes and moves its HYPE to pending; nothing is swapped yet.
    function test_aBuyIsRecorded() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1 ether);
        vm.expectEmit(address(vault));
        emit SwapLib.SwapRecorded(NF, address(0), address(token), 1 ether, 1 ether, o.deadline, o.ciphertext);
        _validate(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o));

        assertTrue(vault.nullifierSpent(NF));
        assertEq(vault.totalBacking(), FIRST_NOTE - 1 ether - SWAP_GAS_FEE);
        assertEq(_pendingSwapTotal(), 1 ether);
        assertEq(vault.feesAccrued(), 0, "no fee before it settles");
        assertEq(vault.pendingExitTotal(), 0, "not an exit");
        assertEq(_exit(NF).amount, 0, "not an exit");
        assertEq(_recordDeadline(NF), o.deadline);
    }

    /// @notice In validation a sale moves the token to pending. Its window counts it when it settles.
    function test_aSellIsRecorded() public {
        _listAndShield(token, TOKEN_NOTE);
        SwapLib.SwapOrder memory o = _order(address(0), 1 ether);
        vm.expectEmit(address(vault));
        emit SwapLib.SwapRecorded(NF, address(token), address(0), 100 ether, 1 ether, o.deadline, o.ciphertext);
        _validate(_sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, o));

        PrivateVault.TokenBook memory b = _bookOf(address(token));
        assertEq(b.backing, TOKEN_NOTE - 100 ether);
        assertEq(b.pendingSwaps, 100 ether);
        assertEq(b.windowOut, 0);
        assertEq(b.feesAccrued, 0);
        assertEq(b.pendingExits, 0);
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE, "only the gas leaves the HYPE notes");
        assertEq(_pendingSwapTotal(), 0);
        _assertTokenBooks(address(token));
    }

    /// @notice The input of a buy paying its gas from a spare note: the fee pair pays only the gas.
    function test_aBuyWithGasFromTheFeeNote() public {
        PrivateVault.Transaction memory t = _buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1 ether));
        t.exitAmount = 1 ether;
        t.feeAmount = SWAP_GAS_FEE;
        _validate(t);
        assertEq(vault.totalBacking(), FIRST_NOTE - 1 ether - SWAP_GAS_FEE);
        assertEq(_pendingSwapTotal(), 1 ether);
    }

    function test_validationDataCarriesTheDeadline() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1 ether);
        uint256 data = _validate(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o));
        assertEq(data, uint256(o.deadline) << 160);
        assertEq(uint160(data), 0, "no aggregator and a valid signature");
    }

    /// @notice Every other operation still returns 0: no expiry.
    function test_otherOperationsCarryNoDeadline() public {
        PackedUserOperation memory op = _op(_aaTx(NF, 1 ether, GAS_FEE, bob));
        vm.prank(address(entryPoint));
        assertEq(vault.validateUserOp(op, bytes32(0), 0), 0);
    }

    function test_theEntryPointRefusesALateSwap() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1 ether);
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o));
        vm.warp(uint256(o.deadline) + 1);
        vm.expectRevert(abi.encodeWithSelector(FailedOp.selector, 0, "AA22 expired or not due"));
        _handle(op);
        assertFalse(vault.nullifierSpent(NF));
    }

    /// @notice An invalid proof is a failed signature, as for every operation, and writes nothing.
    function test_anInvalidProofWritesNothing() public {
        verifier.setResult(false);
        assertEq(_validate(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1 ether))), 1);
        assertFalse(vault.nullifierSpent(NF));
        assertEq(_pendingSwapTotal(), 0);
        assertFalse(_hasRecord(NF));
    }

    function test_aSwapAboveMaxSwapInIsRefused() public {
        vault.setSwapLimits(MAX_SWAP_IN, 0.05 ether);
        vm.deal(address(this), 1_000 ether);
        _shield(200 ether);
        PackedUserOperation memory op = _swapOp(_buyTx(NF, MAX_SWAP_IN + 1, SWAP_GAS_FEE, _order(address(token), 1)));
        _expectValidationRevert(SwapLib.SwapTooLarge.selector);
        _handle(op);

        // Exactly at the limit passes.
        _handle(_swapOp(_buyTx(NF, MAX_SWAP_IN, SWAP_GAS_FEE, _order(address(token), 1))));
    }

    /// @notice Buys have no window over time (decided on 2026-12-01): one account buying MAX_SWAP_IN again and again
    ///         cannot close buying for everyone else, and every buy within MAX_SWAP_IN settles.
    function test_buysHaveNoWindow() public {
        vm.deal(address(this), 1_000 ether);
        _shield(700 ether);
        for (uint256 i; i < 6; ++i) {
            _handle(_swapOp(_buyTx(1_000 + 10 * i, MAX_SWAP_IN, SWAP_GAS_FEE, _order(address(token), 1))));
        }
        assertEq(_bookOf(address(token)).backing, 6 * 99 ether, "600 HYPE of buys in one day, all settled");

        uint256 backing = _bookOf(address(token)).backing;
        _handle(_swapOp(_buyTx(2_000, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        assertEq(_bookOf(address(token)).backing, backing + 0.99 ether, "another user's buy settles");
        _assertAccounting();
    }

    /// @notice Decided on 2026-11-08: a sale has no limit of its own. Above the token's large-exit threshold it settles.
    /// @notice An order's ciphertext is exactly NOTE_CIPHERTEXT_LENGTH bytes, as a shield's: the note that comes back is
    ///         read from it alone, and no other length lets a wallet's swaps stand out.
    function test_anOrdersCiphertextIsTheSdksLength() public {
        uint256[3] memory wrong = [uint256(0), 305, 307];
        for (uint256 w; w < 3; ++w) {
            SwapLib.SwapOrder memory o = _order(address(token), 1);
            o.ciphertext = new bytes(wrong[w]);
            PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o));
            _expectValidationRevert(PrivateVault.BadCiphertextLength.selector);
            _handle(op);
        }
        assertFalse(vault.nullifierSpent(NF));
        SwapLib.SwapOrder memory ok = _order(address(token), 1);
        ok.ciphertext = new bytes(306);
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, ok)));
        assertTrue(vault.nullifierSpent(NF));
    }

    /// @notice A deadline more than a day away is refused: a swap whose execution never ends would hold its input that long.
    function test_aDeadlineIsADayAtMost() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1);
        o.deadline = uint48(block.timestamp + 1 days + 1);
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o));
        _expectValidationRevert(SwapLib.InvalidDeadline.selector);
        _handle(op);
        o.deadline = uint48(block.timestamp + 1 days);
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o)));
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_aSellHasNoTokenThreshold() public {
        vault.listToken(address(token), 99 ether, 300 ether);
        token.mint(address(this), TOKEN_NOTE);
        token.approve(address(vault), TOKEN_NOTE);
        vault.shieldToken(address(token), TOKEN_NOTE, 456, VaultFixture.noteCiphertext());

        // 101 net of 1% is 99.99: above the threshold, which caps exits only.
        vm.recordLogs();
        _handle(_swapOp(_sellTx(NF, address(token), 101 ether, SWAP_GAS_FEE, _order(address(0), 1))));
        (, uint256 note) = _lastNote();
        assertTrue(note != _commitment(STUB, 101 ether, address(token)), "settled, not refunded");
        assertEq(_bookOf(address(token)).windowOut, 0, "a sale takes nothing of the exits' window");
        assertEq(_bookOf(address(token)).feesAccrued, 1.01 ether, "the exit fee, in the token");
    }

    /// @notice Nor does a sale count in, or wait for, the token's 24-hour window.
    function test_aSellHasNoTokenWindow() public {
        vault.listToken(address(token), 99 ether, 100 ether);
        token.mint(address(this), TOKEN_NOTE);
        token.approve(address(vault), TOKEN_NOTE);
        vault.shieldToken(address(token), TOKEN_NOTE, 456, VaultFixture.noteCiphertext());
        _handle(_swapOp(_sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, _order(address(0), 1))));

        vm.recordLogs();
        _handle(_swapOp(_sellTx(20, address(token), 2 ether, SWAP_GAS_FEE, _order(address(0), 1))));
        (, uint256 note) = _lastNote();
        assertTrue(note != _commitment(STUB, 2 ether, address(token)), "the second sale settles too");
        assertEq(_bookOf(address(token)).windowOut, 0);
        assertEq(_bookOf(address(token)).feesAccrued, 1.02 ether, "both sales' fees");
    }

    /// @notice The token's exits keep their limits: after a large sale, a small exit is paid at once, and an exit above
    ///         the threshold still waits 24 hours for the guardian.
    function test_exitsKeepTheirLimitsAfterASale() public {
        vault.listToken(address(token), 99 ether, 100 ether);
        token.mint(address(this), TOKEN_NOTE);
        token.approve(address(vault), TOKEN_NOTE);
        vault.shieldToken(address(token), TOKEN_NOTE, 456, VaultFixture.noteCiphertext());
        _handle(_swapOp(_sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, _order(address(0), 1))));

        _handle(
            _op(
                VaultFixture.tokenTx(
                    vault, 20, address(token), 2 ether, GAS_FEE, bob, address(vault), abi.encode(uint256(CALL_GAS))
                )
            )
        );
        assertEq(token.balanceOf(bob), 1.98 ether, "the exit is paid at once: the sale took no window");

        _handle(
            _op(
                VaultFixture.tokenTx(
                    vault, 30, address(token), 101 ether, GAS_FEE, bob, address(vault), abi.encode(uint256(CALL_GAS))
                )
            )
        );
        assertEq(token.balanceOf(bob), 1.98 ether, "above the threshold, the exit waits");
        assertGt(_exit(30).payableAt, block.timestamp);
    }

    function test_swapsPausedRefusesNewSwaps() public {
        vault.setSwapsPaused(true);
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        _expectValidationRevert(SwapLib.SwapsArePaused.selector);
        _handle(op);

        vault.setSwapsPaused(false);
        _handle(op);
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_theGlobalPauseRefusesNewSwaps() public {
        vault.pause();
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        _expectValidationRevert(PausableUpgradeable.EnforcedPause.selector);
        _handle(op);
    }

    function test_noRouterRefusesSwaps() public {
        vault.setSwapRouter(address(0));
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        _expectValidationRevert(SwapLib.NoRouter.selector);
        _handle(op);
    }

    /// @dev The vault as of the upgrade, before the admin sets anything: refused, whatever the amount.
    function test_withoutLimitsEverySwapIsRefused() public {
        PrivateVault fresh = VaultFixture.deploy(address(this), address(entryPoint), collector, THRESHOLD).vault;
        fresh.shield{value: 10 ether}(1, VaultFixture.noteCiphertext());
        fresh.setSwapRouter(address(router));
        PrivateVault.Transaction memory t = VaultFixture.exitTx(
            fresh, NF, 1, 0, address(fresh), address(0), abi.encode(uint256(0), _order(address(token), 1))
        );
        vm.expectRevert(SwapLib.SwapTooLarge.selector);
        fresh.transact(t, "");
    }

    function test_refusesAnOrderThatIsNotOneNativeSide() public {
        _listAndShield(token, TOKEN_NOTE);
        // HYPE to HYPE.
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(0), 1)));
        _expectValidationRevert(SwapLib.NotOneNativeSide.selector);
        _handle(op);
        // Token to token, also the same one.
        op = _swapOp(_sellTx(NF, address(token), 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        _expectValidationRevert(SwapLib.NotOneNativeSide.selector);
        _handle(op);
    }

    function test_refusesAStubOutsideTheField() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1);
        o.stub = FIELD;
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o));
        _expectValidationRevert(PrivateVault.NotAFieldElement.selector);
        _handle(op);

        o.stub = FIELD - 1;
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o)));
    }

    function test_refusesAnImpossibleMinimum() public {
        SwapLib.SwapOrder memory o = _order(address(token), 0);
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o));
        _expectValidationRevert(SwapLib.InvalidMinOut.selector);
        _handle(op);

        o.minOut = vault.MAX_AMOUNT();
        op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o));
        _expectValidationRevert(SwapLib.InvalidMinOut.selector);
        _handle(op);
    }

    /// @notice A deadline of 0 would read as "no expiry" to the EntryPoint.
    function test_refusesADeadlineOfZero() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1);
        o.deadline = 0;
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o));
        _expectValidationRevert(SwapLib.InvalidDeadline.selector);
        _handle(op);
    }

    /// @notice A swap must take something out of the main pair: only that ties `exitAsset` to the notes spent.
    function test_refusesASwapWithNoExit() public {
        PrivateVault.Transaction memory t = _buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1));
        t.exitAmount = 0;
        t.feeAmount = 1 ether + SWAP_GAS_FEE;
        PackedUserOperation memory op = _swapOp(t);
        _expectValidationRevert(PrivateVault.ZeroAmount.selector);
        _handle(op);
    }

    /// @notice Everything out of the main pair going to gas leaves nothing to swap.
    function test_refusesASwapOfNothing() public {
        PrivateVault.Transaction memory t = _buyTx(NF, 0, SWAP_GAS_FEE, _order(address(token), 1));
        PackedUserOperation memory op = _swapOp(t);
        _expectValidationRevert(PrivateVault.ZeroAmount.selector);
        _handle(op);
    }

    function test_refusesGarbageOrders() public {
        bytes[3] memory garbage = [
            abi.encode(uint256(SWAP_CALL_GAS)),
            abi.encode(uint256(SWAP_CALL_GAS), uint256(1)),
            abi.encodePacked(uint256(SWAP_CALL_GAS), uint256(type(uint256).max), uint256(0))
        ];
        for (uint256 i; i < garbage.length; ++i) {
            PrivateVault.Transaction memory t = _buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1));
            t.ext.data = garbage[i];
            PackedUserOperation memory op = _swapOp(t);
            vm.expectRevert();
            _handle(op);
        }
        assertFalse(vault.nullifierSpent(NF));
    }

    /// @notice Appending to `ext.data` changes nothing for an operation that is not a swap: only the first word is read.
    function test_aNonSwapWithALongerExtDataBehavesAsBefore() public {
        uint256 net = _net(1 ether, GAS_FEE);
        PrivateVault.Transaction memory t = _aaTx(NF, 1 ether, GAS_FEE, bob);
        t.ext.data = abi.encode(uint256(CALL_GAS), _order(address(token), 1));
        _handle(_op(t));
        assertEq(bob.balance, net);
        assertFalse(_hasRecord(NF));
        assertEq(_pendingSwapTotal(), 0);
        _assertAccounting();
    }

    // --------------------------------------------------------------
    // Task 5: settling
    // --------------------------------------------------------------

    function test_aBuySettles() public {
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 0.99 ether))));
        (uint256 index, uint256 commitment) = _lastNote();

        // Par, after the 1% fee: the router is sent 0.99 HYPE and the vault gets 0.99 of the token.
        assertEq(token.balanceOf(address(vault)), 0.99 ether);
        assertEq(commitment, _commitment(STUB, 0.99 ether, address(token)));
        assertEq(index, 6, "the first note's pair, the spend's two pairs");
        PrivateVault.TokenBook memory b = _bookOf(address(token));
        assertEq(b.backing, 0.99 ether);
        assertEq(b.pendingSwaps, 0);
        assertEq(vault.feesAccrued(), 0.01 ether, "the fee, in HYPE, for the fee collector");
        assertEq(_pendingSwapTotal(), 0);
        assertEq(vault.totalBacking(), FIRST_NOTE - 1 ether - SWAP_GAS_FEE);
        assertFalse(_hasRecord(NF), "the record is gone");
        assertEq(address(router).balance, 0);
        assertEq(token.balanceOf(address(router)), 0);
        _assertAccounting();
        _assertTokenBooks(address(token));
    }

    function test_aBuyListsATokenTheFirstTimeOnly() public {
        (bool listed,,,,) = vault.tokenConfig(address(token));
        assertFalse(listed);
        vm.expectEmit(address(vault));
        emit PrivateVault.TokenListed(address(token), adapter.threshold(), adapter.windowCap());
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        uint256 threshold;
        uint256 cap;
        (listed,, threshold, cap,) = vault.tokenConfig(address(token));
        assertTrue(listed);
        assertEq(threshold, adapter.threshold());
        assertEq(cap, adapter.windowCap());

        // Limits the admin sets later are not overwritten by the next buy.
        vault.setTokenLimits(address(token), 7 ether, 9 ether);
        _handle(_swapOp(_buyTx(20, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        (,, threshold, cap,) = vault.tokenConfig(address(token));
        assertEq(threshold, 7 ether);
        assertEq(cap, 9 ether);
    }

    /// @notice An output token listed by a buy can be shielded and exited as any listed token.
    function test_aListedOutputExitsLikeAnyToken() public {
        _handle(_swapOp(_buyTx(NF, 10 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        PrivateVault.Transaction memory t = VaultFixture.tokenTx(
            vault, 20, address(token), 9.9 ether, GAS_FEE, bob, address(vault), abi.encode(uint256(CALL_GAS))
        );
        _handle(_op(t));
        assertEq(token.balanceOf(bob), 9.801 ether);
        _assertTokenBooks(address(token));
    }

    function test_aSellSettles() public {
        _listAndShield(token, TOKEN_NOTE);
        vm.recordLogs();
        _handle(_swapOp(_sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, _order(address(0), 99 ether))));
        (uint256 index, uint256 commitment) = _lastNote();

        assertEq(commitment, _commitment(STUB, 99 ether, address(0)));
        assertEq(index, 8, "the two shields' pairs, the spend's two pairs");
        PrivateVault.TokenBook memory b = _bookOf(address(token));
        assertEq(b.backing, TOKEN_NOTE - 100 ether);
        assertEq(b.pendingSwaps, 0);
        assertEq(b.feesAccrued, 1 ether, "the fee, in the token, for the token fee recipient");
        assertEq(token.balanceOf(address(vault)), TOKEN_NOTE - 99 ether);
        assertEq(token.balanceOf(address(adapter)), 99 ether);
        assertEq(vault.feesAccrued(), 0, "no HYPE fee on a sale");
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE + 99 ether);
        assertFalse(_hasRecord(NF));
        _assertAccounting();
        _assertTokenBooks(address(token));
    }

    function test_settledEventsNameTheNote() public {
        vm.expectEmit(address(vault));
        emit PrivateVault.NoteAdded(6, _commitment(STUB, 0.99 ether, address(token)), "");
        vm.expectEmit(address(vault));
        emit SwapLib.SwapSettled(NF, 6, address(token), 0.99 ether);
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
    }

    /// @notice A better price than the minimum goes to the note: the output is what was measured.
    function test_theNoteIsWhatWasMeasured() public {
        adapter.setRate(30_000);
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        (, uint256 commitment) = _lastNote();
        assertEq(commitment, _commitment(STUB, 2.97 ether, address(token)));
        assertEq(_bookOf(address(token)).backing, 2.97 ether);
    }

    function test_theDirectPathSettlesInOneCall() public {
        PrivateVault.Transaction memory t = _direct(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vm.prank(relayer);
        vault.transact(t, "");
        assertEq(token.balanceOf(address(vault)), 0.99 ether);
        assertEq(_bookOf(address(token)).backing, 0.99 ether);
        assertEq(vault.feesAccrued(), 0.01 ether);
        assertEq(vault.totalBacking(), FIRST_NOTE - 1 ether);
        assertFalse(_hasRecord(NF));
        _assertAccounting();
    }

    /// @notice A swap may spend the same way twice only with fresh nullifiers: the second attempt fails in validation.
    function test_aSwapCannotBeReplayed() public {
        PackedUserOperation memory op = _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        _handle(op);
        vm.expectRevert();
        _handle(op);
        assertEq(_bookOf(address(token)).backing, 0.99 ether);
    }

    /// @notice Two swaps in one bundle keep separate records and measures.
    function test_twoSwapsInOneBundle() public {
        _listAndShield(token, TOKEN_NOTE);
        _handle(
            _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))),
            _swapOp(_sellTx(20, address(token), 10 ether, SWAP_GAS_FEE, _order(address(0), 1)))
        );
        PrivateVault.TokenBook memory b = _bookOf(address(token));
        assertEq(b.backing, TOKEN_NOTE + 0.99 ether - 10 ether);
        assertEq(b.feesAccrued, 0.1 ether);
        assertEq(vault.feesAccrued(), 0.01 ether);
        assertEq(vault.totalBacking(), FIRST_NOTE - 1 ether - 2 * SWAP_GAS_FEE + 9.9 ether);
        assertEq(_pendingSwapTotal(), 0);
        _assertAccounting();
        _assertTokenBooks(address(token));
    }

    /// @notice A swap and an exit in one bundle do not touch each other's money.
    function test_aSwapAndAnExitInOneBundle() public {
        _handle(
            _swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))), _op(_aaTx(20, 2 ether, GAS_FEE, bob))
        );
        assertEq(bob.balance, _net(2 ether, GAS_FEE));
        assertEq(_bookOf(address(token)).backing, 0.99 ether);
        _assertAccounting();
    }

    // --------------------------------------------------------------
    // Task 5: refunds in execution
    // --------------------------------------------------------------

    /// @dev Everything is back where validation found it, but the spend's gas and the note's new form. No fee.
    function _assertRefunded(uint256 id, uint256 amountIn, address asset, uint256 commitment) internal view {
        assertEq(commitment, _commitment(STUB, amountIn, asset), "the refund note is the whole input");
        assertFalse(_hasRecord(id), "the record is gone");
        assertEq(_pendingSwapTotal(), 0);
        assertEq(vault.feesAccrued(), 0, "no fee on a refund");
        _assertAccounting();
        if (asset != address(0)) _assertTokenBooks(asset);
    }

    function test_anImpossibleMinimumRefundsTheBuy() public {
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 2 ether))));
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 1 ether, address(0), commitment);
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE, "all back but the gas");
        assertEq(token.balanceOf(address(vault)), 0);
    }

    function test_refundedEventsNameTheNote() public {
        vm.expectEmit(address(vault));
        emit PrivateVault.NoteAdded(6, _commitment(STUB, 1 ether, address(0)), "");
        vm.expectEmit(address(vault));
        emit SwapLib.SwapRefunded(NF, 6, address(0), 1 ether);
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 2 ether))));
    }

    function test_anImpossibleMinimumRefundsTheSell() public {
        _listAndShield(token, TOKEN_NOTE);
        vm.recordLogs();
        _handle(_swapOp(_sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, _order(address(0), 1_000 ether))));
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 100 ether, address(token), commitment);
        PrivateVault.TokenBook memory b = _bookOf(address(token));
        assertEq(b.backing, TOKEN_NOTE);
        assertEq(b.feesAccrued, 0);
        assertEq(b.pendingSwaps, 0);
        assertEq(token.balanceOf(address(vault)), TOKEN_NOTE);
    }

    function test_aTokenNoLaunchpadRecognisesRefundsAndStaysUnlisted() public {
        MockERC20 unknown = new MockERC20();
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(unknown), 1))));
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 1 ether, address(0), commitment);
        (bool listed,,,,) = vault.tokenConfig(address(unknown));
        assertFalse(listed);
    }

    /// @notice A listing with limits that make no sense is refused, and the swap refunded.
    function test_aListingWithBadLimitsRefunds() public {
        adapter.setLimits(0, 0);
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 1 ether, address(0), commitment);
        (bool listed,,,,) = vault.tokenConfig(address(token));
        assertFalse(listed);

        adapter.setLimits(10, 9);
        _handle(_swapOp(_buyTx(20, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        (listed,,,,) = vault.tokenConfig(address(token));
        assertFalse(listed);
    }

    function test_aFailingLaunchpadRefunds() public {
        adapter.setFailing(true);
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 1 ether, address(0), commitment);
    }

    /// @notice A token that fails its transfer on a sale refunds it: nothing left the vault.
    function test_aTokenThatRefusesTheRouterRefundsTheSell() public {
        BlocklistToken blocked = new BlocklistToken();
        adapter.setListed(address(blocked), true);
        _listAndShield(blocked, TOKEN_NOTE);
        blocked.setBlocked(address(router), true);
        vm.recordLogs();
        _handle(_swapOp(_sellTx(NF, address(blocked), 100 ether, SWAP_GAS_FEE, _order(address(0), 1))));
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 100 ether, address(blocked), commitment);
        assertEq(blocked.balanceOf(address(vault)), TOKEN_NOTE);
    }

    function test_aTokenThatReturnsFalseRefundsTheSell() public {
        FalseReturningToken falsy = new FalseReturningToken();
        adapter.setListed(address(falsy), true);
        _listAndShield(falsy, TOKEN_NOTE);
        falsy.setFailing(true);
        vm.recordLogs();
        _handle(_swapOp(_sellTx(NF, address(falsy), 100 ether, SWAP_GAS_FEE, _order(address(0), 1))));
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 100 ether, address(falsy), commitment);
    }

    /// @notice On the direct path a late swap has no EntryPoint to refuse it: the vault itself refunds it.
    function test_theDirectPathRefundsALateSwap() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1);
        o.deadline = uint48(block.timestamp) - 1;
        vm.recordLogs();
        vault.transact(_direct(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o)), "");
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 1 ether, address(0), commitment);
    }

    /// @notice The deadline itself is still in time, as for the EntryPoint.
    function test_theDirectPathSettlesAtTheDeadline() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1);
        o.deadline = uint48(block.timestamp);
        vault.transact(_direct(_buyTx(NF, 1 ether, SWAP_GAS_FEE, o)), "");
        assertEq(_bookOf(address(token)).backing, 0.99 ether);
    }

    /// @notice A pause of swaps between validation and execution: the recorded swap is refunded, not settled.
    function test_swapsPausedAfterValidationRefunds() public {
        _validate(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vault.setSwapsPaused(true);
        vm.recordLogs();
        vm.prank(address(entryPoint));
        vault.execute4337(NF);
        (, uint256 commitment) = _lastNote();
        assertEq(commitment, _commitment(STUB, 1 ether, address(0)));
        assertFalse(_hasRecord(NF));
        assertEq(token.balanceOf(address(vault)), 0);
    }

    /// @notice Entries closed: a swap's output would enter the notes, so it refunds. A refund is no entry.
    function test_entriesPausedRefundsABuyAndASell() public {
        _listAndShield(token, TOKEN_NOTE);
        vault.setEntriesPaused(true);
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        (, uint256 commitment) = _lastNote();
        assertEq(commitment, _commitment(STUB, 1 ether, address(0)));

        vm.recordLogs();
        _handle(_swapOp(_sellTx(20, address(token), 10 ether, SWAP_GAS_FEE, _order(address(0), 1))));
        (, commitment) = _lastNote();
        assertEq(commitment, _commitment(STUB, 10 ether, address(token)));
        assertEq(_bookOf(address(token)).backing, TOKEN_NOTE);
        assertEq(vault.feesAccrued(), 0);
    }

    /// @notice A token closed to entries is closed to buys. Its sales go on: they bring it out, not in.
    function test_tokenEntriesPausedRefundsABuyOnly() public {
        _listAndShield(token, TOKEN_NOTE);
        vault.setTokenEntriesPaused(address(token), true);
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        (, uint256 commitment) = _lastNote();
        assertEq(commitment, _commitment(STUB, 1 ether, address(0)));
        assertEq(_bookOf(address(token)).backing, TOKEN_NOTE);

        vm.recordLogs();
        _handle(_swapOp(_sellTx(20, address(token), 10 ether, SWAP_GAS_FEE, _order(address(0), 1))));
        (, commitment) = _lastNote();
        assertEq(commitment, _commitment(STUB, 9.9 ether, address(0)), "a sale settles");
    }

    // --------------------------------------------------------------
    // Task 5: a refund counts in no window
    // --------------------------------------------------------------

    function test_aRefundCountsNothingInTheTokenWindow() public {
        _listAndShield(token, TOKEN_NOTE);
        _handle(_swapOp(_sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, _order(address(0), 1_000 ether))));
        assertEq(_bookOf(address(token)).windowOut, 0);
    }

    /// @notice Failed swaps change nothing for the next one: a real swap still passes.
    function test_failedSwapsLeaveTheNextOneAlone() public {
        vault.setSwapLimits(1 ether, 0.05 ether);
        for (uint256 i; i < 5; ++i) {
            _handle(_swapOp(_buyTx(100 + i * 10, 1 ether, SWAP_GAS_FEE, _order(address(token), 2 ether))));
        }
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        assertEq(_bookOf(address(token)).backing, 0.99 ether);
    }

    // --------------------------------------------------------------
    // Task 5: a router after a bad upgrade
    // --------------------------------------------------------------

    function _hostile(HostileRouter.Mode mode) internal returns (HostileRouter h) {
        h = new HostileRouter(vault);
        h.setMode(mode);
        vm.deal(address(h), 1_000 ether);
        vault.setSwapRouter(address(h));
    }

    /// @dev A buy and a sale through the router: both must end in a full refund, the books exact.
    function _assertBothRefund(HostileRouter h) internal {
        uint256 backing = vault.totalBacking();
        uint256 routerHype = address(h).balance;
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1 ether / 2))));
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 1 ether, address(0), commitment);
        assertEq(vault.totalBacking(), backing - SWAP_GAS_FEE, "the buy's input is back, less the gas");
        assertEq(address(h).balance, routerHype, "the router kept nothing");

        _listAndShield(token, TOKEN_NOTE);
        uint256 tokens = token.balanceOf(address(vault));
        backing = vault.totalBacking();
        vm.recordLogs();
        _handle(_swapOp(_sellTx(20, address(token), 10 ether, SWAP_GAS_FEE, _order(address(0), 1 ether))));
        (, commitment) = _lastNote();
        _assertRefunded(20, 10 ether, address(token), commitment);
        assertEq(token.balanceOf(address(vault)), tokens, "the sale's input is back");
        assertEq(token.balanceOf(address(h)), 0, "the router kept nothing");
        assertEq(vault.totalBacking(), backing - SWAP_GAS_FEE);
    }

    function test_hostile_paysNothing() public {
        _assertBothRefund(_hostile(HostileRouter.Mode.PaysNothing));
    }

    function test_hostile_paysOneBelowTheMinimum() public {
        _assertBothRefund(_hostile(HostileRouter.Mode.PaysLess));
    }

    function test_hostile_paysInTheWrongToken() public {
        HostileRouter h = _hostile(HostileRouter.Mode.PaysWrongToken);
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1 ether / 2))));
        assertFalse(_hasRecord(NF));
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE);
        assertEq(h.wrongToken().balanceOf(address(vault)), 0, "undone with the rest");
        _assertAccounting();
    }

    function test_hostile_claimsALargeOutputWithoutPaying() public {
        _assertBothRefund(_hostile(HostileRouter.Mode.ClaimsWithoutPaying));
    }

    function test_hostile_reverts() public {
        _assertBothRefund(_hostile(HostileRouter.Mode.Reverts));
    }

    /// @notice Lets a refund of the swap fail as a whole when it runs out of gas: the record stays, and a late refund
    ///         returns the input.
    function _assertStuckThenRefunded(HostileRouter h) internal {
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1 ether / 2))));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool ok;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(entryPoint) && logs[i].topics[0] == UserOperationEvent.selector) {
                (, ok,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            }
        }
        assertFalse(ok, "the whole execution ran out of gas");
        assertTrue(_hasRecord(NF), "the record stays");
        assertEq(_pendingSwapTotal(), 1 ether);
        assertEq(address(h).balance, 1_000 ether, "the router kept nothing");
        _assertAccounting();

        vm.warp(block.timestamp + TTL + 1);
        h.setMode(HostileRouter.Mode.Reverts); // a router cannot stop a late refund: it is not called
        vm.recordLogs();
        vm.prank(alice);
        vault.refundSwap(NF);
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 1 ether, address(0), commitment);
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE);
    }

    function test_hostile_burnsAllTheGas() public {
        _assertStuckThenRefunded(_hostile(HostileRouter.Mode.BurnsGas));
    }

    function test_hostile_returnBomb() public {
        _assertStuckThenRefunded(_hostile(HostileRouter.Mode.ReturnBomb));
    }

    /// @notice Every way back into the vault is refused while a swap runs, and the swap, paid, goes through.
    function test_hostile_reentersCarefully() public {
        HostileRouter h = _hostile(HostileRouter.Mode.ReentersCarefully);
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1 ether / 2))));
        assertEq(h.attempts(), 8);
        assertEq(h.succeeded(), 0, "no call back in got through");
        assertEq(h.guardHits(), 8, "the guard stopped every one of them");
        assertEq(_bookOf(address(token)).backing, 0.5 ether, "paid the minimum");
        assertEq(vault.feesAccrued(), 0.01 ether);
        assertFalse(_hasRecord(NF));
        _assertAccounting();
        _assertTokenBooks(address(token));
    }

    function test_hostile_reentersCarelessly() public {
        _assertBothRefund(_hostile(HostileRouter.Mode.ReentersCarelessly));
    }

    /// @notice What a bad router can do at most: pay the minimum and keep the slippage. Bounded, as the design says.
    function test_hostile_paysOnlyTheMinimum() public {
        HostileRouter h = _hostile(HostileRouter.Mode.Honest);
        uint256 routerHype = address(h).balance;
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 0.97 ether))));
        assertEq(_bookOf(address(token)).backing, 0.97 ether);
        assertEq(address(h).balance, routerHype + 0.99 ether);
        _assertAccounting();
    }

    /// @notice More HYPE than asked: what no note claims stays as a surplus, never a shortfall, and the note is what
    ///         was measured.
    function test_hostile_donatesExtraHype() public {
        _hostile(HostileRouter.Mode.DonatesExtraHype);
        _listAndShield(token, TOKEN_NOTE);
        vm.recordLogs();
        _handle(_swapOp(_sellTx(NF, address(token), 10 ether, SWAP_GAS_FEE, _order(address(0), 1 ether))));
        (, uint256 commitment) = _lastNote();
        assertEq(commitment, _commitment(STUB, 1 ether + 1, address(0)), "the measure counts all that arrived");
        _assertAccounting();
    }

    /// @notice A token no launchpad launched, listed by a bad router, cannot touch another asset's books.
    function test_hostile_aFakeListingHurtsOnlyItsOwnBook() public {
        _listAndShield(token, TOKEN_NOTE);
        HostileRouter h = _hostile(HostileRouter.Mode.Honest);
        MockERC20 fake = new MockERC20();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(fake), 1))));
        (bool listed,,,,) = vault.tokenConfig(address(fake));
        assertTrue(listed);
        assertEq(_bookOf(address(fake)).backing, 1);
        assertEq(address(h).balance, 1_000 ether + 0.99 ether, "the input is the most it takes");
        assertEq(_bookOf(address(token)).backing, TOKEN_NOTE, "other books untouched");
        _assertTokenBooks(address(token));
        _assertTokenBooks(address(fake));
        _assertAccounting();
    }

    /// @notice An output at or above what a note can hold is refused: the circuit could never spend it.
    function test_anOutputAboveAnotesRangeRefunds() public {
        adapter.setRate(type(uint128).max);
        vm.recordLogs();
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        (, uint256 commitment) = _lastNote();
        _assertRefunded(NF, 1 ether, address(0), commitment);
        assertEq(_bookOf(address(token)).backing, 0);
    }

    // --------------------------------------------------------------
    // Task 5: late refunds
    // --------------------------------------------------------------

    /// @dev A swap recorded, its execution starved: the state a bundler's starvation would leave.
    function _recordOnly(PrivateVault.Transaction memory t) internal returns (uint48 deadline) {
        _validate(t);
        deadline = _recordDeadline(t.nullifiers[0]);
        assertGt(deadline, 0);
    }

    function test_refundSwapBeforeTheDeadlineIsRefused() public {
        uint48 deadline = _recordOnly(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vm.warp(deadline);
        vm.expectRevert(SwapLib.SwapNotExpired.selector);
        vault.refundSwap(NF);
        assertTrue(_hasRecord(NF));
    }

    function test_refundSwapOfNoRecordIsRefused() public {
        vm.expectRevert(SwapLib.NoSuchSwap.selector);
        vault.refundSwap(NF);
    }

    function test_anyoneRefundsALateSwapOnce() public {
        uint48 deadline = _recordOnly(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vm.warp(uint256(deadline) + 1);
        vm.expectEmit(address(vault));
        emit SwapLib.SwapRefunded(NF, 6, address(0), 1 ether);
        vm.prank(alice);
        vault.refundSwap(NF);
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE);
        assertEq(_pendingSwapTotal(), 0);
        assertEq(alice.balance, 0, "the caller gets nothing");
        _assertAccounting();

        vm.expectRevert(SwapLib.NoSuchSwap.selector);
        vault.refundSwap(NF);
    }

    function test_aLateRefundOfASale() public {
        _listAndShield(token, TOKEN_NOTE);
        uint48 deadline = _recordOnly(_sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, _order(address(0), 1)));
        vm.warp(uint256(deadline) + 1);
        vm.recordLogs();
        vault.refundSwap(NF);
        (, uint256 commitment) = _lastNote();
        assertEq(commitment, _commitment(STUB, 100 ether, address(token)));
        PrivateVault.TokenBook memory b = _bookOf(address(token));
        assertEq(b.backing, TOKEN_NOTE);
        assertEq(b.pendingSwaps, 0);
        assertEq(b.windowOut, 0);
        _assertTokenBooks(address(token));
    }

    function test_refundSwapWorksWhileSwapsArePaused() public {
        uint48 deadline = _recordOnly(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vault.setSwapsPaused(true);
        vm.warp(uint256(deadline) + 1);
        vault.refundSwap(NF);
        assertFalse(_hasRecord(NF));
    }

    /// @notice The global pause stops everything, a refund too; it is still there afterwards.
    function test_theGlobalPauseHoldsARefundUntilLifted() public {
        uint48 deadline = _recordOnly(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vault.pause();
        vm.warp(uint256(deadline) + 1);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vault.refundSwap(NF);
        vault.unpause();
        vault.refundSwap(NF);
        assertFalse(_hasRecord(NF));
    }

    function test_refundSwapWorksWithNoRouter() public {
        uint48 deadline = _recordOnly(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vault.setSwapRouter(address(0));
        vm.warp(uint256(deadline) + 1);
        vault.refundSwap(NF);
        assertFalse(_hasRecord(NF));
    }

    /// @notice Execution with too little gas: the record stays, and a late refund returns the input, as the plan asks.
    function test_aStarvedExecutionLeavesARecordToRefund() public {
        SwapLib.SwapOrder memory o = _order(address(token), 1);
        PrivateVault.Transaction memory t = _buyTx(NF, 1 ether, SWAP_GAS_FEE, o);
        t.ext.data = abi.encode(uint256(50_000), o);
        PackedUserOperation memory op =
            VaultFixture.userOp(vault, t, VERIFICATION_GAS, 50_000, PRE_VERIFICATION_GAS, GAS_PRICE);
        _handle(op);
        assertTrue(vault.nullifierSpent(NF), "the spend stands");
        assertTrue(_hasRecord(NF), "execution ran out of gas as a whole");
        assertEq(_pendingSwapTotal(), 1 ether);
        assertEq(address(vault).balance, vault.totalBacking() + _pendingSwapTotal());
        _assertAccounting();

        vm.warp(uint256(o.deadline) + 1);
        vault.refundSwap(NF);
        assertEq(vault.totalBacking(), FIRST_NOTE - SWAP_GAS_FEE);
        assertEq(_pendingSwapTotal(), 0);
    }

    /// @notice Sales take no window, so neither a sale nor a late refund of one moves the token's window of exits.
    function test_aLateRefundOfASaleTouchesNoWindow() public {
        _listAndShield(token, TOKEN_NOTE);
        uint48 deadline = _recordOnly(_sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, _order(address(0), 1)));
        vm.warp(uint256(deadline) + 24 hours);
        _handle(_swapOp(_sellTx(20, address(token), 10 ether, SWAP_GAS_FEE, _order(address(0), 1))));
        assertEq(_bookOf(address(token)).windowOut, 0);
        vault.refundSwap(NF);
        assertEq(_bookOf(address(token)).windowOut, 0);
    }

    /// @notice A recorded swap survives its token being unpaused, the router replaced and the limits lowered: it runs
    ///         against the router of its execution.
    function test_aRecordedSwapUsesTheRouterOfItsExecution() public {
        _validate(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        HostileRouter h = _hostile(HostileRouter.Mode.Honest);
        vault.setSwapLimits(1 ether, 0.05 ether);
        vm.prank(address(entryPoint));
        vault.execute4337(NF);
        assertEq(address(h).balance, 1_000 ether + 0.99 ether);
    }

    // --------------------------------------------------------------
    // Task 5: HYPE arriving
    // --------------------------------------------------------------

    function test_theVaultRefusesHypeFromAnyoneOutsideASwap() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok, bytes memory reason) = address(vault).call{value: 1}("");
        assertFalse(ok);
        assertEq(bytes4(reason), PrivateVault.NotEntryPoint.selector);
    }

    /// @notice The flag does not outlive the swap in the same transaction: an exit's recipient paying back in the same
    ///         bundle is refused as ever.
    function test_theFlagIsDownAfterASwap() public {
        _handle(_swapOp(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) = address(vault).call{value: 1}("");
        assertFalse(ok);
    }

    function test_executionIsOnlyForTheEntryPoint() public {
        _validate(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        vm.prank(alice);
        vm.expectRevert(PrivateVault.NotEntryPoint.selector);
        vault.execute4337(NF);
        assertTrue(_hasRecord(NF));
    }

    // --------------------------------------------------------------
    // The order's encoding, against the SDK's
    // --------------------------------------------------------------

    /// @notice The vector packages/sdk/test/swap.test.ts also reproduces, made with `cast abi-encode`: the same order must
    ///         hash to the same public input in Solidity and in TypeScript, or no proof would ever verify.
    function test_theOrderEncodingMatchesTheVector() public view {
        string memory v = vm.readFile("test/fixtures/swap-vector.json");
        SwapLib.SwapOrder memory o = SwapLib.SwapOrder({
            assetOut: vm.parseJsonAddress(v, ".assetOut"),
            minOut: vm.parseUint(vm.parseJsonString(v, ".minOut")),
            deadline: uint48(vm.parseUint(vm.parseJsonString(v, ".deadline"))),
            stub: uint256(vm.parseJsonBytes32(v, ".stub")),
            ciphertext: vm.parseJsonBytes(v, ".ciphertext")
        });
        bytes memory data = abi.encode(vm.parseUint(vm.parseJsonString(v, ".minCallGas")), o);
        assertEq(data, vm.parseJsonBytes(v, ".data"));
        address at = vm.parseJsonAddress(v, ".vault");
        PrivateVault.ExtData memory ext = PrivateVault.ExtData({
            recipient: at,
            caller: at,
            gasFee: vm.parseUint(vm.parseJsonString(v, ".gasFee")),
            maxFeePerGas: vm.parseUint(vm.parseJsonString(v, ".maxFeePerGas")),
            data: data,
            ciphertext0: hex"01",
            ciphertext1: hex"02",
            ciphertext2: hex"03",
            ciphertext3: hex"04"
        });
        assertEq(vault.extDataHash(ext), vm.parseUint(vm.parseJsonString(v, ".extDataHash")));
    }

    // --------------------------------------------------------------
    // Task 6: settings
    // --------------------------------------------------------------

    function test_settingsAreForTheirRoles() public {
        vm.startPrank(alice);
        vm.expectRevert(_denied(alice, vault.DEFAULT_ADMIN_ROLE()));
        vault.setSwapRouter(alice);
        vm.expectRevert(_denied(alice, vault.DEFAULT_ADMIN_ROLE()));
        vault.setSwapLimits(1 ether, 0.05 ether);
        vm.expectRevert(_denied(alice, vault.GUARDIAN_ROLE()));
        vault.setSwapsPaused(true);
        vm.stopPrank();
    }

    function test_settingsEmitTheirEvents() public {
        vm.expectEmit(address(vault));
        emit SwapLib.SwapRouterSet(alice);
        vault.setSwapRouter(alice);
        vm.expectEmit(address(vault));
        emit SwapLib.SwapLimitsSet(2 ether, 0.01 ether);
        vault.setSwapLimits(2 ether, 0.01 ether);
        vm.expectEmit(address(vault));
        emit SwapLib.SwapsPausedSet(true);
        vault.setSwapsPaused(true);
        (address r, bool paused, uint256 maxIn,, uint256 maxGas) = vault.swapState();
        assertEq(r, alice);
        assertTrue(paused);
        assertEq(maxIn, 2 ether);
        assertEq(maxGas, 0.01 ether);
    }

    function test_swapLimitsStayWithinTheirBounds() public {
        vm.expectRevert(SwapLib.SwapLimitsOutOfRange.selector);
        vault.setSwapLimits(0.14 ether - 1, 0.007 ether);
        vm.expectRevert(SwapLib.SwapLimitsOutOfRange.selector);
        vault.setSwapLimits(140 ether + 1, 0.007 ether);
        // The gas fee's ceiling: from 0.0007 to 0.07 BNB, so that there always is one.
        vm.expectRevert(SwapLib.SwapLimitsOutOfRange.selector);
        vault.setSwapLimits(2 ether, 0.0007 ether - 1);
        vm.expectRevert(SwapLib.SwapLimitsOutOfRange.selector);
        vault.setSwapLimits(2 ether, 0.07 ether + 1);
        vault.setSwapLimits(0.14 ether, 0.0007 ether);
        vault.setSwapLimits(140 ether, 0.07 ether);
    }

    /// @notice The ceiling is what the admin set, and an operation above it is refused.
    function test_theGasFeeCeilingIsSettable() public {
        vault.setSwapLimits(100 ether, 0.02 ether);
        assertEq(_maxGasFee(), 0.02 ether);
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, 0.02 ether + 1, bob));
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        vm.expectRevert();
        entryPoint.handleOps(ops, beneficiary);
        assertFalse(vault.nullifierSpent(5), "above the ceiling set: refused");
    }

    /// @notice Lowering the limits later cannot break the books: it refuses only new swaps above them.
    function test_lowerLimitsStopNewSwapsOnly() public {
        _handle(_swapOp(_buyTx(NF, 50 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        vault.setSwapLimits(1 ether, 0.05 ether);
        PackedUserOperation memory op = _swapOp(_buyTx(20, 2 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        _expectValidationRevert(SwapLib.SwapTooLarge.selector);
        _handle(op);
        _handle(_swapOp(_buyTx(30, 0.5 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        assertEq(_bookOf(address(token)).backing, 49.5 ether + 0.495 ether);
        _assertAccounting();
    }
}
