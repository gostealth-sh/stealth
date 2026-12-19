// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {RecordingVerifier} from "./mocks/MockVerifier.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";
import {GasBurner, RefusingRecipient, VaultTestBase} from "./utils/VaultTestBase.sol";

/// @notice The vault as an ERC-4337 account against the real EntryPoint v0.8: each operation pays its own gas out of
///         the notes it spends, exits are paid in execution or held, and every gas-field or encoding attack a bundler
///         could try is refused.
contract Vault4337Test is VaultTestBase {
    // --------------------------------------------------------------
    // Spends
    // --------------------------------------------------------------

    /// @notice A private send: two notes in, two notes out, nothing leaves but the operation's gas.
    function test_privateSendPaysOnlyItsGas() public {
        uint256 balance = address(vault).balance;
        _handle(_op(_aaTx(5, GAS_FEE, GAS_FEE, address(0))));

        assertTrue(vault.nullifierSpent(5));
        assertTrue(vault.nullifierSpent(6));
        assertTrue(vault.nullifierSpent(7));
        assertEq(vault.nextLeafIndex(), 6, "the first note's pair, then two pairs");
        assertEq(vault.totalBacking(), FIRST_NOTE - GAS_FEE);
        assertEq(vault.feesAccrued(), 0, "no exit fee on a private send");
        assertEq(vault.pendingExitTotal(), 0);
        assertEq(_exit(5).amount, 0);
        assertEq(address(vault).balance, balance - GAS_FEE, "the vault paid exactly the operation's gas fee");
        assertGt(beneficiary.balance, 0, "the bundler was paid");
        assertEq(entryPoint.balanceOf(address(vault)), GAS_FEE - beneficiary.balance, "the deposit keeps the overpay");
        _assertAccounting();
    }

    /// @notice An exit below the threshold is paid in the operation's execution, less its gas and the 1% fee.
    function test_exitIsPaidInExecution() public {
        uint256 exitAmount = 1 ether;
        uint256 net = _net(exitAmount, GAS_FEE);
        vm.expectEmit(address(vault));
        emit PrivateVault.ExitPaid(5, bob, net);
        _handle(_op(_aaTx(5, exitAmount, GAS_FEE, bob)));

        assertEq(bob.balance, net);
        assertEq(net, (exitAmount - GAS_FEE) * 99 / 100);
        assertEq(vault.feesAccrued(), _fee(exitAmount, GAS_FEE));
        assertEq(vault.pendingExitTotal(), 0);
        assertEq(_exit(5).amount, 0, "the exit is gone once paid");
        assertEq(vault.totalBacking(), FIRST_NOTE - exitAmount);
        _assertAccounting();
    }

    /// @notice An exit paying out more than the threshold waits 24 hours, then anyone releases it to its recipient.
    function test_largeExitIsHeldThenReleased() public {
        uint256 exitAmount = 20 ether;
        uint256 net = _net(exitAmount, GAS_FEE);
        assertGt(net, THRESHOLD);
        _handle(_op(_aaTx(5, exitAmount, GAS_FEE, bob)));

        PrivateVault.Exit memory e = _exit(5);
        assertEq(bob.balance, 0, "not paid in execution");
        assertEq(e.amount, net);
        assertEq(e.recipient, bob);
        assertEq(e.payableAt, block.timestamp + vault.LARGE_EXIT_DELAY());
        assertEq(vault.pendingExitTotal(), net);
        _assertAccounting();

        vm.warp(e.payableAt - 1);
        vm.expectRevert(PrivateVault.ExitNotDue.selector);
        vault.releaseExit(5);

        vm.warp(e.payableAt);
        vm.prank(alice);
        vault.releaseExit(5);
        assertEq(bob.balance, net);
        assertEq(alice.balance, 0);
        assertEq(vault.pendingExitTotal(), 0);
        vm.expectRevert(PrivateVault.NoSuchExit.selector);
        vault.releaseExit(5);
        _assertAccounting();
    }

    /// @notice The guardian stops a held exit: it cannot be paid, even after its delay, until resumed.
    function test_stoppedExitIsNotPayableUntilResumed() public {
        uint256 net = _net(20 ether, GAS_FEE);
        _handle(_op(_aaTx(5, 20 ether, GAS_FEE, bob)));
        vault.stopExit(5);
        assertTrue(_stopped(5));

        vm.warp(block.timestamp + vault.STOP_LIMIT() - 1);
        vm.expectRevert(PrivateVault.ExitIsStopped.selector);
        vault.releaseExit(5);
        assertEq(bob.balance, 0);
        assertEq(vault.pendingExitTotal(), net, "its HYPE stays reserved");
        _assertAccounting();

        vault.resumeExit(5);
        vault.releaseExit(5);
        assertEq(bob.balance, net);
        _assertAccounting();
    }

    /// @notice An exit stopped between validation and execution is not paid by the execution step.
    function test_exitStoppedBeforeExecutionIsNotPaid() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        vm.prank(address(entryPoint));
        assertEq(vault.validateUserOp(op, bytes32(0), 0), 0);
        vault.stopExit(5);
        vm.prank(address(entryPoint));
        vault.execute4337(5);
        assertEq(bob.balance, 0);
        assertEq(_exit(5).amount, _net(1 ether, GAS_FEE));
        assertTrue(_stopped(5));
    }

    /// @notice A stop lasts STOP_LIMIT: then the exit is released, and anyone can pay it.
    function test_aStoppedExitIsReleasedAfterTheStopLimit() public {
        uint256 net = _net(20 ether, GAS_FEE);
        _handle(_op(_aaTx(5, 20 ether, GAS_FEE, bob)));
        uint256 stoppedAt = block.timestamp;
        vm.expectEmit(address(vault));
        emit PrivateVault.ExitStopped(5, uint64(stoppedAt + 7 days));
        vault.stopExit(5);
        assertEq(vault.STOP_LIMIT(), 7 days);
        assertEq(_exit(5).stoppedUntil, stoppedAt + 7 days);

        vm.warp(stoppedAt + 7 days - 1);
        vm.prank(alice);
        vm.expectRevert(PrivateVault.ExitIsStopped.selector);
        vault.releaseExit(5);

        vm.warp(stoppedAt + 7 days);
        vm.prank(alice);
        vault.releaseExit(5);
        assertEq(bob.balance, net);
        _assertAccounting();
    }

    /// @notice A stop cannot be renewed: not while it runs, not after it ran out, not after a resume.
    function test_aStopCannotBeRenewed() public {
        _handle(_op(_aaTx(5, 20 ether, GAS_FEE, bob)));
        _handle(_op(_aaTx(9, 20 ether, GAS_FEE, alice)));
        vault.stopExit(5);
        vault.stopExit(9);
        vm.expectRevert(PrivateVault.ExitAlreadyStopped.selector);
        vault.stopExit(5);

        vault.resumeExit(9);
        assertFalse(_stopped(9));
        vm.expectRevert(PrivateVault.ExitAlreadyStopped.selector);
        vault.stopExit(9);
        vm.expectRevert(PrivateVault.ExitNotStopped.selector);
        vault.resumeExit(9);

        vm.warp(block.timestamp + 7 days);
        assertFalse(_stopped(5));
        vm.expectRevert(PrivateVault.ExitAlreadyStopped.selector);
        vault.stopExit(5);
        vm.expectRevert(PrivateVault.ExitNotStopped.selector);
        vault.resumeExit(5);
        vault.releaseExit(5);
        vault.releaseExit(9);
        _assertAccounting();
    }

    /// @notice The execution step pays an exit whose stop ran out before it.
    function test_executionPaysAnExitWhoseStopRanOut() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        vm.prank(address(entryPoint));
        assertEq(vault.validateUserOp(op, bytes32(0), 0), 0);
        vault.stopExit(5);
        vm.warp(block.timestamp + 7 days);
        vm.prank(address(entryPoint));
        vault.execute4337(5);
        assertEq(bob.balance, _net(1 ether, GAS_FEE));
    }

    /// @notice A recipient refusing HYPE does not make the execution step revert: the exit stays for `releaseExit`.
    function test_refusingRecipientKeepsTheExit() public {
        RefusingRecipient r = new RefusingRecipient();
        uint256 net = _net(1 ether, GAS_FEE);
        vm.recordLogs();
        _handle(_op(_aaTx(5, 1 ether, GAS_FEE, address(r))));
        assertTrue(_opSucceeded(), "the execution step did not revert");

        assertEq(address(r).balance, 0);
        assertEq(_exit(5).amount, net);
        assertEq(_exit(5).recipient, address(r));
        assertEq(vault.pendingExitTotal(), net);
        _assertAccounting();

        vm.expectRevert(PrivateVault.NativeTransferFailed.selector);
        vault.releaseExit(5);

        r.setAccepting(true);
        vault.releaseExit(5);
        assertEq(address(r).balance, net);
        assertEq(vault.pendingExitTotal(), 0);
        _assertAccounting();
    }

    /// @notice A recipient burning all the execution gas: the execution step fails as a whole, so the exit is still
    ///         there, reserved, and the accounting holds. Nothing else is affected.
    function test_gasBurningRecipientKeepsTheExit() public {
        GasBurner burner = new GasBurner();
        vm.recordLogs();
        _handle(_op(_aaTx(5, 1 ether, GAS_FEE, address(burner))));
        assertFalse(_opSucceeded(), "the execution step ran out of gas");
        assertTrue(vault.nullifierSpent(5), "the spend itself happened in validation");
        assertEq(_exit(5).amount, _net(1 ether, GAS_FEE));
        assertEq(vault.pendingExitTotal(), _net(1 ether, GAS_FEE));
        _assertAccounting();
    }

    /// @dev The `success` flag of the last UserOperationEvent recorded.
    function _opSucceeded() internal view returns (bool success) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool found;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(entryPoint) && logs[i].topics[0] == UserOperationEvent.selector) {
                (, success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                found = true;
            }
        }
        assertTrue(found, "no UserOperationEvent");
    }

    // --------------------------------------------------------------
    // Gas fee against the operation's cost
    // --------------------------------------------------------------

    /// @notice A gas fee below the operation's maximum cost is refused: the deposit would pay the difference.
    function test_gasFeeBelowMaxCostRejected() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, MAX_COST - 1, bob));
        _expectValidationRevert(PrivateVault.GasFeeBelowCost.selector);
        _handle(op);
        assertFalse(vault.nullifierSpent(5));

        // Exactly the maximum cost is enough.
        _handle(_op(_aaTx(5, 1 ether, MAX_COST, bob)));
        assertTrue(vault.nullifierSpent(5));
        _assertAccounting();
    }

    /// @notice A bundler inflating preVerificationGas would draw more than the proof pays: refused, unless the gas
    ///         fee the prover signed covers it, and never above MAX_PRE_VERIFICATION_GAS.
    function test_inflatedPreVerificationGasRejectedUnlessCovered() public {
        uint256 cap = vault.MAX_PRE_VERIFICATION_GAS();
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, MAX_COST, bob));
        op.preVerificationGas = cap;
        _expectValidationRevert(PrivateVault.GasFeeBelowCost.selector);
        _handle(op);

        uint256 tenMillion = (uint256(VERIFICATION_GAS) + CALL_GAS + 10_000_000) * GAS_PRICE;
        op = _op(_aaTx(5, 1 ether, tenMillion, bob));
        op.preVerificationGas = 10_000_000;
        _expectValidationRevert(PrivateVault.PreVerificationGasTooHigh.selector);
        _handle(op);

        uint256 covered = (uint256(VERIFICATION_GAS) + CALL_GAS + cap) * GAS_PRICE;
        op = _op(_aaTx(5, 1 ether, covered, bob));
        op.preVerificationGas = cap;
        _handle(op);
        assertTrue(vault.nullifierSpent(5));
        assertEq(entryPoint.balanceOf(address(vault)), covered - beneficiary.balance);
        _assertAccounting();
    }

    function test_inflatedVerificationGasRejectedUnlessCovered() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        op.accountGasLimits = _gasLimits(20_000_000, CALL_GAS);
        _expectValidationRevert(PrivateVault.GasFeeBelowCost.selector);
        _handle(op);

        uint256 covered = (20_000_000 + uint256(CALL_GAS) + PRE_VERIFICATION_GAS) * GAS_PRICE;
        op = _op(_aaTx(5, 1 ether, covered, bob));
        op.accountGasLimits = _gasLimits(20_000_000, CALL_GAS);
        _handle(op);
        assertTrue(vault.nullifierSpent(5));
        _assertAccounting();
    }

    function test_inflatedCallGasAndPriceRejected() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        op.accountGasLimits = _gasLimits(VERIFICATION_GAS, 5_000_000);
        _expectValidationRevert(PrivateVault.GasFeeBelowCost.selector);
        _handle(op);

        // A price the prover did sign, too high for its gas fee.
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, GAS_FEE, bob);
        op = _op(t);
        _priced(op, t, 100 gwei);
        _expectValidationRevert(PrivateVault.GasFeeBelowCost.selector);
        _handle(op);
    }

    // --------------------------------------------------------------
    // Gas price against the proof
    // --------------------------------------------------------------

    /// @notice A maxFeePerGas above the one the proof binds is refused, by a wei; at the bound it passes.
    function test_priceAboveTheBoundRejected() public {
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, GAS_FEE, bob);
        PackedUserOperation memory op = _op(t);
        assertEq(t.ext.maxFeePerGas, GAS_PRICE);
        op.gasFees = _gasFees(GAS_PRICE + 1);
        _expectValidationRevert(PrivateVault.GasPriceTooHigh.selector);
        _handle(op);
        assertFalse(vault.nullifierSpent(5));

        op.gasFees = _gasFees(GAS_PRICE);
        _handle(op);
        assertTrue(vault.nullifierSpent(5));
        _assertAccounting();
    }

    /// @notice A proof that binds no price (zero) takes only an operation at a price of zero, which pays no one.
    function test_zeroBoundTakesOnlyAZeroPrice() public {
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, GAS_FEE, bob);
        PackedUserOperation memory op = _op(t);
        _priced(op, t, 0);
        op.gasFees = _gasFees(1);
        _expectValidationRevert(PrivateVault.GasPriceTooHigh.selector);
        _handle(op);

        op.gasFees = bytes32(0);
        _handle(op);
        assertTrue(vault.nullifierSpent(5));
        assertEq(beneficiary.balance, 0);
        assertEq(entryPoint.balanceOf(address(vault)), GAS_FEE, "the whole gas fee waits for the fee collector");
        _assertAccounting();
    }

    /// @notice Regression: the proof bound the gas fee but not the price, so a bundler priced the operation at the gas
    ///         fee over its gas limits and, as the bundle's beneficiary, took nearly the whole gas fee. With the price
    ///         bound, its high price is refused; at the bound it is paid the gas the EntryPoint charges times
    ///         `ext.maxFeePerGas` at most, whatever priority fee it sets, and the rest reaches the fee collector.
    function test_bundlerCannotTakeTheOverpayThroughThePrice() public {
        uint256 gasFee = _maxGasFee();
        uint256 limits = uint256(VERIFICATION_GAS) + CALL_GAS + PRE_VERIFICATION_GAS;
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, gasFee, bob);
        PackedUserOperation memory op = _op(t);
        uint256 capture = gasFee / limits;
        assertGt(capture, 10 * GAS_PRICE, "the gas fee is far above the operation's cost at the bound");
        op.gasFees = _gasFees(capture);
        _expectValidationRevert(PrivateVault.GasPriceTooHigh.selector);
        _handle(op);

        // At the bound, with any priority fee: the EntryPoint's price is min(maxFeePerGas, priority + basefee).
        vm.fee(0.5 gwei);
        op.gasFees = bytes32(uint256(capture) << 128 | GAS_PRICE);
        vm.recordLogs();
        _handle(op);
        (uint256 actualGasCost, uint256 actualGasUsed) = _opCost();
        assertTrue(vault.nullifierSpent(5));
        assertEq(beneficiary.balance, actualGasCost, "the bundler is paid the operation's cost");
        assertLe(beneficiary.balance, actualGasUsed * t.ext.maxFeePerGas, "at no more than the bound price");
        assertLt(beneficiary.balance, gasFee / 10);

        uint256 fees = vault.feesAccrued();
        vault.sweepFees();
        assertEq(collector.balance, fees + gasFee - beneficiary.balance, "the overpay reaches the fee collector");
        assertEq(entryPoint.balanceOf(address(vault)), 0);
        _assertAccounting();
    }

    /// @dev The actualGasCost and actualGasUsed of the recorded UserOperationEvent.
    function _opCost() internal returns (uint256 cost, uint256 used) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(entryPoint) && logs[i].topics[0] == UserOperationEvent.selector) {
                (,, cost, used) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                return (cost, used);
            }
        }
        revert("no UserOperationEvent");
    }

    /// @notice Bundlers estimate with large limits and a zero price: validation passes, and nothing is charged.
    function test_estimationStyleZeroPriceAccepted() public {
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, 0, bob);
        PackedUserOperation memory op = _op(t);
        op.accountGasLimits = _gasLimits(10_000_000, 2_000_000);
        op.gasFees = bytes32(0);
        _handle(op);
        assertTrue(vault.nullifierSpent(5));
        assertEq(bob.balance, _net(1 ether, 0));
        assertEq(beneficiary.balance, 0);
        assertEq(entryPoint.balanceOf(address(vault)), 0);
        _assertAccounting();
    }

    /// @notice Execution must get the gas the prover asked for: a bundler cannot starve it to skip the payout.
    function test_starvedCallGasRejected() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        op.accountGasLimits = _gasLimits(VERIFICATION_GAS, CALL_GAS - 1);
        _expectValidationRevert(PrivateVault.InvalidUserOp.selector);
        _handle(op);
    }

    function test_malformedDataRejected() public {
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, GAS_FEE, bob);
        t.ext.data = "";
        vm.expectRevert();
        _handle(_op(t));
        assertFalse(vault.nullifierSpent(5));
    }

    // --------------------------------------------------------------
    // Encoding attacks
    // --------------------------------------------------------------

    /// @notice The execution step is fixed by the proof's first nullifier: no other call, no other exit.
    function test_wrongCallDataRejected() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        op.callData = abi.encodeCall(PrivateVault.execute4337, (7));
        _expectValidationRevert(PrivateVault.InvalidUserOp.selector);
        _handle(op);

        op.callData = abi.encodePacked(abi.encodeCall(PrivateVault.execute4337, (5)), uint256(0));
        _expectValidationRevert(PrivateVault.InvalidUserOp.selector);
        _handle(op);

        op.callData = abi.encodeCall(PrivateVault.sweepFees, ());
        _expectValidationRevert(PrivateVault.InvalidUserOp.selector);
        _handle(op);
    }

    function test_wrongNonceRejected() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        op.nonce = uint256(uint192(999)) << 64;
        _expectValidationRevert(PrivateVault.InvalidUserOp.selector);
        _handle(op);

        op.nonce = (uint256(uint192(5)) << 64) | 1; // right key, sequence not zero
        _expectValidationRevert(PrivateVault.InvalidUserOp.selector);
        _handle(op);
    }

    function test_initCodeRejected() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        op.initCode = abi.encodePacked(address(this), hex"00");
        vm.expectRevert(); // the EntryPoint refuses it first (AA10), the vault anyway
        _handle(op);

        vm.prank(address(entryPoint));
        vm.expectRevert(PrivateVault.InvalidUserOp.selector);
        vault.validateUserOp(op, bytes32(0), 0);
    }

    function test_paymasterRejected() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        op.paymasterAndData = abi.encodePacked(address(this), uint128(100_000), uint128(100_000));
        vm.expectRevert();
        _handle(op);

        vm.prank(address(entryPoint));
        vm.expectRevert(PrivateVault.InvalidUserOp.selector);
        vault.validateUserOp(op, bytes32(0), 0);
        assertFalse(vault.nullifierSpent(5));
    }

    /// @notice A proof for a direct submission (or another caller) cannot be replayed as a UserOperation.
    function test_proofNotNamingTheVaultRejected() public {
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, GAS_FEE, bob);
        t.ext.caller = address(0);
        _expectValidationRevert(PrivateVault.WrongCaller.selector);
        _handle(_op(t));

        t.ext.caller = relayer;
        _expectValidationRevert(PrivateVault.WrongCaller.selector);
        _handle(_op(t));
    }

    /// @notice And a proof naming the vault cannot be submitted directly.
    function test_accountProofCannotBeSubmittedDirectly() public {
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, GAS_FEE, bob);
        vm.expectRevert(PrivateVault.WrongCaller.selector);
        vault.transact(t, "");
        vm.prank(address(vault));
        vm.expectRevert(PrivateVault.WrongCaller.selector);
        vault.transact(t, "");
    }

    function test_onlyEntryPointValidatesAndExecutes() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        vm.expectRevert(PrivateVault.NotEntryPoint.selector);
        vault.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(PrivateVault.NotEntryPoint.selector);
        vault.execute4337(5);
    }

    // --------------------------------------------------------------
    // Proofs
    // --------------------------------------------------------------

    /// @notice A bad proof is a failed signature (wallets estimate with a placeholder), and nothing is written.
    function test_badProofFailsValidationWithoutWriting() public {
        verifier.setResult(false);
        uint256 root = vault.root();
        uint256 balance = address(vault).balance;
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));

        // Priced: the vault deposited nothing for it, so the EntryPoint refuses it for the missing prefund.
        vm.expectRevert(abi.encodeWithSelector(FailedOp.selector, 0, "AA21 didn't pay prefund"));
        _handle(op);
        // At a zero price (how bundlers simulate) the failed signature itself is reported.
        PackedUserOperation memory free = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        free.gasFees = bytes32(0);
        vm.expectRevert(abi.encodeWithSelector(FailedOp.selector, 0, "AA24 signature error"));
        _handle(free);

        vm.prank(address(entryPoint));
        assertEq(vault.validateUserOp(op, bytes32(0), 0), 1, "SIG_VALIDATION_FAILED");
        assertFalse(vault.nullifierSpent(5));
        assertFalse(vault.nullifierSpent(6));
        assertEq(vault.root(), root);
        assertEq(vault.nextLeafIndex(), 2);
        assertEq(vault.totalBacking(), FIRST_NOTE);
        assertEq(vault.feesAccrued(), 0);
        assertEq(_exit(5).amount, 0);
        assertEq(address(vault).balance, balance);
        assertEq(entryPoint.balanceOf(address(vault)), 0);
    }

    /// @notice With an overpay left in the deposit, a bad proof still gets nowhere: the bundle reverts and the deposit
    ///         is untouched.
    function test_badProofCannotDrawOnTheDeposit() public {
        _handle(_op(_aaTx(5, 1 ether, _maxGasFee(), bob)));
        uint256 deposit = entryPoint.balanceOf(address(vault));
        uint256 paid = beneficiary.balance;
        verifier.setResult(false);
        PackedUserOperation memory op = _op(_aaTx(9, 1 ether, GAS_FEE, alice));
        vm.expectRevert(abi.encodeWithSelector(FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        assertEq(entryPoint.balanceOf(address(vault)), deposit);
        assertEq(beneficiary.balance, paid);
        assertFalse(vault.nullifierSpent(9));
    }

    /// @notice A verifier that reverts is a failed signature too, not a revert.
    function test_revertingVerifierFailsValidationWithoutWriting() public {
        PrivateVault other = VaultFixture.proxied(
            VaultFixture.implementation(
                new RecordingVerifier(), IPoseidon2(address(vault.hasher())), address(entryPoint)
            ),
            THRESHOLD,
            collector,
            address(this)
        );
        other.setSwapLimits(100 ether, 0.05 ether);
        other.shield{value: 1 ether}(123, VaultFixture.noteCiphertext());
        PrivateVault.Transaction memory t =
            VaultFixture.exitTx(other, 5, 0.5 ether, GAS_FEE, bob, address(other), abi.encode(uint256(CALL_GAS)));
        PackedUserOperation memory op =
            VaultFixture.userOp(other, t, VERIFICATION_GAS, CALL_GAS, PRE_VERIFICATION_GAS, GAS_PRICE);
        vm.prank(address(entryPoint));
        assertEq(other.validateUserOp(op, bytes32(0), 0), 1);
        assertFalse(other.nullifierSpent(5));
        assertEq(other.totalBacking(), 1 ether);
    }

    function test_unknownRootRejected() public {
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, GAS_FEE, bob);
        t.root = 42;
        _expectValidationRevert(PrivateVault.UnknownRoot.selector);
        _handle(_op(t));
    }

    // --------------------------------------------------------------
    // The deposit
    // --------------------------------------------------------------

    /// @notice After a bundle the deposit holds exactly what its operations paid and the bundler did not use.
    function test_depositAfterABundleIsWhatOpsOverpaid() public {
        _handle(_op(_aaTx(5, 1 ether, GAS_FEE, bob)), _op(_aaTx(9, 2 ether, GAS_FEE * 2, alice)));
        assertEq(entryPoint.balanceOf(address(vault)), GAS_FEE * 3 - beneficiary.balance);
        assertLe(beneficiary.balance, MAX_COST * 2, "the bundler is paid at most each operation's maximum cost");
        _assertAccounting();
    }

    /// @notice Two operations in one bundle: each validated, then each executed and paid.
    function test_twoOpsInOneBundle() public {
        _handle(_op(_aaTx(5, 1 ether, GAS_FEE, bob)), _op(_aaTx(9, 2 ether, GAS_FEE, alice)));
        assertEq(bob.balance, _net(1 ether, GAS_FEE));
        assertEq(alice.balance, _net(2 ether, GAS_FEE));
        assertEq(vault.feesAccrued(), _fee(1 ether, GAS_FEE) + _fee(2 ether, GAS_FEE));
        assertEq(vault.totalBacking(), FIRST_NOTE - 3 ether);
        assertEq(vault.pendingExitTotal(), 0);
        assertEq(vault.nextLeafIndex(), 10);
        _assertAccounting();
    }

    /// @notice A nullifier shared by two operations in one bundle: the second fails validation, and the bundle with it.
    function test_sharedNullifierInOneBundleRejected() public {
        PrivateVault.Transaction memory second = _aaTx(9, 1 ether, GAS_FEE, alice);
        second.nullifiers[1] = 6;
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        ops[1] = _op(second);
        vm.prank(bundler, bundler);
        vm.expectRevert(
            abi.encodeWithSelector(
                FailedOpWithRevert.selector,
                1,
                "AA23 reverted",
                abi.encodeWithSelector(PrivateVault.NullifierAlreadySpent.selector)
            )
        );
        entryPoint.handleOps(ops, beneficiary);
        assertFalse(vault.nullifierSpent(5));
    }

    /// @notice The deposit left by an overpaying operation never pays for another: an operation paying less than
    ///         its own cost is refused even though the deposit could cover it, and one paying exactly its cost leaves
    ///         the deposit no smaller.
    function test_vaultNeverPaysSomeoneElsesGas() public {
        _handle(_op(_aaTx(5, 1 ether, _maxGasFee(), bob)));
        uint256 deposit = entryPoint.balanceOf(address(vault));
        assertGt(deposit, MAX_COST);

        PackedUserOperation memory cheap = _op(_aaTx(9, 1 ether, 0, alice));
        _expectValidationRevert(PrivateVault.GasFeeBelowCost.selector);
        _handle(cheap);
        cheap = _op(_aaTx(9, 1 ether, MAX_COST - 1, alice));
        _expectValidationRevert(PrivateVault.GasFeeBelowCost.selector);
        _handle(cheap);

        uint256 paidBefore = beneficiary.balance;
        uint256 notesBefore = vault.totalBacking();
        _handle(_op(_aaTx(9, 1 ether, MAX_COST, alice)));
        assertGe(entryPoint.balanceOf(address(vault)), deposit, "the earlier overpay is untouched");
        assertEq(
            entryPoint.balanceOf(address(vault)) - deposit,
            MAX_COST - (beneficiary.balance - paidBefore),
            "this operation's own fee paid its own gas"
        );
        assertEq(notesBefore - vault.totalBacking(), 1 ether, "the notes paid only the spend they authorised");
        _assertAccounting();
    }

    /// @notice Anyone topping up the deposit only adds to what goes to the fee collector.
    function test_thirdPartyDepositGoesToTheCollector() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        entryPoint.depositTo{value: 1 ether}(address(vault));
        vault.sweepFees();
        assertEq(collector.balance, 1 ether);
        _assertAccounting();
    }

    // --------------------------------------------------------------
    // Fees
    // --------------------------------------------------------------

    /// @notice `sweepFees` sends the exit fees and the whole deposit to the collector, and leaves the notes alone.
    function test_sweepFeesSendsFeesAndDepositToTheCollector() public {
        _handle(_op(_aaTx(5, 5 ether, GAS_FEE, bob)));
        uint256 fees = vault.feesAccrued();
        uint256 deposit = entryPoint.balanceOf(address(vault));
        assertEq(fees, _fee(5 ether, GAS_FEE));
        assertGt(deposit, 0);
        uint256 backing = vault.totalBacking();

        vm.expectEmit(address(vault));
        emit PrivateVault.FeesSwept(collector, fees + deposit);
        vm.prank(alice); // anyone
        vault.sweepFees();

        assertEq(collector.balance, fees + deposit);
        assertEq(vault.feesAccrued(), 0);
        assertEq(entryPoint.balanceOf(address(vault)), 0);
        assertEq(vault.totalBacking(), backing);
        _assertAccounting();

        vault.sweepFees(); // nothing left: a no-op
        assertEq(collector.balance, fees + deposit);
    }

    /// @notice A held exit's HYPE is not a fee: sweeping leaves it reserved.
    function test_sweepLeavesPendingExitsReserved() public {
        _handle(_op(_aaTx(5, 20 ether, GAS_FEE, bob)));
        uint256 pending = vault.pendingExitTotal();
        vault.sweepFees();
        assertEq(vault.pendingExitTotal(), pending);
        assertGe(address(vault).balance, pending + vault.totalBacking());
        _assertAccounting();
        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
        vault.releaseExit(5);
        assertEq(bob.balance, pending);
    }
}
