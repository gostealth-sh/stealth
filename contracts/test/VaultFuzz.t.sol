// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {PrivateVault} from "../src/PrivateVault.sol";
import {AdminLib} from "../src/libraries/AdminLib.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {FIELD, VaultFixture} from "./utils/VaultFixture.sol";
import {VaultTestBase} from "./utils/VaultTestBase.sol";

/// @notice Fuzzed properties of single vault operations: the exit fee, the gas fee and the hold, the ERC-4337 cost
///         check, input bounds, and the accounting identity after each of them. Proofs are mocked.
contract VaultFuzzTest is VaultTestBase {
    uint256 constant MAX = 1 << 120;

    // --------------------------------------------------------------
    // Exit fee
    // --------------------------------------------------------------

    /// @dev The fee is 1% rounded down, and fee + net is exactly what leaves after the gas fee.
    function testFuzz_exitFeeSplitsExactly(uint256 out) public view {
        out = bound(out, 0, MAX - 1);
        (uint256 fee, uint256 net) = vault.exitFeeOf(out);
        assertEq(fee + net, out);
        assertEq(fee, out / 100);
        assertLe(fee * 100, out);
        assertGt(fee * 100 + 100, out);
        if (out != 0) assertGt(net, 0);
    }

    /// @dev A direct exit of any size: the recipient gets the net (at once or after the hold, by the net against the
    ///      threshold), the collector the fee, the submitter nothing; the notes lose exactly the exit, and the vault
    ///      still holds exactly its buckets.
    function testFuzz_directExitMath(uint256 exitAmount, uint256 extra) public {
        uint256 shielded = bound(extra, 0, MAX - 1 - FIRST_NOTE);
        vm.deal(address(this), shielded);
        if (shielded != 0) _shield(shielded);
        exitAmount = bound(exitAmount, 0, vault.totalBacking());
        address recipient = exitAmount == 0 ? address(0) : bob;
        (uint256 fee, uint256 net) = vault.exitFeeOf(exitAmount);
        bool held = net > THRESHOLD;
        uint256 backing = vault.totalBacking();

        PrivateVault.Transaction memory t = _directTx(5, exitAmount, 0, recipient);
        vm.prank(relayer);
        vault.transact(t, "");

        assertEq(relayer.balance, 0);
        assertEq(bob.balance, held ? 0 : net);
        assertEq(vault.feesAccrued(), fee);
        assertEq(vault.pendingExitTotal(), held ? net : 0);
        assertEq(vault.totalBacking(), backing - exitAmount);
        _assertAccounting();

        if (held) {
            PrivateVault.Exit memory e = _exit(5);
            assertEq(e.amount, net);
            assertEq(e.payableAt, block.timestamp + vault.LARGE_EXIT_DELAY());
            vm.warp(e.payableAt - 1);
            vm.expectRevert(PrivateVault.ExitNotDue.selector);
            vault.releaseExit(5);
            vm.warp(e.payableAt);
            vault.releaseExit(5);
            assertEq(bob.balance, net);
            assertEq(vault.pendingExitTotal(), 0);
            _assertAccounting();
        }
    }

    /// @dev The same through the ERC-4337 path: the gas fee goes to the deposit, which with the fees is what the
    ///      collector receives on a sweep.
    function testFuzz_userOpExitMath(uint256 exitAmount, uint256 gasFee) public {
        exitAmount = bound(exitAmount, MAX_COST, FIRST_NOTE);
        gasFee = bound(gasFee, MAX_COST, exitAmount < _maxGasFee() ? exitAmount : _maxGasFee());
        address recipient = exitAmount == gasFee ? address(0) : bob;
        (uint256 fee, uint256 net) = vault.exitFeeOf(exitAmount - gasFee);
        bool held = net > THRESHOLD;

        _handle(_op(_aaTx(5, exitAmount, gasFee, recipient)));

        assertEq(bob.balance, held ? 0 : net);
        assertEq(vault.pendingExitTotal(), held ? net : 0);
        assertEq(vault.feesAccrued(), fee);
        assertEq(vault.totalBacking(), FIRST_NOTE - exitAmount);
        assertEq(entryPoint.balanceOf(address(vault)) + beneficiary.balance, gasFee, "the gas fee: bundler + overpay");
        _assertAccounting();

        vault.sweepFees();
        assertEq(collector.balance, fee + gasFee - beneficiary.balance);
        _assertAccounting();
    }

    // --------------------------------------------------------------
    // ERC-4337 cost check
    // --------------------------------------------------------------

    /// @dev Validation passes exactly when preVerificationGas is within its cap (or the price is zero) and the gas fee
    ///      covers the EntryPoint's prefund for the operation's fields.
    function testFuzz_gasFeeMustCoverTheMaxCost(
        uint256 verificationGas,
        uint256 callGas,
        uint256 preVerificationGas,
        uint256 price,
        uint256 gasFee
    ) public {
        verificationGas = bound(verificationGas, 0, 30_000_000);
        callGas = bound(callGas, CALL_GAS, 30_000_000);
        preVerificationGas = bound(preVerificationGas, 0, 30_000_000);
        price = bound(price, 0, 10_000 gwei);
        uint256 maxCost = (verificationGas + callGas + preVerificationGas) * price;
        gasFee = bound(gasFee, 0, FIRST_NOTE);

        PrivateVault.Transaction memory t = _aaTx(5, gasFee, gasFee, address(0));
        PackedUserOperation memory op = _op(t);
        op.accountGasLimits = _gasLimits(verificationGas, callGas);
        op.preVerificationGas = preVerificationGas;
        _priced(op, t, price);

        uint256 ceiling = _maxGasFee();
        uint256 pvgCap = vault.MAX_PRE_VERIFICATION_GAS();
        vm.prank(address(entryPoint));
        if (preVerificationGas > pvgCap && price != 0) {
            vm.expectRevert(PrivateVault.PreVerificationGasTooHigh.selector);
            vault.validateUserOp(op, bytes32(0), 0);
            assertFalse(vault.nullifierSpent(5));
        } else if (gasFee < maxCost) {
            vm.expectRevert(PrivateVault.GasFeeBelowCost.selector);
            vault.validateUserOp(op, bytes32(0), 0);
            assertFalse(vault.nullifierSpent(5));
        } else if (gasFee > ceiling) {
            vm.expectRevert(PrivateVault.GasFeeAboveCeiling.selector);
            vault.validateUserOp(op, bytes32(0), 0);
            assertFalse(vault.nullifierSpent(5));
        } else {
            assertEq(vault.validateUserOp(op, bytes32(0), 0), 0);
            assertEq(entryPoint.balanceOf(address(vault)), gasFee, "the whole gas fee went into the deposit");
            _assertAccounting();
        }
    }

    /// @dev The prefund the EntryPoint takes is covered by the operation's own fee: whatever the gas fields, a
    ///      bundle never lowers what was in the deposit before it.
    function testFuzz_bundleNeverDrawsOnAnEarlierDeposit(uint256 seed, uint256 price, uint256 extra) public {
        uint256 earlier = bound(seed, 0, 10 ether);
        vm.deal(alice, earlier);
        vm.prank(alice);
        entryPoint.depositTo{value: earlier}(address(vault));
        uint256 gas = uint256(VERIFICATION_GAS) + CALL_GAS + PRE_VERIFICATION_GAS;
        price = bound(price, 0, _maxGasFee() / gas);
        uint256 gasFee = bound(extra, gas * price, _maxGasFee());

        PrivateVault.Transaction memory t = _aaTx(5, gasFee + 1 ether, gasFee, bob);
        PackedUserOperation memory op = _op(t);
        _priced(op, t, price);
        _handle(op);
        assertGe(entryPoint.balanceOf(address(vault)), earlier);
        assertEq(entryPoint.balanceOf(address(vault)), earlier + gasFee - beneficiary.balance);
        _assertAccounting();
    }

    // --------------------------------------------------------------
    // Bounds
    // --------------------------------------------------------------

    function testFuzz_shieldAddsExactlyItsValue(uint256 amount) public {
        amount = bound(amount, 1, MAX - 1 - FIRST_NOTE);
        vm.deal(alice, amount);
        vm.prank(alice);
        vault.shield{value: amount}(1, VaultFixture.noteCiphertext());
        assertEq(vault.totalBacking(), FIRST_NOTE + amount);
        _assertAccounting();
    }

    function testFuzz_shieldAboveTheCircuitRangeRejected(uint256 amount) public {
        amount = bound(amount, MAX, type(uint128).max);
        vm.deal(alice, amount);
        vm.prank(alice);
        vm.expectRevert(PrivateVault.AmountTooLarge.selector);
        vault.shield{value: amount}(1, VaultFixture.noteCiphertext());
    }

    /// @dev On the ERC-4337 path the gas fee comes out of the exit: never more than it.
    function testFuzz_gasFeeAboveExitRejected(uint256 exitAmount, uint256 extra) public {
        exitAmount = bound(exitAmount, 0, _maxGasFee() - 1);
        uint256 gasFee = bound(extra, exitAmount + 1, _maxGasFee());
        PackedUserOperation memory op = _op(_aaTx(5, exitAmount, gasFee, bob));
        op.gasFees = bytes32(0); // whatever the cost check, the fee itself is refused
        vm.prank(address(entryPoint));
        vm.expectRevert(PrivateVault.FeeExceedsExit.selector);
        vault.validateUserOp(op, bytes32(0), 0);
    }

    /// @dev A direct transaction with any gas fee is refused, whoever submits it.
    function testFuzz_directGasFeeRejected(uint256 gasFee, address submitter, bool named) public {
        gasFee = bound(gasFee, 1, FIRST_NOTE);
        PrivateVault.Transaction memory t = _directTx(5, gasFee, gasFee, address(0));
        if (named) t.ext.caller = submitter;
        vm.prank(submitter);
        if (named && submitter == address(vault)) vm.expectRevert(PrivateVault.WrongCaller.selector);
        else vm.expectRevert(PrivateVault.GasFeeNotAllowed.selector);
        vault.transact(t, "");
        assertFalse(vault.nullifierSpent(5));
    }

    function testFuzz_valuesOutsideTheFieldRejected(uint256 value, uint8 which) public {
        value = bound(value, FIELD, type(uint256).max);
        PrivateVault.Transaction memory t = _directTx(5, 0, 0, address(0));
        which = which % 7;
        if (which < 4) t.commitments[which] = value;
        else t.nullifiers[which - 4] = value;
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.transact(t, "");
    }

    function testFuzz_exitAmountAboveTheRangeRejected(uint256 exitAmount) public {
        exitAmount = bound(exitAmount, MAX, type(uint256).max);
        PrivateVault.Transaction memory t = _directTx(5, exitAmount, 0, bob);
        vm.expectRevert(PrivateVault.AmountTooLarge.selector);
        vault.transact(t, "");
    }

    function testFuzz_spentNullifierRejected(uint256 nf) public {
        nf = bound(nf, 1, FIELD - 30);
        vault.transact(_directTx(nf, 1 ether, 0, bob), "");
        PrivateVault.Transaction memory t = _directTx(nf + 10, 1 ether, 0, bob);
        t.nullifiers[1] = nf + 1; // spent above as the second nullifier
        vm.expectRevert(PrivateVault.NullifierAlreadySpent.selector);
        vault.transact(t, "");
    }

    /// @dev The threshold moves only within [0.14, 140,000] BNB.
    function testFuzz_thresholdBounds(uint256 threshold) public {
        if (threshold < AdminLib.MIN_LARGE_EXIT_THRESHOLD || threshold > AdminLib.MAX_LARGE_EXIT_THRESHOLD) {
            vm.expectRevert(PrivateVault.ThresholdOutOfRange.selector);
            vault.setNativeLimits(threshold, 140_000 ether);
            assertEq(vault.largeExitThreshold(), THRESHOLD);
        } else {
            vault.setNativeLimits(threshold, 140_000 ether);
            assertEq(vault.largeExitThreshold(), threshold);
        }
    }
}
