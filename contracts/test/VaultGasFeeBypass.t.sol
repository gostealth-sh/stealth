// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {PrivateVault} from "../src/PrivateVault.sol";
import {IEntryPoint, PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {SwapLib} from "../src/libraries/SwapLib.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";
import {VaultSwapBase} from "./utils/VaultSwapBase.sol";
import {VaultTestBase} from "./utils/VaultTestBase.sol";

/// @notice Regression: a direct `transact` once paid `ext.gasFee` to its submitter at once, out of the exit, so whoever
///         submitted their own transaction could move a whole exit into the gas fee: paid immediately, past
///         LARGE_EXIT_DELAY, out of the guardian's reach, and without the exit fee. Now only the ERC-4337 path
///         carries a gas fee, and it goes into the EntryPoint deposit: to the bundler for the gas used, the rest to
///         the fee collector. Nobody else is ever paid from notes for gas.
contract VaultGasFeeBypassTest is VaultTestBase {
    address attacker = makeAddr("attacker");

    /// @notice An exit far above the threshold, as the gas fee of a transaction its owner submits: refused.
    function test_gasFeeCannotSkipTheLargeExitHold() public {
        PrivateVault.Transaction memory t = _directTx(5, 50 ether, 50 ether, address(0));
        t.ext.caller = attacker;
        vm.prank(attacker);
        vm.expectRevert(PrivateVault.GasFeeNotAllowed.selector);
        vault.transact(t, "");
        assertEq(attacker.balance, 0);
        assertFalse(vault.nullifierSpent(5));
        assertEq(vault.totalBacking(), FIRST_NOTE);
    }

    /// @notice The same with the exit fee as the target: a gas fee next to a small exit, by an open submitter.
    function test_gasFeeCannotSkipTheExitFee() public {
        PrivateVault.Transaction memory t = _directTx(5, 50 ether, 49 ether, attacker);
        vm.prank(attacker);
        vm.expectRevert(PrivateVault.GasFeeNotAllowed.selector);
        vault.transact(t, "");
        assertEq(attacker.balance, 0);
    }

    /// @dev `_swap` starts at SWAP_STATE_SLOT (VaultStorageLayout.t.sol); `maxGasFee` is its fifth word.
    function _maxGasFeeSlot() internal pure returns (bytes32) {
        return bytes32(uint256(SWAP_STATE_SLOT + 4));
    }

    /// @notice With no ceiling set (an upgrade that forgot it), every operation carrying gas is refused: nothing leaves.
    function test_noCeilingRefusesEveryOperation() public {
        vault.setSwapLimits(1 ether, 0.005 ether);
        vm.store(address(vault), _maxGasFeeSlot(), bytes32(0));
        assertEq(_maxGasFee(), 0);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        vm.prank(bundler, bundler);
        vm.expectRevert();
        entryPoint.handleOps(ops, beneficiary);
        assertFalse(vault.nullifierSpent(5));
    }

    /// @notice On the ERC-4337 path a gas fee as large as the exit pays no one but the bundler (for the gas used) and,
    ///         after a sweep, the fee collector.
    function test_userOpGasFeeGoesOnlyToTheDepositAndTheCollector() public {
        uint256 balance = address(vault).balance;
        uint256 fee = _maxGasFee();
        _handle(_op(_aaTx(5, fee, fee, address(0))));

        assertLe(beneficiary.balance, MAX_COST, "the bundler is paid at most the operation's maximum cost");
        assertEq(bundler.balance, 0);
        assertEq(entryPoint.balanceOf(address(vault)), fee - beneficiary.balance, "the rest is in the deposit");
        assertEq(address(vault).balance, balance - fee);
        assertEq(vault.feesAccrued(), 0);
        assertEq(vault.pendingExitTotal(), 0);
        _assertAccounting();

        vault.sweepFees();
        assertEq(collector.balance, fee - beneficiary.balance, "the overpay ends with the fee collector");
        assertEq(entryPoint.balanceOf(address(vault)), 0);
        _assertAccounting();
    }
}

/// @dev Inside a payout the vault's guard is held: from there it calls the EntryPoint on someone else's operation.
contract HandleOpsFromAPayout {
    IEntryPoint immutable entryPoint;
    PackedUserOperation[] internal ops;
    bool public called;
    bool public succeeded;

    constructor(IEntryPoint entryPoint_) {
        entryPoint = entryPoint_;
    }

    function arm(PackedUserOperation calldata op) external {
        ops.push(op);
    }

    receive() external payable {
        if (called) return;
        called = true;
        try entryPoint.handleOps(ops, payable(address(this))) {
            succeeded = true;
        } catch {}
    }
}

/// @notice Regression: a gas fee with no ceiling. The EntryPoint charges preVerificationGas as gas used, so an operation
///         whose submitter sets it high, and is its own beneficiary, would be paid the whole gas fee: an exit of any size
///         with no fee, no hold and nothing for the guardian to stop. The vault's settable ceiling closes it.
contract VaultGasFeeCeilingTest is VaultSwapBase {
    function _drain(uint256 amount) internal view returns (PackedUserOperation memory op) {
        PrivateVault.Transaction memory t =
            VaultFixture.exitTx(vault, 5, 0, 0, address(0), address(vault), abi.encode(uint256(0)));
        t.feeAmount = amount;
        t.ext.gasFee = amount;
        // The attacker proves its own operation, so it binds whatever price it likes.
        uint256 price = amount / (1e15 + 6_060_000);
        op = VaultFixture.userOp(vault, t, 6_000_000, 60_000, 1e15, uint128(price));
    }

    function test_aGasFeeCannotCarryTheWholeBalanceOut() public {
        address attacker = makeAddr("attacker");
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _drain(50 ether);
        vm.prank(attacker, attacker);
        try entryPoint.handleOps(ops, payable(attacker)) {} catch {}
        assertLt(attacker.balance, _maxGasFee() + 1, "no more than the ceiling can leave as gas");
        assertFalse(vault.nullifierSpent(5), "refused");
        assertEq(vault.pendingExitTotal(), 0);
        _assertAccounting();
    }

    function test_theCeilingLeavesRoomForRealOperations() public view {
        // The bundler's own ceiling is 1 gwei, on limits of about 9M gas: services/bundler/README.md.
        assertGe(_maxGasFee(), 9_000_000 * 1 gwei * 5);
    }

    /// @notice Validation must not run inside another of the vault's calls: the victim's notes are spent, its execution then
    ///         hits the guard, and its swap is stuck until its deadline, with the attacker paid the gas.
    function test_validationRefusesToRunInsideAGuardedCall() public {
        HandleOpsFromAPayout c = new HandleOpsFromAPayout(entryPoint);
        uint256 victim = 100;
        c.arm(_swapOp(_buyTx(victim, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        PrivateVault.Transaction memory t = VaultFixture.exitTx(vault, 200, 1 ether, 0, address(c), address(0), "");
        vault.transact(t, "");
        assertTrue(c.called(), "the payout reached the contract");
        assertFalse(vault.nullifierSpent(victim), "the victim's notes are not spent from inside the payout");
        assertFalse(_hasRecord(victim));
    }

    /// @notice Swaps stuck on purpose stop nobody: 5 of them, at no fee and for gas alone, must not stop anyone else's buy.
    function test_stuckSwapsHoldNoWindow() public {
        vm.deal(address(this), 1_000 ether);
        _shield(600 ether);
        uint48 far = uint48(block.timestamp + 1 days);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        for (uint256 i; i < 5; ++i) {
            SwapLib.SwapOrder memory o = _order(address(token), 1);
            o.deadline = far;
            PrivateVault.Transaction memory t = _buyTx(1_000 + i * 10, 100 ether, 0, o);
            t.ext.data = abi.encode(uint256(0), o);
            ops[0] = VaultFixture.userOp(vault, t, 2_000_000, 50_000, 0, 0);
            vm.prank(bundler, bundler);
            entryPoint.handleOps(ops, beneficiary);
            assertTrue(_hasRecord(1_000 + i * 10), "stuck");
        }
        _handle(_swapOp(_buyTx(2_000, 1 ether, SWAP_GAS_FEE, _order(address(token), 1))));
        assertEq(_bookOf(address(token)).backing, 0.99 ether, "someone else's buy goes through");
    }
}
