// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {PrivateVault} from "../src/PrivateVault.sol";
import {IEntryPoint, PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {SwapLib} from "../src/libraries/SwapLib.sol";
import {VaultSwapBase} from "./utils/VaultSwapBase.sol";

/// @notice The proof binds `ext.gasFee` but none of the UserOperation's gas fields, and the EntryPoint charges
///         preVerificationGas in full as gas used, paid to the bundle's beneficiary. Without a bound, whoever submits an
///         operation could move its unused verification gas into preVerificationGas at the same maximum cost and be paid
///         for it, out of what the vault's NatSpec says goes to the fee collector. `validateUserOp` refuses a
///         preVerificationGas above MAX_PRE_VERIFICATION_GAS.
contract VaultPreVerificationGasTest is VaultSwapBase {
    uint256 constant PROOF_BYTES = 8768;
    address payable selfBundler = payable(makeAddr("selfBundler"));

    function test_theCapIsPublic() public view {
        assertEq(vault.MAX_PRE_VERIFICATION_GAS(), 300_000);
    }

    /// @notice The derivation in MAX_PRE_VERIFICATION_GAS's NatSpec: the largest operation the SDK builds, a swap with
    ///         four full ciphertexts, an order with a full ciphertext and a real-size proof, fits with the SDK's 10%.
    function test_theLargestOperationFitsTheCap() public view {
        SwapLib.SwapOrder memory o = _order(address(token), 1);
        o.ciphertext = new bytes(vault.NOTE_CIPHERTEXT_LENGTH());
        PrivateVault.Transaction memory t = _buyTx(5, 1 ether, SWAP_GAS_FEE, o);
        t.ext.ciphertext0 = new bytes(vault.NOTE_CIPHERTEXT_LENGTH());
        t.ext.ciphertext1 = new bytes(vault.NOTE_CIPHERTEXT_LENGTH());
        t.ext.ciphertext2 = new bytes(vault.NOTE_CIPHERTEXT_LENGTH());
        t.ext.ciphertext3 = new bytes(vault.NOTE_CIPHERTEXT_LENGTH());
        PackedUserOperation memory op = _swapOp(t);
        op.signature = abi.encode(t, new bytes(PROOF_BYTES));
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;

        uint256 bundle = abi.encodeCall(IEntryPoint.handleOps, (ops, beneficiary)).length;
        assertEq(bundle, 12_164, "the NatSpec's figure");
        uint256 words = (abi.encode(op).length + 31) / 32;
        uint256 alto = 21_000 + 16 * bundle + 18_300 + 4 * words;
        assertLe(alto, 235_432, "every byte priced as non-zero, with Alto's overheads");
        assertLe(alto * 11 / 10, vault.MAX_PRE_VERIFICATION_GAS(), "and the SDK's 10% on top");
    }

    /// @notice The wallet's fields: a validation limit with a margin over what validation uses. A bundler moves the
    ///         verification gas the operation does not use into preVerificationGas, at the same maximum cost: refused.
    function test_unusedVerificationGasCannotBecomePreVerificationGas() public {
        uint128 walletVerification = 4_000_000;
        uint256 gasFee = (uint256(walletVerification) + CALL_GAS + PRE_VERIFICATION_GAS) * GAS_PRICE;
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, gasFee, bob);

        PackedUserOperation memory op = _op(t);
        op.accountGasLimits = _gasLimits(VERIFICATION_GAS, CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS + (walletVerification - VERIFICATION_GAS);
        _expectValidationRevert(PrivateVault.PreVerificationGasTooHigh.selector);
        _handle(op);
        assertFalse(vault.nullifierSpent(5));

        // The wallet's own fields go through, and what they leave unused reaches the fee collector.
        op.accountGasLimits = _gasLimits(walletVerification, CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        uint256 deposit = entryPoint.balanceOf(address(vault));
        _handle(op);
        assertTrue(vault.nullifierSpent(5));
        uint256 surplus = entryPoint.balanceOf(address(vault)) - deposit;
        assertEq(beneficiary.balance + surplus, gasFee, "the bundler's gas, and the surplus for the fee collector");
        assertGt(surplus, (walletVerification - VERIFICATION_GAS) * GAS_PRICE, "the unused verification gas stays");
    }

    /// @notice Up to the cap is accepted; one more is refused.
    function test_preVerificationGasUpToTheCap() public {
        uint256 cap = vault.MAX_PRE_VERIFICATION_GAS();
        uint256 gasFee = (uint256(VERIFICATION_GAS) + CALL_GAS + cap + 1) * GAS_PRICE;
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, gasFee, bob));
        op.preVerificationGas = cap + 1;
        _expectValidationRevert(PrivateVault.PreVerificationGasTooHigh.selector);
        _handle(op);
        op.preVerificationGas = cap;
        _handle(op);
        assertTrue(vault.nullifierSpent(5));
    }

    /// @notice A submitter that is its own beneficiary cannot take a note out as "gas" through preVerificationGas, past
    ///         the exit fee and the hold.
    function test_aSelfSubmitterCannotTakeANoteAsPreVerificationGas() public {
        uint256 fee = _maxGasFee();
        PrivateVault.Transaction memory t = _aaTx(5, fee, fee, address(0));
        PackedUserOperation memory op = _op(t);
        op.preVerificationGas = fee / GAS_PRICE - VERIFICATION_GAS - CALL_GAS;
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(selfBundler, selfBundler);
        vm.expectRevert(
            abi.encodeWithSelector(
                FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(PrivateVault.PreVerificationGasTooHigh.selector)
            )
        );
        entryPoint.handleOps(ops, selfBundler);
        assertEq(selfBundler.balance, 0);
        assertFalse(vault.nullifierSpent(5));
    }

    /// @notice An estimate at a gas price of zero pays no one: its preVerificationGas is not bounded, so a wallet can
    ///         estimate with a provisional value of its own.
    function test_aZeroPricedOperationIsNotBounded() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        op.preVerificationGas = 1_000_000;
        op.gasFees = bytes32(0);
        vm.prank(address(entryPoint));
        assertEq(vault.validateUserOp(op, bytes32(0), 0), 0);
    }
}
