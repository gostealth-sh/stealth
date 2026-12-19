// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {PrivateVault} from "../src/PrivateVault.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {FIELD, VaultFixture} from "./utils/VaultFixture.sol";
import {MockERC20} from "./mocks/MockTokens.sol";
import {ReenteringRecipient, RefusingRecipient, VaultTestBase} from "./utils/VaultTestBase.sol";

/// @notice Shielding, direct transactions, the vault's refusal of stray HYPE, and recipients calling back into the
///         vault while they are paid. Proofs are mocked: this checks the vault's rules and accounting.
contract VaultTest is VaultTestBase {
    // --------------------------------------------------------------
    // Shield
    // --------------------------------------------------------------

    function test_shieldAddsANoteAndItsBacking() public {
        uint256 root = vault.root();
        uint256 cm = vault.hasher().hash_3(1, 77, 2 ether);
        bytes memory ciphertext = abi.encodePacked(hex"beef", new bytes(vault.NOTE_CIPHERTEXT_LENGTH() - 2));
        vm.deal(alice, 2 ether);
        vm.expectEmit(address(vault));
        emit PrivateVault.Shielded(alice, 2, 2 ether);
        vm.expectEmit(address(vault));
        emit PrivateVault.NoteAdded(2, cm, ciphertext);
        vm.prank(alice);
        uint32 index = vault.shield{value: 2 ether}(77, ciphertext);

        assertEq(index, 2);
        assertEq(vault.nextLeafIndex(), 4);
        assertTrue(vault.root() != root);
        assertTrue(vault.isKnownRoot(root), "the previous root stays usable");
        assertEq(vault.totalBacking(), FIRST_NOTE + 2 ether);
        assertEq(vault.feesAccrued(), 0, "no fee on entry");
        _assertAccounting();
    }

    function test_shieldRejectsZero() public {
        vm.expectRevert(PrivateVault.ZeroAmount.selector);
        vault.shield{value: 0}(1, VaultFixture.noteCiphertext());
    }

    /// @notice The circuit range-checks note amounts to 120 bits: a larger note could never be spent.
    function test_shieldRejectsAnAmountTheCircuitCannotHold() public {
        uint256 max = vault.MAX_AMOUNT();
        vm.deal(address(this), max * 2);
        vm.expectRevert(PrivateVault.AmountTooLarge.selector);
        vault.shield{value: max}(1, VaultFixture.noteCiphertext());
        vault.shield{value: max - 1}(1, VaultFixture.noteCiphertext());
        assertEq(vault.totalBacking(), FIRST_NOTE + max - 1);
        _assertAccounting();
    }

    function test_shieldRejectsAStubOutsideTheField() public {
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.shield{value: 1 ether}(FIELD, VaultFixture.noteCiphertext());
    }

    /// @notice Paused entries stop shields only; notes already inside still move.
    function test_entriesPausedStopsShieldOnly() public {
        vault.setEntriesPaused(true);
        vm.expectRevert(PrivateVault.EntriesArePaused.selector);
        vault.shield{value: 1 ether}(1, VaultFixture.noteCiphertext());

        vault.transact(_directTx(5, 1 ether, 0, bob), "");
        assertEq(bob.balance, _net(1 ether, 0));
        _handle(_op(_aaTx(9, 1 ether, GAS_FEE, alice)));
        assertEq(alice.balance, _net(1 ether, GAS_FEE));

        vault.setEntriesPaused(false);
        vault.shield{value: 1 ether}(1, VaultFixture.noteCiphertext());
        _assertAccounting();
    }

    // --------------------------------------------------------------
    // Direct transactions
    // --------------------------------------------------------------

    /// @notice The recipient gets the exit less 1%, the collector's share is accrued, the submitter gets nothing.
    function test_directExitPaysRecipientAndFee() public {
        uint256 exitAmount = 3 ether;
        vm.expectEmit(address(vault));
        emit PrivateVault.ExitCreated(
            5, bob, exitAmount - exitAmount / 100, exitAmount / 100, 0, uint64(block.timestamp)
        );
        PrivateVault.Transaction memory t = _directTx(5, exitAmount, 0, bob);
        vm.prank(relayer);
        vault.transact(t, "");

        assertEq(relayer.balance, 0, "submitters are never paid from notes");
        assertEq(bob.balance, exitAmount - exitAmount / 100);
        assertEq(vault.feesAccrued(), exitAmount / 100);
        assertEq(vault.totalBacking(), FIRST_NOTE - exitAmount);
        assertEq(vault.pendingExitTotal(), 0);
        assertEq(_exit(5).amount, 0);
        _assertAccounting();
    }

    /// @notice A direct transaction carries no gas fee: only the ERC-4337 path pays gas out of the notes, into the
    ///         EntryPoint deposit. Otherwise a whole exit could leave as the submitter's "gas fee", past the hold, the
    ///         guardian's stop and the exit fee.
    function test_directGasFeeRejected() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 1, bob);
        vm.expectRevert(PrivateVault.GasFeeNotAllowed.selector);
        vault.transact(t, "");

        t = _directTx(5, 0.01 ether, 0.01 ether, address(0));
        t.ext.caller = relayer;
        vm.prank(relayer);
        vm.expectRevert(PrivateVault.GasFeeNotAllowed.selector);
        vault.transact(t, "");
        assertFalse(vault.nullifierSpent(5));
        assertEq(relayer.balance, 0);
    }

    function test_exitFeeOfRoundsTheFeeDown() public view {
        (uint256 fee, uint256 net) = vault.exitFeeOf(99);
        assertEq(fee, 0);
        assertEq(net, 99);
        (fee, net) = vault.exitFeeOf(100);
        assertEq(fee, 1);
        assertEq(net, 99);
        (fee, net) = vault.exitFeeOf(1 ether);
        assertEq(fee, 0.01 ether);
        assertEq(net, 0.99 ether);
    }

    /// @notice A private send moves nothing out: no exit, no fee, nothing paid.
    function test_directPrivateSend() public {
        uint256 balance = address(vault).balance;
        vault.transact(_directTx(5, 0, 0, address(0)), "");
        assertTrue(vault.nullifierSpent(5));
        assertEq(address(vault).balance, balance);
        assertEq(vault.totalBacking(), FIRST_NOTE);
        _assertAccounting();
    }

    /// @notice On the ERC-4337 path only the gas fee leaves: no recipient is needed and no exit fee is due.
    function test_gasOnlyNeedsNoRecipient() public {
        _handle(_op(_aaTx(5, GAS_FEE, GAS_FEE, address(0))));
        assertTrue(vault.nullifierSpent(5));
        assertEq(vault.feesAccrued(), 0);
        assertEq(vault.pendingExitTotal(), 0);
        _assertAccounting();
    }

    function test_exitToZeroAddressRejected() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, address(0));
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        vault.transact(t, "");

        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, address(0)));
        _expectValidationRevert(PrivateVault.ZeroAddress.selector);
        _handle(op);
    }

    /// @notice A proof naming its submitter cannot be front-run by anyone else.
    function test_callerRestriction() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        t.ext.caller = relayer;
        vm.prank(alice);
        vm.expectRevert(PrivateVault.WrongCaller.selector);
        vault.transact(t, "");
        assertFalse(vault.nullifierSpent(5));

        vm.prank(relayer);
        vault.transact(t, "");
        assertTrue(vault.nullifierSpent(5));
        assertEq(bob.balance, _net(1 ether, 0));
        assertEq(relayer.balance, 0);
        assertEq(alice.balance, 0);
    }

    /// @notice A proof for the ERC-4337 path names the vault: it cannot be submitted directly, by anyone, the vault
    ///         itself included, whatever its gas fee.
    function test_vaultAsCallerRefusedForDirectSubmit() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        t.ext.caller = address(vault);
        vm.expectRevert(PrivateVault.WrongCaller.selector);
        vault.transact(t, "");
        t = _directTx(5, 1 ether, 0.01 ether, bob);
        t.ext.caller = address(vault);
        vm.expectRevert(PrivateVault.WrongCaller.selector);
        vault.transact(t, "");
        vm.prank(address(vault));
        vm.expectRevert(PrivateVault.WrongCaller.selector);
        vault.transact(t, "");
    }

    /// @notice A large direct exit is held for 24 hours too.
    function test_directLargeExitIsHeld() public {
        uint256 net = _net(20 ether, 0);
        PrivateVault.Transaction memory t = _directTx(5, 20 ether, 0, bob);
        vm.prank(relayer);
        vault.transact(t, "");
        assertEq(relayer.balance, 0);
        assertEq(bob.balance, 0);
        assertEq(vault.pendingExitTotal(), net);
        _assertAccounting();

        vm.expectRevert(PrivateVault.ExitNotDue.selector);
        vault.releaseExit(5);
        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
        vault.releaseExit(5);
        assertEq(bob.balance, net);
        _assertAccounting();
    }

    /// @notice The hold applies to what the recipient receives: exactly the threshold is paid at once, one wei more
    ///         waits.
    function test_holdBoundaryIsTheNetPayout() public {
        // net = out * 99 / 100 rounded up from the fee rounding down: out = 100 * THRESHOLD / 99 gives net <= THRESHOLD.
        uint256 out = THRESHOLD * 100 / 99;
        (, uint256 net) = vault.exitFeeOf(out);
        while (net <= THRESHOLD) {
            ++out;
            (, net) = vault.exitFeeOf(out);
        }
        // `out` is the smallest exit with net > THRESHOLD; out - 1 pays at most the threshold.
        vault.transact(_directTx(5, out - 1, 0, bob), "");
        assertGt(bob.balance, 0, "at the threshold: paid at once");
        vault.transact(_directTx(9, out, 0, alice), "");
        assertEq(alice.balance, 0, "above it: held");
        assertEq(_exit(9).amount, net);
        _assertAccounting();
    }

    function test_releaseOfAnUnknownExitRejected() public {
        vm.expectRevert(PrivateVault.NoSuchExit.selector);
        vault.releaseExit(12345);
    }

    /// @notice A direct exit to a recipient refusing HYPE reverts as a whole: nothing is spent.
    function test_directExitToARefusingRecipientReverts() public {
        RefusingRecipient r = new RefusingRecipient();
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, address(r));
        vm.expectRevert(PrivateVault.NativeTransferFailed.selector);
        vault.transact(t, "");
        assertFalse(vault.nullifierSpent(5));
        assertEq(vault.totalBacking(), FIRST_NOTE);
    }

    // --------------------------------------------------------------
    // Spend checks
    // --------------------------------------------------------------

    /// @notice A non-empty ciphertext is exactly NOTE_CIPHERTEXT_LENGTH (306) bytes, the SDK's: no wallet's notes stand
    ///         out by their length. Empty ones stay allowed.
    function test_ciphertextsAreEmptyOrTheSdksLength() public {
        assertEq(vault.NOTE_CIPHERTEXT_LENGTH(), 306);
        uint256[2] memory wrong = [uint256(305), 307];
        for (uint256 k; k < 4; ++k) {
            for (uint256 w; w < 2; ++w) {
                PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
                bytes memory c = new bytes(wrong[w]);
                if (k == 0) t.ext.ciphertext0 = c;
                else if (k == 1) t.ext.ciphertext1 = c;
                else if (k == 2) t.ext.ciphertext2 = c;
                else t.ext.ciphertext3 = c;
                vm.expectRevert(PrivateVault.BadCiphertextLength.selector);
                vault.transact(t, "");
            }
        }

        PrivateVault.Transaction memory ok = _directTx(5, 1 ether, 0, bob);
        ok.ext.ciphertext0 = new bytes(306);
        ok.ext.ciphertext1 = new bytes(306);
        ok.ext.ciphertext3 = new bytes(306);
        vault.transact(ok, "");
        assertTrue(vault.nullifierSpent(5));
    }

    /// @notice A shield's ciphertext is exactly NOTE_CIPHERTEXT_LENGTH bytes: its owner must be able to read the note, so
    ///         it is never empty, and no length but the SDK's lets a wallet's shields stand out.
    function test_aShieldsCiphertextIsTheSdksLength() public {
        uint256[3] memory wrong = [uint256(0), 305, 307];
        for (uint256 w; w < 3; ++w) {
            vm.expectRevert(PrivateVault.BadCiphertextLength.selector);
            vault.shield{value: 1 ether}(1, new bytes(wrong[w]));
        }
        assertEq(vault.totalBacking(), FIRST_NOTE);
        vault.shield{value: 1 ether}(1, new bytes(306));
        assertEq(vault.totalBacking(), FIRST_NOTE + 1 ether);
    }

    /// @notice The same rule in an operation's validation.
    function test_aUserOpWithAShortCiphertextIsRefused() public {
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, GAS_FEE, bob);
        t.ext.ciphertext2 = hex"01";
        _expectValidationRevert(PrivateVault.BadCiphertextLength.selector);
        _handle(_op(t));
    }

    function test_doubleSpendRejected() public {
        vault.transact(_directTx(5, 1 ether, 0, bob), "");
        PrivateVault.Transaction memory again = _directTx(5, 1 ether, 0, bob);
        vm.expectRevert(PrivateVault.NullifierAlreadySpent.selector);
        vault.transact(again, "");

        // Either nullifier, in either position.
        PrivateVault.Transaction memory t = _directTx(20, 1 ether, 0, bob);
        t.nullifiers[1] = 6;
        vm.expectRevert(PrivateVault.NullifierAlreadySpent.selector);
        vault.transact(t, "");
        t = _directTx(6, 1 ether, 0, bob);
        vm.expectRevert(PrivateVault.NullifierAlreadySpent.selector);
        vault.transact(t, "");
        assertEq(bob.balance, _net(1 ether, 0));
    }

    /// @notice No nullifier may appear twice among the three, in any two positions.
    function test_duplicateNullifierRejected() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        t.nullifiers[1] = 5;
        vm.expectRevert(PrivateVault.DuplicateNullifier.selector);
        vault.transact(t, "");
        t = _directTx(5, 1 ether, 0, bob);
        t.nullifiers[2] = 5;
        vm.expectRevert(PrivateVault.DuplicateNullifier.selector);
        vault.transact(t, "");
        t = _directTx(5, 1 ether, 0, bob);
        t.nullifiers[2] = 6;
        vm.expectRevert(PrivateVault.DuplicateNullifier.selector);
        vault.transact(t, "");
    }

    /// @notice The fee note's nullifier is checked against spent ones like the others.
    function test_spentThirdNullifierRejected() public {
        vault.transact(_directTx(5, 1 ether, 0, bob), "");
        PrivateVault.Transaction memory t = _directTx(20, 1 ether, 0, bob);
        t.nullifiers[2] = 7;
        vm.expectRevert(PrivateVault.NullifierAlreadySpent.selector);
        vault.transact(t, "");
        t = _directTx(20, 1 ether, 0, bob);
        t.nullifiers[0] = 7;
        vm.expectRevert(PrivateVault.NullifierAlreadySpent.selector);
        vault.transact(t, "");
    }

    function test_unknownRootRejected() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        t.root = 42;
        vm.expectRevert(PrivateVault.UnknownRoot.selector);
        vault.transact(t, "");
        t.root = 0;
        vm.expectRevert(PrivateVault.UnknownRoot.selector);
        vault.transact(t, "");
    }

    /// @notice Values the circuit reads modulo the field are refused, so no value has two encodings.
    function test_valuesOutsideTheFieldRejected() public {
        PrivateVault.Transaction memory t = _directTx(5, 0, 0, address(0));
        t.commitments[0] = FIELD;
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.transact(t, "");

        t = _directTx(5, 0, 0, address(0));
        t.commitments[1] = type(uint256).max;
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.transact(t, "");

        t = _directTx(5, 0, 0, address(0));
        t.nullifiers[1] = FIELD + 5;
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.transact(t, "");

        t = _directTx(5, 0, 0, address(0));
        t.nullifiers[0] = FIELD;
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.transact(t, "");

        t = _directTx(5, 0, 0, address(0));
        t.nullifiers[2] = FIELD;
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.transact(t, "");

        t = _directTx(5, 0, 0, address(0));
        t.commitments[2] = FIELD;
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.transact(t, "");

        t = _directTx(5, 0, 0, address(0));
        t.commitments[3] = FIELD + 1;
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.transact(t, "");
    }

    function test_exitAmountTooLargeRejected() public {
        PrivateVault.Transaction memory t = _directTx(5, vault.MAX_AMOUNT(), 0, bob);
        vm.expectRevert(PrivateVault.AmountTooLarge.selector);
        vault.transact(t, "");
        t = _directTx(5, 0, 0, bob);
        t.feeAmount = vault.MAX_AMOUNT();
        vm.expectRevert(PrivateVault.AmountTooLarge.selector);
        vault.transact(t, "");
    }

    /// @notice A HYPE operation may also take HYPE out of the fee pair: it leaves with the main pair's, through the
    ///         same exit fee and hold.
    function test_hypeLeavingIsTheFeePairAndTheMainPair() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        t.feeAmount = 2 ether;
        vault.transact(t, "");
        assertEq(bob.balance, _net(3 ether, 0));
        assertEq(vault.totalBacking(), FIRST_NOTE - 3 ether);
        _assertAccounting();

        t = _directTx(9, 0, 0, alice);
        t.feeAmount = 20 ether;
        vault.transact(t, "");
        assertEq(alice.balance, 0, "above the threshold: held");
        assertEq(_exit(9).amount, _net(20 ether, 0));
        _assertAccounting();
    }

    /// @notice The gas fee comes out of the exit: an operation paying more gas than it takes out is refused.
    function test_gasFeeAboveExitRejected() public {
        PackedUserOperation memory op = _op(_aaTx(5, GAS_FEE - 1, GAS_FEE, bob));
        _expectValidationRevert(PrivateVault.FeeExceedsExit.selector);
        _handle(op);
        assertFalse(vault.nullifierSpent(5));
    }

    function test_invalidProofRejected() public {
        verifier.setResult(false);
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        vm.expectRevert(PrivateVault.InvalidProof.selector);
        vault.transact(t, "");
    }

    /// @notice A sound circuit never lets an exit exceed the notes; even so the vault cannot pay out more than the
    ///         notes hold.
    function test_exitAboveTheBackingReverts() public {
        PrivateVault.Transaction memory t = _directTx(5, FIRST_NOTE + 1, 0, bob);
        vm.expectRevert();
        vault.transact(t, "");
    }

    /// @notice Public inputs in the circuit's order, then the EIP-712 digest of the spend, split into 128-bit halves.
    function test_publicInputsOrder() public {
        PrivateVault.Transaction memory t = _directTx(5, 3 ether, 0, bob);
        t.feeAmount = 0.02 ether;
        bytes32[] memory inputs = VaultFixture.publicInputs(vault, t);
        assertEq(inputs.length, 14);
        assertEq(uint256(inputs[0]), t.root);
        assertEq(uint256(inputs[1]), 5);
        assertEq(uint256(inputs[2]), 6);
        assertEq(uint256(inputs[3]), 7);
        assertEq(uint256(inputs[4]), 7, "commitments[0]");
        assertEq(uint256(inputs[5]), 8);
        assertEq(uint256(inputs[6]), 9);
        assertEq(uint256(inputs[7]), 10);
        assertEq(uint256(inputs[8]), 3 ether, "exit_shares");
        assertEq(uint256(inputs[9]), 0, "exit_asset, HYPE");
        assertEq(uint256(inputs[10]), 0.02 ether, "fee_shares");
        assertEq(uint256(inputs[11]), vault.extDataHash(t.ext));
        assertLt(uint256(inputs[11]), FIELD);
        (, string memory name, string memory version, uint256 chainId, address verifying,,) = vault.eip712Domain();
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifying
            )
        );
        bytes32 transaction = keccak256(
            // A static array is encoded in place: these are the 12 values as uint256, in order.
            abi.encode(
                t.root,
                t.nullifiers,
                t.commitments,
                t.exitAmount,
                uint256(uint160(t.exitAsset)),
                t.feeAmount,
                vault.extDataHash(t.ext)
            )
        );
        bytes32 digest = keccak256(
            abi.encodePacked(
                hex"1901", domain, keccak256(abi.encode(keccak256("Spend(bytes32 transaction)"), transaction))
            )
        );
        assertEq(inputs[12], digest >> 128, "digest_hi");
        assertEq(inputs[13], bytes32(uint256(uint128(uint256(digest)))), "digest_lo");
        assertLt(uint256(inputs[12]), 1 << 128);
        assertLt(uint256(inputs[13]), 1 << 128);

        // A token exit names its token there.
        MockERC20 token = new MockERC20();
        vault.listToken(address(token), 1 ether, 1 ether);
        t = VaultFixture.tokenTx(vault, 5, address(token), 3 ether, 0, bob, address(0), "");
        inputs = VaultFixture.publicInputs(vault, t);
        assertEq(uint256(inputs[8]), 3 ether, "exit_shares");
        assertEq(uint256(inputs[9]), uint160(address(token)), "exit_asset");
        assertEq(uint256(inputs[10]), 0, "fee_shares");
    }

    /// @notice Every field of the ext data changes its hash, so the proof binds all of them.
    function test_extDataHashBindsEveryField() public view {
        PrivateVault.ExtData memory ext = _directTx(5, 1 ether, 1, bob).ext;
        uint256 h = vault.extDataHash(ext);
        PrivateVault.ExtData memory c = _copy(ext);
        c.recipient = alice;
        assertTrue(vault.extDataHash(c) != h);
        c = _copy(ext);
        c.caller = relayer;
        assertTrue(vault.extDataHash(c) != h);
        c = _copy(ext);
        c.gasFee = 2;
        assertTrue(vault.extDataHash(c) != h);
        c = _copy(ext);
        c.maxFeePerGas = 1;
        assertTrue(vault.extDataHash(c) != h);
        c = _copy(ext);
        c.data = hex"00";
        assertTrue(vault.extDataHash(c) != h);
        c = _copy(ext);
        c.ciphertext0 = hex"01";
        assertTrue(vault.extDataHash(c) != h);
        c = _copy(ext);
        c.ciphertext1 = hex"01";
        assertTrue(vault.extDataHash(c) != h);
        c = _copy(ext);
        c.ciphertext2 = hex"01";
        assertTrue(vault.extDataHash(c) != h);
        c = _copy(ext);
        c.ciphertext3 = hex"01";
        assertTrue(vault.extDataHash(c) != h);
    }

    /// @notice The hash is keccak256 of abi.encode(ext), reduced into the field: the struct is dynamic, so the encoding
    ///      is the offset 0x20 followed by the fixed fields and then the four ciphertexts.
    function test_extDataHashEncoding() public view {
        PrivateVault.ExtData memory ext =
            PrivateVault.ExtData(bob, address(0), 0, 7, "", hex"01", hex"02", hex"03", hex"04");
        bytes memory fields = abi.encode(
            bob,
            address(0),
            uint256(0),
            uint256(7),
            bytes(""),
            bytes(hex"01"),
            bytes(hex"02"),
            bytes(hex"03"),
            bytes(hex"04")
        );
        assertEq(vault.extDataHash(ext), uint256(keccak256(abi.encodePacked(uint256(0x20), fields))) % FIELD);
    }

    function _copy(PrivateVault.ExtData memory e) internal pure returns (PrivateVault.ExtData memory) {
        return PrivateVault.ExtData(
            e.recipient,
            e.caller,
            e.gasFee,
            e.maxFeePerGas,
            e.data,
            e.ciphertext0,
            e.ciphertext1,
            e.ciphertext2,
            e.ciphertext3
        );
    }

    // --------------------------------------------------------------
    // Stray HYPE
    // --------------------------------------------------------------

    /// @notice Only the EntryPoint (a withdrawal of the deposit) may send HYPE outside `shield`: anything else would
    ///         break the accounting.
    function test_receiveRefusesAnyoneButTheEntryPoint() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok, bytes memory ret) = address(vault).call{value: 1 ether}("");
        assertFalse(ok);
        assertEq(bytes4(ret), PrivateVault.NotEntryPoint.selector);

        vm.prank(alice);
        (ok,) = address(vault).call{value: 1 ether}(hex"12345678");
        assertFalse(ok, "no payable fallback either");
        _assertAccounting();
    }

    function test_addStakeGoesToTheEntryPointNotTheVault() public {
        uint256 balance = address(vault).balance;
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        vault.addStake{value: 1 ether}(1 days);
        assertEq(address(vault).balance, balance);
        assertEq(address(entryPoint).balance, 1 ether);
        _assertAccounting();
    }

    // --------------------------------------------------------------
    // Reentrancy from a recipient
    // --------------------------------------------------------------

    /// @dev A pending exit of `exitId` for the recipient to try to release, and a spend for it to try.
    function _armed(bool careful, uint256 exitId) internal returns (ReenteringRecipient r) {
        r = new ReenteringRecipient(vault);
        r.arm(careful, exitId, _directTx(101, 1 ether, 0, address(r)));
    }

    /// @notice During a direct payout every entry point that moves HYPE is closed; the payout still lands.
    function test_recipientCannotReenterDuringADirectPayout() public {
        vault.transact(_directTx(41, 20 ether, 0, alice), ""); // a held exit to try to release
        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
        ReenteringRecipient r = _armed(true, 41);

        vault.transact(_directTx(5, 1 ether, 0, address(r)), "");
        assertEq(r.refused(), 4, "transact, releaseExit, sweepFees and shield refused");
        assertEq(r.guardHits(), 4, "each by the reentrancy guard");
        assertEq(address(r).balance, _net(1 ether, 0));
        assertFalse(vault.nullifierSpent(101));
        assertGt(_exit(41).amount, 0, "the other exit was not released");
        assertEq(alice.balance, 0);
        _assertAccounting();
    }

    /// @notice A recipient that reverts on reentry refuses its own payout: the whole spend is undone.
    function test_recipientReenteringWithoutCatchingUndoesTheSpend() public {
        ReenteringRecipient r = _armed(false, 5);
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, address(r));
        vm.expectRevert(PrivateVault.NativeTransferFailed.selector);
        vault.transact(t, "");
        assertFalse(vault.nullifierSpent(5));
        _assertAccounting();
    }

    /// @notice Releasing a held exit to a reentering recipient: nothing else moves, and the exit is paid once.
    function test_recipientCannotReenterDuringRelease() public {
        vault.transact(_directTx(41, 20 ether, 0, alice), "");
        ReenteringRecipient r = new ReenteringRecipient(vault);
        vault.transact(_directTx(5, 20 ether, 0, address(r)), "");
        uint256 net = _exit(5).amount;
        r.arm(true, 5, _directTx(101, 1 ether, 0, address(r)));
        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());

        vault.releaseExit(5);
        assertEq(r.refused(), 4);
        assertEq(address(r).balance, net, "paid once");
        assertEq(_exit(41).amount, net, "the other exit stays");
        assertEq(alice.balance, 0);
        _assertAccounting();
    }

    /// @notice In the execution step of a UserOperation too: the recipient reenters, is refused, and is paid once.
    function test_recipientCannotReenterDuringExecution() public {
        ReenteringRecipient r = _armed(true, 5);
        _handle(_op(_aaTx(5, 1 ether, GAS_FEE, address(r))));
        assertEq(r.refused(), 4);
        assertEq(address(r).balance, _net(1 ether, GAS_FEE));
        assertEq(_exit(5).amount, 0);
        _assertAccounting();
    }

    /// @notice And if it reverts there, the exit is kept for a later release instead of lost or paid twice.
    function test_recipientRevertingInExecutionKeepsItsExit() public {
        ReenteringRecipient r = _armed(false, 5);
        _handle(_op(_aaTx(5, 1 ether, GAS_FEE, address(r))));
        assertEq(address(r).balance, 0);
        assertEq(_exit(5).amount, _net(1 ether, GAS_FEE));
        _assertAccounting();

        // Its reentry is refused by the guard again (it reverts on the first call): still nothing paid.
        vm.expectRevert(PrivateVault.NativeTransferFailed.selector);
        vault.releaseExit(5);
        // A careful recipient would be paid by the same release.
        r.arm(true, 5, _directTx(101, 1 ether, 0, address(r)));
        vault.releaseExit(5);
        assertEq(address(r).balance, _net(1 ether, GAS_FEE));
        _assertAccounting();
    }
}
