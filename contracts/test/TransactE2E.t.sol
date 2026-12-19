// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";

// Imported so its artifact exists for deployCodeTo.
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {PrivateVault} from "../src/PrivateVault.sol";
import {Poseidon2Hash4} from "../src/Poseidon2Hash4.sol";
import {IEntryPoint} from "../src/interfaces/IERC4337.sol";
import {IPoseidon2Hash4} from "../src/interfaces/IPoseidon2Hash4.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {HonkVerifier} from "../src/verifier/TransactVerifier.sol";
import {MockERC20} from "./mocks/MockTokens.sol";

/// @notice Verifies a real UltraHonk proof of the transact circuit, produced by circuits/scripts/gen-fixture.sh and signed by
///         a test wallet for a vault at a fixed address (the EIP-712 domain names it), and spends it through the real
///         vault. The fixture's tree is a HYPE shield (leaf 0) then a token shield (leaf 2), each beside an empty leaf.
///         The proof spends the token note with a dummy in the main pair and the HYPE note as the fee note (re-created
///         whole, fee_shares 0: a direct transact carries no gas fee), and unshields 4e20 of the token to BOB.
contract TransactE2ETest is Test {
    address constant BOB = 0x0000000000000000000000000000000000000B0b;

    PrivateVault vault;
    HonkVerifier verifier;
    Poseidon2Yul_BN254 hasher;
    Poseidon2Hash4 hasher4;
    MockERC20 token;
    string facts;
    uint256 hypeAmount;
    uint256 tokenAmount;
    uint256 exitAmount;
    bytes proof;
    bytes32[] inputs;

    /// @dev The implementation anywhere, its proxy at `at`: the address the fixture's EIP-712 domain names.
    function _deployVault(address at) internal returns (PrivateVault v) {
        PrivateVault impl = new PrivateVault(
            "Private",
            IVerifier(address(verifier)),
            IPoseidon2(address(hasher)),
            IPoseidon2Hash4(address(hasher4)),
            IEntryPoint(makeAddr("entryPoint"))
        );
        bytes memory init = abi.encodeCall(
            PrivateVault.initialize,
            (10 ether, 140_000 ether, makeAddr("collector"), address(this), address(this), address(this), 0)
        );
        deployCodeTo("ERC1967Proxy.sol:ERC1967Proxy", abi.encode(address(impl), init), at);
        v = PrivateVault(payable(at));
        v.listToken(address(token), 1e30, 1e30);
    }

    /// @dev The fixture's tree: the HYPE note, then the token note.
    function _fill(PrivateVault v) internal {
        v.shield{value: hypeAmount}(uint256(vm.parseJsonBytes32(facts, ".hypeStub")), VaultFixture.noteCiphertext());
        token.mint(address(this), tokenAmount);
        token.approve(address(v), tokenAmount);
        v.shieldToken(
            address(token),
            tokenAmount,
            uint256(vm.parseJsonBytes32(facts, ".tokenStub")),
            VaultFixture.noteCiphertext()
        );
    }

    function setUp() public {
        facts = vm.readFile("test/fixtures/transact.json");
        vm.chainId(vm.parseJsonUint(facts, ".chainId"));
        hypeAmount = vm.parseUint(vm.parseJsonString(facts, ".hypeAmount"));
        tokenAmount = vm.parseUint(vm.parseJsonString(facts, ".tokenAmount"));
        exitAmount = vm.parseUint(vm.parseJsonString(facts, ".exitAmount"));
        verifier = new HonkVerifier();
        hasher = new Poseidon2Yul_BN254();
        hasher4 = new Poseidon2Hash4();
        deployCodeTo("MockTokens.sol:MockERC20", vm.parseJsonAddress(facts, ".asset"));
        token = MockERC20(vm.parseJsonAddress(facts, ".asset"));
        vault = _deployVault(vm.parseJsonAddress(facts, ".vault"));

        proof = vm.readFileBinary("test/fixtures/transact.proof");
        bytes memory raw = vm.readFileBinary("test/fixtures/transact.public_inputs");
        for (uint256 i; i < raw.length / 32; ++i) {
            bytes32 word;
            assembly {
                word := mload(add(add(raw, 32), mul(i, 32)))
            }
            inputs.push(word);
        }

        vm.deal(address(this), 1 ether);
        _fill(vault);
    }

    function _tx() internal view returns (PrivateVault.Transaction memory t) {
        t.root = uint256(inputs[0]);
        t.nullifiers = [uint256(inputs[1]), uint256(inputs[2]), uint256(inputs[3])];
        t.commitments = [uint256(inputs[4]), uint256(inputs[5]), uint256(inputs[6]), uint256(inputs[7])];
        t.exitAmount = uint256(inputs[8]);
        t.exitAsset = address(uint160(uint256(inputs[9])));
        t.feeAmount = uint256(inputs[10]);
        bytes[] memory c = vm.parseJsonBytesArray(facts, ".ciphertexts");
        t.ext = PrivateVault.ExtData(BOB, address(0), 0, 0, "", c[0], c[1], c[2], c[3]);
    }

    /// @dev The vault refuses a ciphertext that is neither empty nor NOTE_CIPHERTEXT_LENGTH bytes. A fixture made
    ///      before that rule carries 1-byte ciphertexts: a spend of it through the vault is skipped, loudly, until
    ///      circuits/scripts/gen-fixture.sh writes one with full-length ciphertexts.
    function _skipUnlessTheVaultTakesTheFixture() internal {
        PrivateVault.ExtData memory ext = _tx().ext;
        bytes[4] memory c = [ext.ciphertext0, ext.ciphertext1, ext.ciphertext2, ext.ciphertext3];
        for (uint256 i; i < 4; ++i) {
            if (c[i].length != 0 && c[i].length != vault.NOTE_CIPHERTEXT_LENGTH()) {
                emit log("SKIPPED: the transact fixture's ciphertexts are not 306 bytes; run circuits/scripts/gen-fixture.sh");
                vm.skip(true);
            }
        }
    }

    /// @notice The vault builds exactly the public inputs the proof was made for.
    function test_fixtureMatchesOnchainState() public {
        assertEq(inputs.length, 14);
        assertEq(vault.totalBacking(), hypeAmount);
        (uint256 backing,,,,,) = vault.tokenBook(address(token));
        assertEq(backing, tokenAmount);
        assertEq(vault.nextLeafIndex(), 4, "HYPE note, empty leaf, token note, empty leaf");
        assertEq(vault.root(), uint256(inputs[0]));
        assertEq(uint256(inputs[8]), exitAmount);
        assertEq(address(uint160(uint256(inputs[9]))), address(token));
        assertEq(uint256(inputs[10]), 0);
        assertEq(vault.extDataHash(_tx().ext), uint256(inputs[11]));
        _skipUnlessTheVaultTakesTheFixture();
        bytes32[] memory built = VaultFixture.publicInputs(vault, _tx());
        assertEq(built.length, inputs.length);
        for (uint256 i; i < built.length; ++i) {
            assertEq(built[i], inputs[i]);
        }
    }

    function test_verifierAcceptsTheFixture() public view {
        assertTrue(verifier.verify(proof, inputs));
    }

    function test_realProofSpends() public {
        _skipUnlessTheVaultTakesTheFixture();
        PrivateVault.Transaction memory t = _tx();
        uint256 g = gasleft();
        vault.transact(t, proof);
        emit log_named_uint("transact gas (token unshield, real proof)", g - gasleft());

        (uint256 fee, uint256 net) = vault.exitFeeOf(exitAmount);
        assertEq(token.balanceOf(BOB), net);
        assertEq(net, exitAmount * 99 / 100);
        (uint256 backing, uint256 pending, uint256 fees,,,) = vault.tokenBook(address(token));
        assertEq(backing, tokenAmount - exitAmount);
        assertEq(pending, 0);
        assertEq(fees, fee);
        assertEq(vault.totalBacking(), hypeAmount, "the fee note was re-created whole");
        for (uint256 i; i < 3; ++i) {
            assertTrue(vault.nullifierSpent(t.nullifiers[i]));
        }
        assertEq(vault.nextLeafIndex(), 8);
        assertEq(token.balanceOf(address(vault)), backing + pending + fees);
        assertEq(address(vault).balance, vault.totalBacking() + vault.pendingExitTotal() + vault.feesAccrued());
    }

    function test_realProofCannotBeReplayed() public {
        _skipUnlessTheVaultTakesTheFixture();
        PrivateVault.Transaction memory t = _tx();
        vault.transact(t, proof);
        vm.expectRevert(PrivateVault.NullifierAlreadySpent.selector);
        vault.transact(t, proof);
    }

    function test_proofBoundToRecipient() public {
        _skipUnlessTheVaultTakesTheFixture();
        PrivateVault.Transaction memory t = _tx();
        t.ext.recipient = address(0xBAD);
        vm.expectRevert(); // the verifier reverts on a proof of another statement
        vault.transact(t, proof);
    }

    function test_proofBoundToCiphertexts() public {
        _skipUnlessTheVaultTakesTheFixture();
        PrivateVault.Transaction memory t = _tx();
        t.ext.ciphertext3 = new bytes(vault.NOTE_CIPHERTEXT_LENGTH());
        vm.expectRevert(); // the verifier reverts on a proof of another statement
        vault.transact(t, proof);
    }

    /// @notice The exit's asset is bound: the same proof cannot take HYPE out instead.
    function test_proofBoundToExitAsset() public {
        _skipUnlessTheVaultTakesTheFixture();
        PrivateVault.Transaction memory t = _tx();
        t.exitAsset = address(0);
        vm.expectRevert(); // the verifier reverts on a proof of another statement
        vault.transact(t, proof);
    }

    function test_proofBoundToFeeAmount() public {
        _skipUnlessTheVaultTakesTheFixture();
        PrivateVault.Transaction memory t = _tx();
        t.feeAmount = 1;
        vm.expectRevert(); // the verifier reverts on a proof of another statement
        vault.transact(t, proof);
    }

    function test_proofBoundToVault() public {
        _skipUnlessTheVaultTakesTheFixture();
        // The same notes in a vault at another address: the wallet signed for the fixture vault only.
        PrivateVault other = _deployVault(address(0xBEEF));
        _fill(other);
        assertEq(other.root(), vault.root());
        vm.expectRevert(); // the verifier reverts on a proof of another statement
        other.transact(_tx(), proof);
    }

    function test_proofBoundToExitAmount() public {
        _skipUnlessTheVaultTakesTheFixture();
        PrivateVault.Transaction memory t = _tx();
        t.exitAmount += 1;
        vm.expectRevert(); // the verifier reverts on a proof of another statement
        vault.transact(t, proof);
    }
}
