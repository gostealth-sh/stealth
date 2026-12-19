// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";

// Imported so its artifact exists for deployCodeTo.
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {Poseidon2Hash4} from "../src/Poseidon2Hash4.sol";
import {IEntryPoint, PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {IPoseidon2Hash4} from "../src/interfaces/IPoseidon2Hash4.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {HonkVerifier, Errors} from "../src/verifier/TransactVerifier.sol";
import {MockERC20} from "./mocks/MockTokens.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";
import {VaultSwapBase} from "./utils/VaultSwapBase.sol";

/// @dev The EIP-712 digest a wallet signs for `t` in `vault`, spelled out here independently of the vault's code:
///      keccak256(0x1901 || domainSeparator || keccak256(abi.encode(SPEND_TYPEHASH, transaction))), with transaction =
///      keccak256(abi.encode(the 12 public values as uint256)).
function spendDigest(PrivateVault vault, PrivateVault.Transaction memory t) view returns (bytes32) {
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
    // A static array is encoded in place: these are the 12 values as uint256, in order.
    bytes32 transaction = keccak256(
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
    return keccak256(
        abi.encodePacked(hex"1901", domain, keccak256(abi.encode(keccak256("Spend(bytes32 transaction)"), transaction)))
    );
}

/// @notice The circuit checks the owner's signature over the digest it is given and does not compute that digest:
///         the vault does, from the transaction and its own domain. These tests hold the vault to it with real proofs
///         from circuits/scripts/gen-binding-fixture.sh. Each attack proof is a valid proof of the fixture's token exit
///         (bb verified it, and `test_everyAttackProofIsValidOnItsOwnInputs` verifies it here) whose digest inputs are
///         the digest of something else the wallet signed: the same transaction with one public value changed (root, a
///         nullifier, a commitment, exit_shares, exit_asset, fee_shares, ext_data_hash), or the same transaction for
///         another chain or another vault. The vault must refuse every one, through `transact` and through ERC-4337. A
///         vault that took the digest from a caller or from the proof would accept them all.
contract VaultDigestBindingTest is Test {
    address constant BOB = 0x0000000000000000000000000000000000000B0b;
    uint128 constant VERIFICATION_GAS = 8_000_000;
    uint128 constant CALL_GAS = 300_000;
    uint256 constant PRE_VERIFICATION_GAS = 100_000;
    /// @dev Below the transaction's `ext.maxFeePerGas` (0.1 gwei), so that the gas fee covers the maximum cost.
    uint256 constant GAS_PRICE = 0.05 gwei;

    error FailedOp(uint256 opIndex, string reason);

    PrivateVault vault;
    HonkVerifier verifier;
    IEntryPoint entryPoint;
    MockERC20 token;
    string facts;
    string binding;
    bytes32[] fixtureInputs;
    address bundler = makeAddr("bundler");
    address payable beneficiary = payable(makeAddr("beneficiary"));

    function setUp() public {
        vm.deal(address(this), 10 ether);
        facts = vm.readFile("test/fixtures/transact.json");
        binding = vm.readFile("test/fixtures/binding.json");
        vm.chainId(vm.parseJsonUint(facts, ".chainId"));
        verifier = new HonkVerifier();
        entryPoint = IEntryPoint(deployCode("out/EntryPoint.sol/EntryPoint.json"));
        deployCodeTo("MockTokens.sol:MockERC20", vm.parseJsonAddress(facts, ".asset"));
        token = MockERC20(vm.parseJsonAddress(facts, ".asset"));

        // The vault at the address the fixture's domain names, its tree the fixture's: the HYPE note, then the token note.
        PrivateVault impl = new PrivateVault(
            "Private",
            IVerifier(address(verifier)),
            IPoseidon2(address(new Poseidon2Yul_BN254())),
            IPoseidon2Hash4(address(new Poseidon2Hash4())),
            entryPoint
        );
        bytes memory init = abi.encodeCall(
            PrivateVault.initialize,
            (10 ether, 140_000 ether, makeAddr("collector"), address(this), address(this), address(this), 0)
        );
        deployCodeTo(
            "ERC1967Proxy.sol:ERC1967Proxy", abi.encode(address(impl), init), vm.parseJsonAddress(facts, ".vault")
        );
        vault = PrivateVault(payable(vm.parseJsonAddress(facts, ".vault")));
        vault.listToken(address(token), 1e30, 1e30);
        vault.setSwapLimits(100 ether, 0.05 ether);
        uint256 hypeAmount = vm.parseUint(vm.parseJsonString(facts, ".hypeAmount"));
        uint256 tokenAmount = vm.parseUint(vm.parseJsonString(facts, ".tokenAmount"));
        vault.shield{value: hypeAmount}(uint256(vm.parseJsonBytes32(facts, ".hypeStub")), VaultFixture.noteCiphertext());
        token.mint(address(this), tokenAmount);
        token.approve(address(vault), tokenAmount);
        vault.shieldToken(
            address(token),
            tokenAmount,
            uint256(vm.parseJsonBytes32(facts, ".tokenStub")),
            VaultFixture.noteCiphertext()
        );

        bytes memory raw = vm.readFileBinary("test/fixtures/transact.public_inputs");
        for (uint256 i; i < raw.length / 32; ++i) {
            bytes32 word;
            assembly {
                word := mload(add(add(raw, 32), mul(i, 32)))
            }
            fixtureInputs.push(word);
        }
    }

    // --------------------------------------------------------------
    // Transactions and operations
    // --------------------------------------------------------------

    /// @dev The transaction whose 12 values are `inputs[0..12)`, with the given ext.
    function _tx(bytes32[] memory inputs, PrivateVault.ExtData memory ext)
        internal
        pure
        returns (PrivateVault.Transaction memory t)
    {
        t.root = uint256(inputs[0]);
        t.nullifiers = [uint256(inputs[1]), uint256(inputs[2]), uint256(inputs[3])];
        t.commitments = [uint256(inputs[4]), uint256(inputs[5]), uint256(inputs[6]), uint256(inputs[7])];
        t.exitAmount = uint256(inputs[8]);
        t.exitAsset = address(uint160(uint256(inputs[9])));
        t.feeAmount = uint256(inputs[10]);
        t.ext = ext;
    }

    function _ciphertexts(PrivateVault.ExtData memory ext) internal view {
        bytes[] memory c = vm.parseJsonBytesArray(facts, ".ciphertexts");
        (ext.ciphertext0, ext.ciphertext1, ext.ciphertext2, ext.ciphertext3) = (c[0], c[1], c[2], c[3]);
    }

    /// @dev The transact fixture's token exit, submitted directly.
    function _directTx() internal view returns (PrivateVault.Transaction memory) {
        PrivateVault.ExtData memory ext = PrivateVault.ExtData(BOB, address(0), 0, 0, "", "", "", "", "");
        _ciphertexts(ext);
        return _tx(fixtureInputs, ext);
    }

    /// @dev The same token exit through ERC-4337: the vault is the caller and the fee note pays the gas fee.
    function _aaTx() internal view returns (PrivateVault.Transaction memory) {
        PrivateVault.ExtData memory ext = PrivateVault.ExtData(
            BOB,
            address(vault),
            vm.parseUint(vm.parseJsonString(binding, ".erc4337.gasFee")),
            vm.parseUint(vm.parseJsonString(binding, ".erc4337.maxFeePerGas")),
            vm.parseJsonBytes(binding, ".erc4337.data"),
            "",
            "",
            "",
            ""
        );
        _ciphertexts(ext);
        return _tx(_inputs("erc4337", "honest"), ext);
    }

    function _op(PrivateVault.Transaction memory t, bytes memory proof)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = address(vault);
        op.nonce = uint256(uint192(t.nullifiers[0])) << 64;
        op.callData = abi.encodeCall(PrivateVault.execute4337, (t.nullifiers[0]));
        op.accountGasLimits = bytes32(uint256(VERIFICATION_GAS) << 128 | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        op.gasFees = bytes32(GAS_PRICE << 128 | GAS_PRICE);
        op.signature = abi.encode(t, proof);
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    function _proof(string memory path, string memory kind) internal view returns (bytes memory) {
        return vm.parseJsonBytes(binding, string.concat(".", path, ".", kind, ".proof"));
    }

    function _inputs(string memory path, string memory kind) internal view returns (bytes32[] memory) {
        return vm.parseJsonBytes32Array(binding, string.concat(".", path, ".", kind, ".publicInputs"));
    }

    function _nothingSpent(PrivateVault.Transaction memory t) internal view {
        for (uint256 i; i < 3; ++i) {
            assertFalse(vault.nullifierSpent(t.nullifiers[i]));
        }
        assertEq(vault.nextLeafIndex(), 4);
        assertEq(token.balanceOf(BOB), 0);
    }

    // --------------------------------------------------------------
    // The digest the vault computes
    // --------------------------------------------------------------

    /// @notice The vault computes, from the transaction, the digest the SDK's fixture script had the wallet sign
    ///         (transact.json `digest`), and gives it to the verifier as the proof's last two public inputs.
    function test_vaultDigestIsTheSdks() public {
        bytes32 sdk = vm.parseJsonBytes32(facts, ".digest");
        bytes32[] memory built = VaultFixture.publicInputs(vault, _directTx());
        assertEq(built.length, 14);
        assertEq(built[12], sdk >> 128, "digest_hi");
        assertEq(built[13], bytes32(uint256(uint128(uint256(sdk)))), "digest_lo");
        assertEq(spendDigest(vault, _directTx()), sdk, "the digest spelled out in this test");
        for (uint256 i; i < 14; ++i) {
            assertEq(built[i], fixtureInputs[i]);
        }
    }

    /// @notice The honest ERC-4337 proof goes through the real EntryPoint: the vault's digest of that operation's
    ///         transaction is the one the wallet signed.
    function test_erc4337HonestProofSpends() public {
        PrivateVault.Transaction memory t = _aaTx();
        assertEq(_inputs("erc4337", "honest")[12], spendDigest(vault, t) >> 128);
        assertEq(_inputs("erc4337", "honest")[13], bytes32(uint256(uint128(uint256(spendDigest(vault, t))))));
        _handle(_op(t, _proof("erc4337", "honest")));
        for (uint256 i; i < 3; ++i) {
            assertTrue(vault.nullifierSpent(t.nullifiers[i]));
        }
        (, uint256 net) = vault.exitFeeOf(t.exitAmount);
        assertEq(token.balanceOf(BOB), net);
    }

    /// @notice Every attack proof is a valid proof of the submitted transaction's 12 values: only its digest is the
    ///         digest of something else. So only the vault's own digest stands between it and the notes.
    function test_everyAttackProofIsValidOnItsOwnInputs() public view {
        string[] memory kinds = vm.parseJsonStringArray(binding, ".kinds");
        assertEq(kinds.length, 9);
        string[2] memory paths = ["direct", "erc4337"];
        for (uint256 p; p < 2; ++p) {
            PrivateVault.Transaction memory t = p == 0 ? _directTx() : _aaTx();
            bytes32[] memory submitted = p == 0 ? fixtureInputs : _inputs("erc4337", "honest");
            assertEq(uint256(submitted[11]), vault.extDataHash(t.ext));
            bytes32 digest = spendDigest(vault, t);
            for (uint256 k; k < kinds.length; ++k) {
                bytes32[] memory inputs = _inputs(paths[p], kinds[k]);
                assertTrue(verifier.verify(_proof(paths[p], kinds[k]), inputs), kinds[k]);
                // The submitted transaction's 12 values, exactly.
                for (uint256 i; i < 12; ++i) {
                    assertEq(inputs[i], submitted[i], kinds[k]);
                }
                assertTrue(bytes32((uint256(inputs[12]) << 128) | uint256(inputs[13])) != digest, kinds[k]);
            }
        }
    }

    // --------------------------------------------------------------
    // Refused through `transact`
    // --------------------------------------------------------------

    /// @dev The verifier refuses the proof for the vault's public inputs: the digest the vault computes is not the one
    ///      the proof's signature is over.
    function _refusedDirect(string memory kind) internal {
        PrivateVault.Transaction memory t = _directTx();
        bytes memory proof = _proof("direct", kind);
        vm.expectRevert(Errors.SumcheckFailed.selector);
        vault.transact(t, proof);
        _nothingSpent(t);
    }

    function test_directRefusesSignatureOverAnotherRoot() public {
        _refusedDirect("root");
    }

    function test_directRefusesSignatureOverAnotherNullifier() public {
        _refusedDirect("nullifier");
    }

    function test_directRefusesSignatureOverAnotherCommitment() public {
        _refusedDirect("commitment");
    }

    function test_directRefusesSignatureOverAnotherExitAmount() public {
        _refusedDirect("exitShares");
    }

    function test_directRefusesSignatureOverAnotherExitAsset() public {
        _refusedDirect("exitAsset");
    }

    function test_directRefusesSignatureOverAnotherFeeAmount() public {
        _refusedDirect("feeShares");
    }

    function test_directRefusesSignatureOverAnotherExtDataHash() public {
        _refusedDirect("extDataHash");
    }

    function test_directRefusesSignatureForAnotherChain() public {
        _refusedDirect("chainId");
    }

    function test_directRefusesSignatureForAnotherVault() public {
        _refusedDirect("vault");
    }

    // --------------------------------------------------------------
    // Refused through ERC-4337
    // --------------------------------------------------------------

    /// @dev Validation reports the proof as a bad signature (SIG_VALIDATION_FAILED), which the EntryPoint refuses, and
    ///      writes nothing.
    function _refusedErc4337(string memory kind) internal {
        PrivateVault.Transaction memory t = _aaTx();
        PackedUserOperation memory op = _op(t, _proof("erc4337", kind));
        vm.prank(address(entryPoint));
        assertEq(vault.validateUserOp(op, bytes32(0), 0), 1, kind);
        _nothingSpent(t);
        // Through the EntryPoint, with a deposit to draw the prefund from (leftovers of earlier operations), so that it
        // reaches the signature check.
        entryPoint.depositTo{value: 1 ether}(address(vault));
        vm.expectRevert(abi.encodeWithSelector(FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        _nothingSpent(t);
    }

    function test_erc4337RefusesSignatureOverAnotherRoot() public {
        _refusedErc4337("root");
    }

    function test_erc4337RefusesSignatureOverAnotherNullifier() public {
        _refusedErc4337("nullifier");
    }

    function test_erc4337RefusesSignatureOverAnotherCommitment() public {
        _refusedErc4337("commitment");
    }

    function test_erc4337RefusesSignatureOverAnotherExitAmount() public {
        _refusedErc4337("exitShares");
    }

    function test_erc4337RefusesSignatureOverAnotherExitAsset() public {
        _refusedErc4337("exitAsset");
    }

    function test_erc4337RefusesSignatureOverAnotherFeeAmount() public {
        _refusedErc4337("feeShares");
    }

    function test_erc4337RefusesSignatureOverAnotherExtDataHash() public {
        _refusedErc4337("extDataHash");
    }

    function test_erc4337RefusesSignatureForAnotherChain() public {
        _refusedErc4337("chainId");
    }

    function test_erc4337RefusesSignatureForAnotherVault() public {
        _refusedErc4337("vault");
    }
}

/// @notice Every entry point that verifies a proof hands the verifier the digest the vault computes for exactly the
///         transaction it was given: direct exits and swaps through `transact`, exits and swaps through ERC-4337.
contract VaultDigestEntryPointsTest is VaultSwapBase {
    /// @dev The public inputs the vault must give the verifier for `t`.
    function _expected(PrivateVault.Transaction memory t) internal view returns (bytes32[] memory inputs) {
        inputs = new bytes32[](14);
        inputs[0] = bytes32(t.root);
        for (uint256 i; i < 3; ++i) {
            inputs[1 + i] = bytes32(t.nullifiers[i]);
        }
        for (uint256 i; i < 4; ++i) {
            inputs[4 + i] = bytes32(t.commitments[i]);
        }
        inputs[8] = bytes32(t.exitAmount);
        inputs[9] = bytes32(uint256(uint160(t.exitAsset)));
        inputs[10] = bytes32(t.feeAmount);
        inputs[11] = bytes32(vault.extDataHash(t.ext));
        bytes32 digest = spendDigest(vault, t);
        inputs[12] = digest >> 128;
        inputs[13] = bytes32(uint256(uint128(uint256(digest))));
    }

    function _expectVerify(PrivateVault.Transaction memory t) internal {
        vm.expectCall(address(verifier), abi.encodeCall(IVerifier.verify, (bytes(""), _expected(t))), 1);
    }

    function test_directExit() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        _expectVerify(t);
        vault.transact(t, "");
    }

    function test_directSwap() public {
        PrivateVault.Transaction memory t = _direct(_buyTx(5, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        _expectVerify(t);
        vault.transact(t, "");
        assertTrue(vault.nullifierSpent(5));
    }

    function test_erc4337Exit() public {
        PrivateVault.Transaction memory t = _aaTx(5, 1 ether, GAS_FEE, bob);
        PackedUserOperation memory op = _op(t);
        _expectVerify(t);
        _handle(op);
        assertTrue(vault.nullifierSpent(5));
    }

    function test_erc4337Swap() public {
        PrivateVault.Transaction memory t = _buyTx(5, 1 ether, SWAP_GAS_FEE, _order(address(token), 1));
        PackedUserOperation memory op = _swapOp(t);
        _expectVerify(t);
        _handle(op);
        assertTrue(vault.nullifierSpent(5));
    }

    /// @notice The vault's domain is its proxy's address and the current chain: after a chain id change (a fork), the
    ///         same transaction gets another digest.
    function test_digestFollowsTheChainId() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        bytes32[] memory before = VaultFixture.publicInputs(vault, t);
        vm.chainId(block.chainid + 1);
        bytes32[] memory forked = VaultFixture.publicInputs(vault, t);
        assertTrue(before[12] != forked[12] || before[13] != forked[13]);
        assertEq(forked[12], _expected(t)[12]);
        assertEq(forked[13], _expected(t)[13]);
    }
}
