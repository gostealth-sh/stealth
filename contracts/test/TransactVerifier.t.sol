// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {HonkVerifier} from "../src/verifier/TransactVerifier.sol";

/// The generated verifier must open the small-subgroup IPA grand sum at 1, as a fifth claim (Barretenberg v5.0.0 and
/// later). A verifier regenerated without it would accept proofs of false statements. It must also draw full-width
/// Fiat-Shamir challenges (Barretenberg 6.x).
/// It also verifies the proof fixture of circuits/scripts/gen-fixture.sh on its own, without the vault: a token exit
/// with the 14 public inputs of docs/bnb/multi-asset.md, the last two the digest the wallet signed.
contract TransactVerifierTest is Test {
    uint256 constant EXIT_SHARES = 8;
    uint256 constant EXIT_ASSET = 9;
    uint256 constant FEE_SHARES = 10;

    HonkVerifier verifier;
    bytes proof;
    bytes32[] inputs;

    function setUp() public {
        verifier = new HonkVerifier();
        proof = vm.readFileBinary("test/fixtures/transact.proof");
        bytes memory raw = vm.readFileBinary("test/fixtures/transact.public_inputs");
        for (uint256 i; i < raw.length / 32; ++i) {
            bytes32 word;
            assembly {
                word := mload(add(add(raw, 32), mul(i, 32)))
            }
            inputs.push(word);
        }
    }

    /// @notice The fixture's public inputs are the scenario of gen-fixture.ts, in the documented order.
    function test_fixtureLayout() public view {
        string memory facts = vm.readFile("test/fixtures/transact.json");
        assertEq(inputs.length, 14);
        assertEq(uint256(inputs[EXIT_SHARES]), vm.parseJsonUint(facts, ".exitAmount"));
        assertEq(address(uint160(uint256(inputs[EXIT_ASSET]))), vm.parseJsonAddress(facts, ".asset"));
        assertEq(uint256(inputs[FEE_SHARES]), vm.parseJsonUint(facts, ".feeAmount"));
    }

    function test_verifierAcceptsTheFixture() public view {
        assertTrue(verifier.verify(proof, inputs));
    }

    /// @notice Every public input is bound: changing any one of them makes the proof fail.
    function test_everyPublicInputIsBound() public view {
        for (uint256 i; i < inputs.length; ++i) {
            bytes32[] memory changed = _copy();
            changed[i] = bytes32(uint256(changed[i]) ^ 1);
            assertFalse(_accepts(changed));
        }
    }

    /// @notice A token exit cannot be presented as a HYPE exit, which the vault would pay in HYPE, nor as an exit of
    ///         another token.
    function test_exitAssetIsBound() public view {
        bytes32[] memory changed = _copy();
        changed[EXIT_ASSET] = bytes32(0);
        assertFalse(_accepts(changed));
        changed[EXIT_ASSET] = bytes32(uint256(inputs[EXIT_ASSET]) + 1);
        assertFalse(_accepts(changed));
    }

    function _copy() internal view returns (bytes32[] memory out) {
        out = new bytes32[](inputs.length);
        for (uint256 i; i < inputs.length; ++i) {
            out[i] = inputs[i];
        }
    }

    /// @dev The generated verifier reverts on most failures and returns false on others: both count as a rejection.
    function _accepts(bytes32[] memory publicInputs) internal view returns (bool) {
        try verifier.verify(proof, publicInputs) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    function test_verifierHasSmallSubgroupBoundaryOpening() public view {
        string memory source = vm.readFile("src/verifier/TransactVerifier.sol");
        assertTrue(vm.contains(source, "NUM_SMALL_IPA_OPENING_CLAIMS = 5;"));
        assertTrue(
            vm.contains(source, "mem.denominators[SMALL_IPA_BOUNDARY_OPENING_IDX] = ONE.div(tp.shplonkZ - ONE);")
        );
        assertFalse(vm.contains(source, "mem.denominators[3] = mem.denominators[0];"));
    }

    /// @notice Every Fiat-Shamir challenge is a full field element (Barretenberg 6.x, commit a69ffdf). Earlier verifiers
    ///         split each 254-bit hash into two 127-bit halves (`splitChallenge`), so beta and gamma shared one hash
    ///         and each challenge had about 127 bits of entropy.
    function test_verifierDrawsFullWidthChallenges() public view {
        string memory source = vm.readFile("src/verifier/TransactVerifier.sol");
        assertFalse(vm.contains(source, "splitChallenge"));
        assertFalse(vm.contains(source, "0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
        assertTrue(
            vm.contains(source, "gamma = FrLib.from(uint256(keccak256(abi.encodePacked(Fr.unwrap(beta)))) % P);")
        );
    }

    /// @dev The verifier is exactly bb 6.1.0's output for the transact circuit (multi-asset, 14 public inputs ending with
    ///      the signed digest's halves, 52,006 gates, N = 2^16), generated on 2026-12-03 with nargo 1.0.0 and bb 6.1.0 by
    ///      circuits/scripts/gen-fixture.sh: any other bb version, or another circuit, fails here. A deliberate
    ///      regeneration updates both constants together, after the checks in docs/bnb/dependency-check.md.
    function test_verifierIsThePinnedBuild() public view {
        string memory source = vm.readFile("src/verifier/TransactVerifier.sol");
        assertEq(keccak256(bytes(source)), 0xa16ad0587b1b8b154a1f1ac89279ada984324c23f72877559432a2af09f0677e);
        assertTrue(
            vm.contains(
                source, "uint256 constant VK_HASH = 0x0aa8c4af8994b3d7195d0703077206fa2cbbc31ea44cc86131f65383dbf19421;"
            )
        );
    }

    /// @dev The verifier is built with the solc foundry.toml pins, 0.8.39: earlier releases carry an optimizer bug
    ///      (fixed in 0.8.38) and a storage-copy bug (fixed in 0.8.39).
    function test_verifierBuiltWithSolc0839() public view {
        string memory artifact = vm.readFile("out/TransactVerifier.sol/HonkVerifier.json");
        assertTrue(vm.contains(vm.parseJsonString(artifact, ".metadata.compiler.version"), "0.8.39+"));
    }
}
