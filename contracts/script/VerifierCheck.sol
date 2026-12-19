// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script} from "forge-std/Script.sol";

interface IHonkVerifier {
    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool);
}

/// @notice The checks every script applies to a deployed transact verifier before it relies on it (DeployVerifier
///         after deploying it, Deploy before wiring the vault to it). The verifier is the 10,000-run build of this
///         repository's TransactVerifier.sol (out/TransactVerifier.sol/HonkVerifier.json), and so are the two external
///         libraries it calls, ZKTranscriptLib and RelationsLib. Code is compared byte for byte, not by size: a contract
///         that accepts every proof, padded to the verifier's size, or the genuine verifier linked to another library,
///         would otherwise pass. Imports neither the verifier nor the vault, so that both a 10,000-run script and the
///         200-run Deploy can use it.
abstract contract VerifierCheck is Script {
    string internal constant VERIFIER_SOURCE_PATH = "src/verifier/TransactVerifier.sol";
    string internal constant VERIFIER_ARTIFACT = "out/TransactVerifier.sol/HonkVerifier.json";
    string internal constant TRANSCRIPT_LIB = "ZKTranscriptLib";
    string internal constant RELATIONS_LIB = "RelationsLib";
    /// @dev BN254's scalar field: every public input is below it.
    uint256 internal constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @dev The libraries a verifier is linked to, as its code names them.
    struct VerifierLibraries {
        address transcript;
        address relations;
    }

    /// @dev Reverts unless `verifier` runs exactly this repository's 10,000-run HonkVerifier, linked to libraries that
    ///      run exactly this repository's ZKTranscriptLib and RelationsLib; and unless it accepts the repository's
    ///      fixture proof and refuses that proof with one public input changed. Returns the libraries it is linked to.
    ///      Not a view: the expected code is the artifact's creation code, linked to those libraries and run here, in
    ///      the script's simulation only (nothing is broadcast), so that the verifier's immutables are compared too.
    function _checkDeployedVerifier(address verifier) internal returns (VerifierLibraries memory libs) {
        string memory artifact = vm.readFile(VERIFIER_ARTIFACT);
        require(
            vm.contains(vm.parseJsonString(artifact, ".metadata.compiler.version"), "0.8.39+"),
            "verifier: not built with solc 0.8.39"
        );
        uint256 size = (bytes(vm.parseJsonString(artifact, ".deployedBytecode.object")).length - 2) / 2;
        require(verifier.code.length == size, "verifier: not the 10,000-run build of this repository");

        libs.transcript = _linkedAt(verifier, artifact, TRANSCRIPT_LIB);
        libs.relations = _linkedAt(verifier, artifact, RELATIONS_LIB);
        _checkLibrary(libs.transcript, TRANSCRIPT_LIB);
        _checkLibrary(libs.relations, RELATIONS_LIB);

        string memory init = vm.parseJsonString(artifact, ".bytecode.object");
        init = vm.replace(init, _placeholder(TRANSCRIPT_LIB), _hex20(libs.transcript));
        init = vm.replace(init, _placeholder(RELATIONS_LIB), _hex20(libs.relations));
        bytes memory initCode = vm.parseBytes(init);
        address expected;
        assembly ("memory-safe") {
            expected := create(0, add(initCode, 0x20), mload(initCode))
        }
        require(expected != address(0), "verifier: the artifact's constructor reverted");
        require(
            keccak256(verifier.code) == keccak256(expected.code),
            "verifier: its code is not this repository's HonkVerifier linked to its libraries"
        );

        (bytes memory proof, bytes32[] memory inputs) = _fixture();
        require(_accepts(verifier, proof, inputs), "verifier: rejects the fixture");
        // One public input changed: a verifier that accepts anything, or ignores an input, would accept it.
        inputs[0] = bytes32((uint256(inputs[0]) + 1) % SCALAR_FIELD);
        require(!_accepts(verifier, proof, inputs), "verifier: accepts the fixture with a public input changed");
    }

    /// @dev The fixture proof of the transact circuit and its 14 public inputs (test/fixtures).
    function _fixture() internal view returns (bytes memory proof, bytes32[] memory inputs) {
        bytes memory raw = vm.readFileBinary("test/fixtures/transact.public_inputs");
        inputs = new bytes32[](raw.length / 32);
        for (uint256 i; i < inputs.length; ++i) {
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(add(raw, 32), mul(i, 32)))
            }
            inputs[i] = word;
        }
        require(inputs.length == 14, "verifier: the fixture is not the transact circuit's");
        proof = vm.readFileBinary("test/fixtures/transact.proof");
    }

    /// @dev Whether `verifier` accepts: a revert counts as a refusal.
    function _accepts(address verifier, bytes memory proof, bytes32[] memory inputs) internal view returns (bool) {
        try IHonkVerifier(verifier).verify(proof, inputs) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// @dev The address `verifier`'s code holds where the artifact links library `name`.
    function _linkedAt(address verifier, string memory artifact, string memory name)
        internal
        view
        returns (address lib)
    {
        uint256 start = vm.parseJsonUint(
            artifact,
            string.concat(".deployedBytecode.linkReferences['", VERIFIER_SOURCE_PATH, "'].", name, "[0].start")
        );
        bytes memory code = verifier.code;
        require(start + 20 <= code.length, "verifier: no library link");
        assembly ("memory-safe") {
            lib := shr(96, mload(add(add(code, 32), start)))
        }
    }

    /// @dev `lib` runs exactly the artifact of library `name`: a library's code starts with PUSH20 of its own address
    ///      (its guard against being called other than by delegatecall), which the artifact leaves at zero.
    function _checkLibrary(address lib, string memory name) internal view {
        string memory path = string.concat("out/TransactVerifier.sol/", name, ".json");
        bytes memory expected = vm.parseJsonBytes(vm.readFile(path), ".deployedBytecode.object");
        require(expected.length > 21 && expected[0] == 0x73, "verifier: unexpected library artifact");
        bytes20 self = bytes20(lib);
        for (uint256 i; i < 20; ++i) {
            expected[1 + i] = self[i];
        }
        require(
            lib.code.length == expected.length && keccak256(lib.code) == keccak256(expected),
            string.concat("verifier: its ", name, " is not this repository's")
        );
    }

    /// @dev Solidity's link placeholder of library `name` of the verifier's source: __$ + 34 hex chars of
    ///      keccak256("<source>:<name>") + $__.
    function _placeholder(string memory name) internal pure returns (string memory) {
        bytes memory h = bytes(vm.toString(keccak256(bytes(string.concat(VERIFIER_SOURCE_PATH, ":", name)))));
        bytes memory out = new bytes(34);
        for (uint256 i; i < 34; ++i) {
            out[i] = h[i + 2];
        }
        return string.concat("__$", string(out), "$__");
    }

    /// @dev An address as 40 lower-case hex characters, without 0x.
    function _hex20(address a) internal pure returns (string memory) {
        bytes memory full = bytes(vm.toString(a));
        bytes memory out = new bytes(40);
        for (uint256 i; i < 40; ++i) {
            out[i] = full[i + 2];
        }
        return vm.toLowercase(string(out));
    }
}
