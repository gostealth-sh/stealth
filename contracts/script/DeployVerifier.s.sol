// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {console2} from "forge-std/Script.sol";

import {HonkVerifier} from "../src/verifier/TransactVerifier.sol";
import {VerifierCheck} from "./VerifierCheck.sol";

/// @notice Deploys the transact verifier and records it, with the two libraries it is linked to, in
///         `deployments/<chainid>.verifier.json`, for Deploy to use.
/// @dev A script of its own because it must not import the vault: the vault is compiled at 200 optimizer runs
///      (foundry.toml), and so is everything compiled with it, while the verifier must be the 10,000-run build
///      (about 94k gas less per proof). The verifier calls two external libraries, RelationsLib and ZKTranscriptLib,
///      which forge deploys and links before it. The verifier and both libraries are compared byte for byte with this
///      repository's build (VerifierCheck), as Deploy compares them again before it wires the vault.
contract DeployVerifier is VerifierCheck {
    function run() external returns (address verifier) {
        string memory source = vm.readFile("src/verifier/TransactVerifier.sol");
        require(vm.contains(source, "NUM_SMALL_IPA_OPENING_CLAIMS = 5;"), "verifier lacks the boundary opening");
        require(!vm.contains(source, "splitChallenge"), "verifier splits its challenges (not full-width)");
        require(
            keccak256(bytes(source)) == 0xa16ad0587b1b8b154a1f1ac89279ada984324c23f72877559432a2af09f0677e,
            "verifier: not the pinned bb 6.1.0 build of the transact circuit (see TransactVerifier.t.sol)"
        );
        string memory artifact = vm.readFile("out/TransactVerifier.sol/HonkVerifier.json");
        require(
            vm.contains(vm.parseJsonString(artifact, ".metadata.compiler.version"), "0.8.39+"),
            "verifier: not built with solc 0.8.39"
        );

        vm.startBroadcast();
        verifier = address(new HonkVerifier());
        vm.stopBroadcast();

        // The deployed verifier and the libraries forge linked it to run exactly this repository's build, accept the
        // repository's real proof of the transact circuit and refuse it with a public input changed.
        VerifierLibraries memory libs = _checkDeployedVerifier(verifier);

        vm.serializeAddress("verifier", "zkTranscriptLib", libs.transcript);
        vm.serializeAddress("verifier", "relationsLib", libs.relations);
        string memory json = vm.serializeAddress("verifier", "verifier", verifier);
        vm.writeJson(json, string.concat("deployments/", vm.toString(block.chainid), ".verifier.json"));
        console2.log("verifier", verifier);
    }
}
