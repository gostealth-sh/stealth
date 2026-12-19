// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script} from "forge-std/Script.sol";

/// @notice The check every script applies to the external libraries a vault implementation is linked to (Deploy after
///         deploying it, ConfigureVault after configuring it, VerifyTerminal on the chain): SwapLib, RegistrationLib,
///         AdminLib and MerkleTreeLib run by DELEGATECALL in the vault's storage, so each must run exactly this
///         repository's build of it, the one linked to the vault. Code is compared byte for byte, not by presence: a
///         `libraries` setting (FOUNDRY_LIBRARIES, foundry.toml, --libraries) links whatever code sits at an address.
///         Imports neither the vault nor anything that does, so that a script built at 10,000 runs can use it.
abstract contract VaultLibraryCheck is Script {
    string internal constant VAULT_ARTIFACT = "out/PrivateVault.sol/PrivateVault.json";

    /// @dev The libraries a vault implementation is linked to, as its code names them.
    struct VaultLibraries {
        address swapLib;
        address registrationLib;
        address adminLib;
        address merkleTreeLib;
    }

    /// @dev Each library's address where the linker wrote it in the implementation's code, by the vault artifact's own
    ///      link references, instead of trusting a record.
    function _vaultLibraries(address implementation) internal view returns (VaultLibraries memory libs) {
        string memory artifact = vm.readFile(VAULT_ARTIFACT);
        bytes memory code = implementation.code;
        libs.swapLib = _linkedLibrary(artifact, code, "SwapLib");
        libs.registrationLib = _linkedLibrary(artifact, code, "RegistrationLib");
        libs.adminLib = _linkedLibrary(artifact, code, "AdminLib");
        libs.merkleTreeLib = _linkedLibrary(artifact, code, "MerkleTreeLib");
    }

    /// @dev Reverts unless every library `implementation` is linked to runs exactly this repository's build of it.
    ///      Returns the libraries.
    function _checkVaultLibraries(address implementation) internal view returns (VaultLibraries memory libs) {
        libs = _vaultLibraries(implementation);
        _checkVaultLibrary(libs.swapLib, "SwapLib");
        _checkVaultLibrary(libs.registrationLib, "RegistrationLib");
        _checkVaultLibrary(libs.adminLib, "AdminLib");
        _checkVaultLibrary(libs.merkleTreeLib, "MerkleTreeLib");
    }

    /// @dev `lib` runs exactly the artifact of library `name` built with the vault. A library's code starts with PUSH20
    ///      of its own address, its guard against being called other than by DELEGATECALL, which the deploy writes and
    ///      the artifact leaves at zero: the expected code is the artifact's with `lib` there.
    function _checkVaultLibrary(address lib, string memory name) internal view {
        bytes memory expected = vm.parseJsonBytes(vm.readFile(_vaultLibraryArtifact(name)), ".deployedBytecode.object");
        require(expected.length > 21 && expected[0] == 0x73, string.concat("vault: unexpected ", name, " artifact"));
        bytes20 self = bytes20(lib);
        for (uint256 i; i < 20; ++i) {
            expected[1 + i] = self[i];
        }
        require(
            lib.code.length == expected.length && keccak256(lib.code) == keccak256(expected),
            string.concat("vault: its ", name, " is not this repository's")
        );
    }

    /// @dev The artifact of library `name` built with the vault, at the vault's optimizer runs. A library that another
    ///      contract also compiles in the default profile has a second artifact: forge names one `<name>.json` and the
    ///      other `<name>.<profile>.json`.
    function _vaultLibraryArtifact(string memory name) internal view returns (string memory) {
        uint256 runs = vm.parseJsonUint(vm.readFile(VAULT_ARTIFACT), ".metadata.settings.optimizer.runs");
        string memory dir = string.concat("out/", name, ".sol/", name);
        string[2] memory paths = [string.concat(dir, ".vault.json"), string.concat(dir, ".json")];
        for (uint256 i; i < paths.length; ++i) {
            if (!vm.exists(paths[i])) continue;
            if (vm.parseJsonUint(vm.readFile(paths[i]), ".metadata.settings.optimizer.runs") == runs) return paths[i];
        }
        revert(string.concat("vault: no ", name, " artifact built with the vault in out/, run forge build"));
    }

    /// @dev The address at every place the artifact links library `name`: all the same, or the implementation is not
    ///      one build linked to one library.
    function _linkedLibrary(string memory artifact, bytes memory code, string memory name)
        private
        view
        returns (address lib)
    {
        string memory refs = string.concat(".deployedBytecode.linkReferences['src/libraries/", name, ".sol'].", name);
        uint256 n;
        while (vm.keyExistsJson(artifact, string.concat(refs, "[", vm.toString(n), "]"))) {
            uint256 start = vm.parseJsonUint(artifact, string.concat(refs, "[", vm.toString(n), "].start"));
            require(start + 20 <= code.length, string.concat("vault: no ", name, " link"));
            address linked;
            assembly ("memory-safe") {
                linked := shr(96, mload(add(add(code, 32), start)))
            }
            if (n == 0) lib = linked;
            else require(linked == lib, string.concat("vault: linked to two ", name));
            ++n;
        }
        require(n != 0, string.concat("vault: the artifact links no ", name));
    }
}
