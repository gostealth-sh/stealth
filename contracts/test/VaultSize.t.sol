// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";

/// @notice The vault must fit BNB Chain's code size limit, EIP-170's 24,576 bytes.
/// @dev Read from the artifact, because `type(PrivateVault).runtimeCode` does not compile for a contract with
///      immutables. A library placeholder takes as many characters as the address it stands for, so an unlinked
///      artifact measures the same as the deployed code.
contract VaultSizeTest is Test {
    uint256 constant CODE_LIMIT = 24_576;

    function _runtimeBytes(string memory artifact) internal view returns (uint256) {
        return (bytes(vm.parseJsonString(vm.readFile(artifact), ".deployedBytecode.object")).length - 2) / 2;
    }

    function test_vaultFitsBnbChain() public {
        uint256 size = _runtimeBytes("out/PrivateVault.sol/PrivateVault.json");
        emit log_named_uint("vault runtime bytes", size);
        emit log_named_uint("bytes left", CODE_LIMIT - size);
        assertLe(size, CODE_LIMIT);
    }

    /// @dev The vault is built at 200 optimizer runs (foundry.toml); a build at other settings would measure something
    ///      else than what is deployed.
    function test_vaultIsMeasuredAtItsDeploySettings() public view {
        string memory artifact = vm.readFile("out/PrivateVault.sol/PrivateVault.json");
        assertEq(vm.parseJsonUint(artifact, ".metadata.settings.optimizer.runs"), 200);
    }

    /// @dev The artifact of the library linked to the vault: its 200-run build. A library some test also compiles in the
    ///      default profile has a second artifact; forge names one `<name>.json` and the other `<name>.<profile>.json`.
    function _vaultBuild(string memory name) internal view returns (string memory path) {
        string memory dir = string.concat("out/", name, ".sol/", name);
        path = string.concat(dir, ".vault.json");
        if (!vm.exists(path)) path = string.concat(dir, ".json");
        assertEq(vm.parseJsonUint(vm.readFile(path), ".metadata.settings.optimizer.runs"), 200, name);
    }

    function test_librariesFitBnbChain() public {
        string[4] memory names = ["SwapLib", "RegistrationLib", "AdminLib", "MerkleTreeLib"];
        for (uint256 i; i < names.length; ++i) {
            uint256 size = _runtimeBytes(_vaultBuild(names[i]));
            emit log_named_uint(string.concat(names[i], " runtime bytes"), size);
            assertLe(size, CODE_LIMIT);
        }
    }
}
