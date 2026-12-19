// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";

/// @notice VerifyTerminal and DeployFlapAdapter's `verify` rebuild code and compare it with what was deployed, so the scripts
///         must be built with the same settings: the default 10,000-run profile. A file that imports the vault and one of
///         them puts that script in the vault's 200-run profile, and the check then refuses every honest
///         deployment ("not this source"). This catches it in the unit suite, before an end-to-end run does.
contract VerifyTerminalProfileTest is Test {
    function test_theTerminalScriptsAreBuiltAtTenThousandRuns() public view {
        string[3] memory scripts = ["DeployTerminal", "VerifyTerminal", "DeployFlapAdapter"];
        for (uint256 i; i < scripts.length; i++) {
            string memory dir = string.concat("out/", scripts[i], ".s.sol/");
            string memory artifact = vm.readFile(string.concat(dir, scripts[i], ".json"));
            assertEq(
                vm.parseJsonUint(artifact, ".metadata.settings.optimizer.runs"),
                10_000,
                string.concat(scripts[i], " is not built in the default profile")
            );
            assertFalse(
                vm.exists(string.concat(dir, scripts[i], ".vault.json")),
                string.concat(scripts[i], " is also built in the vault's profile")
            );
        }
    }
}
