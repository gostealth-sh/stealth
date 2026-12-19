// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";

import {Deploy} from "../script/Deploy.s.sol";
import {FeePins} from "../script/FeePins.sol";

/// Exposes the artifact loading of Deploy.deployFees.
contract DeployFeeArtifactsHarness is Deploy {
    function artifactCode(string memory file, string memory name, bytes32 pin) external view returns (bytes memory) {
        return _artifactCode(file, name, pin);
    }

    function guardian(address deployer) external view returns (address) {
        return _guardian(deployer);
    }
}

/// @notice deployFees deploys the fee contracts' artifacts from out/ only when their code is the build FeePins pins:
///         metadata that looks right does not bind the bytecode next to it (review of the fee contracts, finding 2).
contract DeployFeeArtifactsTest is Test {
    DeployFeeArtifactsHarness h = new DeployFeeArtifactsHarness();

    function test_thePinnedBuildsLoad() public view {
        assertEq(
            keccak256(h.artifactCode("StealthBurner.sol", "StealthBurner", FeePins.STEALTH_BURNER)),
            FeePins.STEALTH_BURNER
        );
        assertEq(
            keccak256(h.artifactCode("FeeCollector.sol", "FeeCollector", FeePins.FEE_COLLECTOR)), FeePins.FEE_COLLECTOR
        );
    }

    /// @notice Code other than the pinned build is refused, whatever the artifact's metadata says: here the collector's
    ///         artifact, a valid 10,000-run build of this repository, offered where the burner's pin is expected.
    function test_codeOtherThanThePinnedBuildIsRefused() public {
        vm.expectRevert(bytes("FeeCollector: not the build FeePins pins"));
        h.artifactCode("FeeCollector.sol", "FeeCollector", FeePins.STEALTH_BURNER);
    }

    /// @notice On BNB Chain GUARDIAN must be named, as ADMIN, UPGRADER and KEEPER are: the deploy key keeps no role there.
    ///         Elsewhere (a fork) it defaults to the deployer. Assumes GUARDIAN is not set in the test's environment.
    function test_onBnbChainTheGuardianMustBeNamed() public {
        assertEq(h.guardian(address(this)), address(this), "a fork defaults to the deployer");
        vm.chainId(56);
        vm.expectRevert();
        h.guardian(address(this));
    }
}
