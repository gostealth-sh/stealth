// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";

import {FeePins} from "../script/FeePins.sol";
import {FeeCollector} from "../src/FeeCollector.sol";
import {StealthBurner} from "../src/burner/StealthBurner.sol";

/// @notice The pins Deploy.deployFees checks the fee contracts' artifacts against are this repository's 10,000-run build.
///         This file must not import the vault (nor Deploy.s.sol): it would then be compiled at the vault's 200 runs.
contract FeePinsTest is Test {
    function test_thePinsAreThisBuild() public pure {
        assertEq(keccak256(type(StealthBurner).creationCode), FeePins.STEALTH_BURNER, "StealthBurner: update FeePins");
        assertEq(keccak256(type(FeeCollector).creationCode), FeePins.FEE_COLLECTOR, "FeeCollector: update FeePins");
    }
}
