// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {ConfigureVault} from "../script/ConfigureVault.s.sol";

/// @dev ConfigureVault with STEALTH_MIN_SHIELD replaced by a value the test sets: the process environment is shared by
///      tests that run in parallel.
contract ConfigureVaultHarness is ConfigureVault {
    bool internal settingSet;
    uint256 internal settingValue;

    function setSetting(bool set, uint256 value) external {
        (settingSet, settingValue) = (set, value);
    }

    function tokenMinShield() external view returns (uint256) {
        return _tokenMinShield();
    }

    function _minShieldSetting() internal view override returns (bool, uint256) {
        return (settingSet, settingValue);
    }
}

/// @notice How ConfigureVault picks STEALTH's minimum shield: STEALTH_MIN_SHIELD, which must be set, never zero and never
///         above the token's large-exit threshold. No price is read.
contract ConfigureVaultTest is Test {
    ConfigureVaultHarness internal script;

    function setUp() public {
        script = new ConfigureVaultHarness();
    }

    function test_theMinimumIsTheSetting() public {
        script.setSetting(true, 247_000 ether);
        assertEq(script.tokenMinShield(), 247_000 ether);
    }

    function test_theThresholdItselfIsAccepted() public {
        script.setSetting(true, script.TOKEN_THRESHOLD());
        assertEq(script.tokenMinShield(), script.TOKEN_THRESHOLD());
    }

    function test_refusesWhenNotSet() public {
        vm.expectRevert(bytes("STEALTH_MIN_SHIELD is not set: the least STEALTH a shield takes, in base units"));
        script.tokenMinShield();
    }

    function test_refusesZero() public {
        script.setSetting(true, 0);
        vm.expectRevert(bytes("STEALTH_MIN_SHIELD is zero"));
        script.tokenMinShield();
    }

    /// @notice The vault's own rule, checked before anything is sent: a minimum shield above the token's threshold.
    function test_refusesAboveTheThreshold() public {
        script.setSetting(true, script.TOKEN_THRESHOLD() + 1);
        vm.expectRevert(bytes("STEALTH_MIN_SHIELD is above the token's large-exit threshold"));
        script.tokenMinShield();
    }
}
