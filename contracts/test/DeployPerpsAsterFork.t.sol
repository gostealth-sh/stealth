// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";

import {DeployPerpsAster} from "../script/DeployPerpsAster.s.sol";
import {PerpsBridge, IPerpsVault} from "../src/perps/PerpsBridge.sol";
import {ForceSend} from "./mocks/PerpsMocks.sol";

/// @dev Runs DeployPerpsAster's own steps on a fork of BNB Chain pinned at block 139,950,848, against stealth's vault
///      as deployed there and Aster's vault: the checks before, the deploy, every check after and the comparison of the
///      code on chain with this build; and what they refuse: Aster's vault missing as a target, Relay's depository as a
///      target, a second holder of a role, a paused bridge, another implementation, ADMIN without the vault's roles, and
///      Aster's vault upgraded or no longer taking BNB. `run()` and `verify()` write local records (gitignored), which
///      the test deletes. BSC_RPC must be an archive node; SKIP_FORK=true skips the suite.
contract DeployPerpsAsterForkTest is Test, DeployPerpsAster {
    uint256 constant FORK_BLOCK = 139_950_848;
    /// @dev stealth's deployment on chain 56 (deployments/56.vault.json); the deployer holds every role.
    address constant VAULT = 0x8cE50B204Dac14D08E5177681d83a2a40e00483C;
    address constant DEPLOYER = 0x00953907099f7e7F26418265A2b28C40381F06E6;
    /// @dev The 4-of-7 Safe holding Aster's ADMIN_ROLE (X2), read on chain.
    address constant ASTER_SAFE = 0xa8c0C6Ee62F5AD95730fe23cCF37d1c1FFAA1c3f;

    Plan p;
    bool skipped;

    function setUp() public {
        if (vm.envOr("SKIP_FORK", false)) {
            skipped = true;
            return;
        }
        vm.createSelectFork(vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com")), FORK_BLOCK);
        vault = VAULT;
        admin = DEPLOYER;
        _checkBefore();
        Plan memory plan;
        vm.startPrank(DEPLOYER);
        _deploy(plan);
        vm.stopPrank();
        plan.deployer = DEPLOYER;
        p = plan;
    }

    // The settings `run()` reads, fixed here rather than in the environment, which other suites set at the same time.
    function _vaultSetting() internal pure override returns (address) {
        return VAULT;
    }

    function _adminSetting(address) internal pure override returns (address) {
        return DEPLOYER;
    }

    /// @dev Local records of their own, so that no other suite's records are touched.
    function _path(string memory suffix) internal pure override returns (string memory) {
        return string.concat("deployments/31337.aster-test", suffix);
    }

    function checkBefore() external view {
        _checkBefore();
    }

    function checkAfter(Plan memory plan) external view {
        _checkAfter(plan);
    }

    function checkCode(Plan memory plan) external {
        _checkCode(plan);
    }

    function test_theDeployPassesEveryCheck_withAsterAsTheOnlyTarget() public {
        vm.skip(skipped);
        _checkAfter(p);
        _checkCode(p);
        PerpsBridge b = p.bridge;
        assertTrue(b.targets(ASTER_VAULT));
        assertTrue(b.hasRole(b.DEFAULT_ADMIN_ROLE(), DEPLOYER));
        assertTrue(b.hasRole(b.UPGRADER_ROLE(), DEPLOYER));
        assertTrue(b.hasRole(b.GUARDIAN_ROLE(), DEPLOYER));
        assertEq(address(b.vault()), VAULT);
    }

    /// @notice BNB forced onto the bridge (SELFDESTRUCT skips `receive`) changes none of the checks.
    function test_forcedBnbBreaksNoCheck() public {
        vm.skip(skipped);
        new ForceSend{value: 1 ether}(payable(address(p.bridge)));
        _checkAfter(p);
        _checkCode(p);
    }

    function test_theChecksRefuseAsterMissing() public {
        vm.skip(skipped);
        vm.prank(DEPLOYER);
        p.bridge.setTarget(ASTER_VAULT, false);
        vm.expectRevert(bytes("after: Aster's vault is not a target"));
        this.checkAfter(p);
    }

    function test_theChecksRefuseRelayAsATarget() public {
        vm.skip(skipped);
        vm.prank(DEPLOYER);
        p.bridge.setTarget(RELAY_DEPOSITORY, true);
        vm.expectRevert(bytes("after: an unexpected target"));
        this.checkAfter(p);
    }

    function test_theChecksRefuseASecondHolderOfARole() public {
        vm.skip(skipped);
        PerpsBridge b = p.bridge;
        bytes32 guardian = b.GUARDIAN_ROLE();
        vm.prank(DEPLOYER);
        b.grantRole(guardian, address(0xbeef));
        vm.expectRevert(bytes("after: guardian"));
        this.checkAfter(p);
    }

    function test_theChecksRefuseAPausedBridge() public {
        vm.skip(skipped);
        vm.prank(DEPLOYER);
        p.bridge.pause();
        vm.expectRevert(bytes("after: paused"));
        this.checkAfter(p);
    }

    function test_theCodeCheckRefusesAnotherImplementation() public {
        vm.skip(skipped);
        Plan memory other = p;
        other.implementation = new PerpsBridge(IPerpsVault(address(0xdead)));
        vm.expectRevert(bytes("verify: the implementation's code"));
        this.checkCode(other);
    }

    function test_theChecksRefuseAnAdminWithoutTheVaultsRoles() public {
        vm.skip(skipped);
        admin = address(0xbeef);
        vm.expectRevert(bytes("before: ADMIN is not the vault's admin"));
        this.checkBefore();
    }

    /// @notice An upgrade of Aster's vault, which its timelock can schedule, stops the deploy and `verify()` until the
    ///         new code is read and tested.
    function test_theChecksRefuseAsterUpgraded() public {
        vm.skip(skipped);
        vm.store(ASTER_VAULT, ERC1967Utils.IMPLEMENTATION_SLOT, bytes32(uint256(uint160(address(0xbeef)))));
        vm.expectRevert(bytes("aster: the vault was upgraded since it was read"));
        this.checkBefore();
    }

    /// @notice Aster no longer taking BNB (`removeToken(NATIVE)` by its admin Safe) stops the deploy.
    function test_theChecksRefuseAsterWithoutNative() public {
        vm.skip(skipped);
        vm.prank(ASTER_SAFE);
        (bool ok,) = ASTER_VAULT.call(abi.encodeWithSignature("removeToken(address)", ASTER_NATIVE));
        assertTrue(ok);
        vm.expectRevert(bytes("aster: the vault does not take native BNB"));
        this.checkBefore();
    }

    /// @notice `run()` writes only a pending record; `verify()` reads the chain, also with BNB forced onto the bridge
    ///         in between, writes the deployment's record and removes the pending one; run again, it checks the
    ///         deployment's record.
    function test_runThenVerify_writeTheRecords() public {
        vm.skip(skipped);
        Plan memory r = this.run();
        string memory pending = _path(".perps.pending.json");
        string memory done = _path(".perps.json");
        assertTrue(vm.exists(pending));
        assertFalse(vm.exists(done));
        new ForceSend{value: 1}(payable(address(r.bridge)));

        Plan memory c = this.verify();
        assertEq(address(c.bridge), address(r.bridge));
        assertFalse(vm.exists(pending));
        string memory record = vm.readFile(done);
        assertEq(vm.parseJsonUint(record, ".chainId"), 56);
        assertEq(vm.parseJsonAddress(record, ".bridge"), address(r.bridge));
        assertEq(vm.parseJsonAddress(record, ".implementation"), address(r.implementation));
        assertEq(vm.parseJsonAddress(record, ".admin"), DEPLOYER);
        assertEq(vm.parseJsonAddress(record, ".upgrader"), DEPLOYER);
        assertEq(vm.parseJsonAddress(record, ".guardian"), DEPLOYER);
        assertEq(vm.parseJsonAddress(record, ".vault"), VAULT);
        assertEq(vm.parseJsonAddress(record, ".asterVault"), ASTER_VAULT);
        assertEq(vm.parseJsonAddress(record, ".asterNative"), ASTER_NATIVE);
        assertEq(vm.parseJsonUint(record, ".asterBroker"), 1);
        assertFalse(vm.keyExistsJson(record, ".relayDepository"), "no Relay in the record");

        this.verify();
        vm.removeFile(done);
    }

    /// @notice The call a box commits to is exactly Aster's `depositFor(NATIVE, perps, amount, 1)`.
    function test_theDepositCall() public pure {
        assertEq(
            depositCall(address(0xabc), 5),
            abi.encodeWithSelector(bytes4(0xcf4a0c5e), ASTER_NATIVE, address(0xabc), uint256(5), uint256(1))
        );
        assertEq(ASTER_NATIVE, address(bytes20(keccak256("NATIVE"))));
    }
}
