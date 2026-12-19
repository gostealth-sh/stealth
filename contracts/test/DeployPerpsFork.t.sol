// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";

import {DeployPerps} from "../script/DeployPerps.s.sol";
import {PerpsBridge, IPerpsVault} from "../src/perps/PerpsBridge.sol";
import {ForceSend} from "./mocks/PerpsMocks.sol";
import {ForkDeployment} from "./utils/ForkDeployment.sol";

/// @dev Runs DeployPerps's own steps on a fork of BNB Chain, against a vault deployed fresh there (ForkDeployment):
///      the checks before, the deploy from a key with no role, every check after and the comparison of the code on
///      chain with this build. And what they refuse: a missing target, Relay's router as a target, a second holder of
///      a role, a paused bridge, another implementation, a record for another chain. BNB forced onto the bridge breaks
///      none of them. `run()` and `confirm()` themselves write and read the local records (chain id 31337,
///      gitignored), which the test deletes. At the latest block, or FORK_BLOCK; BSC_RPC selects the node (default
///      publicnode's, which serves the latest state only); SKIP_FORK=true skips the suite.
contract DeployPerpsForkTest is Test, DeployPerps {
    Plan p;
    bool skipped;
    address deployer = makeAddr("deployer");

    function setUp() public {
        if (vm.envOr("SKIP_FORK", false)) {
            skipped = true;
            return;
        }
        string memory rpc = vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com"));
        uint256 forkBlock = vm.envOr("FORK_BLOCK", uint256(0));
        if (forkBlock == 0) vm.createSelectFork(rpc);
        else vm.createSelectFork(rpc, forkBlock);
        admin = makeAddr("admin");
        vault = address(ForkDeployment.vault(admin, makeAddr("collector")));
        _checkBefore();
        Plan memory plan;
        vm.startPrank(deployer);
        _deploy(plan);
        vm.stopPrank();
        plan.deployer = deployer;
        p = plan;
    }

    function checkAfter(Plan memory plan) external view {
        _checkAfter(plan);
    }

    function checkCode(Plan memory plan) external {
        _checkCode(plan);
    }

    function path(string memory suffix) external view returns (string memory) {
        return _path(suffix);
    }

    function test_theDeployPassesEveryCheck_andTheDeployerKeepsNoRole() public {
        vm.skip(skipped);
        _checkAfter(p);
        _checkCode(p);
        PerpsBridge b = p.bridge;
        assertFalse(b.hasRole(b.DEFAULT_ADMIN_ROLE(), deployer));
        assertFalse(b.hasRole(b.UPGRADER_ROLE(), deployer));
        assertFalse(b.hasRole(b.GUARDIAN_ROLE(), deployer));
        assertTrue(b.hasRole(b.UPGRADER_ROLE(), admin));
    }

    /// @notice The vault's admin may deploy it itself: the result is the same.
    function test_theAdminMayDeploy() public {
        vm.skip(skipped);
        Plan memory q;
        vm.startPrank(admin);
        _deploy(q);
        vm.stopPrank();
        _checkAfter(q);
        _checkCode(q);
    }

    /// @notice BNB forced onto the bridge (SELFDESTRUCT skips `receive`) changes none of the checks.
    function test_forcedBnbBreaksNoCheck() public {
        vm.skip(skipped);
        new ForceSend{value: 1 ether}(payable(address(p.bridge)));
        new ForceSend{value: 1 ether}(payable(address(p.implementation)));
        assertEq(address(p.bridge).balance, 1 ether);
        _checkAfter(p);
        _checkCode(p);
    }

    function test_theChecksRefuseAMissingTarget() public {
        vm.skip(skipped);
        vm.prank(admin);
        p.bridge.setTarget(RELAY_DEPOSITORY, false);
        vm.expectRevert(bytes("after: Relay's depository"));
        this.checkAfter(p);
    }

    /// @notice Relay's router, which a token route calls, is not a target: Out boxes send native BNB, which a route
    ///         deposits straight into the depository.
    function test_theChecksRefuseTheRouterAsATarget() public {
        vm.skip(skipped);
        vm.prank(admin);
        p.bridge.setTarget(RELAY_ROUTER, true);
        vm.expectRevert(bytes("after: an unexpected target"));
        this.checkAfter(p);
    }

    function test_theChecksRefuseASecondHolderOfARole() public {
        vm.skip(skipped);
        PerpsBridge b = p.bridge;
        vm.startPrank(admin);
        b.grantRole(b.GUARDIAN_ROLE(), deployer);
        vm.expectRevert(bytes("after: guardian"));
        this.checkAfter(p);
        b.revokeRole(b.GUARDIAN_ROLE(), deployer);
        b.grantRole(b.UPGRADER_ROLE(), deployer);
        vm.stopPrank();
        vm.expectRevert(bytes("after: upgrader"));
        this.checkAfter(p);
    }

    function test_theChecksRefuseAPausedBridge() public {
        vm.skip(skipped);
        vm.prank(admin);
        p.bridge.pause();
        vm.expectRevert(bytes("after: paused"));
        this.checkAfter(p);
    }

    /// @notice The confirmation compares the code on chain with this build: another implementation is refused, and so
    ///         is the same source behind another vault.
    function test_theCodeCheckRefusesAnotherImplementation() public {
        vm.skip(skipped);
        Plan memory other = p;
        other.implementation = new PerpsBridge(IPerpsVault(address(0xdead)));
        vm.expectRevert(bytes("confirm: the implementation's code"));
        this.checkCode(other);
    }

    /// @notice No record names a chain the script did not run on: only BNB Chain's and a local fork's are written.
    function test_noRecordForAnotherChain() public {
        vm.skip(skipped);
        assertEq(this.path(".perps.json"), "deployments/56.perps.json");
        vm.chainId(LOCAL);
        assertEq(this.path(".perps.pending.json"), "deployments/31337.perps.pending.json");
        vm.chainId(1);
        vm.expectRevert(bytes("deploy: no record for this chain"));
        this.path(".perps.json");
    }

    /// @notice `run()` writes only a pending record; `confirm()` reads the chain, also with BNB forced onto the bridge
    ///         in between, and writes the deployment's record. Both check the build.
    function test_runThenConfirm_writeTheLocalRecords() public {
        vm.skip(skipped);
        vm.chainId(LOCAL);
        vm.setEnv("VAULT", vm.toString(vault));
        vm.setEnv("ADMIN", vm.toString(admin));
        Plan memory r = this.run();
        assertTrue(vm.exists("deployments/31337.perps.pending.json"));
        assertFalse(vm.exists("deployments/31337.perps.json"));
        new ForceSend{value: 1}(payable(address(r.bridge)));

        Plan memory c = this.confirm();
        assertEq(address(c.bridge), address(r.bridge));
        string memory record = vm.readFile("deployments/31337.perps.json");
        assertEq(vm.parseJsonAddress(record, ".bridge"), address(r.bridge));
        assertEq(vm.parseJsonAddress(record, ".admin"), admin);
        assertEq(vm.parseJsonUint(record, ".chainId"), LOCAL);
        assertEq(vm.parseJsonAddress(record, ".vault"), vault);
        assertFalse(vm.keyExistsJson(record, ".usdc"), "no USDC in the record");
        assertEq(vm.parseJsonAddress(record, ".relayDepository"), RELAY_DEPOSITORY);
        vm.removeFile("deployments/31337.perps.pending.json");
        vm.removeFile("deployments/31337.perps.json");
    }
}
