// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {ListUSDT} from "../script/ListUSDT.s.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";

/// @dev ListUSDT against stealth's vault as deployed on BNB Chain, on a fork pinned at block 139,950,848: the listing
///      passes the vault's checks with the proposed limits, a USDT shield is exact (USDT takes no fee on transfer: the
///      vault, which refuses any token that delivers less than the amount, takes it), the minimum shield holds, only
///      the admin lists, and `run()` and `verify()` agree with the chain. BSC_RPC must be an archive node;
///      SKIP_FORK=true skips the suite.
contract ListUSDTForkTest is Test, ListUSDT {
    uint256 constant FORK_BLOCK = 139_950_848;
    PrivateVault constant VAULT = PrivateVault(payable(0x8cE50B204Dac14D08E5177681d83a2a40e00483C));
    address constant DEPLOYER = 0x00953907099f7e7F26418265A2b28C40381F06E6;

    bool skipped;

    function setUp() public {
        if (vm.envOr("SKIP_FORK", false)) {
            skipped = true;
            return;
        }
        vm.createSelectFork(vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com")), FORK_BLOCK);
    }

    function _vault() internal pure override returns (PrivateVault) {
        return VAULT;
    }

    function _recordPath() internal pure override returns (string memory) {
        return "deployments/31337.list-usdt-test.json";
    }

    function checkToken() external view {
        _checkToken();
    }

    function _list() internal {
        vm.startPrank(DEPLOYER);
        VAULT.listToken(USDT, USDT_THRESHOLD, USDT_WINDOW_CAP);
        VAULT.setTokenMinShield(USDT, USDT_MIN_SHIELD);
        vm.stopPrank();
    }

    /// @notice The limits are the vault's BNB limits in dollars, as the script's comment derives them, and within what
    ///         the vault accepts; USDT is not listed yet.
    function test_theLimits() public {
        vm.skip(skipped);
        assertEq(VAULT.largeExitThreshold(), 140 ether);
        (,, uint256 nativeCap) = VAULT.nativeWindow();
        assertEq(nativeCap, 700 ether);
        assertEq(VAULT.minShield(), 0.0015 ether);
        assertEq(USDT_WINDOW_CAP * 140, USDT_THRESHOLD * 700, "the same ratio as BNB's, five times the threshold");
        assertLe(USDT_MIN_SHIELD, USDT_THRESHOLD);
        (bool listed,,,,) = VAULT.tokenConfig(USDT);
        assertFalse(listed);
        this.checkToken();
    }

    /// @notice Listed, a USDT shield takes exactly the amount: the vault's balance grows by it and a note is made.
    function test_aUsdtShieldIsExact() public {
        vm.skip(skipped);
        _list();
        _checkAfter(VAULT);
        address user = makeAddr("user");
        deal(USDT, user, 1_000 ether);
        uint256 before = IERC20(USDT).balanceOf(address(VAULT));
        vm.startPrank(user);
        IERC20(USDT).approve(address(VAULT), 1_000 ether);
        vm.recordLogs();
        VAULT.shieldToken(USDT, 1_000 ether, 0xabc, VaultFixture.noteCiphertext());
        vm.stopPrank();
        assertEq(IERC20(USDT).balanceOf(address(VAULT)), before + 1_000 ether);
        assertEq(IERC20(USDT).balanceOf(user), 0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool shielded;
        for (uint256 k; k < logs.length; ++k) {
            if (
                logs[k].emitter == address(VAULT)
                    && logs[k].topics[0] == keccak256("TokenShielded(address,address,uint256,uint256)")
            ) shielded = true;
        }
        assertTrue(shielded);

        deal(USDT, user, 1 ether);
        vm.startPrank(user);
        IERC20(USDT).approve(address(VAULT), 1 ether);
        vm.expectRevert(PrivateVault.AmountBelowMinimum.selector);
        VAULT.shieldToken(USDT, 0.65 ether, 0xabc, VaultFixture.noteCiphertext());
        vm.stopPrank();
    }

    function test_onlyTheAdminLists() public {
        vm.skip(skipped);
        vm.expectRevert();
        vm.prank(makeAddr("stranger"));
        VAULT.listToken(USDT, USDT_THRESHOLD, USDT_WINDOW_CAP);
    }

    /// @notice `run()` from the admin lists USDT and records it; `verify()` reads the same from the chain. Run again,
    ///         it sets the same limits on the listed token.
    function test_runThenVerify() public {
        vm.skip(skipped);
        bytes32 adminRole = VAULT.DEFAULT_ADMIN_ROLE();
        vm.startPrank(DEPLOYER);
        VAULT.grantRole(adminRole, address(this));
        VAULT.grantRole(adminRole, DEFAULT_SENDER);
        vm.stopPrank();

        this.run();
        this.verify();
        string memory record = vm.readFile(_recordPath());
        assertEq(vm.parseJsonAddress(record, ".token"), USDT);
        assertEq(vm.parseJsonAddress(record, ".vault"), address(VAULT));
        assertEq(vm.parseUint(vm.parseJsonString(record, ".threshold")), USDT_THRESHOLD);
        assertEq(vm.parseUint(vm.parseJsonString(record, ".windowCap")), USDT_WINDOW_CAP);
        assertEq(vm.parseUint(vm.parseJsonString(record, ".minShield")), USDT_MIN_SHIELD);
        this.run();
        this.verify();
        vm.removeFile(_recordPath());
    }

    function test_verifyRefusesAnUnlistedToken() public {
        vm.skip(skipped);
        vm.expectRevert(bytes("after: USDT is not open"));
        this.verify();
    }
}
