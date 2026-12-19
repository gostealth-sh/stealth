// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";

import {IVenueAdapter} from "../src/terminal/IVenueAdapter.sol";
import {TerminalRouter} from "../src/terminal/TerminalRouter.sol";
import {MockAdapter} from "./mocks/MockAdapter.sol";
import {MockERC20} from "./mocks/MockTokens.sol";

/// @dev A later implementation, to exercise upgrades: it keeps the storage and answers one more call.
contract TerminalRouterNext is TerminalRouter {
    function version() external pure returns (uint256) {
        return 2;
    }
}

/// @dev An adapter whose `listing` reverts, as an adapter does when the launchpad contract it reads reverts.
contract RevertingListingAdapter is IVenueAdapter {
    function listing(address) external pure returns (bool, uint256, uint256) {
        revert("launchpad read reverted");
    }

    function swap(address, bool, uint256, uint256, address) external payable returns (uint256) {
        revert("unused");
    }

    function quote(address, bool, uint256) external pure returns (uint256) {
        revert("unused");
    }
}

/// @notice The router alone, with mock adapters: who may swap, which adapter a token goes to, and who may change it.
contract TerminalRouterTest is Test {
    TerminalRouter router;
    MockAdapter adapter;
    MockAdapter second;
    MockERC20 token;
    address vault = makeAddr("vault");
    address admin = makeAddr("admin");
    address upgrader = makeAddr("upgrader");
    address stranger = makeAddr("stranger");

    function setUp() public {
        router = _deploy(vault, admin, upgrader);
        adapter = new MockAdapter();
        second = new MockAdapter();
        token = new MockERC20();
        adapter.setListed(address(token), true);
        vm.prank(admin);
        router.addAdapter(adapter);
        vm.deal(vault, 100 ether);
        vm.deal(address(adapter), 100 ether);
    }

    function _deploy(address vault_, address admin_, address upgrader_) internal returns (TerminalRouter) {
        bytes memory init = abi.encodeCall(TerminalRouter.initialize, (vault_, admin_, upgrader_));
        return TerminalRouter(payable(address(new ERC1967Proxy(address(new TerminalRouter()), init))));
    }

    function _denied(address account, bytes32 role) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, account, role);
    }

    // --------------------------------------------------------------
    // Swaps
    // --------------------------------------------------------------

    function test_aBuyPaysTheVault() public {
        vm.prank(vault);
        uint256 out = router.swap{value: 2 ether}(address(0), 2 ether, address(token), 2 ether);
        assertEq(out, 2 ether);
        assertEq(token.balanceOf(vault), 2 ether);
        assertEq(address(router).balance, 0);
        assertEq(address(adapter).balance, 102 ether);
    }

    function test_aSellHandsTheTokenToTheAdapterAndPaysTheVault() public {
        token.mint(address(router), 3 ether);
        uint256 balance = vault.balance;
        vm.prank(vault);
        uint256 out = router.swap(address(token), 3 ether, address(0), 3 ether);
        assertEq(out, 3 ether);
        assertEq(vault.balance, balance + 3 ether);
        assertEq(token.balanceOf(address(router)), 0);
        assertEq(token.balanceOf(address(adapter)), 3 ether);
    }

    function test_onlyTheVaultMaySwap() public {
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        vm.expectRevert(TerminalRouter.NotVault.selector);
        router.swap{value: 1 ether}(address(0), 1 ether, address(token), 0);
    }

    function test_refusesTokenToToken() public {
        address other = address(new MockERC20());
        vm.prank(vault);
        vm.expectRevert(TerminalRouter.NotOneNativeSide.selector);
        router.swap(address(token), 1 ether, other, 0);
    }

    function test_refusesHypeToHype() public {
        vm.prank(vault);
        vm.expectRevert(TerminalRouter.NotOneNativeSide.selector);
        router.swap{value: 1 ether}(address(0), 1 ether, address(0), 0);
    }

    function test_refusesTheWrongValue() public {
        vm.startPrank(vault);
        vm.expectRevert(TerminalRouter.WrongValue.selector);
        router.swap{value: 1 ether}(address(0), 2 ether, address(token), 0);
        vm.expectRevert(TerminalRouter.WrongValue.selector);
        router.swap{value: 1 ether}(address(token), 1 ether, address(0), 0);
        vm.stopPrank();
    }

    function test_refusesATokenNoAdapterRecognises() public {
        address unknown = address(new MockERC20());
        vm.prank(vault);
        vm.expectRevert(abi.encodeWithSelector(TerminalRouter.NoAdapter.selector, unknown));
        router.swap{value: 1 ether}(address(0), 1 ether, unknown, 0);
    }

    function test_anAdapterFailureRevertsTheSwap() public {
        adapter.setFailing(true);
        vm.prank(vault);
        vm.expectRevert(MockAdapter.Failing.selector);
        router.swap{value: 1 ether}(address(0), 1 ether, address(token), 0);
    }

    function test_quoteAsksTheTokensAdapter() public {
        adapter.setRate(5_000);
        assertEq(router.quote(address(0), 4 ether, address(token)), 2 ether);
        assertEq(router.quote(address(token), 4 ether, address(0)), 2 ether);
        vm.expectRevert(TerminalRouter.NotOneNativeSide.selector);
        router.quote(address(0), 1 ether, address(0));
        address unknown = address(new MockERC20());
        vm.expectRevert(abi.encodeWithSelector(TerminalRouter.NoAdapter.selector, unknown));
        router.quote(address(0), 1 ether, unknown);
    }

    // --------------------------------------------------------------
    // Which adapter
    // --------------------------------------------------------------

    function test_picksTheFirstAdapterThatRecognisesTheToken() public {
        address onlySecond = address(new MockERC20());
        second.setListed(onlySecond, true);
        second.setListed(address(token), true);
        vm.prank(admin);
        router.addAdapter(second);

        assertEq(address(router.adapterOf(address(token))), address(adapter), "both recognise it: the first");
        assertEq(address(router.adapterOf(onlySecond)), address(second));
        assertEq(address(router.adapterOf(stranger)), address(0));
    }

    function test_listingIsTheAnswerOfTheAdapterThatRecognisesTheToken() public {
        address onlySecond = address(new MockERC20());
        second.setListed(onlySecond, true);
        second.setLimits(7, 9);
        vm.prank(admin);
        router.addAdapter(second);

        (bool ok, uint256 threshold, uint256 cap) = router.listing(onlySecond);
        assertTrue(ok);
        assertEq(threshold, 7);
        assertEq(cap, 9);

        (ok, threshold, cap) = router.listing(address(token));
        assertTrue(ok);
        assertEq(threshold, adapter.threshold());
        assertEq(cap, adapter.windowCap());
    }

    function test_anAdapterWhoseListingRevertsDoesNotHideTheAdaptersAfterIt() public {
        TerminalRouter r = _deploy(vault, admin, upgrader);
        second.setListed(address(token), true);
        second.setLimits(7, 9);
        vm.startPrank(admin);
        r.addAdapter(new RevertingListingAdapter());
        r.addAdapter(second);
        vm.stopPrank();

        assertEq(address(r.adapterOf(address(token))), address(second));
        (bool ok, uint256 threshold, uint256 cap) = r.listing(address(token));
        assertTrue(ok);
        assertEq(threshold, 7);
        assertEq(cap, 9);
        assertEq(address(r.adapterOf(stranger)), address(0), "a token no adapter recognises: none");
    }

    function test_listingIsFalseWhenNoneRecognises() public view {
        (bool ok, uint256 threshold, uint256 cap) = router.listing(stranger);
        assertFalse(ok);
        assertEq(threshold, 0);
        assertEq(cap, 0);
    }

    function test_listingIsFalseWithNoAdapters() public {
        TerminalRouter empty = _deploy(vault, admin, upgrader);
        (bool ok,,) = empty.listing(address(token));
        assertFalse(ok);
    }

    // --------------------------------------------------------------
    // Admin
    // --------------------------------------------------------------

    function test_onlyTheAdminChangesAdapters() public {
        bytes32 role = router.DEFAULT_ADMIN_ROLE();
        vm.startPrank(upgrader);
        vm.expectRevert(_denied(upgrader, role));
        router.addAdapter(second);
        vm.expectRevert(_denied(upgrader, role));
        router.removeAdapter(adapter);
        vm.stopPrank();
    }

    function test_addAdapterRefusesZeroAndDuplicates() public {
        vm.startPrank(admin);
        vm.expectRevert(TerminalRouter.ZeroAddress.selector);
        router.addAdapter(IVenueAdapter(address(0)));
        vm.expectRevert(TerminalRouter.AdapterAlreadyAdded.selector);
        router.addAdapter(adapter);
        vm.stopPrank();
    }

    function test_removeAdapterKeepsTheOrderOfTheOthers() public {
        MockAdapter third = new MockAdapter();
        vm.startPrank(admin);
        router.addAdapter(second);
        router.addAdapter(third);
        router.removeAdapter(second);
        vm.expectRevert(TerminalRouter.AdapterNotFound.selector);
        router.removeAdapter(second);
        vm.stopPrank();

        IVenueAdapter[] memory list = router.adapters();
        assertEq(list.length, 2);
        assertEq(address(list[0]), address(adapter));
        assertEq(address(list[1]), address(third));
    }

    function test_aRemovedAdapterNoLongerSwaps() public {
        vm.prank(admin);
        router.removeAdapter(adapter);
        vm.prank(vault);
        vm.expectRevert(abi.encodeWithSelector(TerminalRouter.NoAdapter.selector, address(token)));
        router.swap{value: 1 ether}(address(0), 1 ether, address(token), 0);
    }

    function test_adapterChangesEmitEvents() public {
        vm.startPrank(admin);
        vm.expectEmit(address(router));
        emit TerminalRouter.AdapterAdded(address(second));
        router.addAdapter(second);
        vm.expectEmit(address(router));
        emit TerminalRouter.AdapterRemoved(address(second));
        router.removeAdapter(second);
        vm.stopPrank();
    }

    // --------------------------------------------------------------
    // Initialisation and upgrades
    // --------------------------------------------------------------

    function test_initializeSetsTheRoles() public view {
        assertEq(router.vault(), vault);
        assertTrue(router.hasRole(router.DEFAULT_ADMIN_ROLE(), admin));
        assertTrue(router.hasRole(router.UPGRADER_ROLE(), upgrader));
        assertFalse(router.hasRole(router.UPGRADER_ROLE(), admin), "the two roles can sit on separate keys");
        assertFalse(router.hasRole(router.DEFAULT_ADMIN_ROLE(), upgrader));
    }

    /// @notice Only an upgrader grants or revokes the upgrader role: the admin cannot make itself one.
    function test_onlyAnUpgraderGrantsTheUpgraderRole() public {
        bytes32 role = router.UPGRADER_ROLE();
        assertEq(router.getRoleAdmin(role), role);
        vm.prank(admin);
        vm.expectRevert(_denied(admin, role));
        router.grantRole(role, admin);
        vm.prank(admin);
        vm.expectRevert(_denied(admin, role));
        router.revokeRole(role, upgrader);

        vm.prank(upgrader);
        router.grantRole(role, stranger);
        assertTrue(router.hasRole(role, stranger));
    }

    function test_initializeRefusesZero() public {
        TerminalRouter impl = new TerminalRouter();
        vm.expectRevert(TerminalRouter.ZeroAddress.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(TerminalRouter.initialize, (address(0), admin, upgrader)));
        vm.expectRevert(TerminalRouter.ZeroAddress.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(TerminalRouter.initialize, (vault, address(0), upgrader)));
        vm.expectRevert(TerminalRouter.ZeroAddress.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(TerminalRouter.initialize, (vault, admin, address(0))));
    }

    function test_theImplementationCannotBeInitialised() public {
        TerminalRouter impl = new TerminalRouter();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(vault, admin, upgrader);
    }

    function test_theProxyCannotBeInitialisedTwice() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        router.initialize(stranger, stranger, stranger);
    }

    function test_onlyTheUpgraderUpgrades() public {
        TerminalRouterNext next = new TerminalRouterNext();
        bytes32 role = router.UPGRADER_ROLE();
        vm.prank(admin);
        vm.expectRevert(_denied(admin, role));
        router.upgradeToAndCall(address(next), "");
        vm.prank(stranger);
        vm.expectRevert(_denied(stranger, role));
        router.upgradeToAndCall(address(next), "");

        vm.prank(upgrader);
        router.upgradeToAndCall(address(next), "");
        assertEq(TerminalRouterNext(payable(address(router))).version(), 2);
    }

    function test_anUpgradeKeepsTheStorage() public {
        TerminalRouterNext next = new TerminalRouterNext();
        vm.prank(upgrader);
        router.upgradeToAndCall(address(next), "");
        assertEq(router.vault(), vault);
        assertEq(address(router.adapterOf(address(token))), address(adapter));
        assertTrue(router.hasRole(router.DEFAULT_ADMIN_ROLE(), admin));
        vm.prank(vault);
        assertEq(router.swap{value: 1 ether}(address(0), 1 ether, address(token), 0), 1 ether);
    }
}
