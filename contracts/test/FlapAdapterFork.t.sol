// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {FlapAdapter} from "../src/terminal/FlapAdapter.sol";
import {
    FlapPoolState,
    IFlapPortal,
    IFlapTaxTokenV3,
    IPancakeV2Factory,
    IPancakeV2Pair,
    IWBNB
} from "../src/interfaces/IFlap.sol";

/// @dev Flap's and PancakeSwap's addresses on BNB Chain, and live launches at FORK_BLOCK (read on 2026-12-16).
abstract contract FlapForkBase is Test {
    /// @dev A block read on 2026-12-16, so the launches below are where these tests expect them. FLAP_FORK_BLOCK moves it.
    uint256 constant FORK_BLOCK = 139_686_549;

    address constant PORTAL = 0xe2cE6ab80874Fa9Fa2aAE65D277Dd6B8e65C9De0;
    address constant TAX_TOKEN_V3 = 0x024f18294970B5c76c0691b87f138A0317156422;
    address constant PANCAKE_V2_FACTORY = 0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73;
    address constant WBNB = 0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c;

    /// @dev STEALTH: migrated, on its PancakeSwap V2 pair, 1% buy and 1% sell, TaxEnforcedAntiFarmer.
    address constant STEALTH = 0xDD7C7E365709b68f0223347298a2f2623bFf7777;
    address constant STEALTH_PAIR = 0xd0D7852fE596E03516788274d5107768EF9C9437;
    /// @dev A Tax Token V3 on the curve against native BNB, 1% tax.
    address constant ON_CURVE = 0x6ac94D027e9B450fDdA06C16Cf3B73aBBef27777;
    /// @dev A Tax Token V3 on the curve with 622.6M of its 800M sold: a 20 BNB buy crosses the graduation.
    address constant NEAR_GRADUATION = 0xDbdE53fC9F63903f97668ccCc4dd53E41D467777;
    /// @dev A Tax Token V3 quoted in another token than BNB.
    address constant OTHER_QUOTE = 0x5647706F563e7788E71cf5C2A4cf7bb4c74a7777;
    /// @dev A Flap token of another version (7, no tax, migrating to PancakeSwap Infinity).
    address constant VERSION_7 = 0x796cdAb2c98e80AE6B4c00e191B754dE84A48888;

    bool forked;

    function _fork() internal {
        if (vm.envOr("SKIP_FORK", false)) return;
        vm.createSelectFork(
            vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com")), vm.envOr("FLAP_FORK_BLOCK", FORK_BLOCK)
        );
        forked = true;
    }

    function _newAdapter(address upgrader) internal returns (FlapAdapter) {
        FlapAdapter impl =
            new FlapAdapter(IFlapPortal(PORTAL), IPancakeV2Factory(PANCAKE_V2_FACTORY), IWBNB(WBNB), TAX_TOKEN_V3);
        bytes memory init = abi.encodeCall(FlapAdapter.initialize, (upgrader));
        return FlapAdapter(payable(address(new ERC1967Proxy(address(impl), init))));
    }
}

/// @notice FlapAdapter against Flap's live Portal and launches and PancakeSwap's live pairs, on a fork of BNB Chain.
///         Reads BSC_RPC (an archive node: the fork is pinned) and is skipped with SKIP_FORK=true.
contract FlapAdapterForkTest is FlapForkBase {
    FlapAdapter adapter;
    address upgrader = makeAddr("upgrader");
    address to = makeAddr("to");

    function setUp() public {
        _fork();
        if (!forked) return;
        adapter = _newAdapter(upgrader);
        vm.deal(address(this), 1_000 ether);
    }

    modifier onFork() {
        if (!forked) return;
        _;
    }

    /// @dev `adapter.quote`, with whatever it touches undone.
    function _quote(address token, bool isBuy, uint256 amountIn) internal returns (uint256 out) {
        uint256 snap = vm.snapshotState();
        out = adapter.quote(token, isBuy, amountIn);
        vm.revertToState(snap);
    }

    /// @dev `amount` of `token` held by the adapter, bought on its venue for `to`, then moved to the adapter.
    function _holdOnAdapter(address token, uint256 bnb) internal returns (uint256 amount) {
        amount = adapter.swap{value: bnb}(token, true, bnb, 1, to);
        vm.prank(to);
        IERC20(token).transfer(address(adapter), amount);
    }

    // --------------------------------------------------------------
    // Which tokens
    // --------------------------------------------------------------

    function test_listsAMigratedLaunch() public onFork {
        (bool ok, uint256 threshold, uint256 windowCap) = adapter.listing(STEALTH);
        assertTrue(ok);
        assertEq(threshold, 5_000_000 ether);
        assertEq(windowCap, 25_000_000 ether);
        assertEq(uint8(IFlapTaxTokenV3(STEALTH).state()), uint8(FlapPoolState.TaxEnforcedAntiFarmer));
    }

    function test_listsALaunchOnTheCurve() public onFork {
        (bool ok,,) = adapter.listing(ON_CURVE);
        assertTrue(ok);
    }

    function test_refusesALaunchQuotedInAnotherToken() public onFork {
        (bool ok,,) = adapter.listing(OTHER_QUOTE);
        assertFalse(ok);
    }

    function test_refusesAnotherFlapVersion() public onFork {
        (bool ok,,) = adapter.listing(VERSION_7);
        assertFalse(ok);
    }

    function test_refusesTokensThatAreNotLaunches() public onFork {
        (bool ok,,) = adapter.listing(WBNB);
        assertFalse(ok);
        (ok,,) = adapter.listing(address(0));
        assertFalse(ok);
        (ok,,) = adapter.listing(makeAddr("eoa"));
        assertFalse(ok);
    }

    /// @notice The clone's code at an address the Portal never launched: no record, no listing.
    function test_refusesACopyOfTheCloneCode() public onFork {
        address fake = makeAddr("fake");
        vm.etch(fake, STEALTH.code);
        assertEq(fake.codehash, STEALTH.codehash);
        (bool ok,,) = adapter.listing(fake);
        assertFalse(ok);
        vm.expectRevert(abi.encodeWithSelector(FlapAdapter.NotAFlapLaunch.selector, fake));
        adapter.swap{value: 1 ether}(fake, true, 1 ether, 1, to);
    }

    /// @notice A migration under way is no venue.
    function test_refusesATokenWhileMigrating() public onFork {
        vm.mockCall(STEALTH, abi.encodeCall(IFlapTaxTokenV3.state, ()), abi.encode(FlapPoolState.Migrating));
        (bool ok,,) = adapter.listing(STEALTH);
        assertFalse(ok);
    }

    /// @notice A pair that is not the token's main pool is not traded.
    function test_refusesAMainPoolThatIsNotThePair() public onFork {
        vm.mockCall(STEALTH, abi.encodeCall(IFlapTaxTokenV3.mainPool, ()), abi.encode(makeAddr("elsewhere")));
        (bool ok,,) = adapter.listing(STEALTH);
        assertFalse(ok);
    }

    // --------------------------------------------------------------
    // On the curve, through the Portal
    // --------------------------------------------------------------

    function test_curveBuyPaysItsQuote() public onFork {
        uint256 q = _quote(ON_CURVE, true, 0.1 ether);
        assertGt(q, 0);
        uint256 out = adapter.swap{value: 0.1 ether}(ON_CURVE, true, 0.1 ether, q, to);
        assertEq(out, q);
        assertEq(IERC20(ON_CURVE).balanceOf(to), q);
        _assertHoldsNothing(ON_CURVE);
    }

    function test_curveSellPaysItsQuote() public onFork {
        uint256 amount = _holdOnAdapter(ON_CURVE, 0.1 ether);
        uint256 q = _quote(ON_CURVE, false, amount);
        assertGt(q, 0);
        uint256 before = to.balance;
        uint256 out = adapter.swap(ON_CURVE, false, amount, q, to);
        assertEq(out, q);
        assertEq(to.balance - before, q);
        assertEq(IERC20(ON_CURVE).allowance(address(adapter), PORTAL), 0, "no allowance left");
        _assertHoldsNothing(ON_CURVE);
    }

    /// @notice A buy that would cross the graduation is filled in part by the Portal: the quote refuses it, the swap
    ///         reverts, and a buy below it goes through.
    function test_aBuyCrossingTheGraduationIsRefused() public onFork {
        vm.expectPartialRevert(FlapAdapter.WouldGraduate.selector);
        adapter.quote(NEAR_GRADUATION, true, 20 ether);
        vm.expectPartialRevert(FlapAdapter.IncompleteFill.selector);
        adapter.swap{value: 20 ether}(NEAR_GRADUATION, true, 20 ether, 1, to);
        assertEq(IERC20(NEAR_GRADUATION).balanceOf(to), 0);
        uint256 out = adapter.swap{value: 1 ether}(NEAR_GRADUATION, true, 1 ether, 1, to);
        assertGt(out, 0);
    }

    function test_curveBuyBelowItsMinimumReverts() public onFork {
        uint256 q = _quote(ON_CURVE, true, 0.1 ether);
        vm.expectRevert();
        adapter.swap{value: 0.1 ether}(ON_CURVE, true, 0.1 ether, q + 1, to);
    }

    // --------------------------------------------------------------
    // After migration, on the PancakeSwap V2 pair
    // --------------------------------------------------------------

    function test_pairBuyPaysItsQuote() public onFork {
        uint256 q = _quote(STEALTH, true, 0.1 ether);
        assertGt(q, 0);
        uint256 out = adapter.swap{value: 0.1 ether}(STEALTH, true, 0.1 ether, q, to);
        assertEq(out, q, "a buy is quoted exactly, tax included");
        assertEq(IERC20(STEALTH).balanceOf(to), q);
        _assertHoldsNothing(STEALTH);
    }

    /// @notice Below the token's liquidation threshold, a sale is quoted exactly, tax included.
    function test_pairSellPaysItsQuote() public onFork {
        uint256 amount = _holdOnAdapter(STEALTH, 0.05 ether);
        _assertBelowLiquidation(amount);
        uint256 q = _quote(STEALTH, false, amount);
        assertGt(q, 0);
        uint256 before = to.balance;
        uint256 out = adapter.swap(STEALTH, false, amount, q, to);
        assertEq(out, q);
        assertEq(to.balance - before, q);
        _assertHoldsNothing(STEALTH);
    }

    /// @notice A sale that first sells the token's accrued tax through the pair is quoted after that sale: the quote
    ///         runs the token's liquidation, then the swap pays it exactly.
    function test_pairSellAfterATaxLiquidation() public onFork {
        uint256 amount = _holdOnAdapter(STEALTH, 0.05 ether);
        // The token's own balance at its liquidation threshold: the sale's transfer into the pair sells it first.
        deal(STEALTH, STEALTH, 400_000 ether + 1);
        uint256 q = _quote(STEALTH, false, amount);
        (uint112 r0, uint112 r1,) = IPancakeV2Pair(STEALTH_PAIR).getReserves();
        uint256 before = to.balance;
        uint256 out = adapter.swap(STEALTH, false, amount, q, to);
        (uint112 r0After, uint112 r1After,) = IPancakeV2Pair(STEALTH_PAIR).getReserves();
        assertTrue(r0After != r0 || r1After != r1);
        assertEq(out, q, "quoted after the liquidation");
        assertEq(to.balance - before, out);
        assertLt(IERC20(STEALTH).balanceOf(STEALTH), 400_000 ether, "the tax was liquidated");
        _assertHoldsNothing(STEALTH);
    }

    /// @notice Once the tax has expired, the sale's transfer turns the token tax-free first: the quote charges no tax.
    function test_aSaleAfterTheTaxExpiredIsQuotedTaxFree() public onFork {
        uint256 amount = _holdOnAdapter(STEALTH, 0.05 ether);
        vm.warp(block.timestamp + 200 * 365 days);
        uint256 q = _quote(STEALTH, false, amount);
        uint256 out = adapter.swap(STEALTH, false, amount, q, to);
        assertEq(out, q, "quoted tax-free");
        assertEq(uint8(IFlapTaxTokenV3(STEALTH).state()), uint8(FlapPoolState.TaxFree));
    }

    /// @notice `quoteSale` runs the token's logic and always reverts; nobody but the adapter may call it.
    function test_quoteSaleIsTheAdaptersOwn() public onFork {
        vm.expectRevert(FlapAdapter.NotSelf.selector);
        adapter.quoteSale(STEALTH, IPancakeV2Pair(STEALTH_PAIR), false, 1 ether);
    }

    /// @notice Review finding R1: tokens sent to the token contract (a plain transfer, untaxed) are sold through the pair
    ///         by the next transfer into it, right before the sale's own tokens land. The quote must include that sale,
    ///         or an attacker's donation makes every sale's minimum unreachable and each one is refunded at the user's gas.
    function test_aSaleIsQuotedAfterTheTaxLiquidationItTriggers() public onFork {
        uint256 amount = _holdOnAdapter(STEALTH, 1 ether);
        // About 10 BNB of STEALTH donated to the token contract by an attacker.
        deal(STEALTH, address(this), 50_000_000 ether);
        IERC20(STEALTH).transfer(STEALTH, 50_000_000 ether);
        uint256 q = _quote(STEALTH, false, amount);
        uint256 out = adapter.swap(STEALTH, false, amount, 1, to);
        assertEq(out, q, "the quote is what the sale pays");
    }

    function test_pairBuyBelowItsMinimumReverts() public onFork {
        uint256 q = _quote(STEALTH, true, 0.1 ether);
        vm.expectRevert(abi.encodeWithSelector(FlapAdapter.BelowMinOut.selector, q, q + 1));
        adapter.swap{value: 0.1 ether}(STEALTH, true, 0.1 ether, q + 1, to);
    }

    function test_pairSellBelowItsMinimumReverts() public onFork {
        uint256 amount = _holdOnAdapter(STEALTH, 0.05 ether);
        uint256 q = _quote(STEALTH, false, amount);
        vm.expectRevert(abi.encodeWithSelector(FlapAdapter.BelowMinOut.selector, q, q + 1));
        adapter.swap(STEALTH, false, amount, q + 1, to);
    }

    /// @notice WBNB someone left in the pair goes to the buyer: the adapter reads what the pair received.
    function test_aDonationToThePairOnlyHelpsTheBuyer() public onFork {
        uint256 q = _quote(STEALTH, true, 0.1 ether);
        IWBNB(WBNB).deposit{value: 0.01 ether}();
        IWBNB(WBNB).transfer(STEALTH_PAIR, 0.01 ether);
        uint256 out = adapter.swap{value: 0.1 ether}(STEALTH, true, 0.1 ether, q, to);
        assertGt(out, q);
    }

    // --------------------------------------------------------------
    // Calls
    // --------------------------------------------------------------

    function test_refusesAValueThatIsNotTheBuy() public onFork {
        vm.expectRevert(FlapAdapter.WrongValue.selector);
        adapter.swap{value: 1 ether}(STEALTH, true, 2 ether, 1, to);
        vm.expectRevert(FlapAdapter.WrongValue.selector);
        adapter.swap{value: 1 ether}(STEALTH, false, 1 ether, 1, to);
    }

    function test_refusesZeroAmountAndZeroRecipient() public onFork {
        vm.expectRevert(FlapAdapter.ZeroAmount.selector);
        adapter.swap(STEALTH, true, 0, 1, to);
        vm.expectRevert(FlapAdapter.ZeroAddress.selector);
        adapter.swap{value: 1 ether}(STEALTH, true, 1 ether, 1, address(0));
    }

    function test_refusesBnbFromAnyoneElse() public onFork {
        address stranger = makeAddr("stranger");
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        (bool ok,) = address(adapter).call{value: 1 ether}("");
        assertFalse(ok);
    }

    function test_quoteRefusesANonLaunch() public onFork {
        vm.expectRevert(abi.encodeWithSelector(FlapAdapter.NotAFlapLaunch.selector, WBNB));
        adapter.quote(WBNB, true, 1 ether);
    }

    // --------------------------------------------------------------
    // Upgrades
    // --------------------------------------------------------------

    function test_onlyTheUpgraderUpgrades() public onFork {
        FlapAdapter next =
            new FlapAdapter(IFlapPortal(PORTAL), IPancakeV2Factory(PANCAKE_V2_FACTORY), IWBNB(WBNB), TAX_TOKEN_V3);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, address(this), adapter.UPGRADER_ROLE()
            )
        );
        adapter.upgradeToAndCall(address(next), "");
        vm.prank(upgrader);
        adapter.upgradeToAndCall(address(next), "");
        bytes32 slot = vm.load(address(adapter), 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc);
        assertEq(address(uint160(uint256(slot))), address(next));
    }

    function test_theUpgraderRoleIsItsOwnAdmin() public onFork {
        assertEq(adapter.getRoleAdmin(adapter.UPGRADER_ROLE()), adapter.UPGRADER_ROLE());
        assertFalse(adapter.hasRole(adapter.DEFAULT_ADMIN_ROLE(), upgrader));
        assertFalse(adapter.hasRole(adapter.DEFAULT_ADMIN_ROLE(), address(this)));
    }

    function test_initializesOnce() public onFork {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        adapter.initialize(address(this));
        FlapAdapter impl =
            new FlapAdapter(IFlapPortal(PORTAL), IPancakeV2Factory(PANCAKE_V2_FACTORY), IWBNB(WBNB), TAX_TOKEN_V3);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(address(this));
    }

    function test_pinsTheCloneOfTheImplementation() public onFork {
        assertEq(adapter.launchCodeHash(), STEALTH.codehash);
        assertEq(adapter.launchCodeHash(), ON_CURVE.codehash);
    }

    // --------------------------------------------------------------
    // Helpers
    // --------------------------------------------------------------

    function _assertHoldsNothing(address token) internal view {
        assertEq(address(adapter).balance, 0, "no BNB left");
        assertEq(IERC20(token).balanceOf(address(adapter)), 0, "no token left");
        assertEq(IERC20(WBNB).balanceOf(address(adapter)), 0, "no WBNB left");
    }

    /// @dev The token's own balance, after this sale's tax, stays below its liquidation threshold.
    function _assertBelowLiquidation(uint256 amount) internal view {
        (bool ok, bytes memory ret) = STEALTH.staticcall(abi.encodeWithSignature("liquidationThreshold()"));
        assertTrue(ok);
        assertLt(IERC20(STEALTH).balanceOf(STEALTH) + amount / 100, abi.decode(ret, (uint256)));
    }

    receive() external payable {}
}
