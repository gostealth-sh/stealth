// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

import {StealthBurner} from "../src/burner/StealthBurner.sol";
import {FlapPoolState, IPancakeV2Factory, IWBNB} from "../src/interfaces/IFlap.sol";
import {MockFlapToken, MockPancakeFactory, MockPancakePair, MockWBNB} from "./mocks/MockFlap.sol";

/// @notice StealthBurner on a mock Flap token and PancakeSwap V2 pair: construction against the token's main pool, the
///         roles (only the keeper buys), the limits, no buy before the token leaves the bonding curve, the halving of a
///         buy a thin pair would fill too dearly, a token that taxes more than it says, and the burn to the dead
///         address. Buying a real Flap token on its real pair is in StealthBurnerFork.t.sol.
contract StealthBurnerTest is Test {
    event Burned(uint256 bnbSpent, uint256 tokensBurned);
    event HeldBurned(uint256 amount);

    address constant DEAD = 0x000000000000000000000000000000000000dEaD;
    /// @dev 10,000 STEALTH per BNB at the default pair's reserves, less its 0.25% fee, the 3% buy tax and about 1%.
    uint256 constant MIN_PRICE = 9600 ether;

    address admin = makeAddr("admin");
    address guardian = makeAddr("guardian");
    address upgrader = makeAddr("upgrader");
    address keeper = makeAddr("keeper");

    MockWBNB wbnb;
    MockPancakeFactory factory;
    MockFlapToken stealth_;
    MockPancakePair pair;
    StealthBurner impl;
    StealthBurner burner;

    function setUp() public {
        // Past the first BUY_INTERVAL (lastBuyAt starts at 0).
        vm.warp(1 days);
        wbnb = new MockWBNB();
        factory = new MockPancakeFactory();
        (stealth_, pair) = _launch(100 ether, 1_000_000 ether);
        impl = _impl(address(stealth_));
        burner = _proxy(impl);
    }

    /// @dev A migrated token with a 3% buy and 5% sell tax, on a pair seeded with `bnb` and `tokens`.
    function _launch(uint256 bnb, uint256 tokens) internal returns (MockFlapToken t, MockPancakePair p) {
        t = new MockFlapToken(address(wbnb));
        p = MockPancakePair(factory.createPair(address(t), address(wbnb)));
        t.setMainPool(address(p));
        t.setTax(300, 500);
        t.setState(FlapPoolState.TaxEnforcedAntiFarmer);
        if (bnb != 0) {
            t.mint(address(p), tokens);
            vm.deal(address(this), bnb);
            wbnb.deposit{value: bnb}();
            wbnb.transfer(address(p), bnb);
            p.sync();
        }
    }

    function _impl(address token) internal returns (StealthBurner) {
        return new StealthBurner(IPancakeV2Factory(address(factory)), IWBNB(address(wbnb)), token);
    }

    function _proxy(StealthBurner i) internal returns (StealthBurner b) {
        b = StealthBurner(
            payable(new ERC1967Proxy(
                    address(i), abi.encodeCall(StealthBurner.initialize, (admin, upgrader, guardian, keeper))
                ))
        );
    }

    function _buy(StealthBurner b, uint256 minPrice) internal returns (uint256 spent, uint256 burned) {
        vm.prank(keeper);
        return b.buy(minPrice);
    }

    function _send(StealthBurner b, uint256 amount) internal {
        vm.deal(address(this), amount);
        (bool ok,) = address(b).call{value: amount}("");
        assertTrue(ok);
    }

    /// @dev STEALTH delivered per BNB for a buy of `bnb` now, 1e18 scale.
    function _price(StealthBurner b, uint256 bnb) internal view returns (uint256) {
        return b.quote(bnb) * 1e18 / bnb;
    }

    // --------------------------------------------------------------
    // Construction
    // --------------------------------------------------------------

    function test_initializedOnce() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        burner.initialize(admin, upgrader, guardian, keeper);
        assertTrue(burner.hasRole(burner.DEFAULT_ADMIN_ROLE(), admin));
        assertTrue(burner.hasRole(burner.UPGRADER_ROLE(), upgrader));
        assertTrue(burner.hasRole(burner.GUARDIAN_ROLE(), guardian));
        assertTrue(burner.hasRole(burner.KEEPER_ROLE(), keeper));
        assertEq(address(burner.token()), address(stealth_));
        assertEq(address(burner.pair()), address(pair));
        assertEq(address(burner.wbnb()), address(wbnb));
    }

    function test_implementationCannotBeInitialized() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(admin, upgrader, guardian, keeper);
    }

    function test_initializeRefusesZeroRoles() public {
        address[4] memory r = [admin, upgrader, guardian, keeper];
        for (uint256 i; i < 4; ++i) {
            address[4] memory a = r;
            a[i] = address(0);
            vm.expectRevert(StealthBurner.ZeroAddress.selector);
            new ERC1967Proxy(address(impl), abi.encodeCall(StealthBurner.initialize, (a[0], a[1], a[2], a[3])));
        }
    }

    function test_refusesZeroAddresses() public {
        vm.expectRevert(StealthBurner.ZeroAddress.selector);
        new StealthBurner(IPancakeV2Factory(address(0)), IWBNB(address(wbnb)), address(stealth_));
        vm.expectRevert(StealthBurner.ZeroAddress.selector);
        new StealthBurner(IPancakeV2Factory(address(factory)), IWBNB(address(0)), address(stealth_));
        vm.expectRevert(StealthBurner.ZeroAddress.selector);
        new StealthBurner(IPancakeV2Factory(address(factory)), IWBNB(address(wbnb)), address(0));
    }

    function test_refusesATokenQuotedInAnotherToken() public {
        stealth_.setQuoteToken(makeAddr("usdt"));
        vm.expectRevert(StealthBurner.NotAFlapPair.selector);
        _impl(address(stealth_));
    }

    function test_refusesATokenWhoseMainPoolIsNotThePair() public {
        stealth_.setMainPool(makeAddr("elsewhere"));
        vm.expectRevert(StealthBurner.NotAFlapPair.selector);
        _impl(address(stealth_));
    }

    function test_refusesATokenWithNoPair() public {
        MockFlapToken t = new MockFlapToken(address(wbnb));
        vm.expectRevert(StealthBurner.NotAFlapPair.selector);
        _impl(address(t));
    }

    /// @notice A factory that names a pair another factory made is refused: the pair's own `factory` must match.
    function test_refusesAPairOfAnotherFactory() public {
        MockPancakeFactory other = new MockPancakeFactory();
        other.setPair(address(stealth_), address(wbnb), address(pair));
        vm.expectRevert(StealthBurner.NotAFlapPair.selector);
        new StealthBurner(IPancakeV2Factory(address(other)), IWBNB(address(wbnb)), address(stealth_));
    }

    /// @notice A pair of the token and something else, named by the factory as the WBNB pair, is refused.
    function test_refusesAPairOfOtherTokens() public {
        MockFlapToken t = new MockFlapToken(address(wbnb));
        address wrong = factory.createPair(address(t), makeAddr("usdt"));
        factory.setPair(address(t), address(wbnb), wrong);
        t.setMainPool(wrong);
        vm.expectRevert(StealthBurner.NotAFlapPair.selector);
        _impl(address(t));
    }

    // --------------------------------------------------------------
    // Buying
    // --------------------------------------------------------------

    function test_onlyTheKeeperBuys() public {
        _send(burner, 1 ether);
        bytes32 role = burner.KEEPER_ROLE();
        address[4] memory others = [address(this), admin, guardian, upgrader];
        for (uint256 i; i < others.length; ++i) {
            vm.prank(others[i]);
            vm.expectRevert(
                abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, others[i], role)
            );
            burner.buy(MIN_PRICE);
        }
    }

    function test_aZeroMinimumIsRefused() public {
        _send(burner, 1 ether);
        vm.prank(keeper);
        vm.expectRevert(StealthBurner.ZeroMinPrice.selector);
        burner.buy(0);
    }

    /// @notice A buy spends MAX_BUY, takes what the pair gives less the buy tax, and sends all of it to the dead address.
    function test_aBuyBurnsToTheDeadAddress() public {
        _send(burner, 1 ether);
        uint256 want = burner.quote(burner.MAX_BUY());
        uint256 supply = stealth_.totalSupply();
        vm.expectEmit(address(burner));
        emit Burned(burner.MAX_BUY(), want);
        (uint256 spent, uint256 burned) = _buy(burner, MIN_PRICE);
        assertEq(spent, burner.MAX_BUY());
        assertEq(burned, want);
        assertEq(stealth_.balanceOf(DEAD), want, "at the dead address");
        assertEq(stealth_.balanceOf(address(burner)), 0, "nothing kept");
        assertEq(wbnb.balanceOf(address(burner)), 0, "no WBNB left over");
        assertEq(address(burner).balance, 1 ether - spent);
        assertEq(burner.totalBurned(), want);
        assertEq(burner.windowSpent(), spent);
        assertEq(burner.lastBuyAt(), block.timestamp);
        assertEq(stealth_.totalSupply(), supply, "the supply does not fall: the tokens are out of reach");
        assertGt(stealth_.balanceOf(address(stealth_)), 0, "the token kept its buy tax");
    }

    function test_noBuyOnTheCurveOrWhileMigrating() public {
        _send(burner, 1 ether);
        stealth_.setState(FlapPoolState.BondingCurve);
        assertFalse(burner.tradable());
        (uint256 spent,) = _buy(burner, MIN_PRICE);
        assertEq(spent, 0);
        stealth_.setState(FlapPoolState.Migrating);
        assertFalse(burner.tradable());
        (spent,) = _buy(burner, MIN_PRICE);
        assertEq(spent, 0);
        assertEq(address(burner).balance, 1 ether, "the BNB waits");
        stealth_.setState(FlapPoolState.TaxEnforced);
        assertTrue(burner.tradable());
        (spent,) = _buy(burner, MIN_PRICE);
        assertEq(spent, burner.MAX_BUY());
    }

    function test_noBuyWhileThePairIsEmpty() public {
        (MockFlapToken t,) = _launch(0, 0);
        StealthBurner b = _proxy(_impl(address(t)));
        _send(b, 1 ether);
        assertFalse(b.tradable());
        assertEq(b.spotPrice(), 0);
        (uint256 spent,) = _buy(b, MIN_PRICE);
        assertEq(spent, 0);
    }

    function test_buysWhenTaxFree() public {
        stealth_.setTax(0, 0);
        stealth_.setState(FlapPoolState.TaxFree);
        _send(burner, 1 ether);
        uint256 want = burner.quote(burner.MAX_BUY());
        (, uint256 burned) = _buy(burner, MIN_PRICE);
        assertEq(burned, want);
        assertEq(stealth_.balanceOf(address(stealth_)), 0, "no tax");
    }

    function test_oneBuyPerInterval() public {
        _send(burner, 1 ether);
        _buy(burner, MIN_PRICE);
        vm.warp(block.timestamp + burner.BUY_INTERVAL() - 1);
        (uint256 spent,) = _buy(burner, MIN_PRICE);
        assertEq(spent, 0, "too soon");
        vm.warp(block.timestamp + 1);
        (spent,) = _buy(burner, MIN_PRICE);
        assertEq(spent, burner.MAX_BUY());
    }

    function test_theWindowCapsTheSpend() public {
        _send(burner, 5 ether);
        uint256 total;
        // Twenty buys move the pair about 3%: a minimum 10% under the first buy's price allows them all.
        uint256 minPrice = _price(burner, burner.MAX_BUY()) * 9 / 10;
        for (uint256 i; i < 25; ++i) {
            (uint256 spent,) = _buy(burner, minPrice);
            total += spent;
            vm.warp(block.timestamp + burner.BUY_INTERVAL());
        }
        assertEq(total, burner.WINDOW_CAP(), "no more than the cap per window");
        vm.warp(burner.windowStart() + burner.WINDOW());
        (uint256 next,) = _buy(burner, minPrice);
        assertEq(next, burner.MAX_BUY(), "a new window");
    }

    function test_thePauseStopsBuying() public {
        _send(burner, 1 ether);
        vm.prank(guardian);
        burner.setBuyingPaused(true);
        (uint256 spent,) = _buy(burner, MIN_PRICE);
        assertEq(spent, 0);
        vm.prank(guardian);
        burner.setBuyingPaused(false);
        (spent,) = _buy(burner, MIN_PRICE);
        assertEq(spent, burner.MAX_BUY());
    }

    function test_nothingToBuyWith() public {
        (uint256 spent, uint256 burned) = _buy(burner, MIN_PRICE);
        assertEq(spent, 0);
        assertEq(burned, 0);
    }

    /// @notice On a thin pair, MAX_BUY moves the price below the keeper's minimum and half of it does not: the burner
    ///         buys the half.
    function test_halvesABuyTheMinimumDoesNotAllow() public {
        (MockFlapToken t,) = _launch(1 ether, 10_000 ether);
        StealthBurner b = _proxy(_impl(address(t)));
        _send(b, 1 ether);
        uint256 full = b.MAX_BUY();
        uint256 minPrice = (_price(b, full) + _price(b, full / 2)) / 2;
        (uint256 spent, uint256 burned) = _buy(b, minPrice);
        assertEq(spent, full / 2);
        assertGe(burned * 1e18 / spent, minPrice);
    }

    /// @notice A minimum so low that a buy's least output rounds to zero is no minimum: the burner does not buy on it.
    function test_aMinimumThatRoundsToZeroBuysNothing() public {
        _send(burner, 1 ether);
        (uint256 spent,) = _buy(burner, 1);
        assertEq(spent, 0);
    }

    function test_noBuyWhenNoHalvingFits() public {
        _send(burner, 1 ether);
        uint256 above = burner.spotPrice();
        (uint256 spent, uint256 burned) = _buy(burner, above);
        assertEq(spent, 0);
        assertEq(burned, 0);
        assertEq(address(burner).balance, 1 ether);
        assertEq(burner.lastBuyAt(), 0, "nothing booked");
    }

    /// @notice A token that keeps more of a buy than its buy tax says makes the buy revert: nothing is booked or spent.
    function test_aTokenTaxingMoreThanItSaysIsRefused() public {
        stealth_.setChargedBuyTax(2000);
        _send(burner, 1 ether);
        vm.prank(keeper);
        vm.expectPartialRevert(StealthBurner.ShortDelivery.selector);
        burner.buy(MIN_PRICE);
        assertEq(address(burner).balance, 1 ether);
    }

    /// @notice A token that calls back into `buy` during the swap is refused, even with the keeper's role.
    function test_aReenteringTokenIsRefused() public {
        _send(burner, 1 ether);
        bytes32 role = burner.KEEPER_ROLE();
        vm.prank(admin);
        burner.grantRole(role, address(stealth_));
        stealth_.setReenter(address(burner), abi.encodeCall(StealthBurner.buy, (MIN_PRICE)));
        vm.prank(keeper);
        vm.expectRevert(ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector);
        burner.buy(MIN_PRICE);
    }

    function test_burnHeldSendsToTheDeadAddress() public {
        stealth_.mint(address(burner), 5 ether);
        vm.expectEmit(address(burner));
        emit HeldBurned(5 ether);
        assertEq(burner.burnHeld(), 5 ether);
        assertEq(stealth_.balanceOf(DEAD), 5 ether);
        assertEq(burner.totalBurned(), 5 ether);
        assertEq(burner.burnHeld(), 0, "nothing left");
    }

    function test_spotPriceIsTheReserves() public view {
        assertEq(burner.spotPrice(), 10_000 ether);
    }

    // --------------------------------------------------------------
    // Roles and upgrades
    // --------------------------------------------------------------

    function test_onlyTheGuardianPauses() public {
        bytes32 role = burner.GUARDIAN_ROLE();
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, role));
        burner.setBuyingPaused(true);
        vm.prank(guardian);
        burner.setBuyingPaused(true);
        assertTrue(burner.buyingPaused());
    }

    function test_onlyTheUpgraderUpgrades() public {
        StealthBurner next = _impl(address(stealth_));
        bytes32 role = burner.UPGRADER_ROLE();
        address[4] memory others = [address(this), guardian, admin, keeper];
        for (uint256 i; i < others.length; ++i) {
            vm.prank(others[i]);
            vm.expectRevert(
                abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, others[i], role)
            );
            burner.upgradeToAndCall(address(next), "");
        }
        _send(burner, 1 ether);
        _buy(burner, MIN_PRICE);
        uint256 burned = burner.totalBurned();
        vm.prank(guardian);
        burner.setBuyingPaused(true);
        vm.prank(upgrader);
        burner.upgradeToAndCall(address(next), "");
        assertEq(burner.totalBurned(), burned, "state kept across the upgrade");
        assertTrue(burner.buyingPaused());
        assertEq(address(burner).balance, 1 ether - burner.MAX_BUY());
    }

    function test_onlyAnUpgraderGrantsTheRole() public {
        bytes32 role = burner.UPGRADER_ROLE();
        assertEq(burner.getRoleAdmin(role), role);
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, role));
        burner.grantRole(role, admin);
    }

    // --------------------------------------------------------------
    // Storage
    // --------------------------------------------------------------

    /// @notice The burner's state lives in its ERC-7201 namespace, in declaration order: lastBuyAt, windowStart,
    ///         windowSpent, totalBurned, buyingPaused.
    function test_storageIsNamespaced() public {
        bytes32 slot =
            keccak256(abi.encode(uint256(keccak256("stealth.storage.StealthBurner")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(slot, 0x41f22ac434796800ad9f73dd99d415937b4378439e6730b1ad42d46dfc9d2e00);
        stealth_.mint(address(burner), 5 ether);
        burner.burnHeld();
        assertEq(vm.load(address(burner), bytes32(uint256(slot) + 3)), bytes32(uint256(5 ether)), "totalBurned");
        vm.prank(guardian);
        burner.setBuyingPaused(true);
        assertEq(vm.load(address(burner), bytes32(uint256(slot) + 4)), bytes32(uint256(1)), "buyingPaused");
    }

    function test_buyGas() public {
        _send(burner, 1 ether);
        vm.prank(keeper);
        uint256 g = gasleft();
        burner.buy(MIN_PRICE);
        emit log_named_uint("buy, fits at once", g - gasleft());
    }
}
