// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {FeeCollector} from "../src/FeeCollector.sol";
import {StealthBurner} from "../src/burner/StealthBurner.sol";
import {FlapPoolState, IFlapTaxTokenV3, IPancakeV2Factory, IWBNB} from "../src/interfaces/IFlap.sol";

/// @notice StealthBurner and FeeCollector against real Flap Tax Token V3 launches on a fork of BNB Chain: a token that
///         migrated to its PancakeSwap V2 pair, bought there by the burner and sent to the dead address, the burner's
///         quote matching what the real pair and the real tax deliver, and a token still on the bonding curve, which
///         the burner does not buy. The tokens are other people's launches standing in for STEALTH. BSC_RPC picks the
///         node (default publicnode's, which serves the latest state only); SKIP_FORK=true skips the suite.
contract StealthBurnerForkTest is Test {
    IPancakeV2Factory constant PANCAKE_V2_FACTORY = IPancakeV2Factory(0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73);
    IWBNB constant WBNB = IWBNB(0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c);
    address constant DEAD = 0x000000000000000000000000000000000000dEaD;
    /// @dev A Tax Token V3 that migrated to PancakeSwap, with a 2% buy and a 2% sell tax (read 2026-12-15).
    address constant MIGRATED = 0x8F4fA09A800ff2934Af9f37C6C775695de8A7777;
    /// @dev A Tax Token V3 still on Flap's bonding curve (read 2026-12-15).
    address constant ON_CURVE = 0x3e0A7159fb4C320B02804dEE234CA36755c77777;

    address admin = makeAddr("admin");
    address keeper = makeAddr("keeper");
    address team = makeAddr("team");

    StealthBurner burner;
    bool skipped;

    function setUp() public {
        if (vm.envOr("SKIP_FORK", false)) {
            skipped = true;
            return;
        }
        vm.createSelectFork(vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com")));
        vm.skip(IFlapTaxTokenV3(MIGRATED).state() == FlapPoolState.TaxFree, "the stand-in token went tax-free");
        burner = _burner(MIGRATED);
    }

    function _burner(address token) internal returns (StealthBurner b) {
        StealthBurner impl = new StealthBurner(PANCAKE_V2_FACTORY, WBNB, token);
        b = StealthBurner(
            payable(new ERC1967Proxy(
                    address(impl), abi.encodeCall(StealthBurner.initialize, (admin, admin, admin, keeper))
                ))
        );
    }

    function _keeperBuys(StealthBurner b, uint256 minPrice) internal returns (uint256 spent, uint256 burned) {
        vm.prank(keeper);
        return b.buy(minPrice);
    }

    /// @dev The keeper's reference: what MAX_BUY delivers now, less 1%.
    function _minPrice(StealthBurner b) internal view returns (uint256) {
        uint256 size = b.MAX_BUY();
        return b.quote(size) * 1e18 / size * 99 / 100;
    }

    function test_theBurnerIsBuiltOnTheTokensMainPool() public {
        if (skipped) return;
        address pair = PANCAKE_V2_FACTORY.getPair(MIGRATED, address(WBNB));
        assertEq(address(burner.pair()), pair);
        assertEq(IFlapTaxTokenV3(MIGRATED).mainPool(), pair);
        assertTrue(burner.tradable());
        assertGt(burner.spotPrice(), 0);
    }

    /// @notice A buy on the real pair delivers exactly the burner's quote: the pair's 0.25% fee and the token's own buy
    ///         tax are what the burner sizes with. All of it reaches the dead address.
    function test_aBuyBurnsOnTheRealPair() public {
        if (skipped) return;
        vm.deal(address(burner), 1 ether);
        uint256 size = burner.MAX_BUY();
        uint256 want = burner.quote(size);
        uint256 deadBefore = IERC20(MIGRATED).balanceOf(DEAD);
        (uint256 spent, uint256 burned) = _keeperBuys(burner, _minPrice(burner));
        assertEq(spent, size);
        assertEq(burned, want, "the real pair and tax deliver the quote");
        assertEq(IERC20(MIGRATED).balanceOf(DEAD) - deadBefore, burned);
        assertEq(IERC20(MIGRATED).balanceOf(address(burner)), 0);
        assertEq(IERC20(address(WBNB)).balanceOf(address(burner)), 0);
    }

    function test_aMinimumAboveTheMarketBuysNothing() public {
        if (skipped) return;
        vm.deal(address(burner), 1 ether);
        (uint256 spent,) = _keeperBuys(burner, burner.spotPrice());
        assertEq(spent, 0);
        assertEq(address(burner).balance, 1 ether);
    }

    /// @notice A token still on Flap's bonding curve has its pair already, empty: the burner holds its BNB.
    function test_noBuyWhileOnTheBondingCurve() public {
        if (skipped) return;
        vm.skip(IFlapTaxTokenV3(ON_CURVE).state() != FlapPoolState.BondingCurve, "the stand-in token migrated");
        StealthBurner b = _burner(ON_CURVE);
        assertFalse(b.tradable());
        vm.deal(address(b), 1 ether);
        (uint256 spent,) = _keeperBuys(b, 1 ether);
        assertEq(spent, 0);
        assertEq(address(b).balance, 1 ether);
    }

    /// @notice The collector pays the burner its half, and the burner buys with it.
    function test_theCollectorPaysTheBurnerHalf() public {
        if (skipped) return;
        FeeCollector impl = new FeeCollector(address(burner));
        FeeCollector collector = FeeCollector(
            payable(new ERC1967Proxy(address(impl), abi.encodeCall(FeeCollector.initialize, (admin, admin, team))))
        );
        vm.deal(address(collector), 0.2 ether);
        collector.split();
        assertEq(address(burner).balance, 0.1 ether);
        assertEq(team.balance, 0.1 ether);
        (uint256 spent,) = _keeperBuys(burner, _minPrice(burner));
        assertEq(spent, burner.MAX_BUY());
    }

    function test_buyGasOnTheRealPair() public {
        if (skipped) return;
        vm.deal(address(burner), 1 ether);
        uint256 minPrice = _minPrice(burner);
        vm.prank(keeper);
        uint256 g = gasleft();
        burner.buy(minPrice);
        emit log_named_uint("buy on the real pair", g - gasleft());
    }
}
