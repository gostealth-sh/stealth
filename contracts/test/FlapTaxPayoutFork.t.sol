// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {FeeCollector} from "../src/FeeCollector.sol";
import {IFlapTaxProcessor, IFlapTaxTokenV3} from "../src/interfaces/IFlap.sol";
import {ForkDeployment} from "./utils/ForkDeployment.sol";

interface IPancakeV2Router {
    function swapExactETHForTokensSupportingFeeOnTransferTokens(uint256, address[] calldata, address, uint256)
        external
        payable;
    function swapExactTokensForETHSupportingFeeOnTransferTokens(uint256, uint256, address[] calldata, address, uint256)
        external;
}

/// @notice Flap pays a token's tax to its market address in a later `dispatch` of the tax processor, by a call that
///         forwards its gas; a payment that reverts goes to Flap instead (migration plan, F8). STEALTH's market address is
///         FeeCollector behind its ERC-1967 proxy, whose `receive` costs more than a 2,300-gas stipend: this checks, on a
///         fork of BNB Chain, that the real processor's payment reaches it. The collector's code is put at the stand-in
///         launch's market address, with its implementation in the proxy's slot. SKIP_FORK=true skips the suite.
contract FlapTaxPayoutForkTest is Test {
    IPancakeV2Router constant ROUTER = IPancakeV2Router(0x10ED43C718714eb63d5aA57B78B54704E256024E);

    bool skipped;

    function setUp() public {
        if (vm.envOr("SKIP_FORK", false)) {
            skipped = true;
            return;
        }
        vm.createSelectFork(vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com")));
    }

    function test_theCollectorBehindItsProxyTakesTheTax() public {
        vm.skip(skipped);
        address token = ForkDeployment.STAND_IN;
        IFlapTaxProcessor processor = IFlapTaxProcessor(IFlapTaxTokenV3(token).taxProcessor());
        address market = processor.marketAddress();
        FeeCollector collector = ForkDeployment.collector(address(new Refuser()), address(this), address(0));
        vm.etch(market, address(collector).code);
        vm.store(
            market,
            ForkDeployment.IMPLEMENTATION_SLOT,
            bytes32(uint256(uint160(ForkDeployment.implementationOf(address(collector)))))
        );

        uint256 before = market.balance;
        _trade(token, 6);
        (bool ok,) = address(processor).call(abi.encodeWithSignature("dispatch()"));
        assertTrue(ok, "dispatch");
        assertGt(market.balance - before, 0, "the collector took the tax");
    }

    /// @dev Round trips through the pair, so the token's tax accumulates and the processor sells it for WBNB.
    function _trade(address token, uint256 rounds) internal {
        address trader = makeAddr("trader");
        vm.deal(trader, 100 ether);
        address[] memory buy = new address[](2);
        (buy[0], buy[1]) = (ForkDeployment.WBNB, token);
        address[] memory sell = new address[](2);
        (sell[0], sell[1]) = (token, ForkDeployment.WBNB);
        vm.startPrank(trader);
        IERC20(token).approve(address(ROUTER), type(uint256).max);
        for (uint256 i; i < rounds; ++i) {
            ROUTER.swapExactETHForTokensSupportingFeeOnTransferTokens{value: 5 ether}(0, buy, trader, block.timestamp);
            ROUTER.swapExactTokensForETHSupportingFeeOnTransferTokens(
                IERC20(token).balanceOf(trader), 0, sell, trader, block.timestamp
            );
            vm.roll(block.number + 1);
            vm.warp(block.timestamp + 1);
        }
        vm.stopPrank();
    }
}

/// @dev A burner stand-in: FeeCollector needs a contract there; the split is not run here.
contract Refuser {}
