// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {SwapLib} from "../src/libraries/SwapLib.sol";
import {FlapAdapter} from "../src/terminal/FlapAdapter.sol";
import {VaultSwapBase} from "./utils/VaultSwapBase.sol";
import {FlapForkBase} from "./FlapAdapterFork.t.sol";

/// @notice Private swaps of Flap launches end to end through the vault, its router and FlapAdapter, on a fork of BNB
///         Chain: the first buy lists the token with the adapter's limits, the note is what the vault measured, a sale
///         brings BNB back, and every book holds. Proofs are mocked (VaultSwapBase). Skipped with SKIP_FORK=true.
contract FlapAdapterVaultForkTest is VaultSwapBase, FlapForkBase {
    FlapAdapter flap;

    function setUp() public override {
        _fork();
        if (!forked) return;
        super.setUp();
        flap = _newAdapter(address(this));
        router.addAdapter(flap);
    }

    function test_buyAndSellAMigratedLaunch() public {
        if (!forked) return;
        _buyAndSell(STEALTH);
    }

    function test_buyAndSellALaunchOnTheCurve() public {
        if (!forked) return;
        _buyAndSell(ON_CURVE);
    }

    /// @notice A buy the adapter refuses (crossing the graduation) is refunded whole into a note.
    function test_aBuyCrossingTheGraduationIsRefunded() public {
        if (!forked) return;
        uint256 backingBefore = vault.totalBacking();
        _handle(_swapOp(_buyTx(11, 20 ether, SWAP_GAS_FEE, _order(NEAR_GRADUATION, 1))));
        assertFalse(_hasRecord(11), "settled or refunded in execution");
        assertEq(vault.totalBacking(), backingBefore - SWAP_GAS_FEE, "the input is back in a note");
        assertEq(IERC20(NEAR_GRADUATION).balanceOf(address(vault)), 0);
        _assertAccounting();
    }

    function _buyAndSell(address t) internal {
        uint256 amountIn = 1 ether;
        (, uint256 net) = SwapLib.feeOf(amountIn);
        uint256 snap = vm.snapshotState();
        uint256 q = flap.quote(t, true, net);
        vm.revertToState(snap);
        uint256 backingBefore = vault.totalBacking();

        _handle(_swapOp(_buyTx(101, amountIn, SWAP_GAS_FEE, _order(t, (q * 99) / 100))));

        (bool listed,, uint256 threshold, uint256 windowCap,) = vault.tokenConfig(t);
        assertTrue(listed, "the first buy lists the token");
        assertEq(threshold, flap.LISTING_THRESHOLD());
        assertEq(windowCap, flap.LISTING_WINDOW_CAP());
        uint256 held = IERC20(t).balanceOf(address(vault));
        assertGe(held, (q * 99) / 100);
        assertEq(_bookOf(t).backing, held, "the note is what the vault measured");
        assertEq(vault.totalBacking(), backingBefore - amountIn - SWAP_GAS_FEE);
        _assertTokenBooks(t);
        _assertAccounting();

        // Sell half back.
        uint256 sell = held / 2;
        uint256 bnbBefore = vault.totalBacking();
        _handle(_swapOp(_sellTx(201, t, sell, SWAP_GAS_FEE, _order(address(0), 1))));
        assertEq(_bookOf(t).backing, held - sell);
        assertGt(vault.totalBacking(), bnbBefore - SWAP_GAS_FEE, "the sale brought BNB into a note");
        _assertTokenBooks(t);
        _assertAccounting();
        assertEq(address(flap).balance, 0);
        assertEq(IERC20(t).balanceOf(address(flap)), 0);
    }
}
