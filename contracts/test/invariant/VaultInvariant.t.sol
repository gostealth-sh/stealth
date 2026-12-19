// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {PrivateVault} from "../../src/PrivateVault.sol";
import {TerminalRouter} from "../../src/terminal/TerminalRouter.sol";
import {IEntryPoint} from "../../src/interfaces/IERC4337.sol";
import {VaultFixture} from "../utils/VaultFixture.sol";
import {VaultHandler} from "./VaultHandler.sol";
import {BlocklistToken} from "../mocks/MockTokens.sol";
import {MockAdapter} from "../mocks/MockAdapter.sol";

/// @notice Stateful properties of the vault's accounting under random sequences of shields, direct exits, ERC-4337
///         operations (paid, held, or kept for a refusing recipient), releases, stops, resumes, pauses, sweeps and
///         time passing, in HYPE and in a listed token, and private swaps both ways: settled, refunded, refused and left
///         recorded until a late refund.
/// forge-config: default.invariant.runs = 128
/// forge-config: default.invariant.depth = 100
/// forge-config: default.invariant.fail-on-revert = true
contract VaultInvariantTest is Test {
    PrivateVault vault;
    IEntryPoint entryPoint;
    VaultHandler handler;
    BlocklistToken token;
    MockAdapter adapter;
    address collector = makeAddr("collector");
    address team = makeAddr("team");

    function setUp() public {
        // A realistic clock: at forge's default of 1, no 24-hour window would roll for a long time.
        vm.warp(1_800_000_000);
        entryPoint = IEntryPoint(deployCode("out/EntryPoint.sol/EntryPoint.json"));
        vault = VaultFixture.deploy(address(this), address(entryPoint), collector, 10 ether).vault;
        token = new BlocklistToken();
        vault.listToken(address(token), 100e18, 300e18);
        vault.setTokenFeeRecipient(team);
        handler = new VaultHandler(vault, entryPoint, token, team);
        vault.grantRole(vault.GUARDIAN_ROLE(), address(handler));

        // The terminal: the real router, a launchpad paying par, and limits a fuzz run can both respect and hit.
        adapter = new MockAdapter();
        adapter.setListed(address(token), true);
        vm.deal(address(adapter), 10_000_000 ether);
        bytes memory init = abi.encodeCall(TerminalRouter.initialize, (address(vault), address(this), address(this)));
        TerminalRouter router = TerminalRouter(payable(address(new ERC1967Proxy(address(new TerminalRouter()), init))));
        router.addAdapter(adapter);
        vault.setSwapRouter(address(router));
        vault.setSwapLimits(50 ether, 0.05 ether);
        handler.setAdapter(adapter);

        bytes4[] memory selectors = new bytes4[](28);
        selectors[0] = VaultHandler.shield.selector;
        selectors[1] = VaultHandler.shield.selector; // twice as often, so exits have notes to spend
        selectors[2] = VaultHandler.directExit.selector;
        selectors[3] = VaultHandler.userOpExit.selector;
        selectors[4] = VaultHandler.userOpExit.selector;
        selectors[5] = VaultHandler.release.selector;
        selectors[6] = VaultHandler.release.selector;
        selectors[7] = VaultHandler.stop.selector;
        selectors[8] = VaultHandler.resume.selector;
        selectors[9] = VaultHandler.warp.selector;
        selectors[10] = VaultHandler.sweep.selector;
        selectors[11] = VaultHandler.setPaused.selector;
        selectors[12] = VaultHandler.setEntriesPaused.selector;
        selectors[13] = VaultHandler.setRefusing.selector;
        selectors[14] = VaultHandler.shieldToken.selector;
        selectors[15] = VaultHandler.tokenDirectExit.selector;
        selectors[16] = VaultHandler.tokenUserOpExit.selector;
        selectors[17] = VaultHandler.tokenUserOpExit.selector;
        selectors[18] = VaultHandler.sweepToken.selector;
        selectors[19] = VaultHandler.setTokenEntriesPaused.selector;
        selectors[20] = VaultHandler.swapBuy.selector;
        selectors[21] = VaultHandler.swapBuy.selector;
        selectors[22] = VaultHandler.swapBuy.selector;
        selectors[23] = VaultHandler.swapSell.selector;
        selectors[24] = VaultHandler.swapSell.selector;
        selectors[25] = VaultHandler.swapSell.selector;
        selectors[26] = VaultHandler.lateRefund.selector;
        selectors[27] = VaultHandler.setSwapsPaused.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
        targetContract(address(handler));
    }

    function _pendingSwapTotal() internal view returns (uint256 pending) {
        (,,, pending,) = vault.swapState();
    }

    /// @dev Every wei the vault holds backs a note, is reserved for an exit or a swap, or is a fee for the collector.
    ///      What the EntryPoint holds as the deposit is apart from this: invariant_hypeIsConserved counts it.
    function invariant_balanceIsTheSumOfItsBuckets() public view {
        assertEq(
            address(vault).balance,
            vault.totalBacking() + vault.pendingExitTotal() + _pendingSwapTotal() + vault.feesAccrued()
        );
    }

    /// @dev What swaps hold pending is exactly what the records left by a starved execution hold.
    function invariant_pendingSwapsAreTheRecordsLeft() public view {
        (uint256 hype, uint256 tokens) = handler.stuckSums();
        assertEq(_pendingSwapTotal(), hype);
        (,,,,, uint256 pending) = vault.tokenBook(address(token));
        assertEq(pending, tokens);
    }

    function invariant_pendingExitTotalIsTheSumOfPendingExits() public view {
        assertEq(vault.pendingExitTotal(), handler.pendingSum());
        uint256 sum;
        uint256 tokenSum;
        for (uint256 i; i < handler.pendingCount(); ++i) {
            (uint128 amount,,,, address asset) = vault.exits(handler.pendingIds(i));
            if (asset == address(0)) sum += amount;
            else tokenSum += amount;
        }
        assertEq(sum, vault.pendingExitTotal());
        (, uint256 pending,,,,) = vault.tokenBook(address(token));
        assertEq(tokenSum, pending);
    }

    /// @dev Every unit of the token the vault holds backs a token note, is reserved for a token exit or a swap, or is a
    ///      fee for the team.
    function invariant_tokenBalanceIsTheSumOfItsBuckets() public view {
        (uint256 backing, uint256 pending, uint256 fees,,, uint256 pendingSwaps) = vault.tokenBook(address(token));
        assertEq(token.balanceOf(address(vault)), backing + pending + pendingSwaps + fees);
    }

    function invariant_tokenBackingIsShieldsLessExits() public view {
        (uint256 backing,,,,,) = vault.tokenBook(address(token));
        assertEq(backing, handler.tokenShielded() + handler.tokenFromSwaps() - handler.tokenExited());
    }

    /// @dev No token is created or lost: every unit shielded, or minted by the launchpad on a settled buy, is in the vault
    ///      or with whoever it was paid to, the launchpad included. A refund moves nothing.
    function invariant_tokenIsConserved() public view {
        assertEq(
            handler.tokenShielded() + handler.tokenBought(), token.balanceOf(address(vault)) + handler.tokenPaidOut()
        );
    }

    /// @dev Over any window, the token paid out at once (without the 24-hour hold) never exceeds the cap.
    function invariant_tokenWindowWithinItsCap() public view {
        (,,,, uint256 windowOut,) = vault.tokenBook(address(token));
        (,,, uint256 cap,) = vault.tokenConfig(address(token));
        assertLe(windowOut, cap);
    }

    function invariant_heldExitsNeverPaidBeforeTheirTime() public view {
        assertEq(handler.paidEarly(), 0);
    }

    function invariant_stoppedExitsNeverPaid() public view {
        assertEq(handler.paidWhileStopped(), 0);
    }

    /// @dev Submitters are never paid from notes: a direct transaction with a gas fee is always refused.
    function invariant_directGasFeesNeverAccepted() public view {
        assertEq(handler.directGasFeesAccepted(), 0);
    }

    function invariant_backingIsShieldsLessExits() public view {
        assertEq(vault.totalBacking(), handler.shielded() + handler.hypeFromSwaps() - handler.exited());
    }

    /// @dev Nothing is created or lost: every wei shielded, and all the launchpad started with, is in the vault, the
    ///      deposit, the launchpad, with the collector, or with whoever it was paid to.
    function invariant_hypeIsConserved() public view {
        assertEq(
            handler.shielded() + handler.adapterStart(),
            address(vault).balance + entryPoint.balanceOf(address(vault)) + collector.balance + handler.paidOut()
                + address(adapter).balance
        );
    }

    /// @dev The handler's branches are reachable: a held exit, one kept for a refusing recipient, their release.
    function test_handlerReachesEveryBranch() public {
        handler.shield(500 ether, 1);
        handler.userOpExit(0, 50 ether, 0, false);
        handler.userOpExit(0, 2 ether, 0, true);
        assertEq(handler.heldCreated(), 1);
        assertEq(handler.keptForRefusing(), 1);
        assertEq(handler.pendingCount(), 2);
        handler.stop(0);
        handler.warp(1 days);
        handler.warp(1 days);
        handler.release(0); // stopped: refused
        handler.setRefusing(true);
        handler.release(1);
        handler.resume(0);
        handler.release(0);
        assertEq(handler.releasesPaid(), 2);
        assertEq(handler.pendingCount(), 0);
        invariant_balanceIsTheSumOfItsBuckets();
        invariant_hypeIsConserved();
        invariant_pendingExitTotalIsTheSumOfPendingExits();
    }

    /// @dev The token branches are reachable too: a held token exit, one kept for a blocked recipient, their release.
    function test_handlerReachesEveryTokenBranch() public {
        handler.shield(500 ether, 1);
        handler.shieldToken(1_000e18, 1);
        handler.tokenUserOpExit(0, 200e18, 0, false); // above the threshold: held
        handler.setRefusing(false); // the token blocks the refusing recipient
        handler.tokenUserOpExit(0, 2e18, 0, true);
        assertEq(handler.tokenHeldCreated(), 1);
        assertEq(handler.tokenKeptForBlocked(), 1);
        handler.release(1); // still blocked: refused
        handler.setRefusing(true);
        handler.warp(1 days);
        handler.release(0);
        handler.release(0);
        assertEq(handler.pendingCount(), 0);
        handler.sweepToken();
        invariant_tokenBalanceIsTheSumOfItsBuckets();
        invariant_tokenIsConserved();
        invariant_tokenBackingIsShieldsLessExits();
        invariant_balanceIsTheSumOfItsBuckets();
        invariant_hypeIsConserved();
    }

    /// @dev The swap branches are reachable: settled, refunded, refused, recorded and refunded late, both ways.
    function test_handlerReachesEverySwapBranch() public {
        handler.shield(800 ether, 1);
        handler.shieldToken(1_000e18, 1);
        handler.swapBuy(10 ether, 0, 0); // the lowest minimum: settled
        assertEq(handler.swapsSettled(), 1);
        handler.swapSell(10e18, 0, 0);
        assertEq(handler.swapsSettled(), 2);
        handler.swapBuy(1 ether, type(uint256).max, 0); // the highest minimum: refunded
        assertEq(handler.swapsRefunded(), 1);
        handler.swapSell(1e18, type(uint256).max, 1);
        assertEq(handler.swapsRefunded(), 2);
        handler.swapBuy(1 ether, 0, 2); // validation only
        handler.swapSell(1e18, 0, 2);
        assertEq(handler.swapsStuck(), 2);
        assertEq(handler.stuckCount(), 2);
        invariant_pendingSwapsAreTheRecordsLeft();
        invariant_balanceIsTheSumOfItsBuckets();
        invariant_tokenBalanceIsTheSumOfItsBuckets();

        handler.lateRefund(0); // too soon: refused
        assertEq(handler.swapsLateRefunded(), 0);
        handler.warp(1 days);
        handler.lateRefund(0);
        handler.lateRefund(0);
        assertEq(handler.swapsLateRefunded(), 2);
        assertEq(handler.stuckCount(), 0);

        handler.setSwapsPaused(1);
        handler.swapBuy(1 ether, 0, 0);
        assertEq(handler.swapsRefused(), 1);

        invariant_pendingSwapsAreTheRecordsLeft();
        invariant_balanceIsTheSumOfItsBuckets();
        invariant_tokenBalanceIsTheSumOfItsBuckets();
        invariant_backingIsShieldsLessExits();
        invariant_tokenBackingIsShieldsLessExits();
        invariant_hypeIsConserved();
        invariant_tokenIsConserved();
    }

    /// @dev Makes the coverage of the interesting branches visible with -vv.
    function afterInvariant() external {
        emit log_named_uint("held exits created", handler.heldCreated());
        emit log_named_uint("exits kept for a refusing recipient", handler.keptForRefusing());
        emit log_named_uint("releases paid", handler.releasesPaid());
        emit log_named_uint("token exits held", handler.tokenHeldCreated());
        emit log_named_uint("token exits kept for a blocked recipient", handler.tokenKeptForBlocked());
        emit log_named_uint("swaps settled", handler.swapsSettled());
        emit log_named_uint("swaps refunded", handler.swapsRefunded());
        emit log_named_uint("swaps refused", handler.swapsRefused());
        emit log_named_uint("swaps left recorded", handler.swapsStuck());
        emit log_named_uint("swaps refunded late", handler.swapsLateRefunded());
        emit log_named_uint("swap calls skipped", handler.swapsSkipped());
    }
}
