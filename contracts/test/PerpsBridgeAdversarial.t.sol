// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {NoteHash} from "../src/libraries/NoteHash.sol";
import {PerpsBox} from "../src/perps/PerpsBox.sol";
import {PerpsBridge, IPerpsVault} from "../src/perps/PerpsBridge.sol";
import {FalseReturningToken, FeeOnTransferToken, MockERC20, ReenteringToken} from "./mocks/MockTokens.sol";
import {MockWBNB} from "./mocks/MockFlap.sol";
import {ForceSend, HostileCaller, MockRelay} from "./mocks/PerpsMocks.sol";
import {FakeBridge} from "./PerpsBridge.t.sol";
import {PerpsFixture} from "./utils/PerpsFixture.sol";

/// @dev An implementation that passes the upgrade check (same vault, same box code) and empties any box of a token it
///      is asked to.
contract DrainingBridge is PerpsBridge {
    constructor(IPerpsVault vault_) PerpsBridge(vault_) {}

    function drain(bytes32 salt, address token, address to) external {
        address box = Create2.computeAddress(salt, boxCodeHash);
        if (box.code.length == 0) Create2.deploy(0, salt, type(PerpsBox).creationCode);
        PerpsBox(payable(box)).sweep(token);
        IERC20(token).transfer(to, IERC20(token).balanceOf(address(this)));
    }
}

/// @notice What a caller, a target, a token or a role holder could try against the bridge: every permissionless call
///         that pays its caller pays once per box; reentry from a target, a fee recipient or a token's hook; targets that
///         spend nothing, pay back during the call, or give back more than they took; a call that can only spend its
///         own value; fee-on-transfer and false-returning tokens; forced BNB; a second
///         asset at an In box (dust of it, a token the vault does not list, one it stops listing in between); and each
///         of the issues the reference implementation's review found (docs/bnb/perps.md there, section 6), made
///         impossible here: dust closing a box early, the admin making itself upgrader, stubs outside the field, a box
///         that can never close, a send that spends nothing earning its fee, a delisting locking open boxes, and an
///         upgrade moving the box addresses. Forced BNB and `confirm()` are in DeployPerpsFork.t.sol.
contract PerpsBridgeAdversarialTest is PerpsFixture {
    // --------------------------------------------------------------
    // One fee per box
    // --------------------------------------------------------------

    /// @dev The closing that applies at this time, tried again on a closed Out box by a new caller: it reverts, and
    ///      nobody is paid.
    function _tryAgain(PerpsBridge.Out memory o, bytes memory data) internal {
        address again = makeAddr("again");
        vm.startPrank(again);
        if (block.timestamp <= o.deadline) {
            vm.expectRevert(PerpsBridge.Closed.selector);
            bridge.send(o, data, ciphertext);
        } else {
            vm.expectRevert(PerpsBridge.Closed.selector);
            bridge.refund(o, ciphertext);
        }
        vm.stopPrank();
        assertEq(again.balance, 0);
    }

    function test_send_paysItsFeeOnce() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether);
        vm.prank(keeper);
        bridge.send(o, _nativeCall(), ciphertext);
        // Funds arriving later do not reopen it.
        _give(box, address(0), 0.005 ether);
        _tryAgain(o, _nativeCall());
        vm.warp(o.deadline + bridge.ABANDON_AFTER() + 1);
        _tryAgain(o, _nativeCall());
        assertEq(keeper.balance, 0.001 ether);
        assertEq(depository.deposited(), 0.1 ether, "one call");
        assertEq(box.balance, 0.005 ether, "only a note or the owner's sweep moves it");
    }

    function test_refund_paysItsFeeOnce() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether);
        vm.warp(o.deadline + 1);
        vm.prank(keeper);
        bridge.refund(o, ciphertext);
        _give(box, address(0), 0.5 ether);
        _tryAgain(o, "");
        vm.warp(o.deadline + bridge.LATE_GRACE() + 1);
        _tryAgain(o, "");
        assertEq(keeper.balance, 0.001 ether);
    }

    function test_complete_paysItsFeeOnce() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(0), 1.01 ether);
        vm.prank(keeper);
        bridge.complete(i, ciphertext);
        _give(box, address(0), 3 ether);
        address again = makeAddr("again");
        vm.prank(again);
        vm.expectRevert(PerpsBridge.Closed.selector);
        bridge.complete(i, ciphertext);
        vm.warp(i.deadline + bridge.LATE_GRACE() + 1);
        vm.prank(again);
        vm.expectRevert(PerpsBridge.Closed.selector);
        bridge.complete(i, ciphertext);
        // What arrived later becomes a note, and pays its caller nothing.
        vm.prank(again);
        assertEq(bridge.shieldIn(i, address(0), ciphertext), 3 ether);
        assertEq(again.balance, 0);
        assertEq(keeper.balance, 0.01 ether);
    }

    // --------------------------------------------------------------
    // Reentrancy
    // --------------------------------------------------------------

    /// @notice A target calling back into the bridge, on any entry point, is refused; the send goes on without it.
    function test_aTargetCannotReenter() public {
        PerpsBridge.In memory other = _in(address(0), 1 ether, 0);
        _give(bridge.inAddress(other), address(0), 3 ether);
        _give(bridge.inAddress(other), address(token), 3 ether);
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        _give(bridge.outAddress(o), address(0), 0.101 ether);

        bytes[7] memory calls = [
            abi.encodeCall(PerpsBridge.complete, (other, ciphertext)),
            abi.encodeCall(PerpsBridge.send, (o, _nativeCall(), ciphertext)),
            abi.encodeCall(PerpsBridge.shieldIn, (other, address(token), ciphertext)),
            abi.encodeCall(PerpsBridge.sweepIn, (other, address(token), perps, OWNER_SALT)),
            abi.encodeCall(PerpsBridge.refund, (o, ciphertext)),
            abi.encodeCall(PerpsBridge.rescue, (address(0), address(depository))),
            abi.encodeCall(PerpsBridge.shieldOut, (o, address(0), ciphertext))
        ];
        for (uint256 k; k < calls.length; ++k) {
            uint256 snap = vm.snapshotState();
            depository.setReentry(calls[k]);
            bridge.send(o, _nativeCall(), ciphertext);
            assertFalse(depository.reentered());
            assertEq(bytes4(depository.reentryError()), ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector);
            assertEq(depository.deposited(), 0.1 ether);
            assertEq(bridge.inAddress(other).balance, 3 ether);
            assertEq(token.balanceOf(bridge.inAddress(other)), 3 ether);
            vm.revertToState(snap);
        }
    }

    /// @notice A caller that reenters while being paid its fee makes its own call revert whole; the box stays open for
    ///         an honest caller.
    function test_aFeeRecipientCannotReenter() public {
        PerpsBridge.In memory other = _in(address(0), 1 ether, 0);
        _give(bridge.inAddress(other), address(0), 3 ether);
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        i.stub = 77;
        _give(bridge.inAddress(i), address(0), 1.01 ether);

        HostileCaller hostile = new HostileCaller();
        hostile.arm(address(bridge), abi.encodeCall(PerpsBridge.complete, (other, ciphertext)));
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.TransferFailed.selector, address(hostile)));
        hostile.call(address(bridge), abi.encodeCall(PerpsBridge.complete, (i, ciphertext)));
        assertFalse(bridge.closed(bridge.inSalt(i)));
        assertFalse(bridge.closed(bridge.inSalt(other)));

        // One that refuses BNB only blocks its own call.
        HostileCaller refuser = new HostileCaller();
        refuser.setRefusing(true);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.TransferFailed.selector, address(refuser)));
        refuser.call(address(bridge), abi.encodeCall(PerpsBridge.complete, (i, ciphertext)));
        vm.prank(keeper);
        bridge.complete(i, ciphertext);
    }

    /// @notice A token whose transfers call back into the bridge: every attempt fails, and the box completes once.
    function test_aTokensHookCannotReenter() public {
        ReenteringToken hostile = new ReenteringToken();
        vm.prank(admin);
        vault.listToken(address(hostile), 1e30, 1e30);
        PerpsBridge.In memory other = _in(address(hostile), 1e18, 0);
        other.stub = 5;
        hostile.mint(bridge.inAddress(other), 3e18);
        PerpsBridge.In memory i = _in(address(hostile), 1e18, 1e16);
        hostile.mint(bridge.inAddress(i), 2e18);
        hostile.arm(address(bridge), abi.encodeCall(PerpsBridge.complete, (other, ciphertext)));

        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 2e18 - 1e16);
        _assertNote(vm.getRecordedLogs(), address(hostile), STUB, 2e18 - 1e16);
        assertGt(hostile.attempts(), 0);
        assertEq(hostile.succeeded(), 0);
        assertEq(hostile.balanceOf(bridge.inAddress(other)), 3e18);
    }

    // --------------------------------------------------------------
    // Hostile targets
    // --------------------------------------------------------------

    /// @notice A call that spends nothing did no work: it earns no fee, and the box waits for its refund. With the
    ///         amount as the call's value, only a target forcing all of it back (SELFDESTRUCT skips `receive`) spends
    ///         nothing.
    function test_aSendThatSpendsNothing_paysNoFee() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether);
        depository.setKeepBps(0);
        depository.setForced(true);
        vm.expectRevert(PerpsBridge.NothingSpent.selector);
        vm.prank(keeper);
        bridge.send(o, _nativeCall(), ciphertext);
        assertEq(keeper.balance, 0);
        assertEq(box.balance, 0.101 ether);
        assertFalse(bridge.closed(bridge.outSalt(o)));
    }

    /// @notice A target that forces back more than it took is refused: the call cannot leave the bridge more than it
    ///         had.
    function test_aTargetGivingBackMoreThanItTook_isRefused() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        _give(bridge.outAddress(o), address(0), 0.101 ether);
        vm.deal(address(depository), 1 ether);
        depository.setKeepBps(0);
        depository.setPayBackExtra(1);
        depository.setForced(true);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.BadSpend.selector, 0.101 ether, 0.101 ether + 1, 0.1 ether));
        bridge.send(o, _nativeCall(), ciphertext);
    }

    /// @notice The bridge takes BNB only from the box it is pulling: a target that pays back during the call, part of
    ///         the amount, all of it or more, makes the call fail, and the send reverts whole. Relay's depository never
    ///         pays back; the box refunds after its deadline.
    function test_aTargetPayingBackDuringTheCall_isRefused() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether);
        vm.deal(address(depository), 1 ether);
        bytes memory failed = abi.encodeWithSelector(
            PerpsBridge.CallFailed.selector, abi.encodeWithSignature("Error(string)", "relay: pay back")
        );
        uint256[3] memory keep = [uint256(6_000), 0, 0];
        uint256[3] memory extra = [uint256(0), 0, 1];
        for (uint256 k; k < 3; ++k) {
            depository.setKeepBps(keep[k]);
            depository.setPayBackExtra(extra[k]);
            vm.expectRevert(failed);
            vm.prank(keeper);
            bridge.send(o, _nativeCall(), ciphertext);
        }
        assertEq(box.balance, 0.101 ether);
        assertFalse(bridge.closed(bridge.outSalt(o)));
        vm.warp(o.deadline + 1);
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), 0.1 ether);
    }

    /// @notice The call's value is the box's amount, never more: whatever else the box held (its fee, a surplus) stays
    ///         with the bridge for the closing, and the target can reach none of it (reentry is refused, see above).
    function test_theCallGetsExactlyTheAmount() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        _give(bridge.outAddress(o), address(0), 0.5 ether);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.send(o, _nativeCall(), ciphertext), 0.1 ether);
        assertEq(depository.lastValue(), 0.1 ether);
        assertEq(address(depository).balance, 0.1 ether);
        assertEq(keeper.balance, 0.001 ether);
        _assertNote(vm.getRecordedLogs(), address(0), REFUND_STUB, 0.399 ether);
        _assertBridgeEmpty();
    }

    /// @notice A call into a function that takes no value cannot take the amount: it fails, and the send with it.
    function test_aCallThatRefusesTheValue_fails() public {
        bytes memory data = abi.encodeCall(MockRelay.setFailing, (false));
        PerpsBridge.Out memory o = _out(address(0), 0.1 ether, 0.001 ether, address(depository), data);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.CallFailed.selector, ""));
        bridge.send(o, data, ciphertext);
        assertEq(box.balance, 0.101 ether);
    }

    function test_strangersCannotSendBnbToTheBridge() public {
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        (bool ok, bytes memory reason) = address(bridge).call{value: 1}("");
        assertFalse(ok);
        assertEq(bytes4(reason), PerpsBridge.UnexpectedSender.selector);
    }

    function test_onlyTheBridgeSweepsABox_andOnlyItDeploysOne() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0);
        address box = bridge.inAddress(i);
        _give(box, address(0), 2 ether);
        bridge.complete(i, ciphertext);
        _give(box, address(0), 1 ether);
        vm.expectRevert(PerpsBox.NotBridge.selector);
        vm.prank(stranger);
        PerpsBox(payable(box)).sweep(address(0));
        // The same salt from any other deployer is another address.
        assertTrue(Create2.computeAddress(bridge.inSalt(i), bridge.boxCodeHash(), stranger) != box);
        assertTrue(Create2.computeAddress(bridge.inSalt(i), bridge.boxCodeHash(), address(implementation)) != box);
    }

    // --------------------------------------------------------------
    // Tokens
    // --------------------------------------------------------------

    /// @notice A fee-on-transfer token can never become a note (the vault takes only what it is told), so its box never
    ///         closes. The vault cannot say so: its owner takes it after ABANDON_AFTER once the vault's guardian closes
    ///         the token's entries. The bridge counts only what reached it.
    function test_aFeeOnTransferBox_neverClosesAndIsAbandonedToItsOwner() public {
        FeeOnTransferToken fot = new FeeOnTransferToken();
        vm.prank(admin);
        vault.listToken(address(fot), 1e30, 1e30);
        PerpsBridge.In memory i = _in(address(fot), 900, 10);
        address box = bridge.inAddress(i);
        fot.mint(box, 1_000);
        vm.expectRevert(PrivateVault.TokenAmountMismatch.selector);
        bridge.complete(i, ciphertext);
        vm.warp(i.deadline + bridge.LATE_GRACE() + 1);
        vm.expectRevert(PrivateVault.TokenAmountMismatch.selector);
        bridge.complete(i, ciphertext);
        assertEq(fot.balanceOf(box), 1_000);

        vm.warp(i.deadline + bridge.ABANDON_AFTER() + 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(fot)));
        bridge.sweepIn(i, address(fot), perps, OWNER_SALT);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(fot)));
        vm.prank(perps);
        bridge.sweepIn(i, address(fot), perps, OWNER_SALT);
        vm.prank(admin);
        vault.setTokenEntriesPaused(address(fot), true);
        // Box to bridge loses 1%, bridge to owner 1% again: the sweep reports what reached the bridge.
        vm.prank(perps);
        assertEq(bridge.sweepIn(i, address(fot), perps, OWNER_SALT), 990);
        assertEq(fot.balanceOf(perps), 990 - 9);
        assertEq(fot.balanceOf(address(bridge)), 0);
    }

    /// @notice A token that returns false instead of reverting: the box's transfer is refused and nothing moves; once it
    ///         transfers again, the box completes.
    function test_aTokenReturningFalse_movesNothing() public {
        FalseReturningToken falsy = new FalseReturningToken();
        vm.prank(admin);
        vault.listToken(address(falsy), 1e30, 1e30);
        PerpsBridge.In memory i = _in(address(falsy), 100, 1);
        address box = bridge.inAddress(i);
        falsy.mint(box, 200);
        falsy.setFailing(true);
        vm.expectRevert(abi.encodeWithSelector(SafeERC20.SafeERC20FailedOperation.selector, address(falsy)));
        bridge.complete(i, ciphertext);
        assertEq(falsy.balanceOf(box), 200);
        assertFalse(bridge.closed(bridge.inSalt(i)));
        falsy.setFailing(false);
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 199);
        assertEq(falsy.balanceOf(keeper), 1);
    }

    // --------------------------------------------------------------
    // Forced BNB
    // --------------------------------------------------------------

    /// @notice BNB forced onto the bridge (SELFDESTRUCT skips `receive`) is never counted as a box's: what a box
    ///         receives is measured around its own sweep. Forced onto a box, it is the box's. The admin sends on what
    ///         reached the bridge itself.
    function test_forcedBnb_isNotABoxs() public {
        new ForceSend{value: 7 ether}(payable(address(bridge)));
        assertEq(address(bridge).balance, 7 ether);
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        _give(bridge.inAddress(i), address(0), 1.01 ether - 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 1.01 ether - 1, 1.01 ether));
        bridge.complete(i, ciphertext);
        new ForceSend{value: 1}(payable(bridge.inAddress(i)));
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 1 ether);
        assertEq(address(bridge).balance, 7 ether);
        vm.prank(admin);
        bridge.rescue(address(0), admin);
        assertEq(address(bridge).balance, 0);
        assertEq(admin.balance, 7 ether);
    }

    // --------------------------------------------------------------
    // Another asset at an In box
    // --------------------------------------------------------------

    /// @notice Dust of a second listed asset only ever becomes a note for the box's stub: it pays nobody, opens nothing,
    ///         and the box's own completion and fee are unchanged.
    function test_dustOfASecondAsset_isOnlyANote() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(token), 1);
        vm.recordLogs();
        vm.prank(stranger);
        assertEq(bridge.shieldIn(i, address(token), ciphertext), 1);
        _assertNote(vm.getRecordedLogs(), address(token), STUB, 1);
        assertEq(token.balanceOf(stranger), 0);
        assertFalse(bridge.closed(bridge.inSalt(i)));
        // The box's own asset still waits for its minimum.
        _give(box, address(0), 0.5 ether);
        vm.expectRevert(PerpsBridge.NotClosed.selector);
        bridge.shieldIn(i, address(0), ciphertext);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 0.5 ether, 1.01 ether));
        bridge.complete(i, ciphertext);
        _give(box, address(0), 0.51 ether);
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 1 ether);
        assertEq(keeper.balance, 0.01 ether);
        assertEq(token.balanceOf(keeper), 0);
    }

    /// @notice Notes for one stub, of different assets or of the same one, are separate leaves with their own
    ///         commitments: the circuit's nullifier binds the commitment and the leaf index, so each is spent once.
    function test_severalNotesOnOneStub_areSeparateLeaves() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0);
        address box = bridge.inAddress(i);
        _give(box, address(0), 1 ether);
        _give(box, address(token), 5 ether);
        uint256[3] memory leaves;
        uint256[3] memory commitments;
        vm.recordLogs();
        bridge.complete(i, ciphertext);
        (leaves[0], commitments[0]) = _leaf(vm.getRecordedLogs());
        vm.recordLogs();
        bridge.shieldIn(i, address(token), ciphertext);
        (leaves[1], commitments[1]) = _leaf(vm.getRecordedLogs());
        _give(box, address(0), 1 ether);
        vm.recordLogs();
        bridge.shieldIn(i, address(0), ciphertext);
        (leaves[2], commitments[2]) = _leaf(vm.getRecordedLogs());
        assertTrue(leaves[0] != leaves[1] && leaves[1] != leaves[2] && leaves[0] != leaves[2]);
        // Same stub, amount and asset as the first: the same commitment, at another leaf.
        assertEq(commitments[2], commitments[0]);
        assertEq(commitments[0], NoteHash.commitment(STUB, 1 ether, address(0)));
        assertEq(commitments[1], NoteHash.commitment(STUB, 5 ether, address(token)));
    }

    function _leaf(Vm.Log[] memory logs) internal view returns (uint256 index, uint256 cm) {
        for (uint256 k; k < logs.length; ++k) {
            if (logs[k].emitter == address(vault) && logs[k].topics[0] == keccak256("NoteAdded(uint256,uint256,bytes)"))
            {
                (cm,) = abi.decode(logs[k].data, (uint256, bytes));
                return (uint256(logs[k].topics[1]), cm);
            }
        }
        revert("no note");
    }

    /// @notice A hostile token the vault does not list, at an In box: it cannot become a note, it can only go to the
    ///         owner, and its hooks reach nothing.
    function test_anUnlistedHostileToken_onlyGoesToTheOwner() public {
        ReenteringToken hostile = new ReenteringToken();
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(0), 1.01 ether);
        hostile.mint(box, 9e18);
        hostile.arm(address(bridge), abi.encodeCall(PerpsBridge.complete, (i, ciphertext)));
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        bridge.shieldIn(i, address(hostile), ciphertext);
        vm.prank(stranger);
        assertEq(bridge.sweepIn(i, address(hostile), perps, OWNER_SALT), 9e18);
        assertEq(hostile.balanceOf(perps), 9e18);
        assertEq(hostile.succeeded(), 0);
        assertFalse(bridge.closed(bridge.inSalt(i)));
        assertEq(box.balance, 1.01 ether);
    }

    uint256 internal _listedSlot = type(uint256).max;

    /// @dev Sets `asset`'s listing in the vault. The vault has no delisting (a listed token stays listed); this models
    ///      one a later version could add. The mapping's slot is found once, by the word whose clearing delists it.
    function _setListed(address asset, bool listed) internal {
        if (_listedSlot == type(uint256).max) {
            for (uint256 n; n < 400 && _listedSlot == type(uint256).max; ++n) {
                bytes32 at_ = keccak256(abi.encode(asset, n));
                bytes32 word = vm.load(address(vault), at_);
                if (word != bytes32(uint256(1))) continue;
                vm.store(address(vault), at_, 0);
                (bool still,,,,) = vault.tokenConfig(asset);
                vm.store(address(vault), at_, word);
                if (!still) _listedSlot = n;
            }
            require(_listedSlot != type(uint256).max, "listing slot not found");
        }
        bytes32 slot = keccak256(abi.encode(asset, _listedSlot));
        uint256 w = uint256(vm.load(address(vault), slot));
        vm.store(address(vault), slot, bytes32((w & ~uint256(0xff)) | (listed ? 1 : 0)));
        (bool now_,,,,) = vault.tokenConfig(asset);
        require(now_ == listed, "listing not set");
    }

    /// @notice A token the vault stops listing while it waits at an In box: it can no longer become a note, so it goes
    ///         to the owner; listed again, it becomes a note again. While only its entries are closed, it waits.
    function test_aTokenTheVaultDelistsInBetween() public {
        MockERC20 delisted = new MockERC20();
        vm.prank(admin);
        vault.listToken(address(delisted), 1e30, 1e30);
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        delisted.mint(box, 4e18);

        vm.prank(admin);
        vault.setTokenEntriesPaused(address(delisted), true);
        vm.expectRevert(PrivateVault.EntriesArePaused.selector);
        bridge.shieldIn(i, address(delisted), ciphertext);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(delisted)));
        bridge.sweepIn(i, address(delisted), perps, OWNER_SALT);
        vm.prank(admin);
        vault.setTokenEntriesPaused(address(delisted), false);

        _setListed(address(delisted), false);
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        bridge.shieldIn(i, address(delisted), ciphertext);
        vm.prank(stranger);
        assertEq(bridge.sweepIn(i, address(delisted), perps, OWNER_SALT), 4e18);
        assertEq(delisted.balanceOf(perps), 4e18);

        delisted.mint(box, 2e18);
        _setListed(address(delisted), true);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(delisted)));
        bridge.sweepIn(i, address(delisted), perps, OWNER_SALT);
        vm.recordLogs();
        assertEq(bridge.shieldIn(i, address(delisted), ciphertext), 2e18);
        _assertNote(vm.getRecordedLogs(), address(delisted), STUB, 2e18);
    }

    // --------------------------------------------------------------
    // The reference's review findings, impossible here
    // --------------------------------------------------------------

    /// @notice Dust cannot close a box before its real funds land. An exit held 24 hours lands after the box's deadline;
    ///         dust sent in the meantime cannot refund the box, which then refunds in full.
    function test_dustCannotCloseAnOutBoxEarly() public {
        PerpsBridge.Out memory o = _nativeOut(150 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        (uint256 id, uint256 net) = _exitNative(box, _grossFor(o.amount + o.fee));
        assertEq(box.balance, 0, "held");
        vm.warp(o.deadline + 1);
        _give(box, address(0), 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 1, o.amount + o.fee));
        vm.prank(stranger);
        bridge.refund(o, ciphertext);
        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
        vault.releaseExit(id);
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), net + 1 - o.fee);
        assertEq(stranger.balance, 0);
    }

    function test_dustCannotCloseAnInBoxEarly() public {
        PerpsBridge.In memory i = _in(address(token), 1_000 ether, 1 ether);
        address box = bridge.inAddress(i);
        vm.warp(i.deadline + 1 days);
        _give(box, address(token), 1 ether + 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 1 ether + 1, 1_001 ether));
        vm.prank(stranger);
        bridge.complete(i, ciphertext);
        // The withdrawal lands late but within the grace, and becomes the note.
        _give(box, address(token), 1_000 ether);
        vm.recordLogs();
        bridge.complete(i, ciphertext);
        _assertNote(vm.getRecordedLogs(), address(token), STUB, 1_000 ether + 1);
    }

    /// @notice Only an upgrader names upgraders: the admin cannot grant itself the role, nor take it from the upgrader.
    function test_theAdminCannotMakeItselfUpgrader() public {
        address upgrader = makeAddr("upgrader");
        address guardian = makeAddr("guardian");
        PerpsBridge b = _proxy(implementation, admin, upgrader, guardian);
        bytes32 role = b.UPGRADER_ROLE();
        PerpsBridge next = new PerpsBridge(IPerpsVault(address(vault)));
        vm.startPrank(admin);
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, role));
        b.grantRole(role, admin);
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, role));
        b.revokeRole(role, upgrader);
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, role));
        b.upgradeToAndCall(address(next), "");
        // The admin may name guardians.
        b.grantRole(b.GUARDIAN_ROLE(), admin);
        vm.stopPrank();
        vm.prank(upgrader);
        b.grantRole(role, admin);
        assertTrue(b.hasRole(role, admin));
    }

    /// @notice No role can be left without a holder; a holder can still hand its role over.
    function test_noRoleIsLeftWithoutAHolder() public {
        bytes32[3] memory roles = [bridge.DEFAULT_ADMIN_ROLE(), bridge.UPGRADER_ROLE(), bridge.GUARDIAN_ROLE()];
        address next = makeAddr("next");
        for (uint256 k; k < 3; ++k) {
            vm.startPrank(admin);
            vm.expectRevert(abi.encodeWithSelector(PerpsBridge.LastHolder.selector, roles[k]));
            bridge.renounceRole(roles[k], admin);
            vm.expectRevert(abi.encodeWithSelector(PerpsBridge.LastHolder.selector, roles[k]));
            bridge.revokeRole(roles[k], admin);
            vm.stopPrank();
        }
        // The admin's role last: it grants the guardian's.
        for (uint256 j = 1; j <= 3; ++j) {
            uint256 k = j % 3;
            vm.startPrank(admin);
            bridge.grantRole(roles[k], next);
            bridge.renounceRole(roles[k], admin);
            vm.stopPrank();
            assertEq(bridge.getRoleMemberCount(roles[k]), 1);
            assertEq(bridge.getRoleMember(roles[k], 0), next);
        }
    }

    /// @notice A stub outside the field gets no address; a box someone funds at one anyway can never become a note, and
    ///         its owner takes it after ABANDON_AFTER.
    function test_aStubOutsideTheField_getsNoAddress_andItsBoxGoesToItsOwner() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        i.stub = NoteHash.FIELD;
        vm.expectRevert(PerpsBridge.NotAFieldElement.selector);
        bridge.inAddress(i);
        address box = _boxAt(bridge, bridge.inSalt(i));
        _give(box, address(0), 2 ether);
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        bridge.complete(i, ciphertext);
        vm.warp(i.deadline + bridge.ABANDON_AFTER() + 1);
        vm.prank(perps);
        assertEq(bridge.sweepIn(i, address(0), perps, OWNER_SALT), 2 ether);
        assertEq(perps.balance, 2 ether);

        // An Out box: a send that spends it all needs no note; one dust unit makes one needed, and the box waits for its
        // owner.
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        o.refundStub = NoteHash.FIELD;
        vm.expectRevert(PerpsBridge.NotAFieldElement.selector);
        bridge.outAddress(o);
        address outBox = _boxAt(bridge, bridge.outSalt(o));
        _give(outBox, address(0), 0.101 ether + 1);
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        bridge.send(o, _nativeCall(), ciphertext);
        vm.warp(o.deadline + bridge.ABANDON_AFTER() + 1);
        vm.prank(perps);
        assertEq(bridge.sweepOut(o, address(0), perps, OWNER_SALT), 0.101 ether + 1);
    }

    /// @notice A box the vault refuses for good (its entries closed) goes to its owner, by the owner, and only after
    ///         ABANDON_AFTER.
    function test_aBoxThatCanNeverClose_goesToItsOwner() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether);
        vm.prank(admin);
        vault.setEntriesPaused(true);
        vm.warp(o.deadline + 1);
        vm.expectRevert(PrivateVault.EntriesArePaused.selector);
        bridge.refund(o, ciphertext);
        vm.warp(o.deadline + bridge.ABANDON_AFTER());
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotYet.selector, o.deadline));
        vm.prank(perps);
        bridge.sweepOut(o, address(0), perps, OWNER_SALT);
        vm.warp(o.deadline + bridge.ABANDON_AFTER() + 1);
        vm.prank(perps);
        assertEq(bridge.sweepOut(o, address(0), perps, OWNER_SALT), 0.101 ether);
        assertEq(perps.balance, 0.101 ether);
        assertEq(box.balance, 0);
    }

    /// @notice Delisting a target stops new sends to it, never a refund; the bridge keeps no asset list to delist.
    function test_delistingNeverLocksAnOpenBox() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        _give(bridge.outAddress(o), address(0), 0.101 ether);
        PerpsBridge.In memory i = _in(address(token), 100 ether, 1 ether);
        _give(bridge.inAddress(i), address(token), 101 ether);
        vm.startPrank(admin);
        bridge.setTarget(address(depository), false);
        bridge.setTarget(address(relay), false);
        vm.stopPrank();
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.TargetNotListed.selector, address(depository)));
        bridge.send(o, _nativeCall(), ciphertext);
        bridge.complete(i, ciphertext);
        vm.warp(o.deadline + 1);
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), 0.1 ether);
    }

    /// @notice An upgrade must make the same boxes and shield into the same vault.
    function test_anUpgradeCannotMoveTheBoxes() public {
        vm.startPrank(admin);
        FakeBridge otherBox = new FakeBridge(keccak256("another box"), address(vault));
        vm.expectRevert(PerpsBridge.BoxCodeChanged.selector);
        bridge.upgradeToAndCall(address(otherBox), "");
        FakeBridge otherVault = new FakeBridge(bridge.boxCodeHash(), stranger);
        vm.expectRevert(PerpsBridge.OtherVault.selector);
        bridge.upgradeToAndCall(address(otherVault), "");
        vm.stopPrank();
    }

    /// @notice While the bridge is paused, an upgrade runs no call in its own transaction: an emergency fix can land,
    ///         and nothing moves with it. Unpaused, an upgrade may call again.
    function test_aPausedBridgeUpgradesOnlyWithoutACall() public {
        PerpsBridge.In memory i = _in(address(token), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(token), 1.01 ether);
        vm.prank(admin);
        bridge.pause();

        DrainingBridge next = new DrainingBridge(IPerpsVault(address(vault)));
        bytes memory drain = abi.encodeCall(DrainingBridge.drain, (bridge.inSalt(i), address(token), stranger));
        vm.expectRevert(PerpsBridge.CallWhilePaused.selector);
        vm.prank(admin);
        bridge.upgradeToAndCall(address(next), drain);
        assertEq(token.balanceOf(box), 1.01 ether);
        assertEq(token.balanceOf(stranger), 0);

        PerpsBridge fix = new PerpsBridge(IPerpsVault(address(vault)));
        vm.prank(admin);
        bridge.upgradeToAndCall(address(fix), "");
        assertEq(address(uint160(uint256(vm.load(address(bridge), ERC1967Utils.IMPLEMENTATION_SLOT)))), address(fix));
        assertTrue(bridge.paused());

        vm.startPrank(admin);
        bridge.unpause();
        bridge.upgradeToAndCall(address(implementation), abi.encodeCall(PerpsBridge.pause, ()));
        vm.stopPrank();
        assertTrue(bridge.paused());
        assertEq(token.balanceOf(box), 1.01 ether);
    }

    // --------------------------------------------------------------
    // Fuzz
    // --------------------------------------------------------------

    /// @notice Every unit of a send is accounted for: the target's, the fee, the note, and nothing left in the bridge or
    ///         the box. What the call does not spend is what a target forces back (SELFDESTRUCT skips `receive`).
    function testFuzz_sendAccountsForEveryUnit(uint96 amount, uint64 fee, uint96 extra, uint256 keepBps) public {
        keepBps = bound(keepBps, 1, 10_000);
        vm.assume(uint256(amount) * keepBps / 10_000 != 0);
        PerpsBridge.Out memory o = _nativeOut(amount, fee);
        address box = bridge.outAddress(o);
        uint256 received = uint256(amount) + fee + extra;
        _give(box, address(0), received);
        depository.setKeepBps(keepBps);
        depository.setForced(true);
        uint256 backing = vault.totalBacking();

        vm.prank(keeper);
        uint256 spent = bridge.send(o, _nativeCall(), ciphertext);
        assertEq(spent, uint256(amount) * keepBps / 10_000);
        assertEq(depository.deposited(), spent);
        assertEq(address(depository).balance, spent);
        assertEq(keeper.balance, fee);
        assertEq(vault.totalBacking() - backing, received - fee - spent);
        assertEq(box.balance, 0);
        _assertBridgeEmpty();
    }

    /// @notice The same for a completion, whenever it comes.
    function testFuzz_completeAccountsForEveryUnit(uint96 minAmount, uint64 fee, uint96 arrived, uint32 late) public {
        vm.assume(minAmount != 0);
        PerpsBridge.In memory i = _in(address(token), minAmount, fee);
        address box = bridge.inAddress(i);
        _give(box, address(token), arrived);
        vm.warp(block.timestamp + late);
        bool full = uint256(arrived) >= uint256(minAmount) + fee;
        bool afterGrace = block.timestamp > uint256(i.deadline) + bridge.LATE_GRACE();
        bool ok = arrived > fee && (full || afterGrace);
        vm.prank(keeper);
        try bridge.complete(i, ciphertext) returns (uint256 amount) {
            assertTrue(ok, "completed when it should not");
            assertEq(amount, uint256(arrived) - fee);
            assertEq(token.balanceOf(keeper), fee);
            assertEq(token.balanceOf(box), 0);
        } catch {
            assertFalse(ok, "refused when it should complete");
            assertEq(token.balanceOf(box), arrived);
        }
        _assertBridgeEmpty();
    }

    /// @notice A target the vault lists as a token after it was listed as a target (by `listToken`, or the router's own
    ///         listing) is refused at `send` and `outAddress`: a call to a token could leave it in the bridge, which holds
    ///         nothing between transactions (review of 2026-12-15, finding 4).
    function test_aTargetTheVaultListsLaterIsRefused() public {
        MockWBNB wrapped = new MockWBNB();
        vm.prank(admin);
        bridge.setTarget(address(wrapped), true);
        PerpsBridge.Out memory o =
            _out(address(0), 0.1 ether, 0.001 ether, address(wrapped), abi.encodeCall(MockWBNB.deposit, ()));
        address box = bridge.outAddress(o);
        _exitNative(box, _grossFor(o.amount + o.fee));

        vm.prank(admin);
        vault.listToken(address(wrapped), THRESHOLD, THRESHOLD);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.BadTarget.selector, address(wrapped)));
        bridge.outAddress(o);
        vm.prank(keeper);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.BadTarget.selector, address(wrapped)));
        bridge.send(o, abi.encodeCall(MockWBNB.deposit, ()), ciphertext);
        assertEq(wrapped.balanceOf(address(bridge)), 0, "nothing left in the bridge");
    }
}
