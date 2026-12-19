// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {NoteHash} from "../src/libraries/NoteHash.sol";
import {PerpsBox} from "../src/perps/PerpsBox.sol";
import {PerpsBridge, IPerpsVault} from "../src/perps/PerpsBridge.sol";
import {MockERC20} from "./mocks/MockTokens.sol";
import {ForceSend, MockRelay} from "./mocks/PerpsMocks.sol";
import {PerpsFixture} from "./utils/PerpsFixture.sol";

/// @dev An implementation that answers the upgrade check with another box code or another vault.
contract FakeBridge {
    bytes32 public boxCodeHash;
    address public vault;

    constructor(bytes32 boxCodeHash_, address vault_) {
        boxCodeHash = boxCodeHash_;
        vault = vault_;
    }

    function proxiableUUID() external pure returns (bytes32) {
        return 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    }
}

/// @notice The bridge in front of a real vault: the addresses, the three closings and what they pay, how the vault's
///         exits reach a box (its fee, its threshold, its 24-hour hold) and how the boxes' notes reach the vault,
///         what else arrives at a box, the sweeps, the roles, pausing, the rescue and upgrades. Out boxes send native
///         BNB; In boxes take BNB or the listed token. The adversarial cases are in PerpsBridgeAdversarial.t.sol.
contract PerpsBridgeTest is PerpsFixture {
    bytes32 constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 constant BRIDGE_STORAGE = 0x67fce5bfdcd1f1e6a5913c9e12e77fb046765c7e5a6f83cd0906637f8d6a0d00;

    // --------------------------------------------------------------
    // Setup, addresses
    // --------------------------------------------------------------

    function test_initializeRefusesZeroAddressesAndRunsOnce() public {
        address[] memory none = new address[](0);
        vm.expectRevert(PerpsBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(implementation), abi.encodeCall(PerpsBridge.initialize, (address(0), admin, admin, none))
        );
        vm.expectRevert(PerpsBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(implementation), abi.encodeCall(PerpsBridge.initialize, (admin, address(0), admin, none))
        );
        vm.expectRevert(PerpsBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(implementation), abi.encodeCall(PerpsBridge.initialize, (admin, admin, address(0), none))
        );
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        bridge.initialize(stranger, stranger, stranger, none);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        implementation.initialize(stranger, stranger, stranger, none);
        vm.expectRevert(PerpsBridge.ZeroAddress.selector);
        new PerpsBridge(IPerpsVault(address(0)));
    }

    function test_initializeListsTheTargetsAndGivesEachRoleItsOneHolder() public view {
        assertTrue(bridge.targets(address(relay)) && bridge.targets(address(depository)));
        assertFalse(bridge.targets(stranger));
        bytes32[3] memory roles = [bridge.DEFAULT_ADMIN_ROLE(), bridge.UPGRADER_ROLE(), bridge.GUARDIAN_ROLE()];
        for (uint256 k; k < 3; ++k) {
            assertEq(bridge.getRoleMemberCount(roles[k]), 1);
            assertEq(bridge.getRoleMember(roles[k], 0), admin);
        }
        assertEq(bridge.getRoleAdmin(bridge.UPGRADER_ROLE()), bridge.UPGRADER_ROLE());
        assertEq(bridge.getRoleAdmin(bridge.GUARDIAN_ROLE()), bridge.DEFAULT_ADMIN_ROLE());
        assertEq(address(bridge.vault()), address(vault));
        assertEq(bridge.boxCodeHash(), keccak256(type(PerpsBox).creationCode));
        assertEq(bridge.MAX_AMOUNT(), vault.MAX_AMOUNT());
    }

    function test_theAddressDependsOnEveryFieldAndTheKind() public view {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address a = bridge.outAddress(o);
        PerpsBridge.Out memory p = _nativeOut(0.1 ether, 0.001 ether);
        p.amount += 1;
        assertTrue(bridge.outAddress(p) != a);
        p = _nativeOut(0.1 ether, 0.001 ether);
        p.fee += 1;
        assertTrue(bridge.outAddress(p) != a);
        p = _nativeOut(0.1 ether, 0.001 ether);
        p.target = address(relay);
        assertTrue(bridge.outAddress(p) != a);
        p = _nativeOut(0.1 ether, 0.001 ether);
        p.callHash = bytes32(uint256(1));
        assertTrue(bridge.outAddress(p) != a);
        p = _nativeOut(0.1 ether, 0.001 ether);
        p.deadline += 1;
        assertTrue(bridge.outAddress(p) != a);
        p = _nativeOut(0.1 ether, 0.001 ether);
        p.refundStub += 1;
        assertTrue(bridge.outAddress(p) != a);
        p = _nativeOut(0.1 ether, 0.001 ether);
        p.refundCiphertextHash = bytes32(uint256(1));
        assertTrue(bridge.outAddress(p) != a);
        p = _nativeOut(0.1 ether, 0.001 ether);
        p.ownerHash = keccak256(abi.encode(stranger, OWNER_SALT));
        assertTrue(bridge.outAddress(p) != a);

        // The salt is keccak256(abi.encode(tag, struct)), the layout the SDK computes.
        assertEq(bridge.outSalt(o), keccak256(abi.encode(keccak256("stealth.perps.out"), o)));
        PerpsBridge.In memory i = _in(address(token), 0.1 ether, 0.001 ether);
        assertEq(bridge.inSalt(i), keccak256(abi.encode(keccak256("stealth.perps.in"), i)));
        // An In never meets an Out: the salts are domain-separated.
        assertTrue(bridge.inAddress(i) != a);
    }

    function test_theAddressIsTheBoxTheBridgeDeploys() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        assertEq(box.code.length, 0);
        _give(box, address(0), 1.01 ether);
        vm.prank(keeper);
        bridge.complete(i, ciphertext);
        // The box's code, with the bridge's proxy as its immutable.
        vm.prank(address(bridge));
        assertEq(box.code, address(new PerpsBox()).code);
    }

    function test_addressesAreRefusedForBoxesThatCouldNotClose() public {
        // An Out box sends native BNB only: not the listed token, not any other.
        PerpsBridge.Out memory o = _nativeOut(1 ether, 0.01 ether);
        o.asset = address(token);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotNative.selector, address(token)));
        bridge.outAddress(o);
        o.asset = address(new MockERC20());
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotNative.selector, o.asset));
        bridge.outAddress(o);

        o = _nativeOut(0, 0.001 ether);
        vm.expectRevert(PerpsBridge.BadAmount.selector);
        bridge.outAddress(o);
        o = _nativeOut(vault.MAX_AMOUNT() - 1, 1);
        vm.expectRevert(PerpsBridge.BadAmount.selector);
        bridge.outAddress(o);
        o = _nativeOut(1, type(uint256).max);
        vm.expectRevert(PerpsBridge.BadAmount.selector);
        bridge.outAddress(o);

        o = _nativeOut(0.001 ether, 0);
        o.refundStub = NoteHash.FIELD;
        vm.expectRevert(PerpsBridge.NotAFieldElement.selector);
        bridge.outAddress(o);

        o = _nativeOut(0.001 ether, 0);
        o.ownerHash = bytes32(0);
        vm.expectRevert(PerpsBridge.NoOwner.selector);
        bridge.outAddress(o);

        o = _nativeOut(0.001 ether, 0);
        o.target = stranger;
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.TargetNotListed.selector, stranger));
        bridge.outAddress(o);

        // A deadline at most MAX_TERM ahead: a box named with a far one, its target delisted, would wait that long.
        o = _nativeOut(0.001 ether, 0);
        o.deadline = uint64(block.timestamp + bridge.MAX_TERM());
        assertTrue(bridge.outAddress(o) != address(0));
        o.deadline += 1;
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.TooFar.selector, o.deadline));
        bridge.outAddress(o);
        o.deadline = type(uint64).max;
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.TooFar.selector, o.deadline));
        bridge.outAddress(o);

        o = _nativeOut(0.001 ether, 0);
        vm.warp(o.deadline + 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Expired.selector, o.deadline));
        bridge.outAddress(o);

        PerpsBridge.In memory i = _in(address(0), 0, 0.01 ether);
        vm.expectRevert(PerpsBridge.BadAmount.selector);
        bridge.inAddress(i);
        i = _in(address(0), 1 ether, 0.01 ether);
        i.stub = type(uint256).max;
        vm.expectRevert(PerpsBridge.NotAFieldElement.selector);
        bridge.inAddress(i);
        i = _in(address(new MockERC20()), 1, 0);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.AssetNotListed.selector, i.asset));
        bridge.inAddress(i);
        i = _in(address(token), 1 ether, 0);
        i.deadline = uint64(block.timestamp);
        assertTrue(bridge.inAddress(i) != address(0));
        i.deadline -= 1;
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Expired.selector, i.deadline));
        bridge.inAddress(i);
        i.deadline = uint64(block.timestamp + bridge.MAX_TERM());
        assertTrue(bridge.inAddress(i) != address(0));
        i.deadline += 1;
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.TooFar.selector, i.deadline));
        bridge.inAddress(i);
        // An In box may expect BNB or a listed token.
        assertTrue(bridge.inAddress(_in(address(token), 1 ether, 0)) != address(0));
        assertTrue(bridge.inAddress(_in(address(0), 1, 0)) != address(0));
    }

    // --------------------------------------------------------------
    // Out: send
    // --------------------------------------------------------------

    /// @notice A vault exit pays the box, net of the vault's 1% fee; `send` makes the Relay call with exactly the amount
    ///         as its value, pays the fee to its caller, shields what is left and closes the box.
    function test_sendNative_fromAVaultExit_theCallCarriesTheAmount() public {
        PerpsBridge.Out memory o = _nativeOut(0.5 ether, 0.0005 ether);
        address box = bridge.outAddress(o);
        (, uint256 net) = _exitNative(box, _grossFor(o.amount + o.fee));
        assertEq(box.balance, net);

        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.send(o, _nativeCall(), ciphertext), 0.5 ether);
        assertEq(depository.lastValue(), 0.5 ether);
        assertEq(depository.deposited(), 0.5 ether);
        assertEq(address(depository).balance, 0.5 ether);
        assertEq(keeper.balance, 0.0005 ether);
        assertTrue(bridge.closed(bridge.outSalt(o)));
        uint256 back = net - 0.5005 ether;
        if (back != 0) _assertNote(vm.getRecordedLogs(), address(0), REFUND_STUB, back);
        assertEq(box.balance, 0);
        _assertBridgeEmpty();
    }

    /// @notice A token Out box is never named nor sent: Out boxes send BNB only. Funded anyway, it refunds into a note
    ///         after its deadline, as any box.
    function test_aTokenBoxIsNeverSent() public {
        PerpsBridge.Out memory o = _out(address(token), 1 ether, 0.01 ether, address(depository), _nativeCall());
        address box = _boxAt(bridge, bridge.outSalt(o));
        _give(box, address(token), 2 ether);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotNative.selector, address(token)));
        bridge.send(o, _nativeCall(), ciphertext);
        assertEq(depository.deposited(), 0);
        vm.warp(o.deadline + 1);
        vm.recordLogs();
        assertEq(bridge.refund(o, ciphertext), 2 ether - 0.01 ether);
        _assertNote(vm.getRecordedLogs(), address(token), REFUND_STUB, 2 ether - 0.01 ether);
        _assertBridgeEmpty();
    }

    /// @notice What arrived above `amount + fee` becomes a note for the refund stub; so does what the call did not
    ///         spend, when a target forces it back (SELFDESTRUCT skips the bridge's `receive`): the two in one note.
    function test_sendShieldsWhatTheCallLeftAndTheSurplus() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        _give(bridge.outAddress(o), address(0), 0.101 ether + 7);
        depository.setKeepBps(6_000);
        depository.setForced(true);
        uint256 backing = vault.totalBacking();
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.send(o, _nativeCall(), ciphertext), 0.06 ether);
        _assertNote(vm.getRecordedLogs(), address(0), REFUND_STUB, 0.04 ether + 7);
        assertEq(vault.totalBacking(), backing + 0.04 ether + 7);
        assertEq(depository.deposited(), 0.06 ether);
        assertEq(keeper.balance, 0.001 ether);
        _assertBridgeEmpty();
    }

    /// @notice With the whole amount spent, only the surplus becomes the note.
    function test_sendShieldsTheSurplus() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        _give(bridge.outAddress(o), address(0), 0.101 ether + 0.003 ether);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.send(o, _nativeCall(), ciphertext), 0.1 ether);
        _assertNote(vm.getRecordedLogs(), address(0), REFUND_STUB, 0.003 ether);
        assertEq(keeper.balance, 0.001 ether);
        _assertBridgeEmpty();
    }

    /// @notice A dust donation to an Out box, below the vault's minimum shield, cannot make its send revert: the dust
    ///         goes back into the box, and the send goes through.
    function test_dustBelowTheMinimumShieldCannotStopASend() public {
        vm.prank(admin);
        vault.setMinShield(0.001 ether);
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether + 1);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.send(o, _nativeCall(), ciphertext), 0.1 ether);
        _assertNoNote(vm.getRecordedLogs());
        assertEq(box.balance, 1, "the dust waits in the box");
        assertEq(keeper.balance, 0.001 ether);
        _assertBridgeEmpty();

        // With more, it becomes a note of the box's stub.
        _give(box, address(0), 0.001 ether);
        assertEq(bridge.shieldOut(o, address(0), ciphertext), 0.001 ether + 1);
    }

    /// @notice A box whose amount the vault would not shield is never named.
    function test_aBoxBelowTheMinimumShieldIsRefused() public {
        vm.startPrank(admin);
        vault.setTokenMinShield(address(token), 1 ether);
        vault.setMinShield(0.01 ether);
        vm.stopPrank();
        vm.expectRevert(PerpsBridge.BadAmount.selector);
        bridge.outAddress(_nativeOut(0.01 ether - 1, 0));
        bridge.outAddress(_nativeOut(0.01 ether, 0));
        vm.expectRevert(PerpsBridge.BadAmount.selector);
        bridge.inAddress(_in(address(0), 0.01 ether - 1, 0));
        bridge.inAddress(_in(address(0), 0.01 ether, 0));
        vm.expectRevert(PerpsBridge.BadAmount.selector);
        bridge.inAddress(_in(address(token), 1 ether - 1, 0));
        bridge.inAddress(_in(address(token), 1 ether, 0));
    }

    function test_sendWaitsForTheFullAmount() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether - 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 0.101 ether - 1, 0.101 ether));
        bridge.send(o, _nativeCall(), ciphertext);
        assertFalse(bridge.closed(bridge.outSalt(o)));
        assertEq(box.balance, 0.101 ether - 1);
        _give(box, address(0), 1);
        bridge.send(o, _nativeCall(), ciphertext);
    }

    function test_sendRefusesWhatTheBoxWasNotMadeFor() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        _give(bridge.outAddress(o), address(0), 0.2 ether);
        vm.expectRevert(PerpsBridge.WrongCall.selector);
        bridge.send(o, abi.encodeCall(MockRelay.depositNative, (keccak256("another request"))), ciphertext);
        vm.expectRevert(PerpsBridge.WrongCiphertext.selector);
        bridge.send(o, _nativeCall(), hex"00");

        // The same fields pointing elsewhere name another box, empty.
        PerpsBridge.Out memory other = _nativeOut(0.1 ether, 0.001 ether);
        other.refundStub = 99;
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 0, 0.101 ether));
        bridge.send(other, _nativeCall(), ciphertext);

        vm.warp(o.deadline + 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Expired.selector, o.deadline));
        bridge.send(o, _nativeCall(), ciphertext);
    }

    /// @notice A failing Relay call reverts the send whole: the funds stay in the box, which refunds after its deadline.
    function test_aFailingCallLeavesTheFundsForTheRefund() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether);
        depository.setFailing(true);
        vm.expectRevert(
            abi.encodeWithSelector(
                PerpsBridge.CallFailed.selector, abi.encodeWithSignature("Error(string)", "relay: failed")
            )
        );
        bridge.send(o, _nativeCall(), ciphertext);
        assertEq(box.balance, 0.101 ether);
        assertFalse(bridge.closed(bridge.outSalt(o)));

        vm.warp(o.deadline + 1);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), 0.1 ether);
        _assertNote(vm.getRecordedLogs(), address(0), REFUND_STUB, 0.1 ether);
        assertEq(keeper.balance, 0.001 ether);
    }

    // --------------------------------------------------------------
    // Out: refund
    // --------------------------------------------------------------

    function test_refundWaitsForTheDeadline_thenShieldsAllButTheFee() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether + 5);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotYet.selector, o.deadline));
        bridge.refund(o, ciphertext);
        vm.warp(o.deadline);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotYet.selector, o.deadline));
        bridge.refund(o, ciphertext);

        vm.warp(o.deadline + 1);
        vm.expectRevert(PerpsBridge.WrongCiphertext.selector);
        bridge.refund(o, "");
        uint256 backing = vault.totalBacking();
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), 0.1 ether + 5);
        _assertNote(vm.getRecordedLogs(), address(0), REFUND_STUB, 0.1 ether + 5);
        assertEq(vault.totalBacking(), backing + 0.1 ether + 5);
        assertEq(keeper.balance, 0.001 ether);
        assertEq(depository.deposited(), 0, "a refund calls no target");
        _assertBridgeEmpty();
    }

    function test_refundOfNothing() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        vm.warp(o.deadline + 1);
        vm.expectRevert(PerpsBridge.NothingThere.selector);
        bridge.refund(o, ciphertext);
        vm.warp(o.deadline + bridge.LATE_GRACE() + 1);
        vm.expectRevert(PerpsBridge.NothingThere.selector);
        bridge.refund(o, ciphertext);
    }

    /// @notice After the grace a box refunds on whatever arrived; less than the fee all goes to the caller.
    function test_refundAfterTheGrace_onWhatArrived() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        _give(bridge.outAddress(o), address(0), 0.0004 ether);
        vm.warp(o.deadline + bridge.LATE_GRACE() + 1);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), 0);
        _assertNoNote(vm.getRecordedLogs());
        assertEq(keeper.balance, 0.0004 ether);

        PerpsBridge.Out memory p = _nativeOut(0.1 ether, 0.001 ether);
        p.refundStub = 7;
        _give(bridge.outAddress(p), address(0), 0.05 ether);
        vm.warp(p.deadline + bridge.LATE_GRACE() + 1);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.refund(p, ciphertext), 0.049 ether);
        _assertNote(vm.getRecordedLogs(), address(0), 7, 0.049 ether);
    }

    // --------------------------------------------------------------
    // How the vault's exits reach a box
    // --------------------------------------------------------------

    /// @notice An exit above the vault's BNB threshold waits 24 hours, well past the box's deadline: the send is then
    ///         impossible, and the refund waits for the full amount, which the held exit brings within the grace.
    function test_aHeldNativeExit_refundsInFullWhenItLands() public {
        PerpsBridge.Out memory o = _nativeOut(150 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        (uint256 id, uint256 net) = _exitNative(box, _grossFor(o.amount + o.fee));
        assertGt(net, THRESHOLD);
        assertEq(box.balance, 0, "held");

        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 0, o.amount + o.fee));
        bridge.send(o, _nativeCall(), ciphertext);
        vm.warp(o.deadline + 1);
        vm.expectRevert(PerpsBridge.NothingThere.selector);
        bridge.refund(o, ciphertext);

        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
        vault.releaseExit(id);
        assertEq(box.balance, net);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Expired.selector, o.deadline));
        bridge.send(o, _nativeCall(), ciphertext);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), net - o.fee);
        _assertNote(vm.getRecordedLogs(), address(0), REFUND_STUB, net - o.fee);
    }

    /// @notice The guardian can stop an exit to a box; it stays in the vault, and the box has nothing to close on.
    function test_aStoppedExitNeverReachesTheBox() public {
        PerpsBridge.Out memory o = _nativeOut(150 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        (uint256 id,) = _exitNative(box, _grossFor(o.amount + o.fee));
        vm.prank(admin);
        vault.stopExit(id);
        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
        vm.expectRevert(PrivateVault.ExitIsStopped.selector);
        vault.releaseExit(id);
        vm.expectRevert(PerpsBridge.NothingThere.selector);
        bridge.refund(o, ciphertext);
    }

    /// @notice A token exit to an Out box by mistake (Out boxes send BNB) is not lost: it becomes a note for the refund
    ///         stub, at any time, with no fee.
    function test_aTokenExitToAnOutBox_becomesARefundNote() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        (, uint256 net) = _exitToken(box, 1_000 ether);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.shieldOut(o, address(token), ciphertext), net);
        _assertNote(vm.getRecordedLogs(), address(token), REFUND_STUB, net);
        assertEq(token.balanceOf(keeper), 0);
        assertFalse(bridge.closed(bridge.outSalt(o)), "the box itself stays open");
        _assertBridgeEmpty();
    }

    // --------------------------------------------------------------
    // In
    // --------------------------------------------------------------

    function test_completeShieldsEverythingLessTheFee_asOneNote() public {
        PerpsBridge.In memory i = _in(address(0), 0.05 ether, 0.0002 ether);
        address box = bridge.inAddress(i);
        _give(box, address(0), 0.06 ether);
        uint256 backing = vault.totalBacking();
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 0.06 ether - 0.0002 ether);
        _assertNote(vm.getRecordedLogs(), address(0), STUB, 0.06 ether - 0.0002 ether);
        assertEq(vault.totalBacking(), backing + 0.06 ether - 0.0002 ether);
        assertEq(keeper.balance, 0.0002 ether);
        _assertBridgeEmpty();

        PerpsBridge.In memory u = _in(address(token), 5 ether, 0.02 ether);
        _give(bridge.inAddress(u), address(token), 7 ether);
        (uint256 tokenBacking,,,,,) = vault.tokenBook(address(token));
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.complete(u, ciphertext), 7 ether - 0.02 ether);
        _assertNote(vm.getRecordedLogs(), address(token), STUB, 7 ether - 0.02 ether);
        (uint256 after_,,,,,) = vault.tokenBook(address(token));
        assertEq(after_, tokenBacking + 7 ether - 0.02 ether);
        assertEq(token.balanceOf(keeper), 0.02 ether);
        _assertBridgeEmpty();
    }

    function test_completeWaitsForTheMinimum_thenAfterTheGraceForMoreThanTheFee() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(0), 0.5 ether);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 0.5 ether, 1.01 ether));
        bridge.complete(i, ciphertext);
        vm.warp(i.deadline + bridge.LATE_GRACE());
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 0.5 ether, 1.01 ether));
        bridge.complete(i, ciphertext);
        vm.warp(i.deadline + bridge.LATE_GRACE() + 1);
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 0.49 ether);

        PerpsBridge.In memory j = _in(address(0), 1 ether, 0.01 ether);
        j.stub = 9;
        _give(bridge.inAddress(j), address(0), 0.01 ether);
        vm.warp(j.deadline + bridge.LATE_GRACE() + 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 0.01 ether, 0.01 ether));
        bridge.complete(j, ciphertext);
    }

    function test_completeRefusesAnotherCiphertext() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        _give(bridge.inAddress(i), address(0), 2 ether);
        vm.expectRevert(PerpsBridge.WrongCiphertext.selector);
        bridge.complete(i, hex"01");
        vm.expectRevert(PerpsBridge.WrongCiphertext.selector);
        bridge.shieldIn(i, address(token), hex"01");
    }

    // --------------------------------------------------------------
    // Below the vault's minimum shield
    // --------------------------------------------------------------

    /// @notice A refund whose rest the vault would refuse, after the admin raised the minimum over an open box, still
    ///         closes it: the keeper gets its fee, the rest stays in the box with no note, and only the owner takes it,
    ///         ABANDON_AFTER the deadline.
    function test_aRefundBelowTheMinimumShield_closesTheBox_andTheOwnerSweepsTheRest() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether);
        vm.prank(admin);
        vault.setMinShield(0.2 ether);
        vm.warp(o.deadline + 1);

        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), 0);
        _assertNoNote(vm.getRecordedLogs());
        assertTrue(bridge.closed(bridge.outSalt(o)));
        assertEq(keeper.balance, 0.001 ether, "the keeper is paid its fee");
        assertEq(box.balance, 0.1 ether, "the rest waits in the box");
        _assertBridgeEmpty();
        vm.expectRevert(PrivateVault.AmountBelowMinimum.selector);
        bridge.shieldOut(o, address(0), ciphertext);

        _assertOnlyTheOwnerSweepsAfterAbandon(o, box);
    }

    /// @dev The owner's sweep of the BNB waiting at an Out box below the minimum: refused before ABANDON_AFTER, refused
    ///      to anyone but the owner, then paid to the owner.
    function _assertOnlyTheOwnerSweepsAfterAbandon(PerpsBridge.Out memory o, address box) internal {
        uint256 waiting = box.balance;
        uint256 before = perps.balance;
        vm.warp(uint256(o.deadline) + bridge.ABANDON_AFTER());
        vm.prank(perps);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotYet.selector, o.deadline));
        bridge.sweepOut(o, address(0), perps, OWNER_SALT);
        vm.warp(uint256(o.deadline) + bridge.ABANDON_AFTER() + 1);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(0)));
        bridge.sweepOut(o, address(0), perps, OWNER_SALT);
        vm.prank(perps);
        assertEq(bridge.sweepOut(o, address(0), perps, OWNER_SALT), waiting);
        assertEq(perps.balance, before + waiting);
        assertEq(box.balance, 0);
    }

    /// @notice After the grace, a refund on what arrived closes the box even when the rest after the fee is below the
    ///         minimum.
    function test_aRefundAfterTheGrace_belowTheMinimumShield_closesTheBox() public {
        vm.prank(admin);
        vault.setMinShield(0.001 ether);
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.0015 ether);
        vm.warp(o.deadline + bridge.LATE_GRACE() + 1);
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), 0);
        assertEq(keeper.balance, 0.001 ether);
        assertEq(box.balance, 0.0005 ether);
        _assertOnlyTheOwnerSweepsAfterAbandon(o, box);
    }

    /// @notice A completion whose note the vault would refuse closes the box too, on the full amount after the admin
    ///         raised the minimum, and on what arrived after the grace; the owner sweeps the rest ABANDON_AFTER the
    ///         deadline, nobody else.
    function test_aCompleteBelowTheMinimumShield_closesTheBox_andTheOwnerSweepsTheRest() public {
        vm.prank(admin);
        vault.setMinShield(0.01 ether);
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(0), 1.01 ether);
        vm.prank(admin);
        vault.setMinShield(2 ether);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 0);
        _assertNoNote(vm.getRecordedLogs());
        assertTrue(bridge.closed(bridge.inSalt(i)));
        assertEq(keeper.balance, 0.01 ether, "the keeper is paid its fee");
        assertEq(box.balance, 1 ether, "the rest waits in the box");
        _assertBridgeEmpty();
        vm.expectRevert(PrivateVault.AmountBelowMinimum.selector);
        bridge.shieldIn(i, address(0), ciphertext);

        // After the grace, on what arrived: more than the fee, less than the fee and the minimum.
        vm.prank(admin);
        vault.setMinShield(0.01 ether);
        PerpsBridge.In memory j = _in(address(0), 1 ether, 0.01 ether);
        j.stub = 9;
        address late = bridge.inAddress(j);
        _give(late, address(0), 0.015 ether);
        vm.warp(j.deadline + bridge.LATE_GRACE() + 1);
        vm.prank(keeper);
        assertEq(bridge.complete(j, ciphertext), 0);
        assertEq(keeper.balance, 0.02 ether);
        assertEq(late.balance, 0.005 ether);

        vm.warp(uint256(j.deadline) + bridge.ABANDON_AFTER());
        vm.prank(perps);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotYet.selector, j.deadline));
        bridge.sweepIn(j, address(0), perps, OWNER_SALT);
        vm.warp(uint256(j.deadline) + bridge.ABANDON_AFTER() + 1);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(0)));
        bridge.sweepIn(j, address(0), perps, OWNER_SALT);
        vm.prank(perps);
        assertEq(bridge.sweepIn(j, address(0), perps, OWNER_SALT), 0.005 ether);
        // The first box's 1 ether is above the minimum again: it becomes its note, never the owner's.
        vm.prank(perps);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(0)));
        bridge.sweepIn(i, address(0), perps, OWNER_SALT);
        assertEq(bridge.shieldIn(i, address(0), ciphertext), 1 ether);
        assertEq(perps.balance, 0.005 ether);
    }

    /// @notice The same for a token In box: below the token's minimum the rest waits for its owner.
    function test_aTokenCompleteBelowTheMinimumShield_closesTheBox() public {
        PerpsBridge.In memory i = _in(address(token), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(token), 1.01 ether);
        vm.prank(admin);
        vault.setTokenMinShield(address(token), 2 ether);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 0);
        _assertNoNote(vm.getRecordedLogs());
        assertEq(token.balanceOf(keeper), 0.01 ether);
        assertEq(token.balanceOf(box), 1 ether);
        _assertBridgeEmpty();
        vm.warp(uint256(i.deadline) + bridge.ABANDON_AFTER() + 1);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(token)));
        bridge.sweepIn(i, address(token), perps, OWNER_SALT);
        vm.prank(perps);
        assertEq(bridge.sweepIn(i, address(token), perps, OWNER_SALT), 1 ether);
        assertEq(token.balanceOf(perps), 1 ether);
    }

    /// @notice What waits in a closed box at or above the minimum is shielded as before, and the owner cannot sweep it,
    ///         however late.
    function test_aRestAtOrAboveTheMinimumShield_isShieldedNeverSwept() public {
        vm.prank(admin);
        vault.setMinShield(0.001 ether);
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address box = bridge.outAddress(o);
        _give(box, address(0), 0.101 ether + 0.0005 ether);
        vm.prank(keeper);
        bridge.send(o, _nativeCall(), ciphertext);
        assertEq(box.balance, 0.0005 ether, "below the minimum, the rest waits");

        // More arrives: exactly the minimum.
        _give(box, address(0), 0.0005 ether);
        vm.warp(uint256(o.deadline) + bridge.ABANDON_AFTER() + 1);
        vm.prank(perps);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(0)));
        bridge.sweepOut(o, address(0), perps, OWNER_SALT);
        vm.recordLogs();
        assertEq(bridge.shieldOut(o, address(0), ciphertext), 0.001 ether);
        _assertNote(vm.getRecordedLogs(), address(0), REFUND_STUB, 0.001 ether);
        assertEq(perps.balance, 0);
    }

    /// @notice While the vault takes no entries, a box cannot close and its funds wait; once it does, the box closes.
    ///         A send that leaves nothing to shield needs no entry.
    function test_closedVaultEntriesLeaveTheFundsWaiting() public {
        PerpsBridge.In memory i = _in(address(token), 1 ether, 0);
        address box = bridge.inAddress(i);
        _give(box, address(token), 2 ether);
        vm.prank(admin);
        vault.setTokenEntriesPaused(address(token), true);
        vm.expectRevert(PrivateVault.EntriesArePaused.selector);
        bridge.complete(i, ciphertext);
        assertEq(token.balanceOf(box), 2 ether);

        // With something to shield, the send waits for the vault too.
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address outBox = bridge.outAddress(o);
        _give(outBox, address(0), 0.12 ether);
        PerpsBridge.Out memory exact = _nativeOut(0.1 ether, 0.001 ether);
        exact.refundStub = 11;
        _give(bridge.outAddress(exact), address(0), 0.101 ether);
        vm.prank(admin);
        vault.setEntriesPaused(true);
        vm.expectRevert(PrivateVault.EntriesArePaused.selector);
        bridge.send(o, _nativeCall(), ciphertext);
        assertEq(outBox.balance, 0.12 ether);
        bridge.send(exact, _nativeCall(), ciphertext);
        assertEq(depository.deposited(), 0.1 ether);

        vm.startPrank(admin);
        vault.setEntriesPaused(false);
        vault.setTokenEntriesPaused(address(token), false);
        vm.stopPrank();
        bridge.complete(i, ciphertext);
        assertEq(token.balanceOf(box), 0);
        bridge.send(o, _nativeCall(), ciphertext);
        assertEq(outBox.balance, 0);
    }

    // --------------------------------------------------------------
    // Everything else that arrives
    // --------------------------------------------------------------

    /// @notice What reaches an In box after its completion becomes a note too, for the same stub, with no fee; it never
    ///         goes to the owner in public.
    function test_lateFundsBecomeNotes_neverPublic() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(0), 1.01 ether);
        vm.expectRevert(PerpsBridge.NotClosed.selector);
        bridge.shieldIn(i, address(0), ciphertext);
        vm.prank(keeper);
        bridge.complete(i, ciphertext);

        _give(box, address(0), 0.3 ether);
        vm.expectRevert(PerpsBridge.Closed.selector);
        bridge.complete(i, ciphertext);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(0)));
        vm.prank(stranger);
        bridge.sweepIn(i, address(0), perps, OWNER_SALT);
        vm.recordLogs();
        vm.prank(stranger);
        assertEq(bridge.shieldIn(i, address(0), ciphertext), 0.3 ether);
        _assertNote(vm.getRecordedLogs(), address(0), STUB, 0.3 ether);
        assertEq(stranger.balance, 0);
        assertEq(keeper.balance, 0.01 ether, "one fee");
        vm.expectRevert(PerpsBridge.NothingThere.selector);
        bridge.shieldIn(i, address(0), ciphertext);

        // The same for an Out box after its send.
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address outBox = bridge.outAddress(o);
        _give(outBox, address(0), 0.101 ether);
        vm.expectRevert(PerpsBridge.NotClosed.selector);
        bridge.shieldOut(o, address(0), ciphertext);
        bridge.send(o, _nativeCall(), ciphertext);
        _give(outBox, address(0), 0.002 ether);
        vm.recordLogs();
        assertEq(bridge.shieldOut(o, address(0), ciphertext), 0.002 ether);
        _assertNote(vm.getRecordedLogs(), address(0), REFUND_STUB, 0.002 ether);
    }

    /// @notice Another listed asset than the In box expects (a stray transfer or exit of the token at a box made for
    ///         BNB) becomes a note at any time, with no fee, and leaves the box's own completion as it was.
    function test_anotherListedAssetAtAnInBox_becomesANote() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(token), 61 ether);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(token)));
        bridge.sweepIn(i, address(token), perps, OWNER_SALT);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.shieldIn(i, address(token), ciphertext), 61 ether);
        _assertNote(vm.getRecordedLogs(), address(token), STUB, 61 ether);
        assertEq(token.balanceOf(keeper), 0);
        assertFalse(bridge.closed(bridge.inSalt(i)));

        _give(box, address(0), 1.01 ether);
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 1 ether);
        assertEq(keeper.balance, 0.01 ether);
    }

    /// @notice From LATE_GRACE after the deadline, an In box's own asset at or below its fee can never complete it: it
    ///         becomes a note in full, by anyone's call, with no fee. The box stays open, and a completion on more than
    ///         the fee still pays its fee, once.
    function test_anInBoxsOwnAssetAtOrBelowTheFee_becomesANoteAfterTheGrace() public {
        PerpsBridge.In memory i = _in(address(token), 10 ether, 1 ether);
        address box = bridge.inAddress(i);
        _give(box, address(token), 0.5 ether);
        vm.warp(i.deadline + bridge.LATE_GRACE());
        vm.expectRevert(PerpsBridge.NotClosed.selector);
        bridge.shieldIn(i, address(token), ciphertext);
        vm.warp(i.deadline + bridge.LATE_GRACE() + 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 0.5 ether, 1 ether));
        bridge.complete(i, ciphertext);
        vm.recordLogs();
        vm.prank(stranger);
        assertEq(bridge.shieldIn(i, address(token), ciphertext), 0.5 ether);
        _assertNote(vm.getRecordedLogs(), address(token), STUB, 0.5 ether);
        assertEq(token.balanceOf(stranger), 0, "no fee");
        assertFalse(bridge.closed(bridge.inSalt(i)));

        // Exactly the fee is still too little to complete the box: a note too.
        _give(box, address(token), 1 ether);
        assertEq(bridge.shieldIn(i, address(token), ciphertext), 1 ether);
        // More than the fee waits for the completion, which pays the fee once.
        _give(box, address(token), 1 ether + 1);
        vm.expectRevert(PerpsBridge.NotClosed.selector);
        bridge.shieldIn(i, address(token), ciphertext);
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 1);
        assertEq(token.balanceOf(keeper), 1 ether);
        assertEq(token.balanceOf(box), 0);
        _assertBridgeEmpty();
    }

    /// @notice An asset the vault does not list cannot become a note: it goes to the owner, by anyone's call, at any
    ///         time.
    function test_anUnlistedAssetGoesToTheOwner() public {
        MockERC20 other = new MockERC20();
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        other.mint(box, 5e18);
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        bridge.shieldIn(i, address(other), ciphertext);
        vm.prank(stranger);
        assertEq(bridge.sweepIn(i, address(other), perps, OWNER_SALT), 5e18);
        assertEq(other.balanceOf(perps), 5e18);
        assertEq(other.balanceOf(stranger), 0);

        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        other.mint(bridge.outAddress(o), 3e18);
        assertEq(bridge.sweepOut(o, address(other), perps, OWNER_SALT), 3e18);
        assertEq(other.balanceOf(perps), 8e18);
    }

    /// @notice A listed asset goes to the owner only by the owner's own call, only ABANDON_AFTER the deadline, and only
    ///         while the vault refuses its note: every entry closed, or that token's. While the vault takes it, it
    ///         waits for its note however late.
    function test_aListedAssetGoesToTheOwner_onlyByTheOwner_30DaysAfter_whileTheVaultRefusesIt() public {
        PerpsBridge.In memory i = _in(address(token), 1 ether, 0.01 ether);
        _give(bridge.inAddress(i), address(token), 0.5 ether);
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address outBox = bridge.outAddress(o);
        _give(outBox, address(0), 0.101 ether);
        vm.warp(i.deadline + bridge.ABANDON_AFTER() + 1);

        // The vault takes both: they wait for their notes.
        vm.startPrank(perps);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(token)));
        bridge.sweepIn(i, address(token), perps, OWNER_SALT);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(0)));
        bridge.sweepOut(o, address(0), perps, OWNER_SALT);
        vm.stopPrank();
        uint256 snap = vm.snapshotState();
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), 0.1 ether);
        vm.revertToState(snap);

        // The token's entries closed: the token goes to the owner, BNB still waits.
        vm.prank(admin);
        vault.setTokenEntriesPaused(address(token), true);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(token)));
        vm.prank(stranger);
        bridge.sweepIn(i, address(token), perps, OWNER_SALT);
        vm.startPrank(perps);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(0)));
        bridge.sweepOut(o, address(0), perps, OWNER_SALT);
        assertEq(bridge.sweepIn(i, address(token), perps, OWNER_SALT), 0.5 ether);
        vm.stopPrank();
        assertEq(token.balanceOf(perps), 0.5 ether);

        // Every entry closed: BNB too, by the owner only, and only ABANDON_AFTER the deadline.
        vm.prank(admin);
        vault.setEntriesPaused(true);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Listed.selector, address(0)));
        vm.prank(stranger);
        bridge.sweepOut(o, address(0), perps, OWNER_SALT);
        vm.warp(o.deadline + bridge.ABANDON_AFTER());
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotYet.selector, o.deadline));
        vm.prank(perps);
        bridge.sweepOut(o, address(0), perps, OWNER_SALT);
        vm.warp(o.deadline + bridge.ABANDON_AFTER() + 1);
        vm.prank(perps);
        assertEq(bridge.sweepOut(o, address(0), perps, OWNER_SALT), 0.101 ether);
        assertEq(perps.balance, 0.101 ether);
    }

    // --------------------------------------------------------------
    // Roles, pause, rescue, upgrades, storage
    // --------------------------------------------------------------

    function test_onlyTheAdminListsTargets() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, bridge.DEFAULT_ADMIN_ROLE()
            )
        );
        vm.prank(stranger);
        bridge.setTarget(address(relay), false);

        vm.startPrank(admin);
        bridge.setTarget(address(relay), false);
        assertFalse(bridge.targets(address(relay)));
        vm.expectRevert(PerpsBridge.ZeroAddress.selector);
        bridge.setTarget(address(0), true);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.BadTarget.selector, stranger));
        bridge.setTarget(stranger, true);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.BadTarget.selector, address(bridge)));
        bridge.setTarget(address(bridge), true);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.BadTarget.selector, address(vault)));
        bridge.setTarget(address(vault), true);
        // Not a token the vault lists: a call to it could approve or move what a box holds of it.
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.BadTarget.selector, address(token)));
        bridge.setTarget(address(token), true);
        MockERC20 listed = new MockERC20();
        vault.listToken(address(listed), 1e30, 1e30);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.BadTarget.selector, address(listed)));
        bridge.setTarget(address(listed), true);
        bridge.setTarget(address(relay), true);
        vm.stopPrank();

        // And at initialization.
        address[] memory t = new address[](1);
        t[0] = address(token);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.BadTarget.selector, address(token)));
        new ERC1967Proxy(address(implementation), abi.encodeCall(PerpsBridge.initialize, (admin, admin, admin, t)));
    }

    function test_theGuardianPausesEveryPathThatMovesFunds() public {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        _give(bridge.outAddress(o), address(0), 0.101 ether);
        _give(bridge.inAddress(i), address(0), 1.01 ether);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, bridge.GUARDIAN_ROLE()
            )
        );
        vm.prank(stranger);
        bridge.pause();
        vm.prank(admin);
        bridge.pause();

        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        bridge.send(o, _nativeCall(), ciphertext);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        bridge.complete(i, ciphertext);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        bridge.shieldOut(o, address(token), ciphertext);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        bridge.shieldIn(i, address(token), ciphertext);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        bridge.sweepOut(o, stranger, perps, OWNER_SALT);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        bridge.sweepIn(i, stranger, perps, OWNER_SALT);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vm.prank(admin);
        bridge.rescue(address(0), admin);
        vm.warp(o.deadline + 1);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        bridge.refund(o, ciphertext);

        vm.prank(admin);
        bridge.unpause();
        bridge.refund(o, ciphertext);
        bridge.complete(i, ciphertext);
    }

    /// @notice What reaches the bridge itself rather than a box belongs to no box: the admin sends it on.
    function test_theAdminRescuesWhatReachedTheBridgeItself() public {
        new ForceSend{value: 2 ether}(payable(address(bridge)));
        token.mint(address(bridge), 5 ether);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, bridge.DEFAULT_ADMIN_ROLE()
            )
        );
        vm.prank(stranger);
        bridge.rescue(address(0), stranger);
        vm.startPrank(admin);
        vm.expectRevert(PerpsBridge.ZeroAddress.selector);
        bridge.rescue(address(0), address(0));
        bridge.rescue(address(0), stranger);
        bridge.rescue(address(token), stranger);
        vm.expectRevert(PerpsBridge.NothingThere.selector);
        bridge.rescue(address(token), stranger);
        vm.stopPrank();
        assertEq(stranger.balance, 2 ether);
        assertEq(token.balanceOf(stranger), 5 ether);
    }

    function test_anUpgradeKeepsEveryAddressAndEveryClosedBox() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        address box = bridge.inAddress(i);
        _give(box, address(0), 1.01 ether);
        bridge.complete(i, ciphertext);
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        address outBox = bridge.outAddress(o);
        _give(outBox, address(0), 0.101 ether);

        PerpsBridge next = new PerpsBridge(IPerpsVault(address(vault)));
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, bridge.UPGRADER_ROLE()
            )
        );
        vm.prank(stranger);
        bridge.upgradeToAndCall(address(next), "");
        vm.prank(admin);
        bridge.upgradeToAndCall(address(next), "");
        assertEq(address(uint160(uint256(vm.load(address(bridge), IMPLEMENTATION_SLOT)))), address(next));

        assertEq(bridge.inAddress(i), box);
        assertEq(bridge.outAddress(o), outBox);
        assertTrue(bridge.closed(bridge.inSalt(i)));
        assertTrue(bridge.targets(address(depository)));
        bridge.send(o, _nativeCall(), ciphertext);
        assertEq(depository.deposited(), 0.1 ether);
    }

    /// @notice The targets and the closed boxes live in the bridge's ERC-7201 namespace, nowhere else.
    function test_theStateLivesInItsNamespace() public {
        assertEq(
            BRIDGE_STORAGE,
            keccak256(abi.encode(uint256(keccak256("stealth.storage.PerpsBridge")) - 1)) & ~bytes32(uint256(0xff))
        );
        assertEq(uint256(vm.load(address(bridge), keccak256(abi.encode(address(depository), BRIDGE_STORAGE)))), 1);
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        _give(bridge.inAddress(i), address(0), 1.01 ether);
        bridge.complete(i, ciphertext);
        bytes32 slot = keccak256(abi.encode(bridge.inSalt(i), uint256(BRIDGE_STORAGE) + 1));
        assertEq(uint256(vm.load(address(bridge), slot)), 1);
        // Nothing in the low slots a plain parent would use.
        for (uint256 k; k < 8; ++k) {
            assertEq(vm.load(address(bridge), bytes32(k)), bytes32(0));
        }
    }
}
