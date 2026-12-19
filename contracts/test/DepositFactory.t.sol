// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";

import {DepositBox} from "../src/deposit/DepositBox.sol";
import {DepositFactory, IShieldVault} from "../src/deposit/DepositFactory.sol";
import {MockERC20} from "./mocks/MockTokens.sol";

/// @dev The vault's shield as far as the factory sees it: records each call, and can close its entries.
contract MockShieldVault is IShieldVault {
    uint256[] public stubs;
    uint256[] public amounts;
    bytes[] public ciphertexts;
    bool public closed;

    error EntriesArePaused();

    function close(bool c) external {
        closed = c;
    }

    function shield(uint256 stub, bytes calldata ciphertext) external payable returns (uint32) {
        if (closed) revert EntriesArePaused();
        stubs.push(stub);
        amounts.push(msg.value);
        ciphertexts.push(ciphertext);
        return uint32(stubs.length - 1);
    }

    function count() external view returns (uint256) {
        return stubs.length;
    }
}

/// @dev A refund address that refuses HYPE, and one that tries to complete again from inside its refund.
contract Refuser {
    receive() external payable {
        revert("no");
    }
}

contract Reenterer {
    DepositFactory internal factory;
    DepositFactory.Deposit internal d;
    bytes internal ciphertext;
    bool public tried;
    bool public succeeded;

    function arm(DepositFactory f, DepositFactory.Deposit memory d_, bytes memory c) external {
        factory = f;
        d = d_;
        ciphertext = c;
    }

    receive() external payable {
        if (tried) return;
        tried = true;
        try factory.complete(d, ciphertext) {
            succeeded = true;
        } catch {}
    }
}

/// @dev A second implementation, to show an upgrade keeps every deposit address.
contract DepositFactoryNext is DepositFactory {
    function version() external pure returns (uint256) {
        return 2;
    }
}

/// @dev An implementation that answers the upgrade check with another box code.
contract FakeFactory {
    bytes32 public boxCodeHash;

    constructor(bytes32 boxCodeHash_) {
        boxCodeHash = boxCodeHash_;
    }

    function proxiableUUID() external pure returns (bytes32) {
        return 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    }
}

contract DepositFactoryTest is Test {
    MockShieldVault internal vault;
    DepositFactory internal factory;
    address internal admin = makeAddr("admin");
    address internal upgrader = makeAddr("upgrader");
    address internal guardian = makeAddr("guardian");
    address internal keeper = makeAddr("keeper");
    address internal user = makeAddr("user");
    address internal stranger = makeAddr("stranger");

    bytes internal constant CIPHERTEXT = hex"0102030405060708090a0b0c0d0e0f10";
    uint256 internal constant MAX = 100 ether;

    function setUp() public {
        vault = new MockShieldVault();
        bytes memory init = abi.encodeCall(DepositFactory.initialize, (address(vault), admin, upgrader, guardian, MAX));
        factory = DepositFactory(payable(address(new ERC1967Proxy(address(new DepositFactory()), init))));
        vm.warp(1_800_000_000);
    }

    function _deposit(uint256 amount, uint256 fee) internal view returns (DepositFactory.Deposit memory) {
        return DepositFactory.Deposit({
            stub: 12_345,
            ciphertextHash: keccak256(CIPHERTEXT),
            amount: amount,
            fee: fee,
            refundAddress: user,
            deadline: uint64(block.timestamp + 1 days)
        });
    }

    function _fund(DepositFactory.Deposit memory d, uint256 value) internal returns (address box) {
        box = factory.addressOf(d);
        vm.deal(stranger, value);
        vm.prank(stranger);
        (bool ok,) = box.call{value: value}("");
        assertTrue(ok, "an undeployed address takes HYPE");
    }

    // ------------------------------------------------------------------
    // Addresses
    // ------------------------------------------------------------------

    function test_theAddressDependsOnEveryField() public view {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0.001 ether);
        address a = factory.addressOf(d);
        assertEq(a, factory.addressOf(d), "deterministic");
        DepositFactory.Deposit memory e = _deposit(1 ether, 0.001 ether);
        e.stub = 12_346;
        assertTrue(factory.addressOf(e) != a, "stub");
        e = _deposit(1 ether, 0.001 ether);
        e.ciphertextHash = keccak256("other");
        assertTrue(factory.addressOf(e) != a, "ciphertext");
        e = _deposit(1 ether + 1, 0.001 ether);
        assertTrue(factory.addressOf(e) != a, "amount");
        e = _deposit(1 ether, 0.002 ether);
        assertTrue(factory.addressOf(e) != a, "fee");
        e = _deposit(1 ether, 0.001 ether);
        e.refundAddress = stranger;
        assertTrue(factory.addressOf(e) != a, "refund address");
        e = _deposit(1 ether, 0.001 ether);
        e.deadline += 1;
        assertTrue(factory.addressOf(e) != a, "deadline");
    }

    function test_theAddressIsTheBoxTheFactoryDeploys() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address box = _fund(d, 1 ether);
        assertEq(box.code.length, 0, "nothing there before completion");
        vm.prank(keeper);
        assertEq(factory.complete(d, CIPHERTEXT), box);
        assertGt(box.code.length, 0, "deployed");
        assertEq(factory.boxCodeHash(), keccak256(type(DepositBox).creationCode));
    }

    // ------------------------------------------------------------------
    // Completion
    // ------------------------------------------------------------------

    function test_completeShieldsTheExactAmountAndPaysTheFee() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0.001 ether);
        address box = _fund(d, 1.001 ether);
        vm.prank(keeper);
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.count(), 1);
        assertEq(vault.amounts(0), 1 ether);
        assertEq(vault.stubs(0), 12_345);
        assertEq(vault.ciphertexts(0), CIPHERTEXT);
        assertEq(keeper.balance, 0.001 ether, "fee to the caller");
        assertEq(user.balance, 0, "no surplus");
        assertEq(box.balance, 0);
        assertEq(address(factory).balance, 0, "the factory keeps nothing");
        assertTrue(factory.shielded(factory.saltOf(d)));
    }

    function test_aSurplusGoesToTheRefundAddress() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0.001 ether);
        _fund(d, 1.5 ether);
        vm.prank(keeper);
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.amounts(0), 1 ether);
        assertEq(keeper.balance, 0.001 ether);
        assertEq(user.balance, 0.499 ether);
        assertEq(address(factory).balance, 0);
    }

    function test_tooLittleWaitsAtTheAddress() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0.001 ether);
        address box = _fund(d, 1 ether);
        vm.prank(keeper);
        vm.expectRevert(abi.encodeWithSelector(DepositFactory.NotEnough.selector, 1 ether, 1.001 ether));
        factory.complete(d, CIPHERTEXT);
        assertEq(box.balance, 1 ether, "still there");
        assertEq(box.code.length, 0, "the deployment was undone");
        // The rest arrives: it completes.
        _fund(d, 0.001 ether);
        vm.prank(keeper);
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.amounts(0), 1 ether);
    }

    function test_onlyTheRightCiphertextCompletes() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        _fund(d, 1 ether);
        vm.expectRevert(DepositFactory.WrongCiphertext.selector);
        factory.complete(d, hex"ff");
    }

    function test_otherParametersFindAnEmptyAddress() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        _fund(d, 1 ether);
        // Someone completes with their own refund address: a different address, with nothing there.
        // A memory struct assigned is shared, not copied: build another.
        DepositFactory.Deposit memory theirs = _deposit(1 ether, 0);
        theirs.refundAddress = stranger;
        vm.expectRevert(abi.encodeWithSelector(DepositFactory.NotEnough.selector, 0, 1 ether));
        factory.complete(theirs, CIPHERTEXT);
        assertEq(factory.addressOf(d).balance, 1 ether);
    }

    function test_aDepositIsShieldedOnce_andLaterFundsGoBack() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address box = _fund(d, 1 ether);
        factory.complete(d, CIPHERTEXT);
        _fund(d, 0.3 ether);
        assertEq(box.balance, 0.3 ether, "the deployed box takes HYPE too");
        vm.expectRevert(DepositFactory.AlreadyShielded.selector);
        factory.complete(d, CIPHERTEXT);
        // No need to wait for the deadline: the note exists.
        vm.prank(stranger);
        factory.refund(d);
        assertEq(user.balance, 0.3 ether);
        assertEq(vault.count(), 1);
    }

    function test_aboveTheCapOrZeroIsRefused() public {
        DepositFactory.Deposit memory d = _deposit(MAX + 1, 0);
        _fund(d, MAX + 1);
        vm.expectRevert(DepositFactory.AmountOutOfRange.selector);
        factory.complete(d, CIPHERTEXT);
        d = _deposit(0, 0);
        vm.expectRevert(DepositFactory.AmountOutOfRange.selector);
        factory.complete(d, CIPHERTEXT);
    }

    function test_closedEntriesLeaveTheFundsWaiting() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address box = _fund(d, 1 ether);
        vault.close(true);
        vm.expectRevert(MockShieldVault.EntriesArePaused.selector);
        factory.complete(d, CIPHERTEXT);
        assertEq(box.balance, 1 ether);
        vault.close(false);
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.amounts(0), 1 ether);
    }

    function test_aRefundAddressThatRefusesHypeBlocksOnlyItsOwnSurplus() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        d.refundAddress = address(new Refuser());
        address box = _fund(d, 1 ether);
        // No surplus: nothing is sent to it, and the deposit completes.
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.amounts(0), 1 ether);
        // A later payment can only go back to it, which refuses: it stays at the box.
        _fund(d, 0.1 ether);
        vm.expectRevert(abi.encodeWithSelector(DepositFactory.TransferFailed.selector, d.refundAddress));
        factory.refund(d);
        assertEq(box.balance, 0.1 ether);
    }

    function test_aSurplusTheRefundAddressRefusesDoesNotBlockTheCompletion() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        d.refundAddress = address(new Refuser());
        address box = _fund(d, 1 ether);
        // Anyone can add 1 wei on top of an exact deposit.
        _fund(d, 1);
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.amounts(0), 1 ether, "shielded");
        assertEq(box.balance, 1, "the refused surplus waits at the box");
        assertEq(address(factory).balance, 0, "the factory keeps nothing");
        // A refund can only send it to the refund address, which still refuses it: it keeps waiting.
        vm.expectRevert(abi.encodeWithSelector(DepositFactory.TransferFailed.selector, d.refundAddress));
        factory.refund(d);
        assertEq(box.balance, 1);
    }

    /// @notice A deposit with no refund address gets no address and is never acted on: its surplus, later arrivals and
    ///         stray tokens could never leave the box.
    function test_aDepositWithNoRefundAddressIsRefused() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        d.refundAddress = address(0);
        vm.expectRevert(DepositFactory.NoRefundAddress.selector);
        factory.addressOf(d);

        // Funds sent anyway, to the address computed off chain, stay where they are.
        address box = Create2.computeAddress(factory.saltOf(d), factory.boxCodeHash(), address(factory));
        vm.deal(box, 1.5 ether);
        MockERC20 token = new MockERC20();
        token.mint(box, 1e18);
        vm.expectRevert(DepositFactory.NoRefundAddress.selector);
        factory.complete(d, CIPHERTEXT);
        vm.warp(d.deadline + 1);
        vm.expectRevert(DepositFactory.NoRefundAddress.selector);
        factory.refund(d);
        vm.expectRevert(DepositFactory.NoRefundAddress.selector);
        factory.sweepToken(d, address(token));
        assertEq(vault.count(), 0);
        assertEq(box.balance, 1.5 ether);
        assertEq(token.balanceOf(box), 1e18);
    }

    // ------------------------------------------------------------------
    // Refund
    // ------------------------------------------------------------------

    function test_refundWaitsForTheDeadline() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address box = _fund(d, 0.4 ether);
        vm.expectRevert(abi.encodeWithSelector(DepositFactory.NotYet.selector, d.deadline));
        factory.refund(d);
        vm.warp(d.deadline + 1);
        vm.prank(stranger);
        (address b, uint256 amount) = factory.refund(d);
        assertEq(b, box);
        assertEq(amount, 0.4 ether);
        assertEq(user.balance, 0.4 ether, "to the refund address, whoever calls");
        assertEq(stranger.balance, 0);
    }

    function test_afterARefundTheDepositCanStillComplete() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        _fund(d, 0.4 ether);
        vm.warp(d.deadline + 1);
        factory.refund(d);
        // The box now exists: a full payment later is swept, not deployed.
        _fund(d, 1 ether);
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.amounts(0), 1 ether);
    }

    function test_nothingToRefund() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        vm.warp(d.deadline + 1);
        vm.expectRevert(DepositFactory.NothingToRefund.selector);
        factory.refund(d);
    }

    // ------------------------------------------------------------------
    // Safety
    // ------------------------------------------------------------------

    function test_aRefundAddressCannotReenter() public {
        Reenterer r = new Reenterer();
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        d.refundAddress = address(r);
        r.arm(factory, d, CIPHERTEXT);
        _fund(d, 1.2 ether);
        factory.complete(d, CIPHERTEXT);
        assertTrue(r.tried());
        assertFalse(r.succeeded());
        assertEq(vault.count(), 1);
        assertEq(address(r).balance, 0.2 ether);
    }

    function test_theFactoryTakesHypeOnlyFromTheBoxItPulls() public {
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        (bool ok,) = address(factory).call{value: 1 ether}("");
        assertFalse(ok);
    }

    function test_onlyTheFactorySweepsABox() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address box = _fund(d, 1 ether);
        factory.complete(d, CIPHERTEXT);
        _fund(d, 0.5 ether);
        vm.prank(stranger);
        vm.expectRevert(DepositBox.NotFactory.selector);
        DepositBox(payable(box)).sweep();
        MockERC20 token = new MockERC20();
        token.mint(box, 1e18);
        vm.prank(stranger);
        vm.expectRevert(DepositBox.NotFactory.selector);
        DepositBox(payable(box)).sweepToken(address(token), stranger);
    }

    // ------------------------------------------------------------------
    // Tokens sent to a deposit address
    // ------------------------------------------------------------------

    /// @notice An ERC-20 sent to a deposit address (a bridge delivering the wrong asset) goes to the refund address, by
    ///         anyone's call, after the deposit completed.
    function test_anErc20SentToADepositAddressGoesToTheRefundAddress() public {
        MockERC20 token = new MockERC20();
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address box = factory.addressOf(d);
        token.mint(box, 1_000e18);
        _fund(d, 1 ether);
        factory.complete(d, CIPHERTEXT);

        vm.expectEmit(address(factory));
        emit DepositFactory.TokenSwept(box, factory.saltOf(d), address(token), user, 1_000e18);
        vm.prank(stranger);
        assertEq(factory.sweepToken(d, address(token)), 1_000e18);
        assertEq(token.balanceOf(user), 1_000e18, "the token reached the refund address");
        assertEq(token.balanceOf(box), 0);
        assertEq(token.balanceOf(address(factory)), 0);
    }

    /// @notice Before the deposit completes, a sweep deploys the box and leaves its HYPE in it: the deposit still
    ///         completes for its note.
    function test_aTokenSweepBeforeTheCompletionLeavesTheHypeWaiting() public {
        MockERC20 token = new MockERC20();
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address box = _fund(d, 1 ether);
        token.mint(box, 5e18);
        factory.sweepToken(d, address(token));
        assertEq(token.balanceOf(user), 5e18);
        assertTrue(box.code.length != 0, "the box is deployed");
        assertEq(box.balance, 1 ether, "the HYPE waits in the box");
        assertEq(address(factory).balance, 0);

        factory.complete(d, CIPHERTEXT);
        assertEq(vault.count(), 1);
        assertEq(box.balance, 0);
    }

    function test_aTokenSweepNeedsATokenThere() public {
        MockERC20 token = new MockERC20();
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        vm.expectRevert(DepositFactory.NothingToRefund.selector);
        factory.sweepToken(d, address(token));
    }

    function test_thePauseStopsTokenSweeps() public {
        MockERC20 token = new MockERC20();
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        token.mint(factory.addressOf(d), 1e18);
        vm.prank(guardian);
        factory.pause();
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        factory.sweepToken(d, address(token));
    }

    /// @notice Only an upgrader grants or revokes the upgrader role: the admin cannot make itself one.
    function test_onlyAnUpgraderGrantsTheUpgraderRole() public {
        bytes32 role = factory.UPGRADER_ROLE();
        bytes memory denied =
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, role);
        assertEq(factory.getRoleAdmin(role), role);
        vm.prank(admin);
        vm.expectRevert(denied);
        factory.grantRole(role, admin);
        vm.prank(admin);
        vm.expectRevert(denied);
        factory.revokeRole(role, upgrader);

        vm.prank(upgrader);
        factory.grantRole(role, stranger);
        assertTrue(factory.hasRole(role, stranger));
    }

    function test_theGuardianPausesCompletionsAndRefunds() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address box = _fund(d, 1 ether);
        bytes32 role = factory.GUARDIAN_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, role)
        );
        factory.pause();
        vm.prank(guardian);
        factory.pause();
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        factory.complete(d, CIPHERTEXT);
        vm.warp(d.deadline + 1);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        factory.refund(d);
        assertEq(box.balance, 1 ether, "funds wait at their address");
        vm.prank(guardian);
        factory.unpause();
        factory.complete(d, CIPHERTEXT);
    }

    function test_onlyTheAdminSetsTheCap() public {
        vm.prank(stranger);
        vm.expectRevert();
        factory.setMaxDeposit(1);
        vm.prank(admin);
        factory.setMaxDeposit(1);
        assertEq(factory.maxDeposit(), 1);
    }

    function test_anUpgradeKeepsEveryAddress() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address before = _fund(d, 1 ether);
        DepositFactoryNext next = new DepositFactoryNext();
        vm.prank(stranger);
        vm.expectRevert();
        factory.upgradeToAndCall(address(next), "");
        vm.prank(upgrader);
        factory.upgradeToAndCall(address(next), "");
        assertEq(DepositFactoryNext(payable(address(factory))).version(), 2);
        assertEq(factory.addressOf(d), before, "same address after the upgrade");
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.amounts(0), 1 ether);
    }

    /// @notice An upgrade must make the same boxes: one with another box code would move every address given out.
    function test_anUpgradeCannotMoveTheAddresses() public {
        DepositFactory.Deposit memory d = _deposit(1 ether, 0);
        address before = _fund(d, 1 ether);
        FakeFactory other = new FakeFactory(keccak256("another box"));
        vm.prank(upgrader);
        vm.expectRevert(DepositFactory.BoxCodeChanged.selector);
        factory.upgradeToAndCall(address(other), "");

        assertEq(before.balance, 1 ether, "the funds wait at the address given out");

        DepositFactory same = new DepositFactory();
        vm.prank(upgrader);
        factory.upgradeToAndCall(address(same), "");
        assertEq(address(uint160(uint256(vm.load(address(factory), ERC1967Utils.IMPLEMENTATION_SLOT)))), address(same));
        assertEq(factory.addressOf(d), before, "same address after the upgrade");
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.amounts(0), 1 ether);
    }

    function test_theImplementationCannotBeInitialized() public {
        DepositFactory impl = new DepositFactory();
        vm.expectRevert();
        impl.initialize(address(vault), admin, upgrader, guardian, MAX);
    }

    function test_initializeRefusesZeroAddresses() public {
        DepositFactory impl = new DepositFactory();
        vm.expectRevert(DepositFactory.ZeroAddress.selector);
        new ERC1967Proxy(
            address(impl), abi.encodeCall(DepositFactory.initialize, (address(0), admin, upgrader, guardian, MAX))
        );
    }

    /// @dev Whatever is sent and whatever the fee, the vault gets the amount, the caller the fee, the refund address the
    ///      rest, and the factory nothing.
    function testFuzz_everyWeiIsAccountedFor(uint96 amount, uint64 fee, uint96 extra) public {
        vm.assume(amount > 0 && amount <= MAX);
        DepositFactory.Deposit memory d = _deposit(amount, fee);
        uint256 sent = uint256(amount) + fee + extra;
        _fund(d, sent);
        vm.prank(keeper);
        factory.complete(d, CIPHERTEXT);
        assertEq(vault.amounts(0), amount);
        assertEq(keeper.balance, fee);
        assertEq(user.balance, extra);
        assertEq(address(factory).balance, 0);
        assertEq(factory.addressOf(d).balance, 0);
    }
}
