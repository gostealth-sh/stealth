// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {FeeCollector} from "../src/FeeCollector.sol";

/// @dev Takes HYPE, or refuses it while told to.
contract Receiver {
    bool public refusing;

    function setRefusing(bool r) external {
        refusing = r;
    }

    receive() external payable {
        require(!refusing, "refused");
    }
}

/// @dev Calls back into the collector when paid.
contract ReenteringReceiver {
    FeeCollector public target;
    bool public reverted;

    function setTarget(FeeCollector t) external {
        target = t;
    }

    receive() external payable {
        if (address(target) == address(0)) return;
        try target.split() {}
        catch (bytes memory reason) {
            reverted = bytes4(reason) == ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector;
        }
    }
}

/// @dev Refuses HYPE with as much revert data as copying it would cost all the gas its caller kept.
contract ReturnBombReceiver {
    receive() external payable {
        uint256 g = gasleft() - 5_000;
        // Memory for w words costs 3w + w^2/512 gas: the most words the gas left pays for, times 256 so that copying
        // them back costs the caller far more than the 1/64 of the gas it kept.
        uint256 n = (Math.sqrt(9 + g * 4 / 512) - 3) * 256 * 32;
        assembly ("memory-safe") {
            revert(0, n)
        }
    }
}

/// @notice FeeCollector: half of what arrives to the team, half to the burner, each paid at once or kept owed; the roles.
contract FeeCollectorTest is Test {
    event Split(uint256 amount, uint256 teamShare, uint256 burnShare);
    event TeamPaid(address indexed recipient, uint256 amount);
    event BurnerPaid(address indexed burner, uint256 amount);

    Receiver burner;
    Receiver team;
    FeeCollector impl;
    FeeCollector collector;
    address admin = makeAddr("admin");
    address upgrader = makeAddr("upgrader");

    function setUp() public {
        burner = new Receiver();
        team = new Receiver();
        impl = new FeeCollector(address(burner));
        collector = _proxy(impl, address(team));
    }

    function _proxy(FeeCollector i, address teamRecipient) internal returns (FeeCollector) {
        return FeeCollector(
            payable(new ERC1967Proxy(
                    address(i), abi.encodeCall(FeeCollector.initialize, (admin, upgrader, teamRecipient))
                ))
        );
    }

    function _send(uint256 amount) internal {
        vm.deal(address(this), amount);
        (bool ok,) = address(collector).call{value: amount}("");
        assertTrue(ok);
    }

    // --------------------------------------------------------------
    // Construction
    // --------------------------------------------------------------

    function test_initializedOnce() public {
        assertEq(collector.burner(), address(burner));
        assertEq(collector.teamRecipient(), address(team));
        assertTrue(collector.hasRole(collector.DEFAULT_ADMIN_ROLE(), admin));
        assertTrue(collector.hasRole(collector.UPGRADER_ROLE(), upgrader));
        assertFalse(collector.hasRole(collector.UPGRADER_ROLE(), admin));
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        collector.initialize(address(this), address(this), address(this));
    }

    function test_implementationCannotBeInitialized() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(address(this), address(this), address(this));
    }

    function test_refusesZeroRolesAndANonContractBurner() public {
        vm.expectRevert(FeeCollector.ZeroAddress.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(FeeCollector.initialize, (address(0), upgrader, address(team))));
        vm.expectRevert(FeeCollector.ZeroAddress.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(FeeCollector.initialize, (admin, address(0), address(team))));
        vm.expectRevert(FeeCollector.ZeroAddress.selector);
        new FeeCollector(address(0));
        vm.expectRevert(FeeCollector.NotAContract.selector);
        new FeeCollector(makeAddr("an account"));
    }

    // --------------------------------------------------------------
    // The split
    // --------------------------------------------------------------

    function test_halvesWhatArrived() public {
        _send(3 ether);
        assertEq(collector.unsplit(), 3 ether);
        vm.expectEmit(address(collector));
        emit Split(3 ether, 1.5 ether, 1.5 ether);
        vm.expectEmit(address(collector));
        emit BurnerPaid(address(burner), 1.5 ether);
        vm.expectEmit(address(collector));
        emit TeamPaid(address(team), 1.5 ether);
        assertEq(collector.split(), 3 ether);
        assertEq(address(burner).balance, 1.5 ether);
        assertEq(address(team).balance, 1.5 ether);
        assertEq(address(collector).balance, 0);
        assertEq(collector.totalToBurner(), 1.5 ether);
        assertEq(collector.split(), 0, "nothing new");
    }

    /// @notice The team's half rounds down: an odd wei goes to the burner.
    function test_theOddWeiGoesToTheBurner() public {
        _send(3);
        collector.split();
        assertEq(address(team).balance, 1);
        assertEq(address(burner).balance, 2);
    }

    function test_anyoneSplits() public {
        _send(1 ether);
        vm.prank(makeAddr("anyone"));
        assertEq(collector.split(), 1 ether);
    }

    /// @notice Without a team recipient the team's half accrues; the burner is paid regardless; a recipient set later
    ///         is paid what accrued.
    function test_theTeamsHalfAccruesWithoutARecipient() public {
        FeeCollector c = _proxy(impl, address(0));
        vm.deal(address(c), 2 ether);
        c.split();
        assertEq(c.teamOwed(), 1 ether);
        assertEq(address(burner).balance, 1 ether);
        vm.deal(address(c), address(c).balance + 2 ether);
        c.split();
        assertEq(c.teamOwed(), 2 ether, "a later split adds to it");
        assertEq(address(burner).balance, 2 ether);
        vm.prank(admin);
        c.setTeamRecipient(address(team));
        assertEq(c.teamOwed(), 0);
        assertEq(address(team).balance, 2 ether);
    }

    /// @notice A receiver that refuses leaves its half owed; the other is paid; the next call pays it once it accepts.
    function test_aRefusingReceiverLeavesItsHalfOwed() public {
        team.setRefusing(true);
        _send(2 ether);
        collector.split();
        assertEq(collector.teamOwed(), 1 ether);
        assertEq(address(burner).balance, 1 ether, "the burner is paid regardless");

        burner.setRefusing(true);
        team.setRefusing(false);
        _send(2 ether);
        collector.split();
        assertEq(collector.burnOwed(), 1 ether);
        assertEq(address(team).balance, 2 ether, "the team is paid regardless");
        assertEq(collector.unsplit(), 0, "what is owed is not split again");

        burner.setRefusing(false);
        assertEq(collector.split(), 0);
        assertEq(collector.burnOwed(), 0);
        assertEq(address(burner).balance, 2 ether);
        assertEq(collector.totalToBurner(), 2 ether);
    }

    /// @notice A receiver calling back into `split` hits the guard; its own payment still lands.
    function test_aReenteringReceiverIsRefused() public {
        ReenteringReceiver r = new ReenteringReceiver();
        FeeCollector c = _proxy(impl, address(r));
        r.setTarget(c);
        vm.deal(address(c), 2 ether);
        c.split();
        assertTrue(r.reverted(), "the call back was refused");
        assertEq(address(r).balance, 1 ether);
    }

    /// @notice A team recipient that refuses with more revert data than the collector could pay to copy cannot revert the
    ///         split, at any gas limit: the burner is paid and the team's half stays owed.
    function test_aReturnBombingReceiverCannotRevertTheSplit() public {
        FeeCollector c = _proxy(impl, address(new ReturnBombReceiver()));
        vm.deal(address(c), 1 ether);
        uint256[3] memory limits = [uint256(2_000_000), 10_000_000, 30_000_000];
        for (uint256 i; i < limits.length; ++i) {
            (bool ok,) = address(c).call{gas: limits[i]}(abi.encodeCall(FeeCollector.split, ()));
            assertTrue(ok, "the split went through");
        }
        assertEq(address(burner).balance, 0.5 ether, "the burner was paid");
        assertEq(c.teamOwed(), 0.5 ether, "the team's half stays owed");
    }

    // --------------------------------------------------------------
    // Roles
    // --------------------------------------------------------------

    function test_onlyTheAdminSetsTheTeam() public {
        bytes32 role = collector.DEFAULT_ADMIN_ROLE();
        vm.prank(upgrader);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, upgrader, role)
        );
        collector.setTeamRecipient(address(this));
        vm.prank(admin);
        collector.setTeamRecipient(address(0));
        assertEq(collector.teamRecipient(), address(0));
    }

    function test_onlyTheUpgraderUpgrades() public {
        FeeCollector next = new FeeCollector(address(burner));
        bytes32 role = collector.UPGRADER_ROLE();
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, role));
        collector.upgradeToAndCall(address(next), "");
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, role));
        collector.grantRole(role, admin);

        team.setRefusing(true);
        _send(2 ether);
        collector.split();
        vm.prank(upgrader);
        collector.upgradeToAndCall(address(next), "");
        assertEq(collector.teamOwed(), 1 ether, "state kept across the upgrade");
        assertEq(collector.teamRecipient(), address(team));
        assertEq(collector.totalToBurner(), 1 ether);
    }
}
