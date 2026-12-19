// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {AdminLib} from "../src/libraries/AdminLib.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {IPoseidon2Hash4} from "../src/interfaces/IPoseidon2Hash4.sol";
import {IEntryPoint, PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {MockVerifier} from "./mocks/MockVerifier.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";
import {VaultTestBase} from "./utils/VaultTestBase.sol";

/// @dev Two- and three-input hashes into BN254's field that are not Poseidon2: keccak256, reduced.
contract KeccakFieldHasher {
    uint256 constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    function hash_2(uint256 a, uint256 b) external pure returns (uint256) {
        return uint256(keccak256(abi.encode(a, b))) % R;
    }

    function hash_3(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
        return uint256(keccak256(abi.encode(a, b, c))) % R;
    }
}

/// @notice The vault behind its proxy: the guardian's pause of every spend and payout, the separate roles and the
///         admin's bounded settings, and an upgrade that keeps every note and pending exit and replaces the verifier.
contract VaultUpgradeTest is VaultTestBase {
    bytes32 constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    address guardianOnly = makeAddr("guardianOnly");
    address upgraderOnly = makeAddr("upgraderOnly");
    address adminOnly = makeAddr("adminOnly");

    function _implementation() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(vault), IMPLEMENTATION_SLOT))));
    }

    /// @dev An implementation identical to the current one but for its verifier.
    function _implementationWith(IVerifier verifier_) internal returns (PrivateVault) {
        return new PrivateVault("stealth", verifier_, vault.hasher(), vault.hasher4(), vault.entryPoint());
    }

    /// @dev Splits the roles over three addresses and drops them from this test contract.
    function _splitRoles() internal {
        vault.grantRole(vault.GUARDIAN_ROLE(), guardianOnly);
        vault.grantRole(vault.UPGRADER_ROLE(), upgraderOnly);
        vault.grantRole(vault.DEFAULT_ADMIN_ROLE(), adminOnly);
        vault.renounceRole(vault.GUARDIAN_ROLE(), address(this));
        vault.renounceRole(vault.UPGRADER_ROLE(), address(this));
        vault.renounceRole(vault.DEFAULT_ADMIN_ROLE(), address(this));
    }

    // --------------------------------------------------------------
    // Pause
    // --------------------------------------------------------------

    /// @notice The pause stops every spend: direct, and as a UserOperation.
    function test_pauseStopsEverySpend() public {
        vault.pause();

        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vault.transact(t, "");

        PackedUserOperation memory op = _op(_aaTx(9, 1 ether, GAS_FEE, bob));
        vm.prank(address(entryPoint));
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vault.validateUserOp(op, bytes32(0), 0);
        _expectValidationRevert(PausableUpgradeable.EnforcedPause.selector);
        _handle(op);

        assertFalse(vault.nullifierSpent(5));
        assertFalse(vault.nullifierSpent(9));
        assertEq(bob.balance, 0);

        // Entries and key registration are not spends.
        _shield(1 ether);
        vault.register(1, bytes32(0));

        vault.unpause();
        vault.transact(_directTx(5, 1 ether, 0, bob), "");
        _handle(_op(_aaTx(9, 1 ether, GAS_FEE, bob)));
        assertEq(bob.balance, _net(1 ether, 0) + _net(1 ether, GAS_FEE));
        _assertAccounting();
    }

    /// @notice The pause stops every payout too: an exit validated before it is not paid in execution, a held one
    ///         not released, until the guardian unpauses.
    function test_pauseStopsEveryPayout() public {
        vault.transact(_directTx(41, 20 ether, 0, alice), ""); // held
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        vm.prank(address(entryPoint));
        vault.validateUserOp(op, bytes32(0), 0);
        uint256 pending = vault.pendingExitTotal();

        vault.pause();
        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
        vm.prank(address(entryPoint));
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vault.execute4337(5);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vault.releaseExit(5);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vault.releaseExit(41);
        assertEq(vault.pendingExitTotal(), pending, "still reserved");
        assertEq(bob.balance, 0);
        assertEq(alice.balance, 0);

        // The guardian can still stop an exit while paused.
        vault.stopExit(41);

        vault.unpause();
        vault.releaseExit(5);
        assertEq(bob.balance, _net(1 ether, GAS_FEE));
        vm.expectRevert(PrivateVault.ExitIsStopped.selector);
        vault.releaseExit(41);
        vault.resumeExit(41);
        vault.releaseExit(41);
        assertEq(alice.balance, _net(20 ether, 0));
        assertEq(vault.pendingExitTotal(), 0);
        _assertAccounting();
    }

    /// @notice An operation whose execution step runs while paused fails there, and its exit waits for a release.
    function test_executionDuringPauseKeepsTheExit() public {
        PackedUserOperation memory op = _op(_aaTx(5, 1 ether, GAS_FEE, bob));
        vm.prank(address(entryPoint));
        vault.validateUserOp(op, bytes32(0), 0);
        vault.pause();
        vm.prank(address(entryPoint));
        try vault.execute4337(5) {
            fail();
        } catch {}
        assertEq(_exit(5).amount, _net(1 ether, GAS_FEE));
        vault.unpause();
        vault.releaseExit(5);
        assertEq(bob.balance, _net(1 ether, GAS_FEE));
    }

    /// @notice Sweeping fees is not a payout from the notes: it keeps working while paused.
    function test_sweepWorksWhilePaused() public {
        vault.transact(_directTx(5, 1 ether, 0, bob), "");
        uint256 fees = vault.feesAccrued();
        vault.pause();
        vault.sweepFees();
        assertEq(collector.balance, fees);
        _assertAccounting();
    }

    function test_entriesPauseIsSeparateFromThePause() public {
        vault.setEntriesPaused(true);
        assertFalse(vault.paused());
        vault.transact(_directTx(5, 1 ether, 0, bob), "");
        vault.pause();
        vault.setEntriesPaused(false);
        _shield(1 ether);
    }

    // --------------------------------------------------------------
    // Initialization and roles
    // --------------------------------------------------------------

    function test_initializesOnceAndNeverTheImplementation() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        vault.initialize(THRESHOLD, THRESHOLD, bob, bob, bob, bob, 0);

        PrivateVault impl = PrivateVault(payable(_implementation()));
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(THRESHOLD, THRESHOLD, bob, bob, bob, bob, 0);
    }

    function test_constructorRejectsZeroAddresses() public {
        IPoseidon2 hasher = vault.hasher();
        IPoseidon2Hash4 hasher4 = vault.hasher4();
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        new PrivateVault("stealth", IVerifier(address(0)), hasher, hasher4, entryPoint);
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        new PrivateVault("stealth", verifier, hasher, hasher4, IEntryPoint(address(0)));
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        new PrivateVault("stealth", verifier, hasher, IPoseidon2Hash4(address(0)), entryPoint);
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        new PrivateVault("stealth", verifier, IPoseidon2(address(0)), hasher4, entryPoint);
    }

    /// @notice The tree's empty subtrees are Poseidon2 constants, so a tree hasher computing anything else would mix two
    ///         functions and leave new notes unprovable (review A2): a hasher that is not Poseidon2 is refused, and the
    ///         real one, which the fixture's vault was built with, is accepted.
    function test_constructorRejectsAWrongTreeHasher() public {
        IPoseidon2Hash4 hasher4 = vault.hasher4();
        IPoseidon2 wrong = IPoseidon2(address(new KeccakFieldHasher()));
        vm.expectRevert(PrivateVault.WrongHasher.selector);
        new PrivateVault("stealth", verifier, wrong, hasher4, entryPoint);
        new PrivateVault("stealth", verifier, vault.hasher(), hasher4, entryPoint);
    }

    /// @notice The tree's poseidon2-evm hasher answers a four-argument call with a wrong hash instead of reverting:
    ///         wired as the four-input hasher, it is refused, so token notes can never be committed under a wrong hash.
    function test_constructorRejectsAWrongFourInputHasher() public {
        IPoseidon2 hasher = vault.hasher();
        vm.expectRevert(PrivateVault.WrongHasher.selector);
        new PrivateVault("stealth", verifier, hasher, IPoseidon2Hash4(address(hasher)), entryPoint);
    }

    function test_initializeRejectsZeroAddressesAndAThresholdOutOfRange() public {
        PrivateVault impl = _implementationWith(verifier);
        address[4] memory a = [collector, alice, alice, alice];
        for (uint256 i; i < 4; ++i) {
            address[4] memory b = a;
            b[i] = address(0);
            vm.expectRevert(PrivateVault.ZeroAddress.selector);
            new ERC1967Proxy(
                address(impl),
                abi.encodeCall(PrivateVault.initialize, (THRESHOLD, 140_000 ether, b[0], b[1], b[2], b[3], 0))
            );
        }
        vm.expectRevert(PrivateVault.ThresholdOutOfRange.selector);
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(PrivateVault.initialize, (0.14 ether - 1, 140_000 ether, collector, alice, alice, alice, 0))
        );
    }

    /// @notice Only an upgrader grants or revokes the upgrader role: the admin cannot make itself one.
    function test_onlyAnUpgraderGrantsTheUpgraderRole() public {
        _splitRoles();
        bytes32 upgrader = vault.UPGRADER_ROLE();
        assertEq(vault.getRoleAdmin(upgrader), upgrader);
        vm.prank(adminOnly);
        vm.expectRevert(_denied(adminOnly, upgrader));
        vault.grantRole(upgrader, adminOnly);
        vm.prank(adminOnly);
        vm.expectRevert(_denied(adminOnly, upgrader));
        vault.revokeRole(upgrader, upgraderOnly);

        vm.prank(upgraderOnly);
        vault.grantRole(upgrader, bob);
        assertTrue(vault.hasRole(upgrader, bob));
    }

    /// @notice Each role does only its own job.
    function test_rolesAreSeparate() public {
        _splitRoles();
        PrivateVault next = _implementationWith(verifier);
        bytes32 guardian = vault.GUARDIAN_ROLE();
        bytes32 upgrader = vault.UPGRADER_ROLE();
        bytes32 admin = vault.DEFAULT_ADMIN_ROLE();

        // Upgrade: the upgrader only.
        vm.prank(guardianOnly);
        vm.expectRevert(_denied(guardianOnly, upgrader));
        vault.upgradeToAndCall(address(next), "");
        vm.prank(adminOnly);
        vm.expectRevert(_denied(adminOnly, upgrader));
        vault.upgradeToAndCall(address(next), "");

        // Pause, entries, exits: the guardian only.
        vm.startPrank(upgraderOnly);
        vm.expectRevert(_denied(upgraderOnly, guardian));
        vault.pause();
        vm.expectRevert(_denied(upgraderOnly, guardian));
        vault.setEntriesPaused(true);
        vm.expectRevert(_denied(upgraderOnly, guardian));
        vault.stopExit(5);
        vm.expectRevert(_denied(upgraderOnly, guardian));
        vault.resumeExit(5);
        vm.stopPrank();
        vm.prank(adminOnly);
        vm.expectRevert(_denied(adminOnly, guardian));
        vault.pause();

        // Threshold and collector: the admin only. A guardian key alone cannot open the way for large exits.
        vm.startPrank(guardianOnly);
        vm.expectRevert(_denied(guardianOnly, admin));
        vault.setNativeLimits(140_000 ether, 140_000 ether);
        vm.expectRevert(_denied(guardianOnly, admin));
        vault.setFeeCollector(guardianOnly);
        vm.expectRevert(_denied(guardianOnly, admin));
        vault.grantRole(guardian, guardianOnly);
        vm.expectRevert(_denied(guardianOnly, upgrader));
        vault.grantRole(upgrader, guardianOnly);
        vm.stopPrank();
        vm.prank(upgraderOnly);
        vm.expectRevert(_denied(upgraderOnly, admin));
        vault.setNativeLimits(140_000 ether, 140_000 ether);

        // And each can do its own.
        vm.prank(upgraderOnly);
        vault.upgradeToAndCall(address(next), "");
        assertEq(_implementation(), address(next));
        vm.prank(guardianOnly);
        vault.pause();
        assertTrue(vault.paused());
        vm.prank(adminOnly);
        vault.setNativeLimits(50 ether, 140_000 ether);
        assertEq(vault.largeExitThreshold(), 50 ether);
    }

    function test_strangersCannotDoAnything() public {
        PrivateVault next = _implementationWith(verifier);
        vm.startPrank(bob);
        vm.expectRevert(_denied(bob, vault.UPGRADER_ROLE()));
        vault.upgradeToAndCall(address(next), "");
        vm.expectRevert(_denied(bob, vault.GUARDIAN_ROLE()));
        vault.pause();
        vm.expectRevert(_denied(bob, vault.GUARDIAN_ROLE()));
        vault.unpause();
        vm.expectRevert(_denied(bob, vault.DEFAULT_ADMIN_ROLE()));
        vault.setNativeLimits(5 ether, 140_000 ether);
        vm.expectRevert(_denied(bob, vault.DEFAULT_ADMIN_ROLE()));
        vault.setFeeCollector(bob);
        vm.stopPrank();
    }

    function test_adminSetsTheThresholdWithinItsRange() public {
        uint256 min = AdminLib.MIN_LARGE_EXIT_THRESHOLD;
        uint256 max = AdminLib.MAX_LARGE_EXIT_THRESHOLD;
        assertEq(min, 0.14 ether);
        assertEq(max, 140_000 ether);
        vm.expectRevert(PrivateVault.ThresholdOutOfRange.selector);
        vault.setNativeLimits(min - 1, 140_000 ether);
        vm.expectRevert(PrivateVault.ThresholdOutOfRange.selector);
        vault.setNativeLimits(max + 1, 140_000 ether);
        vm.expectRevert(PrivateVault.ThresholdOutOfRange.selector);
        vault.setNativeLimits(0, 140_000 ether);

        vm.expectEmit(address(vault));
        emit PrivateVault.NativeLimitsSet(min, 140_000 ether);
        vault.setNativeLimits(min, 140_000 ether);
        assertEq(vault.largeExitThreshold(), min);
        vault.setNativeLimits(max, 140_000 ether);
        assertEq(vault.largeExitThreshold(), max);
    }

    /// @notice A new threshold applies to new exits; one already held keeps its time.
    function test_thresholdChangeDoesNotReleaseAHeldExit() public {
        vault.transact(_directTx(5, 20 ether, 0, bob), "");
        uint64 payableAt = _exit(5).payableAt;
        vault.setNativeLimits(140_000 ether, 140_000 ether);
        vm.expectRevert(PrivateVault.ExitNotDue.selector);
        vault.releaseExit(5);
        assertEq(_exit(5).payableAt, payableAt);

        vault.transact(_directTx(9, 20 ether, 0, alice), "");
        assertEq(alice.balance, _net(20 ether, 0), "under the new threshold: paid at once");
    }

    function test_adminSetsTheCollector() public {
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        vault.setFeeCollector(address(0));

        vault.transact(_directTx(5, 1 ether, 0, bob), "");
        vm.expectEmit(address(vault));
        emit PrivateVault.FeeCollectorSet(alice);
        vault.setFeeCollector(alice);
        uint256 fees = vault.feesAccrued();
        vault.sweepFees();
        assertEq(alice.balance, fees);
        assertEq(collector.balance, 0);
    }

    function test_stopAndResumeNeedAnExit() public {
        vm.expectRevert(PrivateVault.NoSuchExit.selector);
        vault.stopExit(5);
        vm.expectRevert(PrivateVault.NoSuchExit.selector);
        vault.resumeExit(5);
        vault.transact(_directTx(5, 20 ether, 0, bob), "");
        vm.expectRevert(PrivateVault.ExitNotStopped.selector);
        vault.resumeExit(5);
    }

    // --------------------------------------------------------------
    // Upgrade
    // --------------------------------------------------------------

    /// @notice An upgrade keeps the notes, the nullifiers, the pending exits, the fees, the deposit, the roles and the
    ///         EIP-712 domain, and the new verifier decides from then on.
    function test_upgradeKeepsEveryNoteAndExitAndReplacesTheVerifier() public {
        _handle(_op(_aaTx(5, 20 ether, GAS_FEE, bob))); // held
        vault.transact(_directTx(9, 1 ether, 0, alice), "");
        vault.stopExit(5);
        uint256 root = vault.root();
        uint32 nextLeaf = vault.nextLeafIndex();
        uint256 backing = vault.totalBacking();
        uint256 pending = vault.pendingExitTotal();
        uint256 fees = vault.feesAccrued();
        uint256 deposit = entryPoint.balanceOf(address(vault));
        uint256 balance = address(vault).balance;
        PrivateVault.Exit memory held = _exit(5);
        bytes32[] memory before = VaultFixture.publicInputs(vault, _directTx(21, 1 ether, 0, bob));

        MockVerifier rejecting = new MockVerifier();
        rejecting.setResult(false);
        vault.upgradeToAndCall(address(_implementationWith(rejecting)), "");

        assertEq(address(vault.verifier()), address(rejecting));
        assertEq(vault.root(), root);
        assertEq(vault.nextLeafIndex(), nextLeaf);
        assertEq(vault.totalBacking(), backing);
        assertEq(vault.pendingExitTotal(), pending);
        assertEq(vault.feesAccrued(), fees);
        assertEq(vault.largeExitThreshold(), THRESHOLD);
        assertEq(vault.feeCollector(), collector);
        assertEq(address(vault).balance, balance);
        assertEq(entryPoint.balanceOf(address(vault)), deposit, "the gas deposit belongs to the proxy");
        assertTrue(vault.nullifierSpent(5));
        assertTrue(vault.nullifierSpent(9));
        assertTrue(vault.hasRole(vault.GUARDIAN_ROLE(), address(this)));
        PrivateVault.Exit memory kept = _exit(5);
        assertEq(kept.amount, held.amount);
        assertEq(kept.payableAt, held.payableAt);
        assertEq(kept.stoppedUntil, held.stoppedUntil);
        assertTrue(_stopped(5));
        assertEq(kept.recipient, bob);

        // Same EIP-712 domain, so wallet signatures made for the vault stay valid.
        bytes32[] memory afterUpgrade = VaultFixture.publicInputs(vault, _directTx(21, 1 ether, 0, bob));
        assertEq(afterUpgrade[12], before[12]);
        assertEq(afterUpgrade[13], before[13]);

        // The new verifier decides from now on.
        PrivateVault.Transaction memory t = _directTx(21, 1 ether, 0, bob);
        vm.expectRevert(PrivateVault.InvalidProof.selector);
        vault.transact(t, "");

        // The held exit is still paid as it was.
        vault.resumeExit(5);
        vm.warp(held.payableAt);
        vault.releaseExit(5);
        assertEq(bob.balance, held.amount);
        _assertAccounting();
    }

    function test_upgradeCannotReinitialize() public {
        vault.upgradeToAndCall(address(_implementationWith(verifier)), "");
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        vault.initialize(THRESHOLD, THRESHOLD, bob, bob, bob, bob, 0);
        assertFalse(vault.hasRole(vault.DEFAULT_ADMIN_ROLE(), bob));
    }
}
