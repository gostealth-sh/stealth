// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

import {PoseidonMerkleTree} from "../src/PoseidonMerkleTree.sol";
import {PrivateVault} from "../src/PrivateVault.sol";
import {NoteHash} from "../src/libraries/NoteHash.sol";
import {MockERC20} from "./mocks/MockTokens.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";
import {VaultTestBase} from "./utils/VaultTestBase.sol";

/// @dev A tree of its own, to recompute a root the vault never keeps.
contract TreeCopy is PoseidonMerkleTree {
    constructor(IPoseidon2 h) PoseidonMerkleTree(h) {
        _initTree();
    }

    function insertPair(uint256 a, uint256 b) external {
        _insertPair(a, b);
    }
}

/// @notice A proof is made against the root of the moment and lands seconds later. A root stays known while it is the
///         current one, and for ROOT_VALIDITY after an operation replaced it, however many operations come in between:
///         a burst of shields or spends cannot push an in-flight proof's root out, as it could out of the 64-root ring
///         this replaced. Only the root an operation leaves behind is kept, and a shield takes at least a minimum.
contract VaultRootValidityTest is VaultTestBase {
    address attacker = makeAddr("attacker");

    /// @notice 64 shields of dust while a user proves: the user's root stays known, and the proof lands.
    function test_inFlightProofSurvivesDustShields() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob); // proven against the current root
        vm.deal(attacker, 1 ether);
        for (uint256 i; i < 64; ++i) {
            vm.prank(attacker);
            vault.shield{value: 1}(i + 1, VaultFixture.noteCiphertext());
        }
        assertTrue(vault.isKnownRoot(t.root), "an in-flight proof's root survives 64 dust shields");
        vault.transact(t, "");
        assertTrue(vault.nullifierSpent(5));
    }

    /// @notice 32 ordinary spends by other users, each inserting two pairs, leave a root known.
    function test_rootSurvivesThirtyTwoSpends() public {
        uint256 root = vault.root();
        uint256 slotsBefore = vault.nextLeafIndex();
        for (uint256 i; i < 32; ++i) {
            vault.transact(_directTx(1_000 + 10 * i, 0, 0, address(0)), "");
        }
        assertEq((vault.nextLeafIndex() - slotsBefore) / 2, 64, "32 spends inserted 64 pairs");
        assertTrue(vault.isKnownRoot(root), "a root survives 32 other spends");
    }

    /// @notice A transaction inserts two pairs and keeps one root: the one it replaced stays known, the one between its
    ///         two pairs is never kept, and its own is the current root.
    function test_aTransactionKeepsOneRoot() public {
        uint256 before = vault.root();
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        vm.warp(block.timestamp + 10);
        vault.transact(t, "");
        assertEq(vault.rootReplacedAt(before), block.timestamp, "the root it replaced, kept from now");
        assertTrue(vault.isKnownRoot(before));
        assertEq(vault.rootReplacedAt(vault.root()), 0, "the current root is known as such");
        assertTrue(vault.isKnownRoot(vault.root()));

        // The root between the two pairs: the tree after the first pair alone. Not kept.
        uint256 between = _rootAfterOnePair(t);
        assertTrue(between != before && between != vault.root());
        assertEq(vault.rootReplacedAt(between), 0);
        assertFalse(vault.isKnownRoot(between));
    }

    /// @notice A replaced root is known for ROOT_VALIDITY from its replacement, then no more; the current root is known
    ///         however old.
    function test_aReplacedRootIsKnownForOneHour() public {
        assertEq(vault.ROOT_VALIDITY(), 1 hours);
        uint256 old = vault.root();
        vault.shield{value: 1 ether}(7, VaultFixture.noteCiphertext());
        uint256 replacedAt = block.timestamp;
        uint256 current = vault.root();

        vm.warp(replacedAt + 1 hours - 1);
        assertTrue(vault.isKnownRoot(old));
        vm.warp(replacedAt + 1 hours);
        assertFalse(vault.isKnownRoot(old));
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        t.root = old;
        vm.expectRevert(PrivateVault.UnknownRoot.selector);
        vault.transact(t, "");

        vm.warp(replacedAt + 30 days);
        assertTrue(vault.isKnownRoot(current), "the current root, however old");
        assertFalse(vault.isKnownRoot(0));
        assertFalse(vault.isKnownRoot(12_345));
    }

    /// @notice After a quiet spell, the first operation does not cut off a proof made against the root of the spell: the
    ///         hour runs from the replacement, not from the insertion.
    function test_aRootCurrentForLongStillGetsItsHour() public {
        PrivateVault.Transaction memory t = _directTx(5, 1 ether, 0, bob);
        vm.warp(block.timestamp + 3 hours);
        vault.shield{value: 1 ether}(7, VaultFixture.noteCiphertext());
        vm.warp(block.timestamp + 30 minutes);
        vault.transact(t, "");
        assertTrue(vault.nullifierSpent(5));
    }

    /// @dev The root of the vault's tree as it stood after `t`'s first pair: setUp's first note beside an empty leaf,
    ///      then that pair, recomputed on a tree of its own.
    function _rootAfterOnePair(PrivateVault.Transaction memory t) internal returns (uint256) {
        TreeCopy copy = new TreeCopy(IPoseidon2(address(vault.hasher())));
        copy.insertPair(NoteHash.commitment(123, FIRST_NOTE), 0);
        copy.insertPair(t.commitments[0], t.commitments[1]);
        return copy.root();
    }

    // --------------------------------------------------------------
    // The minimum shield
    // --------------------------------------------------------------

    function test_aShieldTakesAtLeastTheMinimum() public {
        vm.expectEmit(address(vault));
        emit PrivateVault.MinShieldSet(0.01 ether);
        vault.setMinShield(0.01 ether);
        assertEq(vault.minShield(), 0.01 ether);
        vm.expectRevert(PrivateVault.AmountBelowMinimum.selector);
        vault.shield{value: 0.01 ether - 1}(7, VaultFixture.noteCiphertext());
        vault.shield{value: 0.01 ether}(7, VaultFixture.noteCiphertext());

        bytes memory denied = _denied(alice, vault.DEFAULT_ADMIN_ROLE());
        vm.prank(alice);
        vm.expectRevert(denied);
        vault.setMinShield(0);
    }

    function test_aTokenShieldTakesAtLeastItsMinimum() public {
        MockERC20 token = new MockERC20();
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        vault.setTokenMinShield(address(token), 5e18);
        vault.listToken(address(token), 100e18, 300e18);
        vm.expectEmit(address(vault));
        emit PrivateVault.TokenMinShieldSet(address(token), 5e18);
        vault.setTokenMinShield(address(token), 5e18);
        (,,,, uint256 min) = vault.tokenConfig(address(token));
        assertEq(min, 5e18);

        token.mint(address(this), 10e18);
        token.approve(address(vault), 10e18);
        vm.expectRevert(PrivateVault.AmountBelowMinimum.selector);
        vault.shieldToken(address(token), 5e18 - 1, 7, VaultFixture.noteCiphertext());
        vault.shieldToken(address(token), 5e18, 7, VaultFixture.noteCiphertext());

        bytes memory denied = _denied(alice, vault.DEFAULT_ADMIN_ROLE());
        vm.prank(alice);
        vm.expectRevert(denied);
        vault.setTokenMinShield(address(token), 0);
    }

    /// @notice A vault deployed with the script's default takes no shield under 0.01 HYPE.
    function test_theDeployDefaultIsAHundredthOfHype() public {
        PrivateVault v = PrivateVault(
            payable(address(
                    new ERC1967Proxy(
                        address(_implementation()),
                        abi.encodeCall(
                            PrivateVault.initialize,
                            (THRESHOLD, 140_000 ether, collector, alice, alice, alice, 0.01 ether)
                        )
                    )
                ))
        );
        assertEq(v.minShield(), 0.01 ether);
        vm.expectRevert(PrivateVault.AmountBelowMinimum.selector);
        v.shield{value: 1}(7, VaultFixture.noteCiphertext());
    }

    /// @notice The HYPE minimum never goes above the large-exit threshold, from either side: the admin cannot close
    ///         entries with it, which is the guardian's power.
    function test_theMinimumShieldStaysWithinTheThreshold() public {
        vm.expectRevert(PrivateVault.MinShieldAboveThreshold.selector);
        vault.setMinShield(THRESHOLD + 1);
        vault.setMinShield(THRESHOLD);
        assertEq(vault.minShield(), THRESHOLD);

        vm.expectRevert(PrivateVault.MinShieldAboveThreshold.selector);
        vault.setNativeLimits(THRESHOLD - 1, 140_000 ether);
        vault.setMinShield(1 ether);
        vault.setNativeLimits(1 ether, 140_000 ether);
        assertEq(vault.largeExitThreshold(), 1 ether);
    }

    /// @notice The same at initialization: a minimum above the threshold is refused.
    function test_initializeRefusesAMinimumAboveTheThreshold() public {
        address impl = _implementation();
        vm.expectRevert(PrivateVault.MinShieldAboveThreshold.selector);
        new ERC1967Proxy(
            impl,
            abi.encodeCall(
                PrivateVault.initialize, (THRESHOLD, 140_000 ether, collector, alice, alice, alice, THRESHOLD + 1)
            )
        );
        PrivateVault v = PrivateVault(
            payable(address(
                    new ERC1967Proxy(
                        impl,
                        abi.encodeCall(
                            PrivateVault.initialize,
                            (THRESHOLD, 140_000 ether, collector, alice, alice, alice, THRESHOLD)
                        )
                    )
                ))
        );
        assertEq(v.minShield(), THRESHOLD);
    }

    /// @notice A token's minimum never goes above its threshold, from either side.
    function test_aTokensMinimumShieldStaysWithinItsThreshold() public {
        MockERC20 token = new MockERC20();
        vault.listToken(address(token), 100e18, 300e18);
        vm.expectRevert(PrivateVault.MinShieldAboveThreshold.selector);
        vault.setTokenMinShield(address(token), 100e18 + 1);
        vault.setTokenMinShield(address(token), 100e18);
        (,,,, uint256 min) = vault.tokenConfig(address(token));
        assertEq(min, 100e18);

        vm.expectRevert(PrivateVault.MinShieldAboveThreshold.selector);
        vault.setTokenLimits(address(token), 100e18 - 1, 300e18);
        vault.setTokenMinShield(address(token), 5e18);
        vault.setTokenLimits(address(token), 5e18, 300e18);
        (,, uint256 threshold,,) = vault.tokenConfig(address(token));
        assertEq(threshold, 5e18);
    }

    function _implementation() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(vault), IMPLEMENTATION_SLOT))));
    }

    bytes32 constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
}
