// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {PoseidonMerkleTree} from "../src/PoseidonMerkleTree.sol";
import {NoteHash} from "../src/libraries/NoteHash.sol";
import {MerkleTreeLib} from "../src/libraries/MerkleTreeLib.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

contract TreeHarness is PoseidonMerkleTree {
    constructor(IPoseidon2 h) PoseidonMerkleTree(h) {
        _initTree();
    }

    function insertPair(uint256 a, uint256 b) external returns (uint32) {
        return _insertPair(a, b);
    }

    function insertTwoPairs(uint256 a, uint256 b, uint256 c, uint256 d) external returns (uint32, uint32) {
        return _insertTwoPairs(a, b, c, d);
    }

    function zeros(uint256 i) external view returns (uint256) {
        return MerkleTreeLib.zero(i);
    }

    function skipTo(uint32 index) external {
        _tree.nextLeafIndex = index;
    }
}

contract PoseidonMerkleTreeTest is Test {
    TreeHarness tree;

    function setUp() public {
        tree = new TreeHarness(IPoseidon2(address(new Poseidon2Yul_BN254())));
    }

    function _emptyRoot() internal pure returns (uint256 current) {
        for (uint256 i; i < 24; ++i) {
            current = NoteHash.node(current, current);
        }
    }

    /// @dev Root of a tree whose only non-empty leaves are the first `leaves.length`, computed from scratch.
    function _rootOf(uint256[] memory leaves) internal view returns (uint256) {
        uint256[] memory level = leaves;
        for (uint256 d; d < 24; ++d) {
            uint256 n = (level.length + 1) / 2;
            uint256[] memory next = new uint256[](n);
            for (uint256 i; i < n; ++i) {
                uint256 left = level[2 * i];
                uint256 right = 2 * i + 1 < level.length ? level[2 * i + 1] : tree.zeros(d);
                next[i] = NoteHash.node(left, right);
            }
            level = next;
        }
        return level[0];
    }

    function test_emptyRoot() public view {
        assertEq(tree.root(), _emptyRoot());
        assertEq(MerkleTreeLib.EMPTY_ROOT, _emptyRoot());
        assertEq(tree.nextLeafIndex(), 0);
    }

    /// @notice The empty subtrees' roots are constants: 0, then the hash of two of the one below, up to the empty root.
    function test_zeroHashesAreTheHashChain() public view {
        uint256 z;
        for (uint256 i; i < 24; ++i) {
            assertEq(tree.zeros(i), z, vm.toString(i));
            z = NoteHash.node(z, z);
        }
        assertEq(z, MerkleTreeLib.EMPTY_ROOT);
    }

    function test_insertPairMatchesRecomputedRoot() public {
        // Three pairs, the last one padded like a single note: leaves 0..5 with leaf 5 empty.
        uint256[] memory leaves = new uint256[](6);
        for (uint256 i; i < 5; ++i) {
            leaves[i] = uint256(keccak256(abi.encode(i))) % NoteHash.FIELD;
        }
        assertEq(tree.insertPair(leaves[0], leaves[1]), 0);
        assertEq(tree.insertPair(leaves[2], leaves[3]), 2);
        assertEq(tree.insertPair(leaves[4], 0), 4);
        assertEq(tree.root(), _rootOf(leaves));
        assertEq(tree.nextLeafIndex(), 6);
    }

    /// @dev Value printed by circuits/crates/note (test_single_leaf_root): padding with an empty leaf
    ///      gives the same root as a lone leaf.
    function test_rootMatchesZero() public {
        tree.insertPair(7, 0);
        assertEq(tree.root(), 0x112f60e005f13b74c315bd942ade98b479f33016fb7e35c91d39c5e22a80d0cb);
    }

    /// @notice A replaced root stays known for ROOT_VALIDITY, however many pairs follow; then only the current one.
    function test_rootHistory() public {
        vm.warp(1_000);
        uint256 first = tree.root();
        tree.insertPair(1, 0);
        uint256 afterOne = tree.root();
        assertTrue(tree.isKnownRoot(first));
        assertTrue(tree.isKnownRoot(afterOne));
        assertFalse(tree.isKnownRoot(0));
        assertFalse(tree.isKnownRoot(12345));

        for (uint256 i; i < 200; ++i) {
            tree.insertPair(i + 2, 0);
        }
        assertTrue(tree.isKnownRoot(first), "200 pairs later, within the hour");
        assertTrue(tree.isKnownRoot(afterOne));
        assertEq(tree.rootReplacedAt(first), 1_000);

        vm.warp(1_000 + tree.ROOT_VALIDITY());
        assertFalse(tree.isKnownRoot(first));
        assertFalse(tree.isKnownRoot(afterOne));
        assertTrue(tree.isKnownRoot(tree.root()));
    }

    /// @notice A transaction's two pairs keep the root they replace and nothing between them: the root of the first
    ///         pair alone (read from another tree) is never known.
    function test_twoPairsKeepNoRootBetweenThem() public {
        vm.warp(1_000);
        TreeHarness other = new TreeHarness(tree.hasher());
        other.insertPair(1, 2);
        uint256 between = other.root();
        uint256 before = tree.root();
        (uint32 first, uint32 second) = tree.insertTwoPairs(1, 2, 3, 4);
        assertEq(first, 0);
        assertEq(second, 2);
        assertEq(tree.nextLeafIndex(), 4);
        assertEq(tree.rootReplacedAt(before), 1_000);
        assertEq(tree.rootReplacedAt(between), 0);
        assertFalse(tree.isKnownRoot(between));
        assertTrue(tree.isKnownRoot(tree.root()));
        uint256[] memory leaves = new uint256[](4);
        (leaves[0], leaves[1], leaves[2], leaves[3]) = (1, 2, 3, 4);
        assertEq(tree.root(), _rootOf(leaves));
    }

    /// @notice At a tree's end, where the four leaves do not fit, the one-pass insertion refuses (review A1): the vault
    ///      then inserts the pairs one after the other, so that it announces the first before the second's rollover.
    function test_twoPairsRefuseATreesEnd() public {
        uint32 full = uint32(1 << 24);
        tree.skipTo(full - 4);
        tree.insertTwoPairs(1, 2, 3, 4);
        assertEq(tree.nextLeafIndex(), full);
        vm.expectRevert(MerkleTreeLib.TwoPairsDoNotFit.selector);
        tree.insertTwoPairs(5, 6, 7, 8);
        tree.skipTo(full - 2);
        vm.expectRevert(MerkleTreeLib.TwoPairsDoNotFit.selector);
        tree.insertTwoPairs(5, 6, 7, 8);
    }

    /// @notice The empty subtrees' old slots (0 to 23) stay a gap: nothing writes them.
    function test_zeroSlotsStayEmpty() public {
        tree.insertPair(1, 2);
        tree.insertPair(3, 0);
        tree.insertTwoPairs(5, 6, 7, 8);
        for (uint256 i; i < 24; ++i) {
            assertEq(vm.load(address(tree), bytes32(i)), bytes32(0), vm.toString(i));
        }
    }

    function test_insertGas() public {
        tree.insertPair(1, 2);
        uint256 g = gasleft();
        tree.insertPair(3, 4);
        emit log_named_uint("gas per pair insert", g - gasleft());
    }

    function test_fullTreeRollsOverAndKeepsFinalRoot() public {
        tree.skipTo(uint32(1 << 24) - 2);
        assertEq(tree.insertPair(1, 2), (1 << 24) - 2);
        uint256 finalRoot = tree.root();

        // The next pair starts tree 1 at index 0, as if the tree were empty.
        assertEq(tree.insertPair(3, 4), 0);
        assertEq(tree.treeNumber(), 1);
        uint256[] memory leaves = new uint256[](2);
        leaves[0] = 3;
        leaves[1] = 4;
        assertEq(tree.root(), _rootOf(leaves));

        // The full tree's root outlives ROOT_VALIDITY.
        for (uint256 i; i < 70; ++i) {
            tree.insertPair(10 + i, 0);
        }
        vm.warp(block.timestamp + 365 days);
        assertTrue(tree.isKnownRoot(finalRoot));
    }
}
