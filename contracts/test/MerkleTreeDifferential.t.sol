// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

import {PoseidonMerkleTree} from "../src/PoseidonMerkleTree.sol";
import {LegacyPoseidonMerkleTree} from "./utils/LegacyPoseidonMerkleTree.sol";

uint256 constant FIELD = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

/// @dev The vault's two kinds of insertion on the tree it inherits: a shield (one note beside an empty leaf, an
///      operation's first pair) and a transaction (two pairs in one operation).
contract CurrentTree is PoseidonMerkleTree {
    constructor(IPoseidon2 h) PoseidonMerkleTree(h) {
        _initTree();
    }

    function shield(uint256 cm) external returns (uint32) {
        return _insertPair(cm, 0);
    }

    /// @dev As the vault's `_transact`: both pairs in one pass when they fit in the current tree, else one after the
    ///      other.
    function transact(uint256 a, uint256 b, uint256 c, uint256 d) external returns (uint32 first, uint32 second) {
        if (_twoPairsFit()) return _insertTwoPairs(a, b, c, d);
        first = _insertPair(a, b);
        second = _appendPair(c, d);
    }

    /// @dev A tree that already holds `index` leaves: its left siblings and root as given.
    function skipTo(uint32 index, uint256[24] calldata filled, uint256 root_) external {
        _tree.nextLeafIndex = index;
        for (uint256 i; i < 24; ++i) {
            _tree.filledSubtrees[i] = filled[i];
        }
        _tree.root = root_;
    }
}

/// @dev The same two insertions on the tree as it was before audit triage G2 and G3.
contract LegacyTree is LegacyPoseidonMerkleTree {
    constructor(IPoseidon2 h) LegacyPoseidonMerkleTree(h) {
        _initTree();
    }

    function shield(uint256 cm) external returns (uint32) {
        return _insertPair(cm, 0);
    }

    function transact(uint256 a, uint256 b, uint256 c, uint256 d) external returns (uint32 first, uint32 second) {
        first = _insertPair(a, b);
        second = _appendPair(c, d);
    }

    function skipTo(uint32 index, uint256[24] calldata filled, uint256 root_) external {
        nextLeafIndex = index;
        for (uint256 i; i < 24; ++i) {
            _filledSubtrees[i] = filled[i];
        }
        _root = root_;
    }
}

/// @notice The tree the vault inherits keeps exactly the state the tree before audit triage G2 and G3 kept, operation
///         by operation: the same root, indexes, tree number, final roots and replaced roots, through random shields and
///         transactions, at the subtree boundaries, at the end of a tree and across its rollover.
contract MerkleTreeDifferentialTest is Test {
    event TreeCompleted(uint256 indexed treeNumber, uint256 finalRoot);

    CurrentTree current;
    LegacyTree legacy;

    function setUp() public {
        IPoseidon2 h = IPoseidon2(address(new Poseidon2Yul_BN254()));
        current = new CurrentTree(h);
        legacy = new LegacyTree(h);
        vm.warp(1_000);
    }

    function _leaf(uint256 seed, uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, i))) % FIELD;
    }

    function _assertSame(uint256 previousRoot) internal view {
        assertEq(current.root(), legacy.root(), "root");
        assertEq(current.nextLeafIndex(), legacy.nextLeafIndex(), "next index");
        assertEq(current.treeNumber(), legacy.treeNumber(), "tree number");
        assertEq(current.rootReplacedAt(previousRoot), legacy.rootReplacedAt(previousRoot), "replaced root");
        assertEq(current.isFinalRoot(previousRoot), legacy.isFinalRoot(previousRoot), "final root");
        assertEq(current.isKnownRoot(previousRoot), legacy.isKnownRoot(previousRoot), "known root");
    }

    /// @dev One operation on both trees, chosen by `op`: a shield or a transaction.
    function _step(uint256 seed, uint256 i, bool isTransact) internal {
        uint256 before = legacy.root();
        if (isTransact) {
            uint256 a = _leaf(seed, 4 * i);
            uint256 b = _leaf(seed, 4 * i + 1);
            uint256 c = _leaf(seed, 4 * i + 2);
            uint256 d = _leaf(seed, 4 * i + 3);
            (uint32 f1, uint32 s1) = current.transact(a, b, c, d);
            (uint32 f2, uint32 s2) = legacy.transact(a, b, c, d);
            assertEq(f1, f2, "first index");
            assertEq(s1, s2, "second index");
        } else {
            uint256 cm = _leaf(seed, 4 * i);
            assertEq(current.shield(cm), legacy.shield(cm), "index");
        }
        _assertSame(before);
    }

    function _run(uint256 seed, uint256 ops) internal {
        for (uint256 i; i < ops; ++i) {
            _step(seed, i, uint256(keccak256(abi.encode(seed, "op", i))) % 3 != 0);
            if (i % 5 == 4) vm.warp(block.timestamp + 13 minutes);
        }
    }

    function test_manyRandomOperations() public {
        _run(0x5eed, 300);
        assertEq(current.nextLeafIndex(), legacy.nextLeafIndex());
    }

    /// forge-config: default.fuzz.runs = 64
    function testFuzz_randomOperations(uint256 seed, uint8 ops) public {
        _run(seed, uint256(ops) % 24 + 1);
    }

    /// @dev Both trees at `index` with the same random left siblings and root, as if they held `index` leaves.
    function _skipTo(uint32 index, uint256 seed) internal {
        uint256[24] memory filled;
        for (uint256 i; i < 24; ++i) {
            filled[i] = _leaf(seed, 1_000 + i);
        }
        uint256 root_ = _leaf(seed, 2_000);
        current.skipTo(index, filled, root_);
        legacy.skipTo(index, filled, root_);
    }

    /// @notice A transaction starting at every position modulo 2^k for the low levels, and just under each power of two:
    ///         its two pairs' paths meet at every possible height.
    function test_subtreeBoundaries() public {
        for (uint256 k = 2; k <= 24; ++k) {
            uint32 edge = uint32(1 << k);
            uint32[3] memory starts = [edge - 4, edge - 2, k < 24 ? edge : edge - 6];
            for (uint256 j; j < 3; ++j) {
                _skipTo(starts[j], k * 10 + j);
                _step(k, j, true);
                _step(k, j + 7, true);
                _step(k, j + 9, false);
            }
        }
        for (uint32 s = 0; s < 64; s += 2) {
            _skipTo(s, s);
            _step(s, 0, true);
        }
    }

    /// @notice The last leaves of a tree: a transaction filling its last four leaves; one whose first pair fills it and
    ///         whose second starts the next tree; and one starting the next tree. Each tree's final root stays known.
    function test_endOfTheTreeAndRollover() public {
        uint32 full = uint32(1 << 24);

        _skipTo(full - 4, 1);
        _step(1, 0, true);
        assertEq(current.nextLeafIndex(), full);
        uint256 finalRoot = current.root();
        vm.expectEmit(address(current));
        emit TreeCompleted(0, finalRoot);
        _step(1, 1, true);
        assertEq(current.treeNumber(), 1);
        assertTrue(current.isFinalRoot(finalRoot));
        assertEq(current.nextLeafIndex(), 4);

        _skipTo(full - 2, 2);
        uint256 before = current.root();
        (uint32 first, uint32 second) = current.transact(1, 2, 3, 4);
        (uint32 f2, uint32 s2) = legacy.transact(1, 2, 3, 4);
        assertEq(first, full - 2);
        assertEq(second, 0, "the second pair starts the next tree");
        assertEq(first, f2);
        assertEq(second, s2);
        _assertSame(before);
        assertEq(current.treeNumber(), 2);

        _skipTo(full, 3);
        _step(3, 0, true);
        assertEq(current.treeNumber(), 3);
        _skipTo(full, 4);
        _step(4, 0, false);
        assertEq(current.treeNumber(), 4);

        vm.warp(block.timestamp + 365 days);
        assertTrue(current.isKnownRoot(finalRoot), "a final root stays known");
    }
}
