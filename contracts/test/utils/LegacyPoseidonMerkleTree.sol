// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {NoteHash} from "../../src/libraries/NoteHash.sol";

/// @notice A frozen copy of PoseidonMerkleTree as it was before its insertions moved to MerkleTreeLib, before the zero
///         hashes became constants and before a transaction's two pairs went in one pass (audit triage G2, G3): the
///         reference the differential tests compare the tree with. Not deployed.
/// @dev Append-only Poseidon2 Merkle tree of fixed depth, whose past roots stay known for ROOT_VALIDITY.
///      Empty leaves are 0. zeros[i] is the root of an empty subtree of height i.
///      A root is known while it is the current one, and for ROOT_VALIDITY after an operation replaced it: a proof made
///      against the root of the moment still lands when other operations come first, however many, and a shield of
///      dust cannot push it out as it could push a root out of a fixed ring. Only the root an operation leaves behind
///      is kept: an operation that inserts several pairs (a private transaction inserts two) keeps none of the roots
///      between them, which no wallet proves against, since it reads the tree between operations. A swap's note is
///      inserted as an operation's first pair: in a direct `transact` it follows the transaction's two pairs in the same
///      call, so the root they leave behind is kept for ROOT_VALIDITY too, a root no wallet proves against either.
///      A root is a hash of its tree's whole content, so one mapping serves every tree: the same root in two trees
///      would prove the same notes. When a tree is full a new one starts at index 0, and the full tree's final root
///      stays valid forever, so its notes remain spendable. Leaf indexes restart with each tree; `treeNumber` tells
///      trees apart.
abstract contract LegacyPoseidonMerkleTree {
    uint256 public constant TREE_DEPTH = 24;
    /// @notice How long a root stays known after an operation replaced it.
    uint256 public constant ROOT_VALIDITY = 1 hours;

    event TreeCompleted(uint256 indexed treeNumber, uint256 finalRoot);

    /// @notice Poseidon2 hasher (poseidon2-evm Yul contract), deployed alongside the token.
    IPoseidon2 public immutable hasher;

    uint256[TREE_DEPTH] internal _zeros;
    uint256[TREE_DEPTH] internal _filledSubtrees;
    uint256 internal _root;
    uint32 public nextLeafIndex;
    /// @notice Number of full trees before the current one.
    uint32 public treeNumber;
    /// @notice Final roots of full trees.
    mapping(uint256 => bool) public isFinalRoot;
    /// @notice When an operation replaced a root, for each root an operation left behind; 0 for the current root and
    ///         for a root no operation left behind.
    mapping(uint256 => uint256) public rootReplacedAt;

    constructor(IPoseidon2 hasher_) {
        hasher = hasher_;
    }

    /// @dev Writes the empty tree. Called once, from the constructor of a standalone tree or from the initializer of
    ///      one behind a proxy: storage written in a constructor belongs to the implementation, not to the proxy.
    function _initTree() internal {
        uint256 current = 0;
        for (uint256 i; i < TREE_DEPTH; ++i) {
            _zeros[i] = current;
            _filledSubtrees[i] = current;
            current = NoteHash.node(hasher, current, current);
        }
        _root = current;
    }

    function root() public view returns (uint256) {
        return _root;
    }

    /// @notice The current root, a full tree's final root, or a root an operation replaced less than ROOT_VALIDITY ago.
    ///         Three reads at most, and no loop.
    function isKnownRoot(uint256 root_) public view returns (bool) {
        if (root_ == 0) return false;
        if (root_ == _root || isFinalRoot[root_]) return true;
        uint256 replacedAt = rootReplacedAt[root_];
        return replacedAt != 0 && block.timestamp < replacedAt + ROOT_VALIDITY;
    }

    /// @dev Inserts an operation's first pair: the root it replaces stays known for ROOT_VALIDITY.
    function _insertPair(uint256 left, uint256 right) internal returns (uint32 index) {
        rootReplacedAt[_root] = block.timestamp;
        return _appendPair(left, right);
    }

    /// @dev Inserts two leaves at an even index: 1 + (TREE_DEPTH - 1) hashes instead of 2 * TREE_DEPTH.
    ///      Every insertion is a pair, so the next index is always even. A single note is paired with an empty
    ///      leaf (0), which leaves the root exactly as if the note had been inserted alone. Called alone only for an
    ///      operation's later pairs: the root it replaces is one no wallet proves against, and is not kept.
    function _appendPair(uint256 left, uint256 right) internal returns (uint32 index) {
        index = nextLeafIndex;
        if (index == uint32(1 << TREE_DEPTH)) {
            // Left siblings are always written before they are read, so the new tree needs no reset.
            uint256 finalRoot = _root;
            isFinalRoot[finalRoot] = true;
            emit TreeCompleted(treeNumber, finalRoot);
            ++treeNumber;
            index = 0;
        }

        IPoseidon2 h = hasher;
        uint256 current = NoteHash.node(h, left, right);
        uint256 pos = index >> 1;
        for (uint256 i = 1; i < TREE_DEPTH; ++i) {
            if (pos & 1 == 0) {
                _filledSubtrees[i] = current;
                current = NoteHash.node(h, current, _zeros[i]);
            } else {
                current = NoteHash.node(h, _filledSubtrees[i], current);
            }
            pos >>= 1;
        }

        _root = current;
        nextLeafIndex = index + 2;
    }
}
