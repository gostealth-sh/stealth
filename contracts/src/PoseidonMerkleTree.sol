// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {MerkleTreeLib} from "./libraries/MerkleTreeLib.sol";

/// @notice Append-only Poseidon2 Merkle tree of fixed depth, whose past roots stay known for ROOT_VALIDITY.
/// @dev Empty leaves are 0. The root of an empty subtree of each height is a constant (MerkleTreeLib.ZEROS).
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
///      The insertions run in MerkleTreeLib, an external library called by DELEGATECALL on this contract's storage, to
///      keep the vault under the code size limit. The views stay here.
abstract contract PoseidonMerkleTree {
    uint256 public constant TREE_DEPTH = MerkleTreeLib.TREE_DEPTH;
    /// @notice How long a root stays known after an operation replaced it.
    uint256 public constant ROOT_VALIDITY = 1 hours;

    event TreeCompleted(uint256 indexed treeNumber, uint256 finalRoot);

    /// @notice The Poseidon2 hasher of two and three inputs (poseidon2-evm's Yul contract), deployed before the vault.
    ///         The vault's constructor checks it against Noir's hash of [1, 2].
    IPoseidon2 public immutable hasher;

    MerkleTreeLib.Tree internal _tree;

    constructor(IPoseidon2 hasher_) {
        hasher = hasher_;
    }

    /// @dev Writes the empty tree. Called once, from the constructor of a standalone tree or from the initializer of
    ///      one behind a proxy: storage written in a constructor belongs to the implementation, not to the proxy.
    function _initTree() internal {
        MerkleTreeLib.init(_tree);
    }

    function root() public view returns (uint256) {
        return _tree.root;
    }

    /// @notice The index the next pair of leaves goes to, in the current tree.
    function nextLeafIndex() external view returns (uint32) {
        return _tree.nextLeafIndex;
    }

    /// @notice Number of full trees before the current one.
    function treeNumber() external view returns (uint32) {
        return _tree.treeNumber;
    }

    /// @notice Whether `root_` is the final root of a full tree.
    function isFinalRoot(uint256 root_) external view returns (bool) {
        return _tree.isFinalRoot[root_];
    }

    /// @notice When an operation replaced a root, for each root an operation left behind; 0 for the current root and
    ///         for a root no operation left behind.
    function rootReplacedAt(uint256 root_) external view returns (uint256) {
        return _tree.rootReplacedAt[root_];
    }

    /// @notice The current root, a full tree's final root, or a root an operation replaced less than ROOT_VALIDITY ago.
    ///         Three reads at most, and no loop.
    function isKnownRoot(uint256 root_) public view returns (bool) {
        if (root_ == 0) return false;
        if (root_ == _tree.root || _tree.isFinalRoot[root_]) return true;
        uint256 replacedAt = _tree.rootReplacedAt[root_];
        return replacedAt != 0 && block.timestamp < replacedAt + ROOT_VALIDITY;
    }

    /// @dev Inserts an operation's first pair: the root it replaces stays known for ROOT_VALIDITY.
    function _insertPair(uint256 left, uint256 right) internal returns (uint32 index) {
        return MerkleTreeLib.insertPair(_tree, hasher, left, right);
    }

    /// @dev Inserts an operation's later pair: the root it replaces, which no wallet proves against, is not kept. Every
    ///      insertion is a pair, so the next index is always even. A single note is paired with an empty leaf (0), which
    ///      leaves the root exactly as if the note had been inserted alone.
    function _appendPair(uint256 left, uint256 right) internal returns (uint32 index) {
        return MerkleTreeLib.appendPair(_tree, hasher, left, right);
    }

    /// @dev Whether a transaction's four leaves fit in the current tree, so that `_insertTwoPairs` takes them.
    function _twoPairsFit() internal view returns (bool) {
        return _tree.nextLeafIndex + 4 <= 1 << TREE_DEPTH;
    }

    /// @dev Inserts a transaction's two pairs in one pass, when `_twoPairsFit` (it reverts otherwise): the root it
    ///      replaces stays known for ROOT_VALIDITY; the root between the two pairs, which no wallet proves against, is
    ///      not kept. At a tree's end the pairs go in one after the other instead, `_insertPair` then `_appendPair`, so
    ///      that the second pair's rollover, and its `TreeCompleted`, comes after the first pair is announced.
    /// @return first The index of `a`.
    /// @return second The index of `c`, first + 2.
    function _insertTwoPairs(uint256 a, uint256 b, uint256 c, uint256 d)
        internal
        returns (uint32 first, uint32 second)
    {
        return MerkleTreeLib.insertTwoPairs(_tree, hasher, a, b, c, d);
    }
}
