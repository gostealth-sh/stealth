// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {NoteHash} from "./NoteHash.sol";
import {PoseidonMerkleTree} from "../PoseidonMerkleTree.sol";

/// @notice The insertions of PoseidonMerkleTree, outside the vault for its code size (docs/bnb/trading-terminal.md):
///         the vault calls them by DELEGATECALL on its own tree. See PoseidonMerkleTree for the tree's rules.
library MerkleTreeLib {
    uint256 internal constant TREE_DEPTH = 24;
    /// @notice The root of the empty tree: the empty subtree of height TREE_DEPTH.
    uint256 internal constant EMPTY_ROOT = 0x0e1a6b7d63a6e5a9e54e8f391dd4e9d49cdfedcbc87f02cd34d4641d2eb30491;
    /// @dev The root of the empty subtree of each height 0 to TREE_DEPTH - 1, one 32-byte word each: 0 for an empty leaf,
    ///      then H(z, z) of the one below (test/PoseidonMerkleTree.t.sol recomputes them). Constants instead of storage,
    ///      so an insertion reads none of them from storage.
    bytes private constant ZEROS = hex"0000000000000000000000000000000000000000000000000000000000000000" // 0
        hex"0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1" // 1
        hex"0e34ac2c09f45a503d2908bcb12f1cbae5fa4065759c88d501c097506a8b2290" // 2
        hex"21f9172d72fdcdafc312eee05cf5092980dda821da5b760a9fb8dbdf607c8a20" // 3
        hex"2373ea368857ec7af97e7b470d705848e2bf93ed7bef142a490f2119bcf82d8e" // 4
        hex"120157cfaaa49ce3da30f8b47879114977c24b266d58b0ac18b325d878aafddf" // 5
        hex"01c28fe1059ae0237b72334700697bdf465e03df03986fe05200cadeda66bd76" // 6
        hex"2d78ed82f93b61ba718b17c2dfe5b52375b4d37cbbed6f1fc98b47614b0cf21b" // 7
        hex"067243231eddf4222f3911defbba7705aff06ed45960b27f6f91319196ef97e1" // 8
        hex"1849b85f3c693693e732dfc4577217acc18295193bede09ce8b97ad910310972" // 9
        hex"2a775ea761d20435b31fa2c33ff07663e24542ffb9e7b293dfce3042eb104686" // 10
        hex"0f320b0703439a8114f81593de99cd0b8f3b9bf854601abb5b2ea0e8a3dda4a7" // 11
        hex"0d07f6e7a8a0e9199d6d92801fff867002ff5b4808962f9da2ba5ce1bdd26a73" // 12
        hex"1c4954081e324939350febc2b918a293ebcdaead01be95ec02fcbe8d2c1635d1" // 13
        hex"0197f2171ef99c2d053ee1fb5ff5ab288d56b9b41b4716c9214a4d97facc4c4a" // 14
        hex"2b9cdd484c5ba1e4d6efcc3f18734b5ac4c4a0b9102e2aeb48521a661d3feee9" // 15
        hex"14f44d672eb357739e42463497f9fdac46623af863eea4d947ca00a497dcdeb3" // 16
        hex"071d7627ae3b2eabda8a810227bf04206370ac78dbf6c372380182dbd3711fe3" // 17
        hex"2fdc08d9fe075ac58cb8c00f98697861a13b3ab6f9d41a4e768f75e477475bf5" // 18
        hex"20165fe405652104dceaeeca92950aa5adc571b8cafe192878cba58ff1be49c5" // 19
        hex"1c8c3ca0b3a3d75850fcd4dc7bf1e3445cd0cfff3ca510630fd90b47e8a24755" // 20
        hex"1f0c1a8fb16b0d2ac9a146d7ae20d8d179695a92a79ed66fc45d9da4532459b3" // 21
        hex"038146ec5a2573e1c30d2fb32c66c8440f426fbd108082df41c7bebd1d521c30" // 22
        hex"17d3d12b17fe762de4b835b2180b012e808816a7f2ff69ecb9d65188235d8fd4"; // 23

    /// @dev `insertTwoPairs` at a tree's end, where the four leaves do not fit in the current tree.
    error TwoPairsDoNotFit();

    /// @dev The tree's state, in the slots its variables had when they were declared one by one, from the vault's
    ///      slot 0 (test/VaultStorageLayout.t.sol).
    struct Tree {
        /// @dev Where the empty subtrees' roots were kept before they became constants (ZEROS): no longer read or
        ///      written, kept so that nothing after it moves.
        uint256[TREE_DEPTH] zerosGap;
        uint256[TREE_DEPTH] filledSubtrees;
        uint256 root;
        uint32 nextLeafIndex;
        uint32 treeNumber;
        mapping(uint256 => bool) isFinalRoot;
        mapping(uint256 => uint256) rootReplacedAt;
    }

    /// @notice The root of the empty subtree of height `level`, below TREE_DEPTH.
    function zero(uint256 level) internal pure returns (uint256) {
        return _zero(ZEROS, level);
    }

    /// @notice Writes the empty tree: its root, and every left sibling as an empty subtree. Left siblings are always
    ///         written before they are read, so their value does not matter; written here, from zero to non-zero once,
    ///         the first insertions do not pay that write.
    function init(Tree storage t) external {
        bytes memory zeros = ZEROS;
        for (uint256 i = 1; i < TREE_DEPTH; ++i) {
            t.filledSubtrees[i] = _zero(zeros, i);
        }
        t.root = EMPTY_ROOT;
    }

    /// @notice Inserts an operation's first pair: the root it replaces stays known for ROOT_VALIDITY.
    function insertPair(Tree storage t, IPoseidon2 h, uint256 left, uint256 right) external returns (uint32) {
        t.rootReplacedAt[t.root] = block.timestamp;
        return _appendPair(t, h, left, right);
    }

    /// @notice Inserts an operation's later pair: the root it replaces is not kept.
    function appendPair(Tree storage t, IPoseidon2 h, uint256 left, uint256 right) external returns (uint32) {
        return _appendPair(t, h, left, right);
    }

    /// @notice Inserts a transaction's two pairs, `a, b` then `c, d`, at four consecutive leaves of the current tree:
    ///         the root it replaces stays known for ROOT_VALIDITY, and no root is kept between the two pairs. The same
    ///         tree and indexes as inserting the pairs one after the other, in fewer hashes: the two pairs' paths are
    ///         hashed separately only up to the level where they meet, and once from there to the root. It emits
    ///         nothing. Only when the four leaves fit in the current tree (`nextLeafIndex + 4 <= 2^TREE_DEPTH`), else it
    ///         reverts: at a tree's end the pairs go one after the other (`insertPair`, then `appendPair`), so that the
    ///         caller can announce the first pair's notes before the second pair's rollover emits `TreeCompleted`.
    /// @return first The index of `a`.
    /// @return second The index of `c`, first + 2.
    function insertTwoPairs(Tree storage t, IPoseidon2 h, uint256 a, uint256 b, uint256 c, uint256 d)
        external
        returns (uint32 first, uint32 second)
    {
        t.rootReplacedAt[t.root] = block.timestamp;
        uint256 index = t.nextLeafIndex;
        if (index + 4 > 1 << TREE_DEPTH) revert TwoPairsDoNotFit();

        bytes memory zeros = ZEROS;
        uint256 left = NoteHash.node(h, a, b);
        uint256 right = NoteHash.node(h, c, d);
        // At level i, `left` is the node at `pos` and `right` the one at pos + 1, until they meet.
        uint256 pos = index >> 1;
        uint256 i = 1;
        while (pos & 1 == 1) {
            // `left` is a right child, beside a left sibling already written; `right` is a left child, beside an empty
            // subtree. Read the sibling before `right` takes its place.
            left = NoteHash.node(h, t.filledSubtrees[i], left);
            t.filledSubtrees[i] = right;
            right = NoteHash.node(h, right, _zero(zeros, i));
            pos >>= 1;
            ++i;
        }
        // Siblings: they meet here. `left` is the left sibling the later insertions read.
        t.filledSubtrees[i] = left;
        left = NoteHash.node(h, left, right);
        pos >>= 1;
        // One path from here to the root, as a single pair's.
        for (++i; i < TREE_DEPTH; ++i) {
            if (pos & 1 == 0) {
                t.filledSubtrees[i] = left;
                left = NoteHash.node(h, left, _zero(zeros, i));
            } else {
                left = NoteHash.node(h, t.filledSubtrees[i], left);
            }
            pos >>= 1;
        }

        t.root = left;
        t.nextLeafIndex = uint32(index + 4);
        return (uint32(index), uint32(index + 2));
    }

    /// @dev The root of the empty subtree of height `level`, from ZEROS copied to memory.
    function _zero(bytes memory zeros, uint256 level) private pure returns (uint256 z) {
        assembly ("memory-safe") {
            z := mload(add(zeros, shl(5, add(level, 1))))
        }
    }

    /// @dev Inserts two leaves at an even index: 1 + (TREE_DEPTH - 1) hashes instead of 2 * TREE_DEPTH.
    function _appendPair(Tree storage t, IPoseidon2 h, uint256 left, uint256 right) private returns (uint32 index) {
        index = t.nextLeafIndex;
        if (index == uint32(1 << TREE_DEPTH)) {
            // Left siblings are always written before they are read, so the new tree needs no reset.
            uint256 finalRoot = t.root;
            t.isFinalRoot[finalRoot] = true;
            emit PoseidonMerkleTree.TreeCompleted(t.treeNumber, finalRoot);
            ++t.treeNumber;
            index = 0;
        }

        bytes memory zeros = ZEROS;
        uint256 current = NoteHash.node(h, left, right);
        uint256 pos = index >> 1;
        for (uint256 i = 1; i < TREE_DEPTH; ++i) {
            if (pos & 1 == 0) {
                t.filledSubtrees[i] = current;
                current = NoteHash.node(h, current, _zero(zeros, i));
            } else {
                current = NoteHash.node(h, t.filledSubtrees[i], current);
            }
            pos >>= 1;
        }

        t.root = current;
        t.nextLeafIndex = index + 2;
    }
}
