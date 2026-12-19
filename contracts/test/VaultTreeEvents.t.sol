// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Test.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {MerkleTreeLib} from "../src/libraries/MerkleTreeLib.sol";
import {LegacyPoseidonMerkleTree} from "./utils/LegacyPoseidonMerkleTree.sol";
import {VaultTestBase} from "./utils/VaultTestBase.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";

uint256 constant FIELD_R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

/// @dev The vault's tree insertions and their events as they were before a transaction's two pairs went in one pass
///      (audit triage G2): a shield inserts one pair and announces it; a transaction inserts its first pair, announces
///      it, then appends its second and announces that. The reference for the log order.
contract LegacyVaultEvents is LegacyPoseidonMerkleTree {
    event NoteAdded(uint256 indexed index, uint256 commitment, bytes ciphertext);

    constructor(IPoseidon2 h) LegacyPoseidonMerkleTree(h) {
        _initTree();
    }

    function shield(uint256 cm, bytes calldata ciphertext) external {
        emit NoteAdded(_insertPair(cm, 0), cm, ciphertext);
    }

    function transact(uint256[4] calldata cm, bytes[4] calldata ciphertexts) external {
        uint32 first = _insertPair(cm[0], cm[1]);
        emit NoteAdded(first, cm[0], ciphertexts[0]);
        emit NoteAdded(first + 1, cm[1], ciphertexts[1]);
        first = _appendPair(cm[2], cm[3]);
        emit NoteAdded(first, cm[2], ciphertexts[2]);
        emit NoteAdded(first + 1, cm[3], ciphertexts[3]);
    }

    /// @dev A tree that already holds `index` leaves: its left siblings and root as given.
    function skipTo(uint32 index, uint256[24] calldata filled, uint256 root_) external {
        nextLeafIndex = index;
        for (uint256 i; i < 24; ++i) {
            _filledSubtrees[i] = filled[i];
        }
        _root = root_;
    }
}

/// @dev What the SDK's scanner does with the logs (packages/sdk/src/vault-state.ts, `VaultState.apply`), in Solidity:
///      it walks the NoteAdded and TreeCompleted events in log order; a TreeCompleted starts a new, empty tree; a note
///      goes into the newest tree, at its next leaf (a single note's empty partner, which emits nothing, is filled in
///      first), and a note at any other index is a gap, which stops the scanner for good.
library LogScanner {
    bytes32 internal constant TREE_COMPLETED = keccak256("TreeCompleted(uint256,uint256)");
    bytes32 internal constant NOTE_ADDED = keccak256("NoteAdded(uint256,uint256,bytes)");

    struct Note {
        uint256 tree;
        uint256 index;
        uint256 commitment;
    }

    struct Result {
        Note[] notes;
        /// @dev The newest tree the scanner holds, and its size.
        uint256 tree;
        uint256 size;
        /// @dev The leaves of the newest tree, when the scan started it (`started`); empty leaves included.
        uint256[] leaves;
        bool started;
    }

    /// @param tree The tree the scanner holds at the start, and `size` its leaves then.
    function scan(Vm.Log[] memory logs, address emitter, uint256 tree, uint256 size)
        internal
        pure
        returns (Result memory r)
    {
        uint256 n;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == emitter && logs[i].topics[0] == NOTE_ADDED) ++n;
        }
        r.notes = new Note[](n);
        r.leaves = new uint256[](2 * n);
        (r.tree, r.size) = (tree, size);
        n = 0;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != emitter) continue;
            if (logs[i].topics[0] == TREE_COMPLETED) {
                ++r.tree;
                r.size = 0;
                r.started = true;
            } else if (logs[i].topics[0] == NOTE_ADDED) {
                uint256 index = uint256(logs[i].topics[1]);
                (uint256 cm,) = abi.decode(logs[i].data, (uint256, bytes));
                if (index == r.size + 1 && r.size % 2 == 1) _append(r, 0);
                require(index == r.size, "gap in note tree");
                r.notes[n++] = Note(r.tree, index, cm);
                _append(r, cm);
            }
        }
    }

    function _append(Result memory r, uint256 leaf) private pure {
        if (r.started) r.leaves[r.size] = leaf;
        ++r.size;
    }
}

/// @notice A transaction at a tree's end logs its notes and the tree's completion in the order of the vault before audit
///         triage G2 (review A1): the notes of the full tree, then TreeCompleted, then the next tree's. A scanner that
///         starts a new tree at each TreeCompleted, as the SDK's does, so puts every note in the tree it sits in and
///         rebuilds that tree's root. Before the fix, a transaction starting two leaves before the end logged
///         TreeCompleted first: the scanner then read the full tree's last two notes as leaves 2^24-2 and 2^24-1 of the
///         new tree, a gap, and stopped.
contract VaultTreeEventsTest is VaultTestBase {
    bytes32 constant TREE_COMPLETED = keccak256("TreeCompleted(uint256,uint256)");
    bytes32 constant NOTE_ADDED = keccak256("NoteAdded(uint256,uint256,bytes)");
    /// @dev The tree's slots in the vault (VaultStorageLayout.t.sol): the left siblings from 24, the root at 48, the
    ///      next index (offset 0) and the tree number (offset 4) at 49.
    uint256 constant FILLED_SLOT = 24;
    uint256 constant ROOT_SLOT = 48;
    uint256 constant INDEX_SLOT = 49;
    uint32 constant FULL = uint32(1 << 24);

    LegacyVaultEvents legacy;

    function setUp() public override {
        super.setUp();
        legacy = new LegacyVaultEvents(vault.hasher());
    }

    function _field(uint256 seed, uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, i))) % FIELD_R;
    }

    /// @dev The vault and the legacy model at `index` in tree 0, with the same random left siblings and root.
    function _skipTo(uint32 index, uint256 seed) internal {
        uint256[24] memory filled;
        for (uint256 i; i < 24; ++i) {
            filled[i] = _field(seed, 1_000 + i);
            vm.store(address(vault), bytes32(FILLED_SLOT + i), bytes32(filled[i]));
        }
        uint256 root_ = _field(seed, 2_000);
        vm.store(address(vault), bytes32(ROOT_SLOT), bytes32(root_));
        vm.store(address(vault), bytes32(INDEX_SLOT), bytes32(uint256(index)));
        legacy.skipTo(index, filled, root_);
        assertEq(vault.nextLeafIndex(), index);
        assertEq(vault.treeNumber(), 0);
        assertEq(vault.root(), legacy.root());
    }

    /// @dev Four distinct ciphertexts of the one length the vault takes.
    function _ciphertexts() internal pure returns (bytes[4] memory c) {
        for (uint256 i; i < 4; ++i) {
            c[i] = VaultFixture.noteCiphertext();
            c[i][0] = bytes1(uint8(i + 1));
        }
    }

    /// @dev The tree's events of `emitter`, in log order, as (topic 0, topic 1, data) hashes.
    function _treeEvents(Vm.Log[] memory logs, address emitter) internal pure returns (bytes32[] memory out) {
        uint256 n;
        for (uint256 i; i < logs.length; ++i) {
            bytes32 t = logs[i].topics[0];
            if (logs[i].emitter == emitter && (t == TREE_COMPLETED || t == NOTE_ADDED)) ++n;
        }
        out = new bytes32[](n);
        n = 0;
        for (uint256 i; i < logs.length; ++i) {
            bytes32 t = logs[i].topics[0];
            if (logs[i].emitter == emitter && (t == TREE_COMPLETED || t == NOTE_ADDED)) {
                out[n++] = keccak256(abi.encode(t, logs[i].topics[1], logs[i].data));
            }
        }
    }

    /// @dev The root of a depth-24 tree holding the first `count` of `leaves` from index 0, and empty leaves after them.
    function _rootOf(uint256[] memory leaves, uint256 count) internal view returns (uint256) {
        IPoseidon2 h = vault.hasher();
        uint256[] memory level = new uint256[](count);
        for (uint256 i; i < count; ++i) {
            level[i] = leaves[i];
        }
        for (uint256 d; d < 24; ++d) {
            uint256[] memory next = new uint256[]((level.length + 1) / 2);
            for (uint256 i; i < next.length; ++i) {
                uint256 right = 2 * i + 1 < level.length ? level[2 * i + 1] : MerkleTreeLib.zero(d);
                next[i] = h.hash_2(level[2 * i], right);
            }
            level = next;
        }
        return level[0];
    }

    /// @dev A transaction at `start` on the vault and on the legacy model: the same tree events in the same order, the
    ///      same state, and the scanner's tree for each note is the one it sits in. Returns the scan.
    function _transactAt(uint32 start, uint256 seed) internal returns (LogScanner.Result memory r) {
        _skipTo(start, seed);
        PrivateVault.Transaction memory t = _directTx(500 + seed * 3, 0, 0, address(0));
        bytes[4] memory ciphertexts = _ciphertexts();
        uint256[4] memory cm;
        for (uint256 i; i < 4; ++i) {
            cm[i] = _field(seed, i);
        }
        t.commitments = cm;
        (t.ext.ciphertext0, t.ext.ciphertext1, t.ext.ciphertext2, t.ext.ciphertext3) =
        (ciphertexts[0], ciphertexts[1], ciphertexts[2], ciphertexts[3]);

        vm.recordLogs();
        vault.transact(t, "");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        legacy.transact(cm, ciphertexts);
        bytes32[] memory expected = _treeEvents(vm.getRecordedLogs(), address(legacy));
        bytes32[] memory actual = _treeEvents(logs, address(vault));

        assertEq(actual.length, expected.length, "number of tree events");
        for (uint256 i; i < expected.length; ++i) {
            assertEq(actual[i], expected[i], "tree event differs from the legacy vault's, or is out of its order");
        }
        assertEq(vault.root(), legacy.root(), "root");
        assertEq(vault.nextLeafIndex(), legacy.nextLeafIndex(), "next index");
        assertEq(vault.treeNumber(), legacy.treeNumber(), "tree number");

        // The SDK's rule on the vault's logs: no gap, and it ends where the vault is.
        r = LogScanner.scan(logs, address(vault), 0, start);
        assertEq(r.notes.length, 4);
        for (uint256 i; i < 4; ++i) {
            assertEq(r.notes[i].commitment, cm[i], "note order");
        }
        assertEq(r.tree, vault.treeNumber(), "the scanner's newest tree is the vault's");
        assertEq(r.size, vault.nextLeafIndex(), "the scanner's newest tree has the vault's leaves");
        // A tree the scan started holds only the leaves the scan saw: its root must be the vault's.
        if (r.started) assertEq(_rootOf(r.leaves, r.size), vault.root(), "the scanner rebuilds the vault's root");
    }

    function _assertNote(LogScanner.Note memory note, uint256 tree, uint256 index) internal pure {
        assertEq(note.tree, tree, "note announced in the wrong tree");
        assertEq(note.index, index, "note index");
    }

    /// @notice The four leaves fill the tree: all in tree 0, no rollover.
    function test_transactFillingTheLastFourLeaves() public {
        LogScanner.Result memory r = _transactAt(FULL - 4, 1);
        for (uint256 i; i < 4; ++i) {
            _assertNote(r.notes[i], 0, FULL - 4 + i);
        }
        assertFalse(r.started, "no TreeCompleted");
        assertEq(vault.nextLeafIndex(), FULL);
    }

    /// @notice The first pair fills tree 0, the second starts tree 1: TreeCompleted sits between them.
    function test_transactAcrossTheRollover() public {
        LogScanner.Result memory r = _transactAt(FULL - 2, 2);
        _assertNote(r.notes[0], 0, FULL - 2);
        _assertNote(r.notes[1], 0, FULL - 1);
        _assertNote(r.notes[2], 1, 0);
        _assertNote(r.notes[3], 1, 1);
        assertTrue(r.started);
        assertEq(vault.treeNumber(), 1);
        assertEq(vault.nextLeafIndex(), 2);
    }

    /// @notice The tree is full: TreeCompleted first, then the four notes at 0 to 3 of tree 1.
    function test_transactOnAFullTree() public {
        LogScanner.Result memory r = _transactAt(FULL, 3);
        for (uint256 i; i < 4; ++i) {
            _assertNote(r.notes[i], 1, i);
        }
        assertTrue(r.started);
        assertEq(vault.treeNumber(), 1);
        assertEq(vault.nextLeafIndex(), 4);
    }

    /// @notice Control: a shield on a full tree is announced after TreeCompleted, in tree 1, as before.
    function test_shieldOnAFullTree() public {
        _skipTo(FULL, 4);
        bytes memory ciphertext = VaultFixture.noteCiphertext();
        vm.recordLogs();
        vault.shield{value: 1 ether}(77, ciphertext);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        LogScanner.Result memory r = LogScanner.scan(logs, address(vault), 0, FULL);
        assertEq(r.notes.length, 1);
        _assertNote(r.notes[0], 1, 0);
        assertEq(r.tree, vault.treeNumber());
        // The note's empty partner emits nothing: the scanner adds it with the next note, so it holds one leaf less.
        assertEq(r.size + 1, vault.nextLeafIndex());
        assertEq(_rootOf(r.leaves, r.size), vault.root(), "the scanner rebuilds the vault's root");
    }
}
