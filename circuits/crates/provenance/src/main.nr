//! Provenance circuit (docs/elysium/provenance.md). Proves that the notes an exit spent descend, through transactions
//! whose inputs the prover knows, only from entries whose origin address is outside a blocklist the verifier chose.
//! It reveals nothing else: not which entries, which notes, how many transactions, nor any amount.
//!
//! It reads no state of the vault and changes nothing there. Two trees stand in for the chain:
//! - The registry: leaf i is the record of the vault's leaf i, built by anyone from the vault's events.
//!   record = H(DOMAIN_RECORD, cm, kind, parent), where parent is the origin address of an entry (a shield), or the
//!   transaction id H(DOMAIN_TX, nullifiers) of the transaction a note came out of (a spend's outputs, or the note a
//!   swap settled or refunded into, which belongs to the transaction that recorded the swap). Pads are 0.
//! - The blocklist: a sorted linked list of addresses, leaf = H(DOMAIN_BLOCKED, value, next), from the sentinel 0 up
//!   to ADDRESS_END. An address x is not in it when some leaf has value < x < next.
//!
//! The lineage is a table of SLOTS notes. Each active slot is a note in the registry, named by its nullifier
//! H(DOMAIN_NULLIFIER, nk, cm, index): an entry, whose origin is checked against the blocklist, or a note derived from a
//! transaction, whose three spent nullifiers are each resolved to a later slot or to a dummy (a zero-value note, which
//! carries no funds); a nullifier of 0 stands for no input (no note hashes to 0). The exit's three nullifiers are
//! resolved the same way. A nullifier fixes (nk, cm, index), and the registry fixes the record at index, so the prover
//! cannot pick a lineage the chain does not have.
//!
//! Public inputs, in this order: registry_root, blocklist_root, exit_nullifiers[0..3].

use note::{asset_commitment, merkle_root, nullifier, TREE_DEPTH};
use poseidon::poseidon2::Poseidon2;

/// Notes in a lineage, dummies apart.
pub global SLOTS: u32 = 20;
/// Depth of the blocklist tree: up to 2^20 addresses.
pub global BLOCK_DEPTH: u32 = 20;

/// record = H(DOMAIN_RECORD, cm, kind, parent). The domains follow the note's (1, 2, 3) and never meet them.
pub global DOMAIN_RECORD: Field = 10;
/// Transaction id = H(DOMAIN_TX, nullifiers[0], nullifiers[1], nullifiers[2]).
pub global DOMAIN_TX: Field = 11;
/// Blocklist leaf = H(DOMAIN_BLOCKED, value, next).
pub global DOMAIN_BLOCKED: Field = 12;

pub global KIND_NONE: Field = 0;
pub global KIND_ENTRY: Field = 1;
pub global KIND_DERIVED: Field = 2;

/// 2^160: above every address, the blocklist's last `next`.
pub global ADDRESS_END: Field = 0x10000000000000000000000000000000000000000;

/// A reference to a dummy input instead of a slot.
pub global DUMMY: u32 = SLOTS;

pub fn record(cm: Field, kind: Field, parent: Field) -> Field {
    Poseidon2::hash([DOMAIN_RECORD, cm, kind, parent], 4)
}

pub fn transaction_id(nullifiers: [Field; 3]) -> Field {
    Poseidon2::hash([DOMAIN_TX, nullifiers[0], nullifiers[1], nullifiers[2]], 4)
}

pub fn blocked_leaf(value: Field, next: Field) -> Field {
    Poseidon2::hash([DOMAIN_BLOCKED, value, next], 3)
}

/// x lies strictly between `low` and `high`, all three below 2^161. A difference that wraps the field is far above
/// 2^161, so the range check fails unless low < x < high as integers.
fn strictly_between(low: Field, x: Field, high: Field) {
    (x - low - 1).assert_max_bit_size::<161>();
    (high - x - 1).assert_max_bit_size::<161>();
}

fn main(
    registry_root: pub Field,
    blocklist_root: pub Field,
    exit_nullifiers: pub [Field; 3],
    // The lineage. An unused slot has kind 0 and zeros elsewhere.
    kind: [Field; SLOTS],
    nk: [Field; SLOTS],
    cm: [Field; SLOTS],
    index: [u32; SLOTS],
    registry_path: [[Field; TREE_DEPTH]; SLOTS],
    // An entry's origin address, and the blocklist leaf around it. Unused for derived slots: origin 1, low 0,
    // next ADDRESS_END pass the range checks.
    origin: [Field; SLOTS],
    low_value: [Field; SLOTS],
    low_next: [Field; SLOTS],
    low_index: [u32; SLOTS],
    low_path: [[Field; BLOCK_DEPTH]; SLOTS],
    // A derived slot's transaction: the nullifiers it spent, in the order the vault emitted them.
    parent_nullifiers: [[Field; 3]; SLOTS],
    // Row r < SLOTS resolves slot r's parent nullifiers, row SLOTS the exit's: a slot number, or DUMMY.
    reference: [[u32; 3]; SLOTS + 1],
    // A dummy's opening: nf = H(DOMAIN_NULLIFIER, nk, cm, index) with cm a note of zero shares.
    dummy_nk: [[Field; 3]; SLOTS + 1],
    dummy_stub: [[Field; 3]; SLOTS + 1],
    dummy_asset: [[Field; 3]; SLOTS + 1],
    dummy_index: [[u32; 3]; SLOTS + 1],
) {
    let mut nf: [Field; SLOTS] = [0; SLOTS];
    let mut active: [bool; SLOTS] = [false; SLOTS];

    for j in 0..SLOTS {
        let k = kind[j];
        let is_entry = k == KIND_ENTRY;
        let is_derived = k == KIND_DERIVED;
        assert(is_entry | is_derived | (k == KIND_NONE), "unknown kind");
        active[j] = is_entry | is_derived;
        assert(index[j] < (1 << TREE_DEPTH), "leaf index out of range");

        nf[j] = nullifier(nk[j], cm[j], index[j]);
        let parent = if is_entry {
            origin[j]
        } else {
            transaction_id(parent_nullifiers[j])
        };
        let in_registry = merkle_root(record(cm[j], k, parent), index[j], registry_path[j]) == registry_root;
        assert(!active[j] | in_registry, "note not in the registry");

        // The origin is an address outside the blocklist. Checked on every slot, so the range checks never depend
        // on a branch; a slot that is not an entry passes them with the neutral values above.
        origin[j].assert_max_bit_size::<160>();
        low_value[j].assert_max_bit_size::<160>();
        low_next[j].assert_max_bit_size::<161>();
        (ADDRESS_END - low_next[j]).assert_max_bit_size::<161>();
        strictly_between(low_value[j], origin[j], low_next[j]);
        let leaf_in_list = merkle_root(blocked_leaf(low_value[j], low_next[j]), low_index[j], low_path[j])
            == blocklist_root;
        assert(!is_entry | leaf_in_list, "blocklist leaf not in the list");
    }

    for r in 0..SLOTS + 1 {
        let (row_active, spent) = if r < SLOTS {
            (kind[r] == KIND_DERIVED, parent_nullifiers[r])
        } else {
            (true, exit_nullifiers)
        };
        for i in 0..3 {
            let p = reference[r][i];
            assert(p <= DUMMY, "reference out of range");
            let is_dummy = p == DUMMY;

            let q = if is_dummy { 0 } else { p };
            // A transaction's inputs come after the note it made, so a lineage has no cycle.
            let ordered = if r < SLOTS { q > r } else { true };
            let slot_ok = active[q] & (nf[q] == spent[i]) & ordered;

            let dummy_cm = asset_commitment(dummy_stub[r][i], 0, dummy_asset[r][i]);
            let dummy_ok = nullifier(dummy_nk[r][i], dummy_cm, dummy_index[r][i]) == spent[i];

            // 0 is no input at all. No note hashes to 0, so it never stands in for a real one.
            let absent = spent[i] == 0;
            assert(!row_active | absent | (if is_dummy { dummy_ok } else { slot_ok }), "spent note not resolved");
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tests: a lineage built here in small trees, with the same hashes as the registry builder in the SDK.
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn test_domains_apart_from_the_note() {
    // A record can never be read as a note commitment or a nullifier: different domain, and the transaction id has
    // the arity of a nullifier but another domain.
    assert(DOMAIN_RECORD != 1);
    assert(DOMAIN_TX != 2);
    assert(transaction_id([1, 2, 3]) != Poseidon2::hash([2, 1, 2, 3], 4));
}

/// Siblings of leaf `i` in a tree of depth D whose leaves are `leaves` followed by zeros.
unconstrained fn path_of<let N: u32, let D: u32>(leaves: [Field; N], i: u32) -> [Field; D] {
    let zeros = note::zeros::<D>();
    let mut level: [Field; N] = leaves;
    let mut width = N;
    let mut pos = i;
    let mut path: [Field; D] = [0; D];
    for d in 0..D {
        let sibling = pos ^ 1;
        path[d] = if sibling < width { level[sibling] } else { zeros[d] };
        let mut next: [Field; N] = [0; N];
        let half = (width + 1) / 2;
        for k in 0..N {
            if k < half {
                let left = if 2 * k < width { level[2 * k] } else { zeros[d] };
                let right = if 2 * k + 1 < width { level[2 * k + 1] } else { zeros[d] };
                next[k] = note::node(left, right);
            }
        }
        level = next;
        width = half;
        pos = pos >> 1;
    }
    path
}

unconstrained fn root_of<let N: u32, let D: u32>(leaves: [Field; N]) -> Field {
    merkle_root(leaves[0], 0, path_of::<N, D>(leaves, 0))
}

/// A blocklist {0xbad, 0xbad2}: leaves (0, 0xbad), (0xbad, 0xbad2), (0xbad2, END).
fn blocklist() -> [Field; 3] {
    [blocked_leaf(0, 0xbad), blocked_leaf(0xbad, 0xbad2), blocked_leaf(0xbad2, ADDRESS_END)]
}

struct Lineage {
    kind: [Field; SLOTS],
    nk: [Field; SLOTS],
    cm: [Field; SLOTS],
    index: [u32; SLOTS],
    registry_path: [[Field; TREE_DEPTH]; SLOTS],
    origin: [Field; SLOTS],
    low_value: [Field; SLOTS],
    low_next: [Field; SLOTS],
    low_index: [u32; SLOTS],
    low_path: [[Field; BLOCK_DEPTH]; SLOTS],
    parent_nullifiers: [[Field; 3]; SLOTS],
    reference: [[u32; 3]; SLOTS + 1],
    dummy_nk: [[Field; 3]; SLOTS + 1],
    dummy_stub: [[Field; 3]; SLOTS + 1],
    dummy_asset: [[Field; 3]; SLOTS + 1],
    dummy_index: [[u32; 3]; SLOTS + 1],
}

fn empty() -> Lineage {
    Lineage {
        kind: [KIND_NONE; SLOTS],
        nk: [0; SLOTS],
        cm: [0; SLOTS],
        index: [0; SLOTS],
        registry_path: [[0; TREE_DEPTH]; SLOTS],
        origin: [1; SLOTS],
        low_value: [0; SLOTS],
        low_next: [ADDRESS_END; SLOTS],
        low_index: [0; SLOTS],
        low_path: [[0; BLOCK_DEPTH]; SLOTS],
        parent_nullifiers: [[0; 3]; SLOTS],
        reference: [[DUMMY; 3]; SLOTS + 1],
        dummy_nk: [[0; 3]; SLOTS + 1],
        dummy_stub: [[0; 3]; SLOTS + 1],
        dummy_asset: [[0; 3]; SLOTS + 1],
        dummy_index: [[0; 3]; SLOTS + 1],
    }
}

/// Makes reference (r, i) a dummy with secrets derived from (r, i), and returns its nullifier.
fn dummy(l: &mut Lineage, r: u32, i: u32) -> Field {
    l.reference[r][i] = DUMMY;
    l.dummy_nk[r][i] = (100 + r * 3 + i) as Field;
    l.dummy_stub[r][i] = (200 + r * 3 + i) as Field;
    l.dummy_index[r][i] = 0;
    nullifier(l.dummy_nk[r][i], asset_commitment(l.dummy_stub[r][i], 0, 0), 0)
}

fn prove(l: Lineage, registry_root: Field, blocklist_root: Field, exit: [Field; 3]) {
    main(
        registry_root,
        blocklist_root,
        exit,
        l.kind,
        l.nk,
        l.cm,
        l.index,
        l.registry_path,
        l.origin,
        l.low_value,
        l.low_next,
        l.low_index,
        l.low_path,
        l.parent_nullifiers,
        l.reference,
        l.dummy_nk,
        l.dummy_stub,
        l.dummy_asset,
        l.dummy_index,
    );
}

/// The history: Alice shields from `origin` (leaf 0, pad 1); she sends to herself, spending it with two dummies
/// (outputs at leaves 2..5); she exits from her change at leaf 2, with two dummies. Returns the lineage, the registry
/// root and the exit's nullifiers.
fn history(origin: Field, low: u32) -> (Lineage, Field, Field, [Field; 3]) {
    let mut l = empty();
    let nk = 0xa11ce;
    let shield_cm = 0x5111e1d;
    let change_cm = 0xc4a46e;

    // Slot 1: the entry. Slot 0: the change, derived from the self-send.
    let mut tx: [Field; 3] = [nullifier(nk, shield_cm, 0), 0, 0];
    tx[1] = dummy(&mut l, 0, 1);
    tx[2] = dummy(&mut l, 0, 2);
    let leaves: [Field; 6] = [
        record(shield_cm, KIND_ENTRY, origin),
        0,
        record(change_cm, KIND_DERIVED, transaction_id(tx)),
        0x07,
        0x08,
        0x09,
    ];
    let registry_root = {
        // Safety: test helper, its result is checked by the circuit.
        unsafe { root_of::<6, TREE_DEPTH>(leaves) }
    };

    l.kind[0] = KIND_DERIVED;
    l.nk[0] = nk;
    l.cm[0] = change_cm;
    l.index[0] = 2;
    l.registry_path[0] = {
        // Safety: test helper, its result is checked by the circuit.
        unsafe { path_of::<6, TREE_DEPTH>(leaves, 2) }
    };
    l.parent_nullifiers[0] = tx;
    l.reference[0][0] = 1;

    l.kind[1] = KIND_ENTRY;
    l.nk[1] = nk;
    l.cm[1] = shield_cm;
    l.index[1] = 0;
    l.registry_path[1] = {
        // Safety: test helper, its result is checked by the circuit.
        unsafe { path_of::<6, TREE_DEPTH>(leaves, 0) }
    };
    l.origin[1] = origin;
    let list = blocklist();
    let lows = [0, 0xbad, 0xbad2];
    let nexts = [0xbad, 0xbad2, ADDRESS_END];
    l.low_value[1] = lows[low];
    l.low_next[1] = nexts[low];
    l.low_index[1] = low;
    l.low_path[1] = {
        // Safety: test helper, its result is checked by the circuit.
        unsafe { path_of::<3, BLOCK_DEPTH>(list, low) }
    };

    let mut exit: [Field; 3] = [nullifier(nk, change_cm, 2), 0, 0];
    l.reference[SLOTS][0] = 0;
    exit[1] = dummy(&mut l, SLOTS, 1);
    exit[2] = dummy(&mut l, SLOTS, 2);
    (l, registry_root, {
        // Safety: test helper, its result is checked by the circuit.
        unsafe { root_of::<3, BLOCK_DEPTH>(list) }
    }, exit)
}

#[test]
fn test_clean_lineage() {
    // 0x1234 lies between 0xbad and 0xbad2: the second leaf.
    let (l, registry, list, exit) = history(0x1234, 1);
    prove(l, registry, list, exit);
}

#[test]
fn test_origin_after_the_last_blocked_address() {
    let (l, registry, list, exit) = history(0xc1ea900000, 2);
    prove(l, registry, list, exit);
}

#[test(should_fail)]
fn test_blocked_origin_fails() {
    // The origin is 0xbad itself: no leaf has it strictly inside.
    let (l, registry, list, exit) = history(0xbad, 1);
    prove(l, registry, list, exit);
}

#[test(should_fail)]
fn test_blocked_origin_with_any_leaf_fails() {
    let (l, registry, list, exit) = history(0xbad, 0);
    prove(l, registry, list, exit);
}

#[test(should_fail_with = "blocklist leaf not in the list")]
fn test_another_list_fails() {
    let (l, registry, list, exit) = history(0x1234, 1);
    prove(l, registry, list + 1, exit);
}

#[test(should_fail_with = "note not in the registry")]
fn test_a_made_up_origin_fails() {
    // The prover claims another origin for the entry: its record is not the one in the registry.
    let (mut l, registry, list, exit) = history(0x1234, 1);
    l.origin[1] = 0x1233;
    prove(l, registry, list, exit);
}

#[test(should_fail_with = "spent note not resolved")]
fn test_a_real_input_passed_off_as_a_dummy_fails() {
    // The exit's real input resolved as a dummy: no zero-value opening has its nullifier.
    let (mut l, registry, list, exit) = history(0x1234, 1);
    l.reference[SLOTS][0] = DUMMY;
    prove(l, registry, list, exit);
}

#[test(should_fail_with = "spent note not resolved")]
fn test_cycle_fails() {
    // Slot 0 resolving its own transaction's input to itself, or to an earlier slot.
    let (mut l, registry, list, exit) = history(0x1234, 1);
    l.reference[0][0] = 0;
    prove(l, registry, list, exit);
}

#[test]
fn test_a_missing_input_needs_nothing() {
    // A nullifier of 0 is no input: nothing to resolve.
    let (mut l, registry, list, mut exit) = history(0x1234, 1);
    exit[2] = 0;
    l.dummy_nk[SLOTS][2] = 0;
    prove(l, registry, list, exit);
}

#[test(should_fail_with = "spent note not resolved")]
fn test_unknown_exit_fails() {
    let (l, registry, list, mut exit) = history(0x1234, 1);
    exit[0] = exit[0] + 1;
    prove(l, registry, list, exit);
}
