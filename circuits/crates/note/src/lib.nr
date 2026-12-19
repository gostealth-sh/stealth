//! Hash definitions shared with `contracts/src/libraries/NoteHash.sol`.
//! Any change here must be mirrored there, and the vectors in `contracts/test/NoteHash.t.sol` regenerated.

use poseidon::poseidon2::Poseidon2;

pub global TREE_DEPTH: u32 = 24;

/// HYPE note: cm = H(DOMAIN_NOTE, stub, shares)
pub global DOMAIN_NOTE: Field = 1;
/// nf = H(DOMAIN_NULLIFIER, nk, cm, index)
pub global DOMAIN_NULLIFIER: Field = 2;
/// Token note: cm = H(DOMAIN_ASSET_NOTE, stub, shares, asset), with asset = uint160(token)
pub global DOMAIN_ASSET_NOTE: Field = 3;

/// The asset of a HYPE note. Any other asset is a token address.
pub global HYPE: Field = 0;
/// Bit size of an asset: an EVM address.
pub global ASSET_BITS: u32 = 160;

/// Maximum bit size of any share amount, so sums of a few amounts never wrap the field.
pub global SHARES_BITS: u32 = 120;

/// opk = H(nk, wallet key). Published in the on-chain registry. Spending needs both nk and a signature by the
/// wallet key, given as the 128-bit limbs [x_hi, x_lo, y_hi, y_lo] of its uncompressed secp256k1 coordinates.
pub fn owner_key(nk: Field, wallet_key: [Field; 4]) -> Field {
    Poseidon2::hash([nk, wallet_key[0], wallet_key[1], wallet_key[2], wallet_key[3]], 5)
}

/// stub = H(opk, rho, r). Chosen by the owner, or built by the contract for automatic notes.
pub fn stub(opk: Field, rho: Field, r: Field) -> Field {
    Poseidon2::hash([opk, rho, r], 3)
}

/// The commitment of a HYPE note. Unchanged since v1: every note in the tree before tokens stays valid.
pub fn commitment(stub: Field, shares: Field) -> Field {
    Poseidon2::hash([DOMAIN_NOTE, stub, shares], 3)
}

/// The commitment of a note of any asset: a HYPE note (asset 0) hashes exactly as `commitment`, a token note under
/// its own domain and arity, so a token note can never be read as HYPE or as another token.
pub fn asset_commitment(stub: Field, shares: Field, asset: Field) -> Field {
    if asset == HYPE {
        commitment(stub, shares)
    } else {
        Poseidon2::hash([DOMAIN_ASSET_NOTE, stub, shares, asset], 4)
    }
}

/// Binding the leaf index makes the nullifier unique even for two notes with identical contents.
pub fn nullifier(nk: Field, cm: Field, index: u32) -> Field {
    Poseidon2::hash([DOMAIN_NULLIFIER, nk, cm, index as Field], 4)
}

pub fn node(left: Field, right: Field) -> Field {
    Poseidon2::hash([left, right], 2)
}

pub fn merkle_root<let D: u32>(leaf: Field, index: u32, path: [Field; D]) -> Field {
    let mut current = leaf;
    for d in 0..D {
        let bit = (index >> d) & 1;
        let (left, right) = if bit == 0 { (current, path[d]) } else { (path[d], current) };
        current = node(left, right);
    }
    current
}

/// zeros[i] is the root of an empty subtree of height i (empty leaf = 0), as in PoseidonMerkleTree.sol.
pub fn zeros<let D: u32>() -> [Field; D] {
    let mut result = [0; D];
    let mut current = 0;
    for i in 0..D {
        result[i] = current;
        current = node(current, current);
    }
    result
}

#[test]
fn test_single_leaf_root() {
    // Leaf 7 at index 0 of an otherwise empty depth-24 tree. The same value is asserted in
    // contracts/test/PoseidonMerkleTree.t.sol (test_rootMatchesZero).
    let root = merkle_root(7, 0, zeros::<TREE_DEPTH>());
    println(root);
}

#[test]
fn test_index_selects_side() {
    let path = [5, 0, 0];
    assert(merkle_root(3, 0, path) == node(node(node(3, 5), 0), 0));
    assert(merkle_root(3, 1, path) == node(node(node(5, 3), 0), 0));
}

#[test]
fn test_hype_commitment_unchanged() {
    // H(1, 2, 3) is the Poseidon2 vector pinned in contracts/test/NoteHash.t.sol since v1: the commitment of a note
    // with stub 2 and 3 shares. A HYPE note hashes to it through either function.
    let v1 = 0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8;
    assert(commitment(2, 3) == v1);
    assert(asset_commitment(2, 3, HYPE) == v1);
}

#[test]
fn test_token_commitment() {
    let s = stub(0xabcd, 55, 66);
    let token = 0x7e57;
    assert(asset_commitment(s, 600_000_000, token) == Poseidon2::hash([DOMAIN_ASSET_NOTE, s, 600_000_000, token], 4));
    // Neither the HYPE note with the same stub and shares, nor a note of another token.
    assert(asset_commitment(s, 600_000_000, token) != commitment(s, 600_000_000));
    assert(asset_commitment(s, 600_000_000, token) != asset_commitment(s, 600_000_000, token + 1));
}

#[test]
fn test_commitment_vectors() {
    // Shared vectors for NoteHash.sol and the SDK: stub = H(0xabcd, 55, 66), 600_000_000 shares, as HYPE and as
    // token 0x7e57.
    let s = stub(0xabcd, 55, 66);
    assert(s == 0x1b23af13991d9f7082c8b222c9bf9fb32232a2b925497f247bc0d5b1ecf32ea5);
    assert(
        asset_commitment(s, 600_000_000, HYPE)
            == 0x0a1db26363d430eed47883287bbf4b8189ecb69ede808188accc7de9f95971cd,
    );
    assert(
        asset_commitment(s, 600_000_000, 0x7e57)
            == 0x00bb1fc67f094a00dc4d33dc67910748b60430578736fdebeafda2b4cfc56dee,
    );
}
