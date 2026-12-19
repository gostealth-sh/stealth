//! Spend circuit v2 (docs/elysium/multi-asset.md): 3 input notes and 4 output notes, all inputs owned by one wallet.
//! - Main pair: in[0], in[1] -> out[0], out[1], plus `exit_shares` leaving, all of one private `asset`
//!   (0 = HYPE, otherwise uint160(token)).
//! - Fee pair: in[2] -> out[2], plus `fee_shares` leaving, both HYPE. It pays the gas of a token operation.
//! - Pad: out[3], a HYPE note of zero shares, so that a transaction inserts two pairs of leaves.
//! `exit_asset` binds what leaves the main pair: `asset` when `exit_shares != 0`, else 0, so that a private send
//! does not reveal its asset.
//! The circuit proves that the owner of every input note knows its nullifier key nk and holds an ECDSA signature by
//! the owner's wallet key over the 32 bytes `digest_hi || digest_lo`. It does not say what those bytes are.
//! The wallet signs EIP-712 `Spend(bytes32 transaction)` under the vault's domain, with
//!   transaction = keccak256(abi.encode(root, nullifiers[0..3], out_commitments[0..4], exit_shares, exit_asset,
//!                                      fee_shares, ext_data_hash))   (every value as uint256, in this order)
//!   digest      = keccak256(0x1901 || domainSeparator || keccak256(abi.encode(SPEND_TYPEHASH, transaction)))
//!   SPEND_TYPEHASH = keccak256("Spend(bytes32 transaction)").
//! INVARIANT: the circuit accepts a signature over any digest. It does not compute the digest, and an ECDSA signature
//! can be forged from the wallet's public key alone over some digest the forger cannot choose; so against a verifier
//! that took the digest as given, a leaked nk would be enough to spend, with no signature by the wallet at all.
//! Spend authorization holds only because the vault computes the digest itself (PrivateVault._publicInputs), with
//! keccak256, from the very values it passes as the other public inputs, under its own domain, and never calls the
//! verifier with a digest from anywhere else (a forger would need a preimage). Binding to this exact transaction,
//! the `Spend` type, this vault and this chain comes from there, not from the circuit. Any other verifier of these
//! proofs must do the same: compute the digest from the other public inputs and its own domain.
//! A wallet's `Spend` signature has no expiry of its own: it holds while its root is known and its notes unspent.
//! Public inputs, in this order, match PrivateVault._publicInputs:
//! root, nullifiers[0..3], out_commitments[0..4], exit_shares, exit_asset, fee_shares, ext_data_hash,
//! digest_hi, digest_lo.

use note::{
    ASSET_BITS, asset_commitment, commitment, HYPE, merkle_root, nullifier, owner_key, SHARES_BITS, stub, TREE_DEPTH,
};

fn main(
    root: pub Field,
    nullifiers: pub [Field; 3],
    out_commitments: pub [Field; 4],
    exit_shares: pub Field,
    exit_asset: pub Field,
    fee_shares: pub Field,
    // Binds recipient and ciphertexts: the prover commits to them, the contract recomputes the hash. It enters the
    // signed digest, which the contract computes.
    ext_data_hash: pub Field,
    // The EIP-712 digest the owner's wallet signed, as two 128-bit halves (big-endian: digest_hi is its first 16
    // bytes). The vault computes it from the other public inputs and its domain; see the header.
    digest_hi: pub Field,
    digest_lo: pub Field,
    // The main pair's asset: 0 for HYPE, otherwise the token's address.
    asset: Field,
    in_nk: [Field; 3],
    in_rho: [Field; 3],
    in_r: [Field; 3],
    in_shares: [Field; 3],
    in_index: [u32; 3],
    in_path: [[Field; TREE_DEPTH]; 3],
    out_stub: [Field; 4],
    // out_shares[3] is the pad's and must be 0.
    out_shares: [Field; 4],
    // The owner's wallet key (uncompressed secp256k1, big-endian) and its signature (r || s).
    pk_x: [u8; 32],
    pk_y: [u8; 32],
    signature: [u8; 64],
) {
    let wallet_key = limbs(pk_x, pk_y);
    spend(
        root,
        nullifiers,
        out_commitments,
        exit_shares,
        exit_asset,
        fee_shares,
        asset,
        in_nk,
        in_rho,
        in_r,
        in_shares,
        in_index,
        in_path,
        out_stub,
        out_shares,
        wallet_key,
    );
    // ext_data_hash enters no constraint here: it is bound as a public input (the verifier refuses the proof for any
    // other value) and through the digest, which the vault computes over it.
    let _ = ext_data_hash;
    authorize(digest_hi, digest_lo, pk_x, pk_y, signature);
}

/// Membership, nullifiers, conservation of value per pair and the asset of the exit. Every input note is owned by
/// `wallet_key`.
fn spend(
    root: Field,
    nullifiers: [Field; 3],
    out_commitments: [Field; 4],
    exit_shares: Field,
    exit_asset: Field,
    fee_shares: Field,
    asset: Field,
    in_nk: [Field; 3],
    in_rho: [Field; 3],
    in_r: [Field; 3],
    in_shares: [Field; 3],
    in_index: [u32; 3],
    in_path: [[Field; TREE_DEPTH]; 3],
    out_stub: [Field; 4],
    out_shares: [Field; 4],
    wallet_key: [Field; 4],
) {
    asset.assert_max_bit_size::<ASSET_BITS>();
    // Notes 0 and 1 (in and out) are of the private asset; the fee notes and the pad are HYPE.
    let in_asset = [asset, asset, HYPE];
    let out_asset = [asset, asset, HYPE, HYPE];

    for i in 0..3 {
        in_shares[i].assert_max_bit_size::<SHARES_BITS>();
        assert(in_index[i] < (1 << TREE_DEPTH), "leaf index out of range");

        let cm = asset_commitment(
            stub(owner_key(in_nk[i], wallet_key), in_rho[i], in_r[i]),
            in_shares[i],
            in_asset[i],
        );
        // A zero-value input is a dummy: it needs no membership, but still yields a unique nullifier.
        if in_shares[i] != 0 {
            assert(merkle_root(cm, in_index[i], in_path[i]) == root, "input not in the tree");
        }
        assert(nullifier(in_nk[i], cm, in_index[i]) == nullifiers[i], "nullifier mismatch");
    }
    // The same note twice in one transaction would count its value twice. The vault refuses repeated nullifiers
    // too; this keeps the proof sound on its own.
    assert(nullifiers[0] != nullifiers[1], "repeated nullifier");
    assert(nullifiers[0] != nullifiers[2], "repeated nullifier");
    assert(nullifiers[1] != nullifiers[2], "repeated nullifier");

    for j in 0..4 {
        out_shares[j].assert_max_bit_size::<SHARES_BITS>();
        assert(
            asset_commitment(out_stub[j], out_shares[j], out_asset[j]) == out_commitments[j],
            "output commitment mismatch",
        );
    }
    // The pad carries nothing.
    assert(out_shares[3] == 0, "pad not empty");

    exit_shares.assert_max_bit_size::<SHARES_BITS>();
    fee_shares.assert_max_bit_size::<SHARES_BITS>();
    // Every term is below 2^120, so neither sum can wrap the field.
    assert(
        in_shares[0] + in_shares[1] == out_shares[0] + out_shares[1] + exit_shares,
        "main pair not conserved",
    );
    assert(in_shares[2] == out_shares[2] + fee_shares, "fee pair not conserved");

    // What leaves the main pair is of its asset; when nothing leaves, the asset stays private.
    if exit_shares != 0 {
        assert(exit_asset == asset, "exit asset is not the asset");
    } else {
        assert(exit_asset == 0, "exit asset of an empty exit");
    }
}

/// The wallet key signed the 32-byte digest `digest_hi || digest_lo`. Each half is range-checked to 128 bits, so the
/// two halves are exactly one 32-byte digest: no other pair of field elements gives the same bytes.
fn authorize(digest_hi: Field, digest_lo: Field, pk_x: [u8; 32], pk_y: [u8; 32], signature: [u8; 64]) {
    assert(std::ecdsa_secp256k1::verify_signature(pk_x, pk_y, signature, digest(digest_hi, digest_lo)));
}

/// The 32 bytes of the digest, big-endian, from its 128-bit halves.
fn digest(digest_hi: Field, digest_lo: Field) -> [u8; 32] {
    digest_hi.assert_max_bit_size::<128>();
    digest_lo.assert_max_bit_size::<128>();
    let hi: [u8; 16] = digest_hi.to_be_bytes();
    let lo: [u8; 16] = digest_lo.to_be_bytes();
    let mut d: [u8; 32] = [0; 32];
    for i in 0..16 {
        d[i] = hi[i];
        d[16 + i] = lo[i];
    }
    d
}

/// Big-endian coordinates as the 128-bit limbs [x_hi, x_lo, y_hi, y_lo].
fn limbs(pk_x: [u8; 32], pk_y: [u8; 32]) -> [Field; 4] {
    let mut out = [0; 4];
    for i in 0..16 {
        out[0] = out[0] * 256 + pk_x[i] as Field;
        out[1] = out[1] * 256 + pk_x[16 + i] as Field;
        out[2] = out[2] * 256 + pk_y[i] as Field;
        out[3] = out[3] * 256 + pk_y[16 + i] as Field;
    }
    out
}

// ---------------------------------------------------------------------------
// Tests of the value logic, and of the signature check on its own (`authorize`) with a fixed test key. The whole
// circuit, with a signature over the digest the vault computes, is covered by the proof fixture
// (scripts/gen-fixture.sh) and the SDK and contract end-to-end tests.
// ---------------------------------------------------------------------------

use note::{node, zeros};

global WALLET: [Field; 4] = [1, 2, 3, 4];
global TOKEN: Field = 0x7e57;

global TOKEN_NOTE: Field = 1_000_000_000;
global FEE_NOTE: Field = 1_000_000;

struct Fixture {
    root: Field,
    nullifiers: [Field; 3],
    out_commitments: [Field; 4],
    exit_shares: Field,
    exit_asset: Field,
    fee_shares: Field,
    asset: Field,
    in_nk: [Field; 3],
    in_rho: [Field; 3],
    in_r: [Field; 3],
    in_shares: [Field; 3],
    in_index: [u32; 3],
    in_path: [[Field; TREE_DEPTH]; 3],
    out_stub: [Field; 4],
    out_shares: [Field; 4],
}

/// The tree as the vault builds it: a HYPE shield of FEE_NOTE at leaf 0 and a token shield of TOKEN_NOTE at leaf 2,
/// each paired with an empty leaf.
fn hype_note_cm() -> Field {
    commitment(stub(owner_key(0x5678, WALLET), 13, 24), FEE_NOTE)
}

fn token_note_cm() -> Field {
    asset_commitment(stub(owner_key(0x1234, WALLET), 11, 22), TOKEN_NOTE, TOKEN)
}

/// Paths of leaves 0 and 2 in the tree [hype, 0, token, 0, 0...].
fn paths() -> ([Field; TREE_DEPTH], [Field; TREE_DEPTH]) {
    let z = zeros::<TREE_DEPTH>();
    let mut p0 = z;
    let mut p2 = z;
    p0[1] = node(token_note_cm(), 0);
    p2[1] = node(hype_note_cm(), 0);
    (p0, p2)
}

/// Recomputes the nullifiers and output commitments from the private inputs, for the given notes' assets, so that a
/// test changes one private value and only the constraint under test fails.
fn seal(mut f: Fixture, in_asset: [Field; 3], out_asset: [Field; 4]) -> Fixture {
    for i in 0..3 {
        let cm = asset_commitment(
            stub(owner_key(f.in_nk[i], WALLET), f.in_rho[i], f.in_r[i]),
            f.in_shares[i],
            in_asset[i],
        );
        f.nullifiers[i] = nullifier(f.in_nk[i], cm, f.in_index[i]);
    }
    for j in 0..4 {
        f.out_commitments[j] = asset_commitment(f.out_stub[j], f.out_shares[j], out_asset[j]);
    }
    f
}

fn seal_as_declared(f: Fixture) -> Fixture {
    seal(f, [f.asset, f.asset, HYPE], [f.asset, f.asset, HYPE, HYPE])
}

/// Token unshield paying gas from a HYPE note: the token note (leaf 2) and a dummy in the main pair, 4e8 of the
/// token leaving and 6e8 kept; the HYPE note (leaf 0) pays a fee of 1e5 and keeps the rest.
fn token_exit() -> Fixture {
    let (p0, p2) = paths();
    let z = zeros::<TREE_DEPTH>();
    let f = Fixture {
        root: merkle_root(token_note_cm(), 2, p2),
        nullifiers: [0; 3],
        out_commitments: [0; 4],
        exit_shares: 400_000_000,
        exit_asset: TOKEN,
        fee_shares: 100_000,
        asset: TOKEN,
        in_nk: [0x1234, 0x9999, 0x5678],
        in_rho: [11, 33, 13],
        in_r: [22, 44, 24],
        in_shares: [TOKEN_NOTE, 0, FEE_NOTE],
        in_index: [2, 0, 0],
        in_path: [p2, z, p0],
        out_stub: [stub(0xabcd, 55, 66), stub(0xabcd, 77, 88), stub(0xabcd, 99, 111), 0x7ad],
        out_shares: [600_000_000, 0, FEE_NOTE - 100_000, 0],
    };
    seal_as_declared(f)
}

/// Private send of the token: nothing leaves the main pair, so exit_asset is 0.
fn token_send() -> Fixture {
    let mut f = token_exit();
    f.exit_shares = 0;
    f.exit_asset = 0;
    f.out_shares[1] = 400_000_000;
    seal_as_declared(f)
}

/// HYPE unshield as in v1: the HYPE note in the main pair, the fee pair empty (a dummy in, a zero note out).
fn hype_exit() -> Fixture {
    let (p0, _) = paths();
    let z = zeros::<TREE_DEPTH>();
    let f = Fixture {
        root: merkle_root(hype_note_cm(), 0, p0),
        nullifiers: [0; 3],
        out_commitments: [0; 4],
        exit_shares: 400_000,
        exit_asset: HYPE,
        fee_shares: 0,
        asset: HYPE,
        in_nk: [0x5678, 0x9999, 0x8888],
        in_rho: [13, 33, 34],
        in_r: [24, 44, 45],
        in_shares: [FEE_NOTE, 0, 0],
        in_index: [0, 0, 0],
        in_path: [p0, z, z],
        out_stub: [stub(0xabcd, 55, 66), stub(0xabcd, 77, 88), stub(0xabcd, 99, 111), 0x7ad],
        out_shares: [600_000, 0, 0, 0],
    };
    seal_as_declared(f)
}

fn run(f: Fixture) {
    run_as(f, WALLET);
}

fn run_as(f: Fixture, wallet_key: [Field; 4]) {
    spend(
        f.root,
        f.nullifiers,
        f.out_commitments,
        f.exit_shares,
        f.exit_asset,
        f.fee_shares,
        f.asset,
        f.in_nk,
        f.in_rho,
        f.in_r,
        f.in_shares,
        f.in_index,
        f.in_path,
        f.out_stub,
        f.out_shares,
        wallet_key,
    );
}

// Valid operations.

#[test]
fn test_token_exit_with_fee_note() {
    run(token_exit());
}

#[test]
fn test_token_private_send() {
    run(token_send());
}

#[test]
fn test_hype_exit() {
    run(hype_exit());
}

#[test]
fn test_hype_private_send() {
    let mut f = hype_exit();
    f.exit_shares = 0;
    f.out_shares[1] = 400_000;
    run(seal_as_declared(f));
}

#[test]
fn test_hype_note_from_v1_spends() {
    // A HYPE note hashed by the v1 commitment is a valid main-pair input under asset 0.
    let f = hype_exit();
    assert(hype_note_cm() == commitment(stub(owner_key(0x5678, WALLET), 13, 24), FEE_NOTE));
    run(f);
}

#[test]
fn test_hype_note_pays_fee_of_hype_exit() {
    // Both pairs in HYPE: the main pair exits, the fee pair pays gas from a second note. Here the fee note is the
    // same HYPE note at leaf 0 seen from the fee pair, with the main pair empty.
    let mut f = hype_exit();
    f.in_nk = [0x9999, 0x8888, 0x5678];
    f.in_rho = [33, 34, 13];
    f.in_r = [44, 45, 24];
    f.in_shares = [0, 0, FEE_NOTE];
    f.in_path = [f.in_path[1], f.in_path[2], f.in_path[0]];
    f.exit_shares = 0;
    f.fee_shares = 100_000;
    f.out_shares = [0, 0, FEE_NOTE - 100_000, 0];
    run(seal_as_declared(f));
}

// Conservation per pair.

#[test(should_fail_with = "main pair not conserved")]
fn test_main_pair_not_conserved() {
    let mut f = token_exit();
    f.exit_shares = 400_000_001;
    run(f);
}

#[test(should_fail_with = "main pair not conserved")]
fn test_main_output_too_large() {
    let mut f = token_exit();
    f.out_shares[0] = 600_000_001;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "fee pair not conserved")]
fn test_fee_pair_not_conserved() {
    let mut f = token_exit();
    f.fee_shares = 100_001;
    run(f);
}

#[test(should_fail_with = "fee pair not conserved")]
fn test_fee_change_too_large() {
    let mut f = token_exit();
    f.out_shares[2] = FEE_NOTE - 99_999;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "main pair not conserved")]
fn test_value_cannot_move_between_pairs() {
    // The sums balance overall (token taken from the exit and paid as HYPE fee), but each pair does not.
    let mut f = token_exit();
    f.exit_shares = 400_000_000 - 100_000;
    f.fee_shares = 200_000;
    run(f);
}

#[test(should_fail_with = "main pair not conserved")]
fn test_token_cannot_become_hype() {
    // The token note's value moved into the HYPE change: the output commitment is of the wrong asset.
    let mut f = token_exit();
    f.out_shares[0] = 0;
    f.out_shares[2] = FEE_NOTE - 100_000 + 600_000_000;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "output commitment mismatch")]
fn test_main_output_must_be_of_the_asset() {
    // A main-pair output committed as HYPE while the pair is in the token.
    let f = seal(token_exit(), [TOKEN, TOKEN, HYPE], [HYPE, TOKEN, HYPE, HYPE]);
    run(f);
}

#[test(should_fail)]
fn test_negative_output_via_field_wrap() {
    // An output of p - 1 would balance a larger second output if range checks were missing.
    let mut f = token_exit();
    f.out_shares[0] = -1;
    f.out_shares[1] = 600_000_001;
    run(seal_as_declared(f));
}

#[test(should_fail)]
fn test_negative_fee_via_field_wrap() {
    let mut f = token_exit();
    f.fee_shares = -1;
    f.out_shares[2] = FEE_NOTE + 1;
    run(seal_as_declared(f));
}

// The asset of the exit.

#[test(should_fail_with = "exit asset is not the asset")]
fn test_token_exit_claiming_hype() {
    // A token leaving as if it were HYPE: the vault would pay HYPE for it.
    let mut f = token_exit();
    f.exit_asset = HYPE;
    run(f);
}

#[test(should_fail_with = "exit asset is not the asset")]
fn test_token_exit_claiming_other_token() {
    let mut f = token_exit();
    f.exit_asset = TOKEN + 1;
    run(f);
}

#[test(should_fail_with = "exit asset is not the asset")]
fn test_hype_exit_claiming_token() {
    let mut f = hype_exit();
    f.exit_asset = TOKEN;
    run(f);
}

#[test(should_fail_with = "exit asset of an empty exit")]
fn test_private_send_reveals_no_asset() {
    // Nothing leaves the main pair: exit_asset must be 0, not the token.
    let mut f = token_send();
    f.exit_asset = TOKEN;
    run(f);
}

#[test(should_fail)]
fn test_asset_wider_than_an_address() {
    // A tree holding the HYPE note at leaf 0 and a note of an "asset" of 161 bits at leaf 2, otherwise a valid exit
    // of it: only the range check on the asset stops it.
    let wide = 2.pow_32(160) + TOKEN;
    let cm = asset_commitment(stub(owner_key(0x1234, WALLET), 11, 22), TOKEN_NOTE, wide);
    let mut f = token_exit();
    f.asset = wide;
    f.exit_asset = wide;
    f.root = merkle_root(cm, 2, f.in_path[0]);
    f.in_path[2][1] = node(cm, 0);
    run(seal_as_declared(f));
}

#[test]
fn test_asset_of_160_bits() {
    // The same exit with the widest address passes.
    let widest = 2.pow_32(160) - 1;
    let cm = asset_commitment(stub(owner_key(0x1234, WALLET), 11, 22), TOKEN_NOTE, widest);
    let mut f = token_exit();
    f.asset = widest;
    f.exit_asset = widest;
    f.root = merkle_root(cm, 2, f.in_path[0]);
    f.in_path[2][1] = node(cm, 0);
    run(seal_as_declared(f));
}

// Notes of the wrong asset.

#[test(should_fail_with = "input not in the tree")]
fn test_token_note_as_hype_fails_membership() {
    // The token note claims to be HYPE in the main pair: its commitment under asset 0 is not in the tree.
    let mut f = token_exit();
    f.asset = HYPE;
    f.exit_asset = HYPE;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "input not in the tree")]
fn test_token_note_as_fee_note_fails_membership() {
    // The token note in the fee pair, which is always HYPE.
    let mut f = token_exit();
    f.in_nk[2] = 0x1234;
    f.in_rho[2] = 11;
    f.in_r[2] = 22;
    f.in_shares[2] = TOKEN_NOTE;
    f.in_index[2] = 2;
    f.in_path[2] = f.in_path[0];
    f.out_shares[2] = TOKEN_NOTE - 100_000;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "input not in the tree")]
fn test_hype_note_as_token_fails_membership() {
    // The HYPE note claims to be the token in the main pair.
    let mut f = hype_exit();
    f.asset = TOKEN;
    f.exit_asset = TOKEN;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "input not in the tree")]
fn test_token_note_as_other_token_fails_membership() {
    let mut f = token_exit();
    f.asset = TOKEN + 1;
    f.exit_asset = TOKEN + 1;
    run(seal_as_declared(f));
}

// The pad.

#[test(should_fail_with = "pad not empty")]
fn test_pad_carries_no_value() {
    // A pad of 1 share, its commitment correct: only the zero-value constraint stops it.
    let mut f = token_exit();
    f.out_shares[3] = 1;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "output commitment mismatch")]
fn test_pad_is_hype() {
    let f = seal(token_exit(), [TOKEN, TOKEN, HYPE], [TOKEN, TOKEN, HYPE, TOKEN]);
    run(f);
}

#[test]
fn test_pad_stub_is_free() {
    let mut f = token_exit();
    f.out_stub[3] = 0x123456789;
    run(seal_as_declared(f));
}

// Dummies.

#[test]
fn test_dummy_needs_no_membership() {
    // A zero-value input with a path into nothing still spends.
    let mut f = token_exit();
    f.in_path[1] = [7; TREE_DEPTH];
    f.in_index[1] = 12345;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "input not in the tree")]
fn test_dummy_with_value_needs_membership() {
    // The dummy claims shares: now it must be in the tree, and it is not.
    let mut f = token_exit();
    f.in_shares[1] = 5;
    f.out_shares[1] = 5;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "nullifier mismatch")]
fn test_dummy_nullifier_is_bound() {
    let mut f = token_exit();
    f.nullifiers[1] = f.nullifiers[1] + 1;
    run(f);
}

#[test(should_fail_with = "fee pair not conserved")]
fn test_dummy_fee_input_with_fee_fails() {
    // An empty fee pair cannot pay a fee.
    let mut f = hype_exit();
    f.fee_shares = 1;
    run(f);
}

// Ownership, membership and nullifiers.

#[test(should_fail_with = "repeated nullifier")]
fn test_same_note_twice() {
    // The token note in both main inputs would double its value.
    let mut f = token_exit();
    f.in_nk[1] = 0x1234;
    f.in_rho[1] = 11;
    f.in_r[1] = 22;
    f.in_shares[1] = TOKEN_NOTE;
    f.in_index[1] = 2;
    f.in_path[1] = f.in_path[0];
    f.out_shares[1] = TOKEN_NOTE;
    run(seal_as_declared(f));
}

#[test(should_fail_with = "input not in the tree")]
fn test_wrong_nullifier_key() {
    let mut f = token_exit();
    f.in_nk[0] = 0x1235;
    run(f);
}

#[test(should_fail_with = "input not in the tree")]
fn test_other_wallet_cannot_spend_main_note() {
    // Right nk, wrong wallet key: the owner key does not match, so the note is not in the tree.
    run_as(token_exit(), [1, 2, 3, 5]);
}

#[test(should_fail_with = "input not in the tree")]
fn test_fee_note_owned_by_the_same_wallet() {
    // The fee note of another wallet cannot pay for this one: all inputs share one wallet key. The tree holds the
    // other wallet's HYPE note at leaf 0 and this wallet's token note at leaf 2.
    let other_cm = commitment(stub(owner_key(0x5678, [1, 2, 3, 5]), 13, 24), FEE_NOTE);
    let mut p0 = zeros::<TREE_DEPTH>();
    p0[1] = node(token_note_cm(), 0);
    let mut p2 = zeros::<TREE_DEPTH>();
    p2[1] = node(other_cm, 0);
    let mut f = token_exit();
    f.root = merkle_root(token_note_cm(), 2, p2);
    assert(merkle_root(other_cm, 0, p0) == f.root);
    f.in_path[0] = p2;
    f.in_path[2] = p0;
    f.nullifiers[2] = nullifier(0x5678, other_cm, 0);
    run(f);
}

#[test(should_fail_with = "input not in the tree")]
fn test_unknown_root() {
    let mut f = token_exit();
    f.root = f.root + 1;
    run(f);
}

#[test(should_fail_with = "output commitment mismatch")]
fn test_output_commitment_mismatch() {
    let mut f = token_exit();
    f.out_commitments[0] = f.out_commitments[0] + 1;
    run(f);
}

#[test]
fn test_limbs_are_big_endian_halves() {
    let mut x = [0; 32];
    let mut y = [0; 32];
    x[15] = 1; // x_hi = 1
    x[31] = 2; // x_lo = 2
    y[0] = 1; // y_hi = 2^120
    y[31] = 3; // y_lo = 3
    assert(limbs(x, y) == [1, 2, 2.pow_32(120), 3]);
}

// The signature over the digest. SIG_* is a signature by Anvil's third account (a public test key, the one of
// packages/sdk/scripts/gen-fixture.ts) over SIG_DIGEST = keccak256("stealth circuit test digest"), made with viem.

global SIG_DIGEST_HI: Field = 0x6d10b1b75ca885609b41202e4459d5b2;
global SIG_DIGEST_LO: Field = 0xc19b079b4072a47e056188d386a21b2f;
global SIG_PK_X: [u8; 32] = [
    0x9d, 0x90, 0x31, 0xe9, 0x7d, 0xd7, 0x8f, 0xf8, 0xc1, 0x5a, 0xa8, 0x69, 0x39, 0xde, 0x9b, 0x1e, 0x79, 0x10, 0x66,
    0xa0, 0x22, 0x4e, 0x33, 0x1b, 0xc9, 0x62, 0xa2, 0x09, 0x9a, 0x7b, 0x1f, 0x04,
];
global SIG_PK_Y: [u8; 32] = [
    0x64, 0xb8, 0xbb, 0xaf, 0xe1, 0x53, 0x5f, 0x23, 0x01, 0xc7, 0x2c, 0x2c, 0xb3, 0x53, 0x5b, 0x17, 0x2d, 0xa3, 0x0b,
    0x02, 0x68, 0x6a, 0xb0, 0x39, 0x3d, 0x34, 0x86, 0x14, 0xf1, 0x57, 0xfb, 0xdb,
];
global SIG: [u8; 64] = [
    0xf3, 0xa6, 0xd2, 0x0f, 0xc0, 0xff, 0xed, 0x36, 0x7d, 0xf4, 0x5a, 0x6c, 0x68, 0xa1, 0x61, 0xd2, 0x06, 0x11, 0xfc,
    0x0b, 0x26, 0x4c, 0x68, 0x96, 0xee, 0x20, 0xaa, 0x4d, 0xd2, 0x99, 0xd8, 0x67, 0x62, 0xfb, 0x34, 0x1c, 0x85, 0xb2,
    0x18, 0x4c, 0x41, 0x02, 0x04, 0x0d, 0xc1, 0x4f, 0x50, 0x90, 0xe4, 0xc0, 0x49, 0x1c, 0xcf, 0xd0, 0xf8, 0xe4, 0x07,
    0x40, 0xfa, 0x64, 0x28, 0x29, 0xa8, 0x1f,
];
global TWO_128: Field = 0x100000000000000000000000000000000;

#[test]
fn test_signature_over_the_digest() {
    authorize(SIG_DIGEST_HI, SIG_DIGEST_LO, SIG_PK_X, SIG_PK_Y, SIG);
}

#[test]
fn test_digest_bytes_are_big_endian_halves() {
    let d = digest(0x0102, 0x0304);
    assert(d[14] == 1);
    assert(d[15] == 2);
    assert(d[30] == 3);
    assert(d[31] == 4);
    let d = digest(SIG_DIGEST_HI, SIG_DIGEST_LO);
    assert(d[0] == 0x6d);
    assert(d[15] == 0xb2);
    assert(d[16] == 0xc1);
    assert(d[31] == 0x2f);
}

#[test(should_fail)]
fn test_signature_over_another_digest() {
    authorize(SIG_DIGEST_HI, SIG_DIGEST_LO + 1, SIG_PK_X, SIG_PK_Y, SIG);
}

#[test(should_fail)]
fn test_signature_over_another_digest_high_half() {
    authorize(SIG_DIGEST_HI + 1, SIG_DIGEST_LO, SIG_PK_X, SIG_PK_Y, SIG);
}

#[test(should_fail)]
fn test_digest_halves_swapped() {
    authorize(SIG_DIGEST_LO, SIG_DIGEST_HI, SIG_PK_X, SIG_PK_Y, SIG);
}

#[test(should_fail)]
fn test_signature_by_another_key() {
    let mut pk_y = SIG_PK_Y;
    pk_y[31] = pk_y[31] ^ 1;
    authorize(SIG_DIGEST_HI, SIG_DIGEST_LO, SIG_PK_X, pk_y, SIG);
}

/// The same 256-bit value with its low half at or above 2^128 (hi - 1, lo + 2^128): refused by the range check, so
/// a digest has exactly one pair of halves.
#[test(should_fail)]
fn test_low_half_above_128_bits() {
    authorize(SIG_DIGEST_HI - 1, SIG_DIGEST_LO + TWO_128, SIG_PK_X, SIG_PK_Y, SIG);
}

#[test(should_fail)]
fn test_high_half_above_128_bits() {
    authorize(SIG_DIGEST_HI + TWO_128, SIG_DIGEST_LO, SIG_PK_X, SIG_PK_Y, SIG);
}

#[test(should_fail)]
fn test_digest_halves_range_checked() {
    let _ = digest(TWO_128, 0);
}

#[test(should_fail)]
fn test_digest_low_half_range_checked() {
    let _ = digest(0, TWO_128);
}
