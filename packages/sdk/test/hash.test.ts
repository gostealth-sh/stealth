import { readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { concatHex, keccak256, recoverTypedDataAddress, toHex, type Hex } from "viem";
import { initHash, noteCommitment, noteStub, ownerKey, poseidon2 } from "../src/hash.js";
import { FIXTURE_ASSET, FIXTURE_CHAIN_ID, FIXTURE_VAULT, FIXTURE_WALLET_KEY, fixture } from "../scripts/gen-fixture.js";
import { MerkleTree } from "../src/merkle.js";
import { fromBytes } from "../src/field.js";
import { commitmentOf, type Note, type OwnedNote } from "../src/note.js";
import { buildTransact, directExt, domainSeparator, extDataHash, publicInputsOf, spendDigest, spendHash, withSignature, type Transaction } from "../src/transaction.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";

// Public inputs of the proof in contracts/test/fixtures, produced by circuits/scripts/gen-fixture.sh.
function fixtureInputs(): bigint[] {
  const raw = readFileSync(new URL("../../../contracts/test/fixtures/transact.public_inputs", import.meta.url));
  const out: bigint[] = [];
  for (let i = 0; i < raw.length; i += 32) out.push(fromBytes(raw.subarray(i, i + 32)));
  return out;
}

beforeAll(async () => {
  await initHash();
});

describe("hashes match Noir and Solidity", () => {
  it("poseidon2 vectors", () => {
    // Same vectors as contracts/test/NoteHash.t.sol.
    expect(poseidon2([1n])).toBe(0x168758332d5b3e2d13be8048c8011b454590e06c44bce7f702f09103eef5a373n);
    expect(poseidon2([1n, 2n])).toBe(0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383n);
    expect(poseidon2([1n, 2n, 3n])).toBe(0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8n);
    // Noir's Poseidon2::hash([1, 2, 3, 4], 4), which the vault's four-input hasher must return (PrivateVault.HASH_4_OF_1234).
    expect(poseidon2([1n, 2n, 3n, 4n])).toBe(0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9n);
  });

  it("note commitments of BNB and of a token, as the circuit's note crate", () => {
    // circuits/crates/note test_commitment_vectors and test_hype_commitment_unchanged.
    const s = noteStub(0xabcdn, 55n, 66n);
    expect(s).toBe(0x1b23af13991d9f7082c8b222c9bf9fb32232a2b925497f247bc0d5b1ecf32ea5n);
    expect(noteCommitment(s, 600_000_000n)).toBe(0x0a1db26363d430eed47883287bbf4b8189ecb69ede808188accc7de9f95971cdn);
    expect(noteCommitment(s, 600_000_000n, 0n)).toBe(0x0a1db26363d430eed47883287bbf4b8189ecb69ede808188accc7de9f95971cdn);
    expect(noteCommitment(s, 600_000_000n, 0x7e57n)).toBe(0x00bb1fc67f094a00dc4d33dc67910748b60430578736fdebeafda2b4cfc56deen);
    expect(noteCommitment(2n, 3n)).toBe(0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8n);
    expect(noteCommitment(s, 600_000_000n, 0x7e58n)).not.toBe(noteCommitment(s, 600_000_000n, 0x7e57n));
  });

  it("single-leaf root", () => {
    const tree = new MerkleTree();
    tree.insert(7n);
    expect(tree.root()).toBe(0x112f60e005f13b74c315bd942ade98b479f33016fb7e35c91d39c5e22a80d0cbn);
  });

  it("the fixture script's witness gives the fixture's public inputs", async () => {
    const { witness: w } = await fixture();
    const pub = [w.root, ...w.nullifiers, ...w.out_commitments, w.exit_shares, w.exit_asset, w.fee_shares, w.ext_data_hash, w.digest_hi, w.digest_lo];
    expect(pub.map((x) => BigInt(x))).toEqual(fixtureInputs());
  });

  it("the SDK's transaction builder rebuilds the fixture's witness exactly, signature included", async () => {
    // gen-fixture.ts builds its witness without the SDK. The same notes, secrets and ext through buildTransact must
    // give the same transaction, public inputs and witness, and the wallet's deterministic signature the same bytes.
    const { witness: expected, facts } = await fixture();
    const wallet = privateKeyToAccount(FIXTURE_WALLET_KEY);
    const walletKey = walletKeyFromPublicKey(wallet.publicKey);
    const token = BigInt(FIXTURE_ASSET);
    const owned = (nk: bigint, rho: bigint, r: bigint, shares: bigint, asset: bigint, index: number): OwnedNote => ({
      opk: ownerKey(nk, walletKey),
      rho,
      r,
      shares,
      asset,
      index,
      nk,
    });
    const out = (rho: bigint, r: bigint, shares: bigint, asset: bigint): Note => ({ opk: 0xabcdn, rho, r, shares, asset });
    const tokenNote = owned(0x1234n, 11n, 22n, BigInt(facts.tokenAmount), token, 2);
    const nativeNote = owned(0x5678n, 13n, 24n, BigInt(facts.hypeAmount), 0n, 0);
    const tree = new MerkleTree();
    for (const leaf of [commitmentOf(nativeNote), 0n, commitmentOf(tokenNote), 0n]) tree.insert(leaf);
    const exit = BigInt(facts.exitAmount);
    const domain = { name: "Private", version: "1", chainId: FIXTURE_CHAIN_ID, verifyingContract: FIXTURE_VAULT };

    const { tx, witness, typedData } = buildTransact({
      tree,
      asset: token,
      inputs: [tokenNote, owned(0x9999n, 33n, 44n, 0n, token, 0)],
      outputs: [
        { note: out(55n, 66n, BigInt(facts.tokenAmount) - exit, token), ciphertext: facts.ciphertexts[0] },
        { note: out(77n, 88n, 0n, token), ciphertext: facts.ciphertexts[1] },
      ],
      exitAmount: exit,
      fee: { input: nativeNote, change: { note: out(99n, 111n, BigInt(facts.hypeAmount), 0n), ciphertext: facts.ciphertexts[2] }, amount: 0n },
      pad: { note: out(121n, 131n, 0n, 0n), ciphertext: facts.ciphertexts[3] },
      ext: directExt(facts.recipient as `0x${string}`),
      walletKey,
      domain,
    });
    expect(publicInputsOf(tx, domain)).toEqual(fixtureInputs());
    expect(tx.exitAsset.toLowerCase()).toBe(FIXTURE_ASSET.toLowerCase());
    expect(withSignature(witness, await wallet.signTypedData(typedData))).toEqual(expected);
    // The digest the vault computed for this transaction (TransactE2E.t.sol checks the vault's against facts.digest).
    expect(spendDigest(domain, tx)).toBe(BigInt(facts.digest));
    expect(await recoverTypedDataAddress({ ...typedData, signature: await wallet.signTypedData(typedData) })).toBe(wallet.address);
  });
});

/** A transaction with distinct values in every field, and a domain. */
function sample(): { tx: Transaction; domain: { name: string; version: string; chainId: number; verifyingContract: `0x${string}` } } {
  return {
    tx: {
      root: 11n,
      nullifiers: [21n, 22n, 23n],
      commitments: [31n, 32n, 33n, 34n],
      exitAsset: "0x0000000000000000000000000000000000007e57",
      exitAmount: 41n,
      feeAmount: 51n,
      ext: { ...directExt("0x0000000000000000000000000000000000000B0b"), ciphertext0: "0x", ciphertext1: "0x", ciphertext2: "0x", ciphertext3: "0x" },
    },
    domain: { name: "Private", version: "1", chainId: 999, verifyingContract: "0x000000000000000000000000000000000000f1c7" },
  };
}

describe("the spend digest, as PrivateVault._publicInputs computes it", () => {
  const word = (v: bigint): Hex => toHex(v, { size: 32 });

  it("is EIP-712 Spend(bytes32 transaction) over keccak256 of the 12 values as uint256, under the vault's domain", () => {
    const { tx, domain } = sample();
    // Spelled out byte by byte, without viem's ABI or typed-data encoders.
    const values = [tx.root, ...tx.nullifiers, ...tx.commitments, tx.exitAmount, BigInt(tx.exitAsset), tx.feeAmount, extDataHash(tx.ext)];
    const transaction = BigInt(keccak256(concatHex(values.map(word))));
    expect(spendHash(tx)).toBe(transaction);
    const typeHash = keccak256(toHex("Spend(bytes32 transaction)"));
    const structHash = keccak256(concatHex([typeHash, word(transaction)]));
    const digest = BigInt(keccak256(concatHex(["0x1901", word(domainSeparator(domain)), structHash])));
    expect(spendDigest(domain, tx)).toBe(digest);
    const inputs = publicInputsOf(tx, domain);
    expect(inputs).toHaveLength(14);
    expect(inputs.slice(0, 12)).toEqual(values);
    expect(inputs[12]).toBe(digest >> 128n);
    expect(inputs[13]).toBe(digest & ((1n << 128n) - 1n));
    expect(inputs[12]! < 1n << 128n && inputs[13]! < 1n << 128n).toBe(true);
  });

  it("changes with every field of the transaction and of the domain", () => {
    const { tx, domain } = sample();
    const base = spendDigest(domain, tx);
    const changed: Transaction[] = [
      { ...tx, root: tx.root + 1n },
      { ...tx, nullifiers: [tx.nullifiers[0] + 1n, tx.nullifiers[1], tx.nullifiers[2]] },
      { ...tx, nullifiers: [tx.nullifiers[0], tx.nullifiers[1], tx.nullifiers[2] + 1n] },
      { ...tx, commitments: [tx.commitments[0], tx.commitments[1], tx.commitments[2], tx.commitments[3] + 1n] },
      { ...tx, exitAmount: tx.exitAmount + 1n },
      { ...tx, exitAsset: "0x0000000000000000000000000000000000000000" },
      { ...tx, feeAmount: tx.feeAmount + 1n },
      { ...tx, ext: { ...tx.ext, recipient: "0x0000000000000000000000000000000000000bad" } },
    ];
    for (const c of changed) expect(spendDigest(domain, c)).not.toBe(base);
    expect(spendDigest({ ...domain, chainId: domain.chainId + 1 }, tx)).not.toBe(base);
    expect(spendDigest({ ...domain, verifyingContract: "0x000000000000000000000000000000000000bEEF" }, tx)).not.toBe(base);
    expect(spendDigest({ ...domain, name: "Other" }, tx)).not.toBe(base);
  });
});
