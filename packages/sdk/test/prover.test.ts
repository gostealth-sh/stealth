import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import { fromBytes } from "../src/field.js";
import { initHash, ownerKey } from "../src/hash.js";
import { MerkleTree } from "../src/merkle.js";
import { commitmentOf, newNote, type OwnedNote } from "../src/note.js";
import { TransactProver } from "../src/prover.js";
import { buildTransact, directExt, publicInputsOf, withSignature } from "../src/transaction.js";
import { accountExt } from "../src/userop.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { fixture } from "../scripts/gen-fixture.js";
import { privateKeyToAccount } from "viem/accounts";

const circuit = JSON.parse(readFileSync(new URL("../src/circuits/transact.json", import.meta.url), "utf8")) as CompiledCircuit;

let prover: TransactProver;

beforeAll(async () => {
  await initHash();
  prover = await TransactProver.create(circuit, { aztecCdn: true });
}, 60_000);

afterAll(async () => {
  await prover.destroy();
});

const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const walletKey = walletKeyFromPublicKey(account.publicKey);
const domain = { name: "Private", version: "1", chainId: 31337, verifyingContract: "0x000000000000000000000000000000000000f1c7" } as const;

describe("transact proofs", () => {
  it("reproduces the on-chain fixture exactly", async () => {
    // Same witness as contracts/test/fixtures (packages/sdk/scripts/gen-fixture.ts, deterministic signature).
    const raw = readFileSync(new URL("../../../contracts/test/fixtures/transact.public_inputs", import.meta.url));
    const expected: bigint[] = [];
    for (let i = 0; i < raw.length; i += 32) expected.push(fromBytes(raw.subarray(i, i + 32)));

    const { witness } = await fixture();
    const proof = await prover.prove(witness);
    expect(proof.publicInputs).toEqual(expected);
    expect(await prover.verify(proof)).toBe(true);
  }, 120_000);

  function transfer() {
    const nk = 777n;
    const mine: OwnedNote = { ...newNote(ownerKey(nk, walletKey), 5_000n), index: 0, nk };
    const tree = new MerkleTree();
    tree.insert(123n); // someone else's note
    mine.index = tree.insert(commitmentOf(mine));
    tree.insert(0n);
    return buildTransact({
      tree,
      inputs: [mine],
      outputs: [{ note: newNote(999n, 3_000n) }, { note: newNote(ownerKey(nk, walletKey), 2_000n) }],
      exitAmount: 0n,
      ext: directExt(),
      walletKey,
      domain,
    });
  }

  it("proves a private transfer signed by the owner's wallet, with the vault's 14 public inputs", async () => {
    const { tx, witness, typedData } = transfer();
    const proof = await prover.prove(withSignature(witness, await account.signTypedData(typedData)));
    expect(proof.publicInputs).toEqual(publicInputsOf(tx, domain));
    expect(await prover.verify(proof)).toBe(true);
  }, 120_000);

  it("proves a token send that pays its gas from a BNB fee note through ERC-4337", async () => {
    const nk = 778n;
    const opk = ownerKey(nk, walletKey);
    const token = 0x7e57n;
    const tree = new MerkleTree();
    const tokenNote: OwnedNote = { ...newNote(opk, 10_000n, token), index: 0, nk };
    tokenNote.index = tree.insert(commitmentOf(tokenNote));
    tree.insert(0n);
    const nativeNote: OwnedNote = { ...newNote(opk, 5_000_000n), index: 0, nk };
    nativeNote.index = tree.insert(commitmentOf(nativeNote));
    tree.insert(0n);
    const gas = { verificationGasLimit: 1n, callGasLimit: 60_000n, preVerificationGas: 1n, maxFeePerGas: 1n, maxPriorityFeePerGas: 0n };
    const gasFee = 1_234n;
    const { tx, witness, typedData } = buildTransact({
      tree,
      asset: token,
      inputs: [tokenNote],
      outputs: [{ note: newNote(999n, 4_000n, token) }, { note: newNote(opk, 6_000n, token) }],
      exitAmount: 0n,
      fee: { input: nativeNote, change: { note: newNote(opk, 5_000_000n - gasFee) }, amount: gasFee },
      ext: accountExt(domain.verifyingContract, gasFee, gas, "0x0000000000000000000000000000000000000000"),
      walletKey,
      domain,
    });
    expect(tx.exitAsset).toBe("0x0000000000000000000000000000000000000000");
    const proof = await prover.prove(withSignature(witness, await account.signTypedData(typedData)));
    expect(proof.publicInputs).toEqual(publicInputsOf(tx, domain));
    expect(await prover.verify(proof)).toBe(true);
  }, 120_000);

  it("cannot prove with another wallet's signature", async () => {
    const { witness, typedData } = transfer();
    const thief = privateKeyToAccount("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a");
    await expect(prover.prove(withSignature(witness, await thief.signTypedData(typedData)))).rejects.toThrow();
  }, 120_000);

  it("cannot reuse a signature for another transaction", async () => {
    const a = transfer();
    const b = transfer(); // same notes, fresh dummies and outputs
    await expect(prover.prove(withSignature(b.witness, await account.signTypedData(a.typedData)))).rejects.toThrow();
  }, 120_000);

  it("refuses to build an unbalanced transaction", () => {
    const tree = new MerkleTree();
    const nk = 1n;
    const n: OwnedNote = { ...newNote(ownerKey(nk, walletKey), 10n), index: 0, nk };
    tree.insert(commitmentOf(n));
    expect(() =>
      buildTransact({ tree, inputs: [n], outputs: [{ note: newNote(1n, 11n) }], exitAmount: 0n, ext: directExt(), walletKey, domain }),
    ).toThrow(/not conserved/);
  });

  it("refuses what the circuit or the vault would refuse", () => {
    const tree = new MerkleTree();
    const nk = 1n;
    const native: OwnedNote = { ...newNote(ownerKey(nk, walletKey), 10n), index: 0, nk };
    tree.insert(commitmentOf(native));
    const token: OwnedNote = { ...newNote(ownerKey(nk, walletKey), 10n, 0x7e57n), index: 2, nk };
    tree.insert(0n);
    tree.insert(commitmentOf(token));
    const base = { tree, outputs: [], ext: directExt("0x00000000000000000000000000000000000000dd"), walletKey, domain };
    // A BNB note in a token main pair, a token note as the fee note, a fee pair that does not balance.
    expect(() => buildTransact({ ...base, asset: 0x7e57n, inputs: [native], exitAmount: 10n })).toThrow(/asset/);
    expect(() => buildTransact({ ...base, asset: 0x7e57n, inputs: [token], exitAmount: 10n, fee: { input: token, amount: 0n } })).toThrow(/fee pair is BNB/);
    expect(() => buildTransact({ ...base, inputs: [native], exitAmount: 10n, fee: { input: native, amount: 3n } })).toThrow(/fee pair not conserved/);
    // A token exit through ERC-4337 must pay exactly its gas fee out of the fee pair.
    const ext = { ...base.ext, gasFee: 5n };
    expect(() => buildTransact({ ...base, ext, asset: 0x7e57n, inputs: [token], exitAmount: 10n })).toThrow(/gas fee exceeds/);
    expect(() =>
      buildTransact({ ...base, ext, asset: 0x7e57n, inputs: [token], exitAmount: 10n, fee: { input: native, change: { note: newNote(1n, 4n) }, amount: 6n } }),
    ).toThrow(/exactly its gas fee/);
    // An exit to nobody.
    expect(() => buildTransact({ ...base, ext: directExt(), asset: 0x7e57n, inputs: [token], exitAmount: 10n })).toThrow(/recipient/);
  });
});
