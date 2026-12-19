import { beforeAll, describe, expect, it } from "vitest";
import { bytesToHex, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { encryptNote } from "../src/encryption.js";
import type { VaultLog } from "../src/events.js";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { keysFromSeed, type PrivacyKeys } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { nullifierOf } from "../src/note.js";
import { VaultState } from "../src/vault-state.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";

// The vault's state applied block by block, with a tail taken back, gives what one pass over every event gives: the
// same notes, balances, history and root, and paths that match the full tree's.

const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const keysOf = (seed: number) => keysFromSeed(new Uint8Array(32).fill(seed), walletKeyFromPublicKey(account.publicKey));

beforeAll(async () => {
  await initHash();
});

/** A chain of operations: notes for `me` and for others, some of `me`'s spent later; one event list in chain order. */
function history(me: PrivacyKeys, other: PrivacyKeys, blocks: number) {
  const logs: VaultLog[] = [];
  const tree = new MerkleTree();
  const mine: { cm: bigint; index: number; rho: bigint; shares: bigint }[] = [];
  for (let b = 1; b <= blocks; b++) {
    const block = BigInt(b * 10);
    const tx = `0x${b.toString(16).padStart(64, "0")}` as Hex;
    let logIndex = 0;
    for (const [keys, shares] of [
      [b % 3 === 0 ? other : me, BigInt(b)],
      [other, 1000n + BigInt(b)],
    ] as const) {
      const rho = BigInt(b * 100 + logIndex);
      const cm = noteCommitment(noteStub(keys.opk, rho, 1n), shares);
      const index = tree.insert(cm);
      tree.insert(0n);
      logs.push({ kind: "NoteAdded", blockNumber: block, logIndex: logIndex++, transactionHash: tx, args: { index: BigInt(index), commitment: cm, ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho, r: 1n, shares })) } });
      if (keys === me) mine.push({ cm, index, rho, shares });
    }
    // Every fourth block spends the first unspent note of `me` found so far.
    if (b % 4 === 0 && mine.length > 1) {
      const n = mine.shift()!;
      const nf = nullifierOf({ opk: me.opk, rho: n.rho, r: 1n, shares: n.shares, asset: 0n, index: n.index, nk: me.nk });
      logs.push({ kind: "NullifierSpent", blockNumber: block, logIndex: logIndex++, transactionHash: tx, args: { nullifier: nf } });
    }
  }
  return { logs, tree };
}

const summary = (s: VaultState) => {
  const [r] = s.results(1_800_000_000);
  return { balance: r!.balance, notes: r!.notes.map((n) => [n.index, n.shares]), history: r!.history.map((h) => [h.kind, h.block, h.amount]), root: s.root() };
};

describe("VaultState", () => {
  it("gives the same state block by block as in one pass, and paths that match the full tree", async () => {
    const me = keysOf(1);
    const other = keysOf(2);
    const { logs, tree } = history(me, other, 24);
    const once = new VaultState([me]);
    await once.apply(logs, 240n);
    const stepwise = new VaultState([me]);
    for (let b = 1; b <= 24; b++) await stepwise.apply(logs.filter((l) => l.blockNumber === BigInt(b * 10)), BigInt(b * 10));
    expect(summary(stepwise)).toEqual(summary(once));
    expect(once.root()).toBe(tree.root());
    const [r] = stepwise.results();
    expect(r!.notes.length).toBeGreaterThan(5);
    for (const n of r!.notes) expect(r!.tree.path(n.index)).toEqual(tree.path(n.index));
    expect(stepwise.block).toBe(240n);
    expect(stepwise.logs).toHaveLength(logs.length);
  });

  it("takes a tail back whole: what it found, the spends it read, the leaves and the root", async () => {
    const me = keysOf(1);
    const other = keysOf(2);
    const { logs } = history(me, other, 16);
    const settled = logs.filter((l) => l.blockNumber <= 120n);
    const tail = logs.filter((l) => l.blockNumber > 120n);
    const s = new VaultState([me]);
    await s.apply(settled, 120n);
    const before = summary(s);
    const known = s.known();
    s.mark();
    await s.apply(tail);
    expect(summary(s)).not.toEqual(before);
    // The tail is not part of what a cache keeps.
    expect(s.block).toBe(120n);
    expect(s.logs).toHaveLength(settled.length);
    expect(s.known()).toEqual(known);
    s.rollback();
    expect(summary(s)).toEqual(before);
    // Applied again, then for good: as in one pass.
    await s.apply(tail, 160n);
    const once = new VaultState([me]);
    await once.apply(logs, 160n);
    expect(summary(s)).toEqual(summary(once));
  });

  it("finds a payment link's notes in the leaves it holds, once per leaf across calls", async () => {
    const me = keysOf(1);
    const link = keysOf(7);
    const { logs } = history(me, link, 9);
    const s = new VaultState([me]);
    await s.apply(logs, 90n);
    const [first] = await s.everPaid([link]);
    // Blocks 3, 6 and 9 pay `link` twice, the others once.
    expect(first!.length).toBe(12);
    const [again] = await s.everPaid([link]);
    expect(again).toEqual(first);
  });
});
