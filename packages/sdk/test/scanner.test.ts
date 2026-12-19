import { beforeAll, describe, expect, it, vi } from "vitest";
import type { PublicClient } from "viem";
import { initHash, noteCommitment, noteNullifier, noteStub } from "../src/hash.js";
import { dummyCiphertext, encryptNote } from "../src/encryption.js";
import { bytesToHex } from "viem";
import { keysFromSeed } from "../src/keys.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { privateKeyToAccount } from "viem/accounts";
import { scanNotes } from "../src/scanner.js";
import { at } from "./helpers.js";

const VAULT = "0x00000000000000000000000000000000000000aa";
const OWNER = "0x00000000000000000000000000000000000000bb";
const CHAIN_ID = 56;

beforeAll(async () => {
  await initHash();
});

/** A client that serves canned events by name. */
function fakeClient(events: Record<string, unknown[]>): PublicClient {
  return {
    getChainId: async () => CHAIN_ID,
    getBlockNumber: async () => 1_000n,
    getLogs: async ({ events: wanted, fromBlock, toBlock }: { events: { name: string }[]; fromBlock: bigint; toBlock: bigint }) =>
      wanted.flatMap(({ name }) =>
        ((events[name] ?? []) as { blockNumber: bigint }[])
          .filter((e) => e.blockNumber >= fromBlock && e.blockNumber <= toBlock)
          .map((e) => ({ ...e, eventName: name })),
      ),
    readContract: async () => true, // isKnownRoot
  } as unknown as PublicClient;
}

describe("scanNotes, griefing a wallet's scan", () => {
  let keys: ReturnType<typeof keysFromSeed>;
  beforeAll(() => {
    keys = keysFromSeed(new Uint8Array(32).fill(11), walletKeyFromPublicKey(privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d").publicKey));
  });
  const shieldEvents = (cm: bigint, ciphertext: string) => ({
    Shielded: [{ blockNumber: 5n, logIndex: 1, transactionHash: "0xaa", args: { from: OWNER, index: 0n, amount: 1n } }],
    NoteAdded: [{ blockNumber: 5n, logIndex: 2, transactionHash: "0xaa", args: { index: 0n, commitment: cm, ciphertext } }],
  });

  // Anyone can shield 1 wei with empty bytes as the ciphertext, and the event stays forever.
  it("does not lock out a wallet reading the chain over a shield with an empty ciphertext", async () => {
    const scan = await scanNotes(fakeClient(shieldEvents(99n, "0x")), VAULT, keys);
    expect(scan.notes).toEqual([]);
    expect(scan.tree.size).toBe(1);
  });

  it("does not send a wallet on an indexer back over the whole chain for such a shield", async () => {
    const events = shieldEvents(99n, "0x");
    const ranges: bigint[] = [];
    const client = fakeClient(events) as unknown as { getLogs: (a: { fromBlock: bigint }) => Promise<unknown> };
    const getLogs = client.getLogs;
    client.getLogs = (a) => (ranges.push(a.fromBlock), getLogs(a));
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            head: "100",
            next: null,
            events: [
              { block: "5", logIndex: 1, txHash: "0xaa", kind: "Shielded", args: { from: OWNER, index: "0", amount: "1" } },
              { block: "5", logIndex: 2, txHash: "0xaa", kind: "NoteAdded", args: { index: "0", commitment: "99", ciphertext: "0x" } },
            ],
          }),
        ),
      ),
    );
    try {
      await scanNotes(client as unknown as PublicClient, VAULT, keys, 0n, "http://indexer");
      expect(ranges.filter((from) => from === 0n)).toEqual([]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  // A note's secrets are whatever its ciphertext says: anyone can write one to a public view key.
  for (const [name, rho, r] of [
    ["rho", 1n << 255n, 1n],
    ["r", 1n, 1n << 255n],
  ] as const) {
    it(`survives a ciphertext to this key whose ${name} is outside the field`, async () => {
      const ciphertext = bytesToHex(encryptNote(keys.viewPublicKey, { rho, r, shares: 5n }));
      const scan = await scanNotes(fakeClient(shieldEvents(99n, ciphertext)), VAULT, keys);
      expect(scan.notes).toEqual([]);
    });
  }
});

describe("scanNotes, a swap's note", () => {
  let keys: ReturnType<typeof keysFromSeed>;
  beforeAll(() => {
    keys = keysFromSeed(new Uint8Array(32).fill(9), walletKeyFromPublicKey(privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d").publicKey));
  });
  const TOKEN = "0x0000000000000000000000000000000000007E57";
  const rho = 41n;
  const r = 42n;
  const stub = () => noteStub(keys.opk, rho, r);
  const ID = 555n;
  const cipher = (asset: bigint) => bytesToHex(encryptNote(keys.viewPublicKey, { rho, r, shares: 0n, asset }));
  const recorded = (tx: string, asset: bigint) => ({
    blockNumber: 5n,
    logIndex: 1,
    transactionHash: tx,
    args: { id: ID, assetIn: "0x0000000000000000000000000000000000000000", assetOut: TOKEN, amountIn: 1000n, minOut: 900n, deadline: 2_000_000_000n, ciphertext: cipher(asset) },
  });
  const noteAdded = (block: bigint, tx: string, index: bigint, cm: bigint) => ({ blockNumber: block, logIndex: 3, transactionHash: tx, args: { index, commitment: cm, ciphertext: "0x" } });

  it("reads a settled note's ciphertext from its record, and its amount and asset from SwapSettled", async () => {
    const cm = noteCommitment(stub(), 950n, BigInt(TOKEN));
    const scan = await scanNotes(fakeClient({
      SwapRecorded: [recorded("0xaa", BigInt(TOKEN))],
      SwapSettled: [{ blockNumber: 5n, logIndex: 4, transactionHash: "0xaa", args: { id: ID, index: 0n, assetOut: TOKEN, out: 950n } }],
      NoteAdded: [noteAdded(5n, "0xaa", 0n, cm)],
    }), VAULT, keys);
    expect(scan.notes.map((n) => [n.index, n.shares, n.asset])).toEqual([[0, 950n, BigInt(TOKEN)]]);
    expect(scan.balances.get(BigInt(TOKEN))).toBe(950n);
  });

  it("takes a refund's asset from SwapRefunded, not from the ciphertext, which names the asset out", async () => {
    const cm = noteCommitment(stub(), 1000n, 0n);
    const scan = await scanNotes(fakeClient({
      SwapRecorded: [recorded("0xaa", BigInt(TOKEN))],
      SwapRefunded: [{ blockNumber: 5n, logIndex: 4, transactionHash: "0xaa", args: { id: ID, index: 0n, assetIn: "0x0000000000000000000000000000000000000000", amountIn: 1000n } }],
      NoteAdded: [noteAdded(5n, "0xaa", 0n, cm)],
    }), VAULT, keys);
    expect(scan.notes.map((n) => [n.shares, n.asset])).toEqual([[1000n, 0n]]);
    expect(scan.balance).toBe(1000n);
  });

  it("finds a late refund, which lands in a later transaction than its record", async () => {
    const cm = noteCommitment(stub(), 1000n, 0n);
    const scan = await scanNotes(fakeClient({
      SwapRecorded: [recorded("0xaa", BigInt(TOKEN))],
      SwapRefunded: [{ blockNumber: 9n, logIndex: 4, transactionHash: "0xbb", args: { id: ID, index: 0n, assetIn: "0x0000000000000000000000000000000000000000", amountIn: 1000n } }],
      NoteAdded: [noteAdded(9n, "0xbb", 0n, cm)],
    }), VAULT, keys);
    expect(scan.balance).toBe(1000n);
    expect(at(scan.history, 0).kind).toBe("refund");
    expect(at(scan.history, 0).swap?.state).toBe("refunded");
  });

  it("refuses an event's claim the commitment does not back: a note of a larger amount is not ours to spend", async () => {
    const cm = noteCommitment(stub(), 950n, BigInt(TOKEN));
    const scan = await scanNotes(fakeClient({
      SwapRecorded: [recorded("0xaa", BigInt(TOKEN))],
      SwapSettled: [{ blockNumber: 5n, logIndex: 4, transactionHash: "0xaa", args: { id: ID, index: 0n, assetOut: TOKEN, out: 951n } }],
      NoteAdded: [noteAdded(5n, "0xaa", 0n, cm)],
    }), VAULT, keys);
    expect(scan.notes).toEqual([]);
  });

  it("does not find someone else's swap", async () => {
    const other = keysFromSeed(new Uint8Array(32).fill(10), walletKeyFromPublicKey(privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d").publicKey));
    const cm = noteCommitment(stub(), 950n, BigInt(TOKEN));
    const scan = await scanNotes(fakeClient({
      SwapRecorded: [recorded("0xaa", BigInt(TOKEN))],
      SwapSettled: [{ blockNumber: 5n, logIndex: 4, transactionHash: "0xaa", args: { id: ID, index: 0n, assetOut: TOKEN, out: 950n } }],
      NoteAdded: [noteAdded(5n, "0xaa", 0n, cm)],
    }), VAULT, other);
    expect(scan.notes).toEqual([]);
    expect(scan.tree.size).toBe(1);
  });

  it("reads the chain when an indexer serves a swap's note without the swap's events, though the root matches", async () => {
    const cm = noteCommitment(stub(), 950n, BigInt(TOKEN));
    const events = {
      SwapRecorded: [recorded("0xaa", BigInt(TOKEN))],
      SwapSettled: [{ blockNumber: 5n, logIndex: 4, transactionHash: "0xaa", args: { id: ID, index: 0n, assetOut: TOKEN, out: 950n } }],
      NoteAdded: [noteAdded(5n, "0xaa", 0n, cm)],
    };
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          head: "100",
          next: null,
          events: [{ block: "5", logIndex: 3, txHash: "0xaa", kind: "NoteAdded", args: { index: "0", commitment: cm.toString(), ciphertext: "0x" } }],
        }),
      ),
    );
    vi.stubGlobal("fetch", fetchMock);
    try {
      const scan = await scanNotes(fakeClient(events), VAULT, keys, 0n, "http://indexer");
      expect(fetchMock).toHaveBeenCalled();
      expect(scan.notes.map((n) => n.shares)).toEqual([950n]);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("scanNotes", () => {
  const keysOf = (seed: number) =>
    keysFromSeed(new Uint8Array(32).fill(seed), walletKeyFromPublicKey(privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d").publicKey));

  it("starts a new tree after TreeCompleted and finds notes in it", async () => {
    const keys = keysOf(7);
    const added = (block: bigint, index: number, rho: bigint, shares: bigint) => ({
      blockNumber: block,
      logIndex: 1,
      transactionHash: `0x${block.toString(16)}`,
      args: {
        index: BigInt(index),
        commitment: noteCommitment(noteStub(keys.opk, rho, 1n), shares),
        ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho, r: 1n, shares })),
      },
    });

    const scan = await scanNotes(fakeClient({
      NoteAdded: [added(10n, 0, 1n, 5n), added(12n, 0, 2n, 7n), added(13n, 2, 3n, 9n)],
      TreeCompleted: [{ blockNumber: 12n, logIndex: 0, transactionHash: "0x02", args: { treeNumber: 0n, finalRoot: 1n } }],
    }), VAULT, keys);

    expect(scan.trees.length).toBe(2);
    expect(scan.trees[0]!.size).toBe(1);
    expect(scan.tree.size).toBe(3); // index 0, padding, index 2
    expect(scan.notes.map((n) => [n.tree, n.index, n.shares])).toEqual([[0, 0, 5n], [1, 0, 7n], [1, 2, 9n]]);
    expect(scan.balance).toBe(21n);
  });

  it("reads a shielded note's amount from the Shielded event that names its leaf when its ciphertext carries none", async () => {
    const keys = keysOf(8);
    const rho = 123n;
    const r = 456n;
    const shares = 7_000n;
    const cm = noteCommitment(noteStub(keys.opk, rho, r), shares);
    // The ciphertext carries amount 0; another log sits between the two events.
    const ciphertext = bytesToHex(encryptNote(keys.viewPublicKey, { rho, r, shares: 0n }));
    const scan = await scanNotes(fakeClient({
      Shielded: [{ blockNumber: 5n, logIndex: 1, transactionHash: "0xaa", args: { from: OWNER, index: 0n, amount: shares } }],
      NoteAdded: [{ blockNumber: 5n, logIndex: 4, transactionHash: "0xaa", args: { index: 0n, commitment: cm, ciphertext } }],
    }), VAULT, keys);
    expect(scan.notes.map((n) => n.shares)).toEqual([shares]);
  });

  it("a perps box's one ciphertext (amount 0, asset 0) serves several shields on its stub, in several assets, each its own note", async () => {
    const keys = keysOf(13);
    const rho = 321n;
    const r = 654n;
    const stub = noteStub(keys.opk, rho, r);
    const TOKEN = 0xb47c4c8f73f009cc0c0d3f92b388d13e293f0b65n;
    const TOKEN_ADDRESS = "0xb47c4C8F73F009CC0C0d3f92B388d13E293F0B65";
    const ciphertext = bytesToHex(encryptNote(keys.viewPublicKey, { rho, r, shares: 0n, asset: 0n }));
    const added = (block: bigint, index: bigint, cm: bigint) => ({ blockNumber: block, logIndex: 1, transactionHash: `0x0${block}`, args: { index, commitment: cm, ciphertext } });
    // A completion in a token, a late arrival of the token of the same amount (the same commitment, another leaf), a BNB refund.
    const scan = await scanNotes(fakeClient({
      TokenShielded: [
        { blockNumber: 1n, logIndex: 0, transactionHash: "0x01", args: { from: OWNER, token: TOKEN_ADDRESS, index: 0n, amount: 5_000_000n } },
        { blockNumber: 2n, logIndex: 0, transactionHash: "0x02", args: { from: OWNER, token: TOKEN_ADDRESS, index: 1n, amount: 5_000_000n } },
      ],
      Shielded: [{ blockNumber: 3n, logIndex: 0, transactionHash: "0x03", args: { from: OWNER, index: 2n, amount: 10n ** 16n } }],
      NoteAdded: [
        added(1n, 0n, noteCommitment(stub, 5_000_000n, TOKEN)),
        added(2n, 1n, noteCommitment(stub, 5_000_000n, TOKEN)),
        added(3n, 2n, noteCommitment(stub, 10n ** 16n, 0n)),
      ],
      NullifierSpent: [],
    }), VAULT, keys);
    expect(scan.notes.map((n) => [n.index, n.asset, n.shares])).toEqual([
      [0, TOKEN, 5_000_000n],
      [1, TOKEN, 5_000_000n],
      [2, 0n, 10n ** 16n],
    ]);
    const nullifiers = scan.notes.map((n) => noteNullifier(n.nk, noteCommitment(stub, n.shares, n.asset), n.index));
    expect(new Set(nullifiers).size).toBe(3);
    expect(scan.balances).toEqual(new Map([[0n, 10n ** 16n], [TOKEN, 10_000_000n]]));
  });

  it("ignores notes it cannot decrypt", async () => {
    const mine = keysOf(9);
    const other = keysOf(10);
    const cm = noteCommitment(noteStub(other.opk, 5n, 6n), 100n);
    const scan = await scanNotes(fakeClient({
      NoteAdded: [{ blockNumber: 1n, logIndex: 0, transactionHash: "0x01", args: { index: 0n, commitment: cm, ciphertext: bytesToHex(encryptNote(other.viewPublicKey, { rho: 5n, r: 6n, shares: 100n })) } }],
    }), VAULT, mine);
    expect(scan.notes).toEqual([]);
    expect(scan.tree.size).toBe(1);
  });

  it("finds token and BNB notes among a v2 transaction's four leaves, with balances per asset", async () => {
    const keys = keysOf(11);
    const other = keysOf(12);
    const TOKEN = 0x7e57n;
    const TOKEN_ADDRESS = "0x0000000000000000000000000000000000007e57";
    const leaf = (tx: string, logIndex: number, index: number, owner: typeof keys, rho: bigint, shares: bigint, asset: bigint, inCiphertext = shares, cipherAsset = asset) => ({
      blockNumber: BigInt(Number(tx)),
      logIndex,
      transactionHash: tx,
      args: {
        index: BigInt(index),
        commitment: noteCommitment(noteStub(owner.opk, rho, 1n), shares, asset),
        ciphertext: bytesToHex(encryptNote(owner.viewPublicKey, { rho, r: 1n, shares: inCiphertext, asset: cipherAsset })),
      },
    });
    const pad = (tx: string, logIndex: number, index: number) => ({
      blockNumber: BigInt(Number(tx)),
      logIndex,
      transactionHash: tx,
      args: { index: BigInt(index), commitment: noteCommitment(77n, 0n), ciphertext: bytesToHex(dummyCiphertext()) },
    });
    const scan = await scanNotes(fakeClient({
      Shielded: [{ blockNumber: 1n, logIndex: 0, transactionHash: "0x01", args: { from: OWNER, index: 0n, amount: 1_000n } }],
      // A token shield whose ciphertext carries neither the amount nor the asset: both come from TokenShielded.
      TokenShielded: [{ blockNumber: 2n, logIndex: 0, transactionHash: "0x02", args: { from: OWNER, token: TOKEN_ADDRESS, index: 2n, amount: 5_000n } }],
      NoteAdded: [
        leaf("0x01", 1, 0, keys, 1n, 1_000n, 0n),
        leaf("0x02", 1, 2, keys, 2n, 5_000n, TOKEN, 0n, 0n),
        // A v2 token send: the recipient's note, our token change, our BNB fee change, the pad.
        leaf("0x03", 4, 4, other, 3n, 2_000n, TOKEN),
        leaf("0x03", 5, 5, keys, 4n, 3_000n, TOKEN),
        leaf("0x03", 6, 6, keys, 5n, 990n, 0n),
        pad("0x03", 7, 7),
        // A ciphertext that claims BNB for a token note: its commitment does not open, so it is not ours.
        leaf("0x04", 1, 8, keys, 6n, 50n, TOKEN, 50n, 0n),
      ],
      NullifierSpent: [],
    }), VAULT, keys);

    expect(scan.tree.size).toBe(9); // the lone last leaf's empty pair leaf is restored with the next one
    expect(scan.notes.map((n) => [n.index, n.asset, n.shares])).toEqual([
      [0, 0n, 1_000n],
      [2, TOKEN, 5_000n],
      [5, TOKEN, 3_000n],
      [6, 0n, 990n],
    ]);
    expect(scan.balance).toBe(1_990n);
    expect(scan.balances).toEqual(new Map([[0n, 1_990n], [TOKEN, 8_000n]]));
    expect(scan.history.find((e) => e.block === 2n)).toMatchObject({ kind: "shielded", asset: TOKEN, amount: 5_000n });
  });
});
