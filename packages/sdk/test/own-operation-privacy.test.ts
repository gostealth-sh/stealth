import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { bytesToHex, decodeAbiParameters, getAddress, parseEther, type Hex } from "viem";
import { encryptNote } from "../src/encryption.js";
import type { PrivacyKeys } from "../src/keys.js";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { MerkleTree } from "../src/merkle.js";
import { boxEnding } from "../src/perps.js";
import { TRANSACTION_ABI, type Transaction } from "../src/transaction.js";
import { account, BOB, fakeClient, notesFor, scanOf, SENT_TX_HASH, TOKEN, VAULT, type RecordedCall } from "./client-fakes.js";
import { commitmentOf, nullifierOf } from "../src/note.js";
import { createHash } from "node:crypto";
import type { PublicClient } from "viem";
import { keysFromSeed } from "../src/keys.js";
import { encodeKeys, encodeRecords } from "../src/records.js";
import { MemoryStore } from "../src/storage.js";
import { openVaultSync, TAIL_CHUNK_NOTES } from "../src/vault-sync.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { addMulticall } from "./client-fakes.js";
import { indexerAnswer } from "./indexer-fake.js";
import { servedJson, syntheticVault } from "./synthetic-vault.js";

// What the RPC node and the indexer learn about the user's own operations (docs/bnb/indexing-plan.md, 5.2, rule 1):
// no request carries the operation's transaction hash, its exit id (its first nullifier), any of its nullifiers, or a
// perps box. Every request the client makes is recorded here, its arguments included, and searched for those values.
// Only the bundler, which takes the operation itself, sees them.

beforeAll(async () => {
  await initHash();
});

afterEach(() => vi.unstubAllGlobals());

/** Every recorded request, as lower-case text: a hash or a nullifier in any argument shows up here, in hex or decimal. */
const textOf = (calls: RecordedCall[], urls: string[] = []) =>
  JSON.stringify([calls, urls], (_, v) => (typeof v === "bigint" ? `${v.toString()} ${v.toString(16)}` : v)).toLowerCase();

/** The operation's own values: its transaction's hash and its nullifiers, the first of which is the exit id. */
function ownValues(op: { signature: Hex }) {
  const [tx] = decodeAbiParameters([TRANSACTION_ABI, { type: "bytes" }], op.signature) as unknown as [Transaction];
  return { hash: SENT_TX_HASH.slice(2).toLowerCase(), nullifiers: tx.nullifiers.map((n) => n.toString(16).padStart(64, "0")) };
}

function expectNothingOwn(calls: RecordedCall[], urls: string[], own: ReturnType<typeof ownValues>) {
  const text = textOf(calls, urls);
  expect(text).not.toContain(own.hash);
  for (const nf of own.nullifiers) expect(text).not.toContain(nf.replace(/^0+/, ""));
  expect(calls.filter((c) => c.method === "getTransactionReceipt")).toEqual([]);
}

function withNotes() {
  const f = fakeClient();
  const tree = new MerkleTree();
  Object.assign(f.client, { scan: scanOf(notesFor(f.keys, tree, [parseEther("5"), parseEther("3"), parseEther("1")]), tree) });
  // The indexer's requests, by URL.
  const urls: string[] = [];
  vi.stubGlobal("fetch", async (url: string) => {
    urls.push(String(url));
    return new Response("{}", { status: 404 });
  });
  f.client.indexerUrl = "https://indexer.test";
  return { ...f, urls };
}

describe("a private operation, once sent", () => {
  it("a swap: its outcome comes from the bundler's receipt, and nothing after names it", async () => {
    const { client, calls, sent, urls } = withNotes();
    const r = await client.privateSwap({ assetOut: TOKEN, amountIn: parseEther("1"), slippageBps: 300 });
    expect(r.state).toBe("settled");
    expect(r.noteAmount).toBe(777n);
    expectNothingOwn(calls, urls, ownValues(sent[0]!.op));
  });

  it("an unshield", async () => {
    const { client, calls, sent, urls } = withNotes();
    await client.unshield(parseEther("1"), getAddress("0x00000000000000000000000000000000000000dd"));
    expectNothingOwn(calls, urls, ownValues(sent[0]!.op));
  });

  it("a send", async () => {
    const { client, calls, sent, urls } = withNotes();
    await client.send(BOB, parseEther("1"));
    expectNothingOwn(calls, urls, ownValues(sent[0]!.op));
  });
});

describe("a refresh through the indexer's tip", () => {
  it("asks the indexer for a block and the scanned kinds, and the RPC for the root and the owner's balance only", async () => {
    const f = fakeClient();
    const tree = new MerkleTree();
    const notes = notesFor(f.keys, tree, [parseEther("5")]);
    const urls: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      urls.push(String(url));
      return indexerAnswer(url, { events: [], head: "51", tip: { block: "60", hash: "0x01", at: 0, leafCount: 0, treeNumber: 0, root: "1", confirmed: "50" } });
    });
    f.client.indexerUrl = "https://indexer.test";
    await f.client.refresh(account.address);
    // The indexer: its manifest, then a block number, the same for every wallet synced to that block.
    expect(urls).toEqual(["https://indexer.test/v2/epochs", expect.stringMatching(/^https:\/\/indexer\.test\/v2\/tail\?from=\d+$/)]);
    // The RPC: the root every synced wallet asks, and the owner's own address, in one eth_call; no block, no logs.
    expect(f.calls.map((c) => c.functionName ?? c.method)).toEqual(["isKnownRoot", "getEthBalance"]);
    const text = textOf(f.calls, urls);
    for (const n of notes) {
      expect(text).not.toContain(commitmentOf(n).toString(16));
      expect(text).not.toContain(nullifierOf(n).toString(16));
    }
    expect(text).not.toContain(f.keys.opk.toString(16));
  });
});

describe("following the indexer after a private operation", () => {
  it("opens one stream that names nothing, and asks nothing when the operation's block is pushed", async () => {
    const f = fakeClient();
    const urls: string[] = [];
    const streams: ReadableStreamDefaultController<Uint8Array>[] = [];
    const tip = (block: number) => ({ block: String(block), hash: "0x01", at: 0, leafCount: 0, treeNumber: 0, root: "1", confirmed: "50" });
    vi.stubGlobal("fetch", async (url: string) => {
      urls.push(String(url));
      if (String(url).endsWith("/v2/stream")) return new Response(new ReadableStream<Uint8Array>({ start: (c) => void streams.push(c) }));
      return new Response(JSON.stringify({ events: [], next: null, head: "51", tip: tip(60) }));
    });
    f.client.indexerUrl = "https://indexer-privacy.test";
    const updates: unknown[] = [];
    const stop = f.client.follow({ owner: account.address, onUpdate: (b) => updates.push(b), checkMs: 60_000, pollMs: 60_000 });
    try {
      for (let i = 0; i < 200 && (updates.length === 0 || streams.length === 0); i++) await new Promise((r) => setTimeout(r, 5));
      // The user's own operation lands in block 61; its block is pushed like any other.
      const tree = new MerkleTree();
      Object.assign(f.client, { scan: scanOf(notesFor(f.keys, tree, [parseEther("5"), parseEther("3"), parseEther("1")]), tree) });
      const r = await f.client.unshield(parseEther("1"), getAddress("0x00000000000000000000000000000000000000dd"));
      expect(r.success).toBe(true);
      const own = ownValues(f.sent[0]!.op);
      const before = { urls: urls.length, calls: f.calls.length };
      const block = { from: "61", to: "61", events: [{ block: "61", logIndex: 0, txHash: SENT_TX_HASH, kind: "NullifierSpent", args: { nullifier: "1" }, unconfirmed: true }], tip: tip(61) };
      streams[0]!.enqueue(new TextEncoder().encode(`event: block\ndata: ${JSON.stringify(block)}\n\n`));
      for (let i = 0; i < 100 && updates.length < 2; i++) await new Promise((r) => setTimeout(r, 5));
      expect(updates.length).toBe(2);
      // Applying it asked nothing of anyone.
      expect(urls.length).toBe(before.urls);
      expect(f.calls.length).toBe(before.calls);
      expect(urls.filter((u) => u.includes("/v2/stream"))).toEqual(["https://indexer-privacy.test/v2/stream"]);
      expectNothingOwn(f.calls, urls, own);
    } finally {
      stop();
    }
  });
});

describe("a payment link's status", () => {
  /** A wallet with a payment link paid in block 55, served by an indexer that also streams; and that link's secret. */
  async function linkPaid() {
    const f = fakeClient();
    const secret = `0x${"5a".repeat(32)}` as Hex;
    const { account: linkAccount, keys: linkKeys } = await (f.client as unknown as { linkKeys(s: Hex): Promise<{ account: { address: string }; keys: PrivacyKeys }> }).linkKeys(secret);
    const rho = 77n;
    const cm = noteCommitment(noteStub(linkKeys.opk, rho, 1n), parseEther("2"));
    const ciphertext = bytesToHex(encryptNote(linkKeys.viewPublicKey, { rho, r: 1n, shares: parseEther("2") }));
    const urls: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      urls.push(String(url));
      if (String(url).endsWith("/v2/stream")) return new Response(new ReadableStream<Uint8Array>({ start: () => undefined }));
      const events = [{ block: "55", logIndex: 0, txHash: `0x${"ab".repeat(32)}` as Hex, kind: "NoteAdded", args: { index: "0", commitment: cm.toString(), ciphertext } }];
      return indexerAnswer(url, { events, head: "51", tip: { block: "60", hash: "0x01", at: 0, leafCount: 2, treeNumber: 0, root: "1", confirmed: "50" } });
    });
    f.client.indexerUrl = `https://indexer-links-${Math.random().toString(36).slice(2)}.test`;
    return { f, secret, link: linkAccount.address.slice(2).toLowerCase(), urls };
  }

  it("is read from the events a following wallet holds, with the link's keys: no request at all", async () => {
    const { f, secret, link, urls } = await linkPaid();
    const updates: unknown[] = [];
    const stop = f.client.follow({ owner: account.address, onUpdate: (b) => updates.push(b), checkMs: 60_000, pollMs: 60_000 });
    try {
      for (let i = 0; i < 200 && (updates.length === 0 || !urls.some((u) => u.endsWith("/v2/stream"))); i++) await new Promise((r) => setTimeout(r, 5));
      const before = { urls: urls.length, calls: f.calls.length };
      expect(await f.client.linkStatus(secret)).toEqual({ amount: parseEther("2"), funded: true, claimed: false });
      expect(urls.length).toBe(before.urls);
      expect(f.calls.length).toBe(before.calls);
      expect(textOf(f.calls, urls)).not.toContain(link);
    } finally {
      stop();
    }
  });

  it("asks, from a wallet that does not follow, only what any refresh asks: never the link's address or keys", async () => {
    const { f, secret, link, urls } = await linkPaid();
    expect(await f.client.linkStatus(secret)).toEqual({ amount: parseEther("2"), funded: true, claimed: false });
    expect(urls.map((u) => u.replace(/^https:\/\/[^/]+/, ""))).toEqual(["/v2/epochs", expect.stringMatching(/^\/v2\/tail\?from=\d+$/)]);
    expect(f.calls.map((c) => c.functionName ?? c.method)).toEqual(["isKnownRoot"]);
    expect(textOf(f.calls, urls)).not.toContain(link);
  });
});

describe("a perps box's ending", () => {
  const BRIDGE = getAddress("0x00000000000000000000000000000000000000b1");
  const BOX = getAddress("0x0000000000000000000000000000000000000b0c");
  const OTHER = getAddress("0x0000000000000000000000000000000000000b0d");
  const noRpc = {
    getBlockNumber: async () => {
      throw new Error("the indexer answered: the RPC is not asked");
    },
    getLogs: async () => [],
  };

  it("is read from every bridge event of a rounded window, served by the indexer: no request names the box", async () => {
    const urls: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      urls.push(url);
      const events = [
        { kind: "Sent", block: "1234600", args: { box: OTHER.toLowerCase() } },
        { kind: "Refunded", block: "1234700", args: { box: BOX.toLowerCase() } },
      ];
      return new Response(JSON.stringify({ events, next: null, head: "1234800" }));
    });
    expect(await boxEnding({ box: BOX, fromBlock: 1_234_567n, bridge: BRIDGE, indexerUrl: "https://indexer.test", client: noRpc })).toBe("refunded");
    // The window starts at the box's first block rounded down: every box of the window shares the request.
    expect(urls).toEqual(["https://indexer.test/v2/aux/perps?from=1152000"]);
    expect(urls.join(" ").toLowerCase()).not.toContain(BOX.slice(2).toLowerCase());
  });

  it("without an indexer, asks the RPC for the bridge's Sent and Refunded events unfiltered by box", async () => {
    const asked: { args?: unknown; events: { name: string }[]; fromBlock: bigint }[] = [];
    const client = {
      getBlockNumber: async () => 1_159_000n,
      getLogs: async (a: { args?: unknown; events: { name: string }[]; fromBlock: bigint }) => {
        asked.push(a);
        return a.fromBlock === 1_157_000n ? [{ eventName: "Sent", args: { box: BOX } }] : [];
      },
    };
    expect(await boxEnding({ box: BOX, fromBlock: 1_156_567n, bridge: BRIDGE, client: client as never })).toBe("sent");
    expect(asked.map((a) => a.fromBlock)).toEqual([1_152_000n, 1_157_000n]);
    expect(asked.every((a) => a.args === undefined && a.events.map((e) => e.name).join() === "Sent,Refunded")).toBe(true);
  });

  it("says nothing while neither event is served", async () => {
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ events: [], next: null, head: "9" })));
    expect(await boxEnding({ box: BOX, fromBlock: 5n, bridge: BRIDGE, indexerUrl: "https://indexer.test", client: noRpc })).toBeUndefined();
  });
});

describe("the first send of a session", () => {
  it("finds the recipient in the served key directory, checked in bulk at its block: no eth_getLogs, no read of the recipient alone", async () => {
    const others = [getAddress("0x00000000000000000000000000000000000c0c01"), getAddress("0x00000000000000000000000000000000000c0c02")];
    const { client, chain: held, calls, sent, urls } = withNotes();
    // The chain holds three registrations; the indexer serves them as its directory, complete through block 90.
    const registered = [others[0]!, BOB, others[1]!];
    held.registered = registered;
    const [opk, viewKey] = held.keys;
    const entries = registered.map((owner) => ({ owner: owner.toLowerCase() as Hex, opk, viewKey }));
    vi.stubGlobal("fetch", async (url: string) => {
      urls.push(String(url));
      const u = new URL(url);
      if (u.pathname === "/v2/epochs") return Response.json({ epochNotes: 65_536, epochs: [], openFrom: "0", openFirstNote: 0, confirmed: "90" });
      if (u.pathname === "/v2/keys") return new Response(encodeKeys(entries, 0, 90n) as Uint8Array<ArrayBuffer>, { headers: { "content-type": "application/octet-stream" } });
      return new Response("{}", { status: 404 });
    });
    await client.send(BOB, parseEther("1"));
    expect(sent).toHaveLength(1);
    expect(calls.filter((c) => c.method === "getLogs")).toEqual([]);
    expect(urls.map((u) => new URL(u).pathname + new URL(u).search)).toEqual(["/v2/epochs", "/v2/keys?from=0"]);
    // keysOf only in the bulk check: every address of the directory, at its block.
    const keysOf = calls.filter((c) => c.functionName === "keysOf");
    expect(keysOf.map((c) => String(c.args![0]).toLowerCase()).sort()).toEqual(registered.map((a) => a.toLowerCase()).sort());
    expect(new Set(keysOf.map((c) => c.blockNumber))).toEqual(new Set([90n]));
  });
});

describe("a session's first read of the binary records", () => {
  // A vault of 1,600 operations (about 6,000 notes) with one sealed epoch; two wallets with notes of their own in
  // different places, last synced at different blocks of the same 4,096-note stretch, start a session.
  const tipAt = (block: bigint) => ({ block: block.toString(), hash: "0x01", at: 0, leafCount: 0, treeNumber: 0, root: "1", confirmed: block.toString() });
  const chain = (tip: () => bigint) =>
    addMulticall(
      {
        chain: { id: 56 },
        getBlockNumber: async () => tip(),
        getLogs: async () => [],
        readContract: async ({ functionName }: { functionName: string }) => (functionName === "getEthBalance" ? 0n : true),
      },
      { head: tip, time: () => 0n },
    ) as unknown as PublicClient;

  it("fetches the same files and the same tail start for every wallet in that stretch: nothing depends on its own notes", async () => {
    const wallets = [1, 2].map((seed) => keysFromSeed(new Uint8Array(32).fill(seed), walletKeyFromPublicKey(account.publicKey)));
    const ownAt = new Map<number, number>([
      [4500, 0],
      [5200, 1],
      [300, 1],
    ]);
    const { logs, lastBlock } = syntheticVault({
      ops: 1600,
      note: (leaf) => {
        const k = ownAt.get(leaf);
        if (k === undefined) return undefined;
        const keys = wallets[k]!;
        const rho = BigInt(leaf + 1);
        return { cm: noteCommitment(noteStub(keys.opk, rho, 1n), 5n), ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho, r: 1n, shares: 5n })) };
      },
    });
    const events = logs.map(servedJson) as never[];
    // One sealed epoch: the blocks of the first 2,000 notes.
    const notesBlock = logs.filter((l) => l.kind === "NoteAdded").map((l) => l.blockNumber);
    const epochEnd = notesBlock[1999]!;
    const file = encodeRecords(logs, 1n, epochEnd);
    const sha = `0x${createHash("sha256").update(file).digest("hex")}`;
    const epochNotes = notesBlock.filter((b) => b <= epochEnd).length;
    const keysFile = { count: 0, bytes: 0, sha256: "0x00", file: "keys-0.bin" };
    const manifest = (confirmed: bigint) => ({
      epochNotes: 2000,
      epochs: [{ n: 0, fromBlock: "1", toBlock: epochEnd.toString(), firstNote: 0, notes: epochNotes, bytes: file.length, sha256: sha, file: "epoch-0.bin", keys: keysFile }],
      openFrom: (epochEnd + 1n).toString(),
      openFirstNote: epochNotes,
      confirmed: confirmed.toString(),
    });
    let tip = 0n;
    const urls: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      urls.push(String(url));
      const served = events.filter((e: { block: string }) => BigInt(e.block) <= tip);
      return indexerAnswer(url, { events: served, head: (tip + 1n).toString(), tip: tipAt(tip) }, { manifest: manifest(tip), files: new Map([["epoch-0.bin", file]]) });
    });
    // Each wallet's last session: synced to a block of its own, past note 4,096.
    const stores = [new MemoryStore(), new MemoryStore()];
    const lastSynced = [notesBlock[4200]!, notesBlock[5800]!];
    for (const k of [0, 1]) {
      tip = lastSynced[k]!;
      const view = openVaultSync({ client: chain(() => tip), vault: VAULT, fromBlock: 1n, indexerUrl: "https://idx.test", owner: { chainId: 56, vault: VAULT, keys: [wallets[k]!] }, store: stores[k]! });
      await view.sync();
      await view.flush();
    }
    // Their next sessions, at the same tip.
    tip = lastBlock;
    const asked: string[][] = [];
    for (const k of [0, 1]) {
      urls.length = 0;
      const view = openVaultSync({ client: chain(() => tip), vault: VAULT, fromBlock: 1n, indexerUrl: "https://idx.test", owner: { chainId: 56, vault: VAULT, keys: [wallets[k]!] }, store: stores[k]! });
      const o = await view.sync();
      expect(o.results[0]!.balance).toBe(k === 0 ? 5n : 10n);
      asked.push(urls.slice());
    }
    expect(asked[0]).toEqual(asked[1]);
    // The tail starts at the stretch's first note, not after either wallet's last block; no epoch is fetched again.
    expect(asked[0]).toEqual(["https://idx.test/v2/epochs", `https://idx.test/v2/tail?from=${notesBlock[TAIL_CHUNK_NOTES]}`]);
    for (const b of lastSynced) expect(asked[0]!.join(" ")).not.toContain(`from=${b + 1n}`);
  }, 60_000);
});
