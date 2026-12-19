import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { bytesToHex, getAddress, type Hex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient, type Balances } from "../src/client.js";
import { encryptNote } from "../src/encryption.js";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { keysFromSeed, type PrivacyKeys } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { MemoryStore } from "../src/storage.js";
import { parseSse } from "../src/stream.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { addMulticall } from "./client-fakes.js";

// Blocks pushed by the indexer's stream (docs/bnb/indexing-plan.md, step 5): applied with no request at all; the
// root checked with the owner's balance on a fixed schedule, whatever the blocks held; the indexer polled, never the
// RPC, while the stream is down.

const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const keysOf = (seed: number) => keysFromSeed(new Uint8Array(32).fill(seed), walletKeyFromPublicKey(account.publicKey));

beforeAll(async () => {
  await initHash();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const until = async (f: () => boolean, ms = 3000) => {
  const end = Date.now() + ms;
  while (!f()) {
    if (Date.now() > end) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 5));
  }
};

interface Note {
  block: bigint;
  index: number;
  cm: bigint;
  ciphertext: Hex;
  tx: Hex;
}

let instance = 0;

/** An indexer with a stream a test pushes into, and a chain whose RPC knows every root of the notes so far. */
class Indexer {
  readonly url = `https://indexer-${++instance}.test`;
  notes: Note[] = [];
  confirmed = 0n;
  tip = 0n;
  known = new Set<bigint>();
  /** Every request, indexer and RPC, in order. */
  log: string[] = [];
  private streams: ReadableStreamDefaultController<Uint8Array>[] = [];
  streamUp = true;

  note(keys: PrivacyKeys, shares: bigint, block: bigint, tx = block): Note {
    const rho = block * 100n + BigInt(this.notes.length);
    const cm = noteCommitment(noteStub(keys.opk, rho, 1n), shares);
    const n = { block, index: 0, cm, ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho, r: 1n, shares })), tx: `0x${tx.toString(16).padStart(64, "0")}` as Hex };
    this.notes.push(n);
    this.renumber();
    if (block > this.tip) this.tip = block;
    return n;
  }

  renumber() {
    this.notes.sort((a, b) => (a.block < b.block ? -1 : a.block > b.block ? 1 : 0));
    const tree = new MerkleTree();
    for (const n of this.notes) {
      n.index = tree.insert(n.cm);
      tree.insert(0n);
      this.known.add(tree.root());
    }
  }

  served = (n: Note) => ({
    block: n.block.toString(),
    logIndex: 0,
    txHash: n.tx,
    kind: "NoteAdded",
    args: { index: String(n.index), commitment: n.cm.toString(), ciphertext: n.ciphertext },
    ...(n.block > this.confirmed && { unconfirmed: true }),
  });

  tipJson = () => ({ block: this.tip.toString(), hash: "0x01", at: 0, leafCount: this.notes.length * 2, treeNumber: 0, root: "1", confirmed: this.confirmed.toString() });

  /** Pushes the blocks from `from` to the tip, as the indexer's stream does. */
  push(from: bigint) {
    const data = { from: from.toString(), to: this.tip.toString(), events: this.notes.filter((n) => n.block >= from).map(this.served), tip: this.tipJson() };
    this.send("block", JSON.stringify(data));
  }

  send(event: string, data: string) {
    const bytes = new TextEncoder().encode(`event: ${event}\ndata: ${data}\n\n`);
    for (const c of this.streams) c.enqueue(bytes);
  }

  drop() {
    this.streamUp = false;
    for (const c of this.streams) c.close();
    this.streams = [];
  }

  fetch = async (input: string) => {
    const url = new URL(String(input));
    if (url.pathname === "/v2/stream") {
      this.log.push("idx stream");
      if (!this.streamUp) return new Response("", { status: 503 });
      return new Response(
        new ReadableStream<Uint8Array>({
          start: (c) => {
            this.streams.push(c);
          },
        }),
        { headers: { "content-type": "text/event-stream" } },
      );
    }
    this.log.push(`idx ${url.pathname}?from=${url.searchParams.get("from")}`);
    const from = BigInt(url.searchParams.get("from") ?? "0");
    const events = this.notes.filter((n) => n.block >= from && n.block <= this.tip).map(this.served);
    return new Response(JSON.stringify({ events, next: null, head: (this.confirmed + 1n).toString(), tip: this.tipJson() }));
  };

  client(): PublicClient {
    return addMulticall(
      {
        chain: { id: 56 },
        getBlockNumber: async () => {
          this.log.push("rpc getBlockNumber");
          return this.tip;
        },
        getLogs: async () => {
          this.log.push("rpc getLogs");
          return [];
        },
        getBalance: async () => {
          this.log.push("rpc getBalance");
          return 0n;
        },
        readContract: async ({ functionName, args }: { functionName: string; args?: unknown[] }) => {
          this.log.push(`rpc ${functionName}`);
          if (functionName === "isKnownRoot") return this.known.has(args![0] as bigint);
          if (functionName === "getEthBalance") return 42n;
          throw new Error(`unexpected read ${functionName}`);
        },
      },
      { head: () => this.tip, time: () => 0n },
    ) as unknown as PublicClient;
  }
}

function following(v: Indexer, me: PrivacyKeys, opts: { checkMs?: number; pollMs?: number } = {}) {
  vi.stubGlobal("fetch", v.fetch);
  const client = new PrivacyClient(v.client(), { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
  Object.assign(client, { keys: me });
  client.store = new MemoryStore();
  client.indexerUrl = v.url;
  const updates: Balances[] = [];
  const stop = client.follow({ owner: account.address, onUpdate: (b) => updates.push(b), checkMs: opts.checkMs ?? 60_000, pollMs: opts.pollMs ?? 60_000 });
  return { client, updates, stop };
}

describe("parseSse", () => {
  it("reads events split anywhere across chunks, with comments and CRLF", () => {
    const got: [string, string][] = [];
    const feed = parseSse((e, d) => got.push([e, d]));
    feed("retry: 3000\r\n\r\n: comment\nevent: bl");
    feed("ock\ndata: {\"a\":1}\n\nevent: ping\ndata: x\ndata: y\n");
    feed("\n");
    expect(got).toEqual([
      ["block", '{"a":1}'],
      ["ping", "x\ny"],
    ]);
  });
});

describe("following the indexer's stream", () => {
  it("applies a pushed block with no request, and the next one on top of the unconfirmed one it holds", async () => {
    const me = keysOf(1);
    const v = new Indexer();
    v.note(me, 5n, 10n);
    v.confirmed = 10n;
    const { updates, stop } = following(v, me);
    try {
      await until(() => updates.length === 1 && v.log.includes("idx stream"));
      expect(updates[0]!.privateBalance).toBe(5n);
      expect(updates[0]!.publicBalance).toBe(42n);
      v.log = [];

      v.note(me, 6n, 20n);
      v.push(11n);
      await until(() => updates.length === 2);
      expect(updates[1]!.privateBalance).toBe(11n);
      // The public balance the last check read.
      expect(updates[1]!.publicBalance).toBe(42n);

      v.note(keysOf(2), 9n, 30n);
      v.note(me, 7n, 31n);
      v.push(21n);
      await until(() => updates.length === 3);
      expect(updates[2]!.privateBalance).toBe(18n);
      expect(v.log).toEqual([]);
    } finally {
      stop();
    }
  });

  it("drops a held block a reorganisation replaced", async () => {
    const me = keysOf(1);
    const v = new Indexer();
    v.note(me, 5n, 10n);
    v.confirmed = 10n;
    const { updates, stop } = following(v, me);
    try {
      await until(() => updates.length === 1 && v.log.includes("idx stream"));
      v.note(me, 6n, 20n);
      v.push(11n);
      await until(() => updates.length === 2);
      expect(updates[1]!.privateBalance).toBe(11n);
      // Block 20 goes; another, to someone else, takes its place.
      v.notes.splice(1, 1);
      v.note(keysOf(2), 9n, 20n, 99n);
      v.send("reorg", JSON.stringify({ fromBlock: "20", tip: v.tipJson() }));
      v.push(20n);
      await until(() => updates.at(-1)!.privateBalance === 5n);
    } finally {
      stop();
    }
  });

  it("asks the indexer, not the RPC, for blocks it missed", async () => {
    const me = keysOf(1);
    const v = new Indexer();
    v.note(me, 5n, 10n);
    v.confirmed = 10n;
    const { updates, stop } = following(v, me);
    try {
      await until(() => updates.length === 1 && v.log.includes("idx stream"));
      v.log = [];
      v.note(me, 6n, 20n);
      v.note(me, 7n, 30n);
      // Only block 30 is pushed: block 20 was missed.
      v.push(30n);
      await until(() => updates.length === 2);
      expect(updates[1]!.privateBalance).toBe(18n);
      expect(v.log).toEqual(["idx /events?from=11"]);
    } finally {
      stop();
    }
  });

  it("checks on its fixed schedule with one indexer request and one eth_call, and the same whether a block held the wallet's notes or not", async () => {
    const run = async (mine: boolean) => {
      const me = keysOf(1);
      const v = new Indexer();
      v.note(me, 5n, 10n);
      v.confirmed = 10n;
      const { updates, stop } = following(v, me, { checkMs: 150 });
      try {
        await until(() => updates.length >= 1 && v.log.includes("idx stream"));
        v.log = [];
        v.note(mine ? me : keysOf(2), 6n, 20n);
        v.push(11n);
        await until(() => v.log.filter((x) => x === "rpc isKnownRoot").length >= 2, 2000);
        stop();
        return v.log.slice(0, 6);
      } finally {
        stop();
      }
    };
    const own = await run(true);
    const other = await run(false);
    expect(own).toEqual(["idx /events?from=11", "rpc isKnownRoot", "rpc getEthBalance", "idx /events?from=11", "rpc isKnownRoot", "rpc getEthBalance"]);
    expect(other).toEqual(own);
  });

  it("polls the indexer, never the RPC, while the stream is down", async () => {
    const me = keysOf(1);
    const v = new Indexer();
    v.streamUp = false;
    v.note(me, 5n, 10n);
    v.confirmed = 10n;
    const { updates, stop } = following(v, me, { pollMs: 40 });
    try {
      await until(() => updates.length === 1);
      v.log = [];
      v.note(me, 6n, 20n);
      await until(() => updates.at(-1)!.privateBalance === 11n);
      expect(v.log.every((x) => x.startsWith("idx"))).toBe(true);
    } finally {
      stop();
    }
  });

  it("catches a pushed block the chain does not back at the next check", async () => {
    const me = keysOf(1);
    const v = new Indexer();
    v.note(me, 5n, 10n);
    v.confirmed = 10n;
    const { updates, stop } = following(v, me, { checkMs: 200 });
    try {
      await until(() => updates.length === 1 && v.log.includes("idx stream"));
      // A lying indexer pushes a note the chain never held: its root is not known on-chain.
      const before = new Set(v.known);
      v.note(me, 1000n, 20n);
      v.known = before;
      v.push(11n);
      await until(() => updates.some((b) => b.privateBalance === 1005n));
      // The check finds the root unknown, and stands on the confirmed blocks, whose root the chain knows: the note goes.
      await until(() => updates.at(-1)!.privateBalance === 5n, 2000);
    } finally {
      stop();
    }
  });
});
