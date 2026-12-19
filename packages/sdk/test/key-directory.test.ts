import { afterEach, describe, expect, it, vi } from "vitest";
import { getAddress, type Address, type Hex, type PublicClient } from "viem";
import { PrivacyClient } from "../src/client.js";
import { createHash } from "node:crypto";
import { KeyDirectory } from "../src/key-directory.js";
import { encodeKeys, type KeyEntry } from "../src/records.js";

// Recipients' keys come from every address's KeysRegistered events, read in bulk: nothing the RPC is asked names the
// recipient. An indexer's events are checked against the vault, every address at once.

const VAULT = getAddress("0x0000000000000000000000000000000000000001");
const ALICE = getAddress("0x00000000000000000000000000000000000000aa");
const BOB = getAddress("0x00000000000000000000000000000000000000bb");
const CAROL = getAddress("0x00000000000000000000000000000000000000cc");
const view = (b: number) => `0x${b.toString(16).padStart(2, "0").repeat(32)}` as Hex;

interface Registration {
  owner: Address;
  opk: bigint;
  viewKey: Hex;
  block: bigint;
}

/** A chain holding `registrations`; `head` is its block number. Every request is recorded. */
function chain(registrations: Registration[], head = 1_000n) {
  const calls: { method: string; args?: unknown; fromBlock?: bigint; toBlock?: bigint; owners?: string[]; block?: bigint }[] = [];
  /** `keysOf` of each address at `block`, the latest by default. */
  const at = (block = head) => {
    const current = new Map<string, [bigint, Hex]>();
    for (const r of [...registrations].sort((a, b) => (a.block < b.block ? -1 : 1))) if (r.block <= block) current.set(r.owner.toLowerCase(), [r.opk, r.viewKey]);
    return current;
  };
  const client = {
    getBlockNumber: async () => head,
    getLogs: async ({ events, fromBlock, toBlock, args }: { events: { name: string }[]; fromBlock: bigint; toBlock: bigint; args?: unknown }) => {
      calls.push({ method: "getLogs", args, fromBlock, toBlock });
      if (!events.some((e) => e.name === "KeysRegistered")) return [];
      return registrations
        .filter((r) => r.block >= fromBlock && r.block <= toBlock)
        .map((r, i) => ({ eventName: "KeysRegistered", args: { owner: r.owner, opk: r.opk, viewKey: r.viewKey }, blockNumber: r.block, logIndex: i, transactionHash: view(i + 1) }));
    },
    multicall: async ({ contracts, blockNumber }: { contracts: { functionName: string; args: [Address] }[]; blockNumber?: bigint }) => {
      calls.push({ method: "multicall", owners: contracts.map((c) => c.args[0].toLowerCase()), block: blockNumber });
      const current = at(blockNumber);
      return contracts.map((c) => current.get(c.args[0].toLowerCase()) ?? [0n, view(0)]);
    },
    readContract: async ({ functionName }: { functionName: string }) => {
      calls.push({ method: `readContract ${functionName}` });
      throw new Error(`unexpected read ${functionName}`);
    },
  } as unknown as PublicClient;
  return { client, calls };
}

/** An indexer serving `served` as KeysRegistered events, with head `head`. */
function indexer(served: Registration[], head: bigint) {
  const events = served.map((r, i) => ({
    block: r.block.toString(),
    logIndex: i,
    txHash: view(i + 1),
    kind: "KeysRegistered",
    args: { owner: r.owner, opk: r.opk.toString(), viewKey: r.viewKey },
  }));
  vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ events, next: null, head: head.toString() })));
}

const client = (pc: PublicClient) =>
  new PrivacyClient(pc, { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);

describe("canReceive", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("is true for an address that registered keys, false without, and names neither to the RPC", async () => {
    const { client: pc, calls } = chain([{ owner: ALICE, opk: 123n, viewKey: view(0x11), block: 5n }]);
    const c = client(pc);
    expect(await c.canReceive(ALICE)).toBe(true);
    expect(await c.canReceive(BOB)).toBe(false);
    expect(calls.filter((x) => x.method.startsWith("readContract"))).toEqual([]);
    // Every eth_getLogs is the vault's, unfiltered by owner.
    expect(calls.filter((x) => x.method === "getLogs").every((x) => x.args === undefined)).toBe(true);
  });
});

describe("KeyDirectory", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("keeps each address's last registration", async () => {
    const { client: pc } = chain([
      { owner: ALICE, opk: 1n, viewKey: view(1), block: 5n },
      { owner: ALICE, opk: 2n, viewKey: view(2), block: 9n },
      { owner: BOB, opk: 3n, viewKey: view(3), block: 7n },
    ]);
    const d = new KeyDirectory(pc, VAULT, 0n);
    await d.update();
    expect(d.get(ALICE)).toEqual({ opk: 2n, viewKey: view(2) });
    expect(d.get(BOB)).toEqual({ opk: 3n, viewKey: view(3) });
    expect(d.size).toBe(2);
  });

  it("reads only the blocks after the last update", async () => {
    const regs = [{ owner: ALICE, opk: 1n, viewKey: view(1), block: 5n }];
    const first = chain(regs, 100n);
    const d = new KeyDirectory(first.client, VAULT, 0n);
    await d.update();
    const later = chain([...regs, { owner: BOB, opk: 2n, viewKey: view(2), block: 150n }], 200n);
    Object.assign(d, { client: later.client });
    await d.update();
    expect(d.get(BOB)).toEqual({ opk: 2n, viewKey: view(2) });
    expect(later.calls.filter((x) => x.method === "getLogs").map((x) => x.fromBlock)).toEqual([101n]);
  });

  it("takes an indexer's events once every address checks out against the vault, all in one bulk read", async () => {
    const head = 200_000n;
    const regs = [
      { owner: ALICE, opk: 1n, viewKey: view(1), block: 5n },
      { owner: BOB, opk: 2n, viewKey: view(2), block: 9n },
    ];
    indexer(regs, head - 10n);
    const { client: pc, calls } = chain(regs, head);
    const d = new KeyDirectory(pc, VAULT, 0n);
    await d.update("https://indexer.test");
    expect(d.get(BOB)).toEqual({ opk: 2n, viewKey: view(2) });
    // The RPC read only the blocks after the indexer's head, and checked every address at once.
    expect(calls.filter((x) => x.method === "getLogs").map((x) => x.fromBlock)).toEqual([head - 10n]);
    expect(calls.filter((x) => x.method === "multicall").map((x) => x.owners!.sort())).toEqual([[ALICE.toLowerCase(), BOB.toLowerCase()]]);
  });

  it("reads the chain alone when an indexer serves keys the vault does not hold", async () => {
    const head = 200_000n;
    const regs = [
      { owner: ALICE, opk: 1n, viewKey: view(1), block: 5n },
      { owner: BOB, opk: 2n, viewKey: view(2), block: 9n },
    ];
    // Bob's keys swapped for someone else's.
    indexer([regs[0]!, { ...regs[1]!, opk: 666n, viewKey: view(0x66) }], head - 10n);
    const d = new KeyDirectory(chain(regs, head).client, VAULT, 0n);
    await d.update("https://indexer.test");
    expect(d.get(BOB)).toEqual({ opk: 2n, viewKey: view(2) });
  });

  it("catches an indexer that leaves out a later registration of an address it serves", async () => {
    const head = 200_000n;
    const regs = [
      { owner: CAROL, opk: 1n, viewKey: view(1), block: 5n },
      { owner: CAROL, opk: 2n, viewKey: view(2), block: 50n },
    ];
    indexer([regs[0]!], head - 10n);
    const d = new KeyDirectory(chain(regs, head).client, VAULT, 0n);
    await d.update("https://indexer.test");
    expect(d.get(CAROL)).toEqual({ opk: 2n, viewKey: view(2) });
  });
});

/**
 * An indexer serving the key directory (/v2/keys, docs/bnb/indexing-plan.md step 8): the first `snapshot`
 * registrations in an epoch's snapshot file, the rest after them, complete through `through`. Its requests are recorded.
 */
function keysIndexer(entries: KeyEntry[], snapshot: number, through: bigint) {
  const urls: string[] = [];
  const snap = encodeKeys(entries.slice(0, snapshot), 0, through - 50n);
  const sha = `0x${createHash("sha256").update(snap).digest("hex")}`;
  const state = { entries, through };
  vi.stubGlobal("fetch", async (url: string) => {
    const u = new URL(url);
    urls.push(u.pathname + u.search);
    const bin = (b: Uint8Array) => new Response(b as Uint8Array<ArrayBuffer>, { headers: { "content-type": "application/octet-stream" } });
    if (u.pathname === "/v2/epochs") {
      const keys = { count: snapshot, bytes: snap.length, sha256: sha, file: "keys-0.bin" };
      const epochs = [{ n: 0, fromBlock: "1", toBlock: String(through - 50n), firstNote: 0, notes: 1, bytes: 1, sha256: "0x00", file: "epoch-0.bin", keys }];
      return Response.json({ epochNotes: 1, epochs, openFrom: String(through - 49n), openFirstNote: 1, confirmed: String(through) });
    }
    if (u.pathname === "/v2/epoch/keys-0.bin") return bin(snap);
    if (u.pathname === "/v2/keys") {
      const from = Number(u.searchParams.get("from") ?? 0);
      return bin(encodeKeys(state.entries.slice(from), from, state.through));
    }
    return new Response("{}", { status: 404 });
  });
  return { urls, state };
}

const entry = (r: Registration): KeyEntry => ({ owner: r.owner.toLowerCase() as Hex, opk: r.opk, viewKey: r.viewKey });

describe("the served key directory", () => {
  afterEach(() => vi.unstubAllGlobals());
  const regs: Registration[] = [
    { owner: ALICE, opk: 1n, viewKey: view(1), block: 5n },
    { owner: BOB, opk: 2n, viewKey: view(2), block: 9n },
    { owner: ALICE, opk: 3n, viewKey: view(3), block: 400n },
  ];

  it("is taken once every address in it checks out against the vault at its block, in bulk: no eth_getLogs, nothing named", async () => {
    const { urls } = keysIndexer(regs.map(entry), 2, 500n);
    const { client: pc, calls } = chain(regs, 520n);
    const c = client(pc);
    c.indexerUrl = "https://indexer.test";
    expect(await c.canReceive(BOB)).toBe(true);
    expect(await (c as unknown as { keyDirectory(): KeyDirectory }).keyDirectory().lookup(ALICE)).toEqual({ opk: 3n, viewKey: view(3) });
    expect(urls).toEqual(["/v2/epochs", "/v2/epoch/keys-0.bin", "/v2/keys?from=2"]);
    expect(calls.filter((x) => x.method === "getLogs")).toEqual([]);
    expect(calls.filter((x) => x.method === "multicall").map((x) => [x.owners!.sort(), x.block])).toEqual([[[ALICE.toLowerCase(), BOB.toLowerCase()], 500n]]);
  });

  it("checks later registrations, those owners only, before taking them", async () => {
    const { urls, state } = keysIndexer(regs.map(entry), 1, 500n);
    const later = [...regs, { owner: CAROL, opk: 4n, viewKey: view(4), block: 510n }, { owner: ALICE, opk: 5n, viewKey: view(5), block: 512n }];
    const { client: pc, calls } = chain(later, 520n);
    const d = new KeyDirectory(pc, VAULT, 0n);
    await d.update("https://indexer.test");
    state.entries = later.map(entry);
    state.through = 515n;
    urls.length = 0;
    calls.length = 0;
    await d.update("https://indexer.test");
    expect(urls).toEqual(["/v2/keys?from=3"]);
    expect(d.get(CAROL)).toEqual({ opk: 4n, viewKey: view(4) });
    expect(d.get(ALICE)).toEqual({ opk: 5n, viewKey: view(5) });
    // The blocks after the last read, every address's events (no filter), then the new owners at the directory's block.
    expect(calls.map((x) => [x.method, x.fromBlock, x.toBlock, x.args, x.owners?.sort(), x.block])).toEqual([
      ["getLogs", 501n, 515n, undefined, undefined, undefined],
      ["multicall", undefined, undefined, undefined, [ALICE.toLowerCase(), CAROL.toLowerCase()], 515n],
    ]);
  });

  it("catches a later registration the indexer leaves out: the old keys are never used for a payment", async () => {
    const { state } = keysIndexer(regs.map(entry), 1, 500n);
    // Bob registers other keys at block 510; the indexer serves Carol's registration and leaves Bob's out.
    const later = [...regs, { owner: BOB, opk: 7n, viewKey: view(7), block: 510n }, { owner: CAROL, opk: 4n, viewKey: view(4), block: 512n }];
    const { client: pc } = chain(later, 520n);
    const d = new KeyDirectory(pc, VAULT, 0n);
    await d.update("https://indexer.test");
    state.entries = [...regs, later[3]!].map(entry);
    state.through = 515n;
    await d.update("https://indexer.test");
    expect(d.get(BOB)).toEqual({ opk: 7n, viewKey: view(7) });
    expect(d.get(CAROL)).toEqual({ opk: 4n, viewKey: view(4) });
  });

  it("never gives a key the recipient did not register: a forged or swapped one sends the directory to the chain", async () => {
    for (const forged of [
      [...regs.map(entry), entry({ owner: CAROL, opk: 666n, viewKey: view(0x66), block: 450n })],
      regs.map((r) => (r.owner === BOB ? { ...entry(r), opk: 666n, viewKey: view(0x66) } : entry(r))),
    ]) {
      keysIndexer(forged, 1, 500n);
      const { client: pc, calls } = chain(regs, 520n);
      const d = new KeyDirectory(pc, VAULT, 0n);
      await d.update("https://indexer.test");
      expect(d.get(BOB)).toEqual({ opk: 2n, viewKey: view(2) });
      expect(d.get(CAROL)).toBeUndefined();
      // Read again from the chain alone, every address's events from the vault's first block.
      expect(calls.filter((x) => x.method === "getLogs").map((x) => [x.fromBlock, x.args])).toEqual([[0n, undefined]]);
      // And from then on, the served directory is not taken again.
      expect(await d.lookup(CAROL, "https://indexer.test", 0)).toBeUndefined();
    }
  });

  it("finds a registration of the last few blocks the directory does not hold yet, from the RPC in bulk", async () => {
    const fresh = [...regs, { owner: CAROL, opk: 4n, viewKey: view(4), block: 510n }];
    keysIndexer(regs.map(entry), 2, 500n);
    const { client: pc, calls } = chain(fresh, 520n);
    const d = new KeyDirectory(pc, VAULT, 0n);
    expect(await d.lookup(CAROL, "https://indexer.test")).toEqual({ opk: 4n, viewKey: view(4) });
    expect(calls.filter((x) => x.method === "getLogs").map((x) => [x.fromBlock, x.toBlock, x.args])).toEqual([[501n, 520n, undefined]]);
  });
});
