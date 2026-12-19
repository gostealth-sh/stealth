import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { bytesToHex, getAddress, type Hex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient } from "../src/client.js";
import { encryptNote } from "../src/encryption.js";
import { fetchVaultLogs } from "../src/events.js";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { keysFromSeed, type PrivacyKeys } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { emptyScanCache, scanVault } from "../src/scanner.js";
import { MemoryStore } from "../src/storage.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { addMulticall } from "./client-fakes.js";
import { indexerAnswer } from "./indexer-fake.js";

// The indexer serves the unconfirmed tail and its tip (docs/bnb/indexing-plan.md, step 4): a refresh is one indexer
// request and one eth_call (the root check, with the owner's public balance), no eth_getLogs and no eth_blockNumber.
// The blocks after the confirmed range are read again at every refresh, so one that changed is replaced. The indexer
// serves them as binary records (step 7): a session's first read asks for its manifest of sealed epochs, then the tail.

const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const INDEXER = "https://indexer.test";
const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const keysOf = (seed: number) => keysFromSeed(new Uint8Array(32).fill(seed), walletKeyFromPublicKey(account.publicKey));

beforeAll(async () => {
  await initHash();
});

afterEach(() => vi.unstubAllGlobals());

interface Note {
  block: bigint;
  index: number;
  cm: bigint;
  ciphertext: Hex;
  tx: Hex;
}

/** A vault the indexer serves: notes at blocks, the confirmed range, and a chain whose RPC knows the roots it was given. */
class Served {
  notes: Note[] = [];
  confirmed = 0n;
  tip = 0n;
  /** Roots the RPC's vault knows. */
  known = new Set<bigint>();
  urls: string[] = [];
  rpc: { method: string; fn?: string }[] = [];

  note(keys: PrivacyKeys, shares: bigint, block: bigint, tx = block) {
    const rho = block * 100n + BigInt(this.notes.length);
    const cm = noteCommitment(noteStub(keys.opk, rho, 1n), shares);
    this.notes.push({ block, index: 0, cm, ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho, r: 1n, shares })), tx: `0x${tx.toString(16).padStart(64, "0")}` });
    this.renumber();
    if (block > this.tip) this.tip = block;
  }

  /** Leaf indexes in chain order, each note padded to a pair as the vault does; and the RPC learns every root after a block. */
  renumber() {
    this.notes.sort((a, b) => (a.block < b.block ? -1 : a.block > b.block ? 1 : 0));
    const tree = new MerkleTree();
    for (const n of this.notes) {
      n.index = tree.insert(n.cm);
      tree.insert(0n);
      this.known.add(tree.root());
    }
  }

  fetch = async (url: string) => {
    this.urls.push(url);
    const events = this.notes
      .filter((n) => n.block <= this.tip)
      .map((n) => ({
        block: n.block.toString(),
        logIndex: 0,
        txHash: n.tx,
        kind: "NoteAdded",
        args: { index: String(n.index), commitment: n.cm.toString(), ciphertext: n.ciphertext },
        ...(n.block > this.confirmed && { unconfirmed: true }),
      }));
    const tip = { block: this.tip.toString(), hash: "0x01", at: 0, leafCount: this.notes.length * 2, treeNumber: 0, root: "1", confirmed: this.confirmed.toString() };
    return indexerAnswer(url, { events, head: (this.confirmed + 1n).toString(), tip });
  };

  client(): PublicClient {
    const rpc = this.rpc;
    return addMulticall(
      {
        chain: { id: 56 },
        getBlockNumber: async () => {
          rpc.push({ method: "getBlockNumber" });
          return this.tip;
        },
        getLogs: async () => {
          rpc.push({ method: "getLogs" });
          return [];
        },
        readContract: async ({ functionName, args }: { functionName: string; args?: unknown[] }) => {
          rpc.push({ method: "readContract", fn: functionName });
          if (functionName === "isKnownRoot") return this.known.has(args![0] as bigint);
          if (functionName === "getEthBalance") return 42n;
          throw new Error(`unexpected read ${functionName}`);
        },
        multicall: undefined,
      },
      { head: () => this.tip, time: () => 0n },
    ) as unknown as PublicClient;
  }
}

/** The fake's multicall records each read as a readContract: one multicall is counted once here. */
function multicalls(client: PublicClient) {
  let n = 0;
  const c = client as unknown as { multicall: (a: unknown) => Promise<unknown> };
  const inner = c.multicall;
  c.multicall = (a) => {
    n++;
    return inner(a);
  };
  return () => n;
}

describe("the events through the indexer's tip", () => {
  it("come from the indexer alone, unconfirmed blocks included, with how far they are confirmed", async () => {
    const me = keysOf(1);
    const v = new Served();
    v.note(me, 5n, 10n);
    v.note(me, 6n, 20n);
    v.confirmed = 15n;
    vi.stubGlobal("fetch", v.fetch);
    const read = await fetchVaultLogs(v.client(), VAULT, 0n, INDEXER);
    expect(read.logs.map((l) => l.blockNumber)).toEqual([10n, 20n]);
    expect(read).toMatchObject({ fromIndexer: true, through: 20n, confirmed: 15n });
    expect(v.rpc).toEqual([]);
  });

  it("are read from the chain past the tip only when asked for blocks after it", async () => {
    const v = new Served();
    v.note(keysOf(1), 5n, 10n);
    v.confirmed = 10n;
    vi.stubGlobal("fetch", v.fetch);
    const read = await fetchVaultLogs(v.client(), VAULT, 0n, INDEXER, ["NoteAdded"], 30n);
    expect(read.through).toBe(30n);
    expect(v.rpc.map((r) => r.method)).toEqual(["getLogs"]);
  });
});

describe("a refresh through the indexer's tip", () => {
  it("keeps the unconfirmed blocks it read for a reload, and reads them again after it", async () => {
    const me = keysOf(1);
    const v = new Served();
    v.note(me, 5n, 10n);
    v.note(me, 6n, 20n);
    v.confirmed = 15n;
    vi.stubGlobal("fetch", v.fetch);
    const store = new MemoryStore();
    const session = () => {
      const c = new PrivacyClient(v.client(), { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
      Object.assign(c, { keys: me });
      c.store = store;
      c.indexerUrl = INDEXER;
      return c;
    };
    expect((await session().refresh(account.address)).privateBalance).toBe(11n);
    v.urls = [];
    v.rpc.length = 0;
    const reloaded = session();
    // Block 20's note, unconfirmed when it was read, shows after the reload with no request.
    expect((await reloaded.restore())?.privateBalance).toBe(11n);
    expect([v.urls, v.rpc]).toEqual([[], []]);
    // It was reorganised away meanwhile: the next refresh reads the blocks after the confirmed range again, from the
    // first block of the stretch of notes the wallet last synced in (the note of block 10), as any wallet there would.
    v.notes.splice(1, 1);
    v.renumber();
    expect((await reloaded.refresh(account.address)).privateBalance).toBe(5n);
    expect(v.urls.map((u) => new URL(u).pathname + new URL(u).search)).toEqual(["/v2/epochs", "/v2/tail?from=10"]);
  });

  it("is one indexer request and one eth_call: the root check with the owner's balance", async () => {
    const me = keysOf(1);
    const v = new Served();
    v.note(me, 5n, 10n);
    v.note(me, 6n, 20n);
    v.confirmed = 15n;
    vi.stubGlobal("fetch", v.fetch);
    const client = new PrivacyClient(v.client(), { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    Object.assign(client, { keys: me });
    client.store = new MemoryStore();
    client.indexerUrl = INDEXER;
    const count = multicalls(client.publicClient);
    const b = await client.refresh(account.address);
    expect(b.privateBalance).toBe(11n);
    expect(b.publicBalance).toBe(42n);
    // A session's first read: the manifest, then the tail.
    expect(v.urls.map((u) => new URL(u).pathname)).toEqual(["/v2/epochs", "/v2/tail"]);
    expect(count()).toBe(1);
    expect(v.rpc.map((r) => r.fn ?? r.method)).toEqual(["isKnownRoot", "getEthBalance"]);

    // The next refresh starts after the confirmed range: the unconfirmed block is read again.
    v.note(me, 7n, 30n);
    v.urls = [];
    v.rpc.length = 0;
    expect((await client.refresh(account.address)).privateBalance).toBe(18n);
    expect(v.urls.map((u) => new URL(u).pathname + new URL(u).search)).toEqual(["/v2/tail?from=16"]);
    expect(v.rpc.map((r) => r.fn ?? r.method)).toEqual(["isKnownRoot", "getEthBalance"]);
  });

  it("drops an unconfirmed block that changed: the note it held is gone, the one replacing it shows", async () => {
    const me = keysOf(1);
    const other = keysOf(2);
    const v = new Served();
    v.note(me, 5n, 10n);
    v.note(me, 6n, 20n);
    v.confirmed = 10n;
    vi.stubGlobal("fetch", v.fetch);
    const cache = emptyScanCache();
    const first = await scanVault(v.client(), VAULT, [me], 0n, INDEXER, undefined, cache);
    expect(first.results[0]!.balance).toBe(11n);
    // Only the confirmed block is kept.
    expect(cache.block).toBe(10n);
    expect(cache.logs.map((l) => l.blockNumber)).toEqual([10n]);

    // Block 20 is reorganised: another transaction, to someone else, at the same height.
    v.notes.splice(1, 1);
    v.note(other, 9n, 20n, 77n);
    const again = await scanVault(v.client(), VAULT, [me], 0n, INDEXER, undefined, cache);
    expect(again.results[0]!.balance).toBe(5n);
  });

  it("stands on the confirmed blocks when the RPC does not know the tip's root yet, without reading the vault from the chain", async () => {
    const me = keysOf(1);
    const v = new Served();
    v.note(me, 5n, 10n);
    v.note(me, 6n, 20n);
    v.confirmed = 10n;
    // The RPC's node is a block behind the indexer's: it knows the root after block 10, not the one after block 20.
    v.known.clear();
    const t = new MerkleTree();
    t.insert(v.notes[0]!.cm);
    t.insert(0n);
    v.known.add(t.root());
    vi.stubGlobal("fetch", v.fetch);
    const cache = emptyScanCache();
    const r = await scanVault(v.client(), VAULT, [me], 0n, INDEXER, undefined, cache);
    expect(r.results[0]!.balance).toBe(5n);
    expect(v.rpc.filter((x) => x.method === "getLogs" || x.method === "getBlockNumber")).toEqual([]);
    expect(cache.block).toBe(10n);
  });
});
