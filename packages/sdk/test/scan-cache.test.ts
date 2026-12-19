import { beforeAll, describe, expect, it } from "vitest";
import { bytesToHex, getAddress, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient } from "../src/client.js";
import { encryptNote } from "../src/encryption.js";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { keysFromSeed, type PrivacyKeys } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { privateAddressKeys } from "../src/private-address.js";
import { emptyScanCache, scanNotesFor, type ScanCache } from "../src/scanner.js";
import { clearScanCache, IndexedDbStore, loadScanCache, MemoryStore, saveScanCache, type ScanOwner } from "../src/storage.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { addMulticall } from "./client-fakes.js";

const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const keysOf = (seed: number) => keysFromSeed(new Uint8Array(32).fill(seed), walletKeyFromPublicKey(account.publicKey));

beforeAll(async () => {
  await initHash();
});

type Log = { blockNumber: bigint; logIndex: number; transactionHash: string; args: Record<string, unknown> };

/** A vault whose events grow: each `note` adds one at the next block, for `keys` or for nobody. */
class Chain {
  events: Record<string, Log[]> = { NoteAdded: [] };
  head = 0n;
  tree = new MerkleTree();
  /** eth_getLogs ranges asked, as [from, to]. */
  ranges: [bigint, bigint][] = [];
  reads = 0;

  note(keys: PrivacyKeys, shares: bigint) {
    this.head += 10n;
    const rho = this.head;
    const cm = noteCommitment(noteStub(keys.opk, rho, 1n), shares);
    const index = this.tree.insert(cm);
    this.tree.insert(0n);
    this.events.NoteAdded!.push({
      blockNumber: this.head,
      logIndex: 0,
      transactionHash: `0x${this.head.toString(16).padStart(64, "0")}`,
      args: { index: BigInt(index), commitment: cm, ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho, r: 1n, shares })) },
    });
  }

  client(): PublicClient {
    return addMulticall({
      chain: { id: 56 },
      getBlockNumber: async () => this.head,
      getLogs: async ({ events, fromBlock, toBlock }: { events: { name: string }[]; fromBlock: bigint; toBlock: bigint }) => {
        this.ranges.push([fromBlock, toBlock]);
        return events.flatMap(({ name }) =>
          (this.events[name] ?? []).filter((e) => e.blockNumber >= fromBlock && e.blockNumber <= toBlock).map((e) => ({ ...e, eventName: name })),
        );
      },
      readContract: async ({ functionName, args }: { functionName: string; args?: unknown[] }) => {
        this.reads++;
        if (functionName === "isKnownRoot") return args![0] === this.tree.root();
        // Multicall3's, read with the root check by a refresh.
        if (functionName === "getEthBalance") return 0n;
        throw new Error(`unexpected read ${functionName}`);
      },
    }, { head: () => this.head, time: () => 0n }) as unknown as PublicClient;
  }
}

describe("a scan with a cache", () => {
  it("reads only the blocks after the cache's, and finds what a full scan finds", async () => {
    const me = keysOf(1);
    const other = keysOf(2);
    const chain = new Chain();
    chain.note(me, 5n);
    chain.note(other, 6n);
    const cache = emptyScanCache();
    const [first] = await scanNotesFor(chain.client(), VAULT, [me], 0n, undefined, undefined, cache);
    expect(first!.notes.map((n) => n.shares)).toEqual([5n]);
    expect(cache.block).toBe(20n);
    expect(cache.known?.owned).toEqual([["0:0"]]);

    chain.note(me, 7n);
    chain.note(other, 8n);
    chain.ranges = [];
    const [second] = await scanNotesFor(chain.client(), VAULT, [me], 0n, undefined, undefined, cache);
    expect(chain.ranges).toEqual([[21n, 40n]]);
    const [full] = await scanNotesFor(chain.client(), VAULT, [me], 0n);
    expect(second!.notes).toEqual(full!.notes);
    expect(second!.tree.root()).toBe(full!.tree.root());
    expect(cache.known?.owned).toEqual([["0:0", "0:4"]]);
  });

  it("drops a cache the vault's tree no longer matches, and reads the vault again", async () => {
    const me = keysOf(1);
    const chain = new Chain();
    chain.note(me, 5n);
    const cache = emptyScanCache();
    await scanNotesFor(chain.client(), VAULT, [me], 0n, undefined, undefined, cache);
    // A cache holding a note the chain does not have (another chain's, or a reorganised one).
    const stale: ScanCache = { ...cache, logs: cache.logs.map((l) => ({ ...l, args: { ...l.args, commitment: 1n } })) };
    chain.ranges = [];
    const [scan] = await scanNotesFor(chain.client(), VAULT, [me], 0n, undefined, undefined, stale);
    expect(scan!.notes.map((n) => n.shares)).toEqual([5n]);
    expect(chain.ranges.at(-1)).toEqual([0n, 10n]);
    expect(stale.logs[0]!.args.commitment).not.toBe(1n);
  });
});

describe("a scan's cache in a store", () => {
  let me: PrivacyKeys;
  let owner: ScanOwner;
  beforeAll(() => {
    me = keysOf(1);
    owner = { chainId: 56, vault: VAULT, keys: [me, privateAddressKeys(me)] };
  });

  async function filled() {
    const chain = new Chain();
    chain.note(me, 5n);
    const cache = emptyScanCache();
    await scanNotesFor(chain.client(), VAULT, owner.keys, 0n, undefined, undefined, cache);
    return cache;
  }

  it("comes back as it was kept", async () => {
    const store = new MemoryStore();
    const cache = await filled();
    await saveScanCache(store, owner, cache);
    expect(await loadScanCache(store, owner)).toEqual({ ...cache, stored: { block: cache.block, count: cache.logs.length } });
  });

  it("keeps the wallet's leaves encrypted, under a name that does not give the wallet away", async () => {
    const store = new MemoryStore();
    const values = (store as unknown as { values: Map<string, Uint8Array> }).values;
    await saveScanCache(store, owner, await filled());
    const names = [...values.keys()];
    expect(names).toHaveLength(2);
    const secret = names.find((n) => n.startsWith("notes:"))!;
    const text = new TextDecoder().decode(values.get(secret)!);
    expect(text).not.toContain("0:0");
    for (const k of owner.keys) {
      const hex = Buffer.from(k.viewPublicKey).toString("hex");
      expect(secret).not.toContain(hex.slice(0, 16));
    }
    expect(names.join()).not.toContain(account.address.slice(2).toLowerCase());
  });

  it("gives another wallet the events only, and a damaged record nothing of the wallet's", async () => {
    const store = new MemoryStore();
    const cache = await filled();
    await saveScanCache(store, owner, cache);
    const someone = keysOf(9);
    const theirs = await loadScanCache(store, { ...owner, keys: [someone, privateAddressKeys(someone)] });
    expect(theirs?.logs).toEqual(cache.logs);
    expect(theirs?.known).toBeUndefined();

    const values = (store as unknown as { values: Map<string, Uint8Array> }).values;
    const name = [...values.keys()].find((n) => n.startsWith("notes:"))!;
    const sealed = values.get(name)!;
    sealed[sealed.length - 1]! ^= 1;
    values.set(name, sealed);
    expect((await loadScanCache(store, owner))?.known).toBeUndefined();

    await clearScanCache(store, owner, true);
    expect(await loadScanCache(store, owner)).toBeUndefined();
  });

  it("lives in IndexedDB in a browser", async () => {
    const store = new IndexedDbStore("test", "scan", fakeIndexedDb());
    const cache = await filled();
    await saveScanCache(store, owner, cache);
    expect(await loadScanCache(store, owner)).toEqual({ ...cache, stored: { block: cache.block, count: cache.logs.length } });
    await store.delete("nothing");
    expect(await store.get("nothing")).toBeUndefined();
  });
});

describe("PrivacyClient and its store", () => {
  it("resumes the next session's scan from the block kept, and shows the kept balance with no request", async () => {
    const me = keysOf(1);
    const chain = new Chain();
    chain.note(me, 5n);
    chain.note(me, 6n);
    const store = new MemoryStore();
    const session = () => {
      const c = new PrivacyClient(chain.client(), { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
      Object.assign(c, { keys: me });
      c.store = store;
      return c;
    };
    const first = session();
    expect(await first.restore()).toBeUndefined();
    Object.assign(first, { publicClient: { ...chain.client(), getBalance: async () => 0n } });
    await first.refresh(account.address);

    chain.ranges = [];
    chain.reads = 0;
    const next = session();
    const restored = await next.restore();
    expect(restored?.privateBalance).toBe(11n);
    expect(chain.ranges).toEqual([]);
    expect(chain.reads).toBe(0);

    chain.note(me, 7n);
    Object.assign(next, { publicClient: { ...chain.client(), getBalance: async () => 0n } });
    const b = await next.refresh(account.address);
    expect(b.privateBalance).toBe(18n);
    expect(chain.ranges).toEqual([[21n, 30n]]);
  });

  // B2 (browser check, 2026-12-02): a reload showed the balance of the last full save, up to a minute old, until the
  // refresh after it corrected it. What a session last read is kept at once, so a reload shows it.
  it("shows after a reload the balance the last read gave, though the full save is a minute apart", async () => {
    const me = keysOf(1);
    const chain = new Chain();
    chain.note(me, 5n);
    const store = new MemoryStore();
    const session = () => {
      const c = new PrivacyClient(chain.client(), { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
      Object.assign(c, { keys: me });
      c.store = store;
      return c;
    };
    const first = session();
    expect((await first.refresh(account.address)).privateBalance).toBe(5n);
    // A payment lands, and is read a moment later: within the minute between two full saves.
    chain.note(me, 7n);
    expect((await first.refresh(account.address)).privateBalance).toBe(12n);
    chain.reads = 0;
    const reloaded = await session().restore();
    expect(reloaded?.privateBalance).toBe(12n);
    expect(chain.reads).toBe(0);
  });
});

/** Just enough of IndexedDB for IndexedDbStore: one database of object stores, requests answered asynchronously. */
function fakeIndexedDb(): IDBFactory {
  const stores = new Map<string, Map<string, unknown>>();
  const later = (f: () => void) => setTimeout(f, 0);
  const request = <T>(value: () => T, tx?: { oncomplete?: () => void }) => {
    const req = { result: undefined as T | undefined, error: null, onsuccess: undefined as undefined | (() => void), onerror: undefined };
    later(() => {
      req.result = value();
      req.onsuccess?.();
      later(() => tx?.oncomplete?.());
    });
    return req;
  };
  const db = {
    objectStoreNames: { contains: (n: string) => stores.has(n) },
    createObjectStore: (n: string) => stores.set(n, new Map()),
    transaction: (name: string) => {
      const tx: { oncomplete?: () => void; onerror?: () => void; onabort?: () => void; objectStore: () => unknown } = {
        objectStore: () => {
          const s = stores.get(name)!;
          return {
            get: (k: string) => request(() => s.get(k), tx),
            put: (v: unknown, k: string) => request(() => void s.set(k, v), tx),
            delete: (k: string) => request(() => void s.delete(k), tx),
          };
        },
      };
      return tx;
    },
  };
  return {
    open: () => {
      const req: { result: unknown; onupgradeneeded?: () => void; onsuccess?: () => void; onerror?: () => void } = { result: db };
      later(() => {
        req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
  } as unknown as IDBFactory;
}
