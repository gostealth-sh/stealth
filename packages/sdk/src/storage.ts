import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import type { Address, Hex } from "viem";
import type { VaultLog } from "./events.js";
import type { PrivacyKeys } from "./keys.js";
import type { TreeState } from "./merkle.js";
import { decodeEnvelope, decodeRecords, encodeEnvelope, encodeRecords } from "./records.js";
import type { KnownLeaves, ScanCache, StoredEpoch } from "./scanner.js";

/**
 * Where a client keeps what a scan found between sessions (see `ScanCache`): the vault's events up to the last block
 * read, the leaves among them that are the wallet's notes, and that block. The events are public chain data and are
 * kept as they are, once per vault, for every wallet of the device. Which leaves are the wallet's is encrypted with a key
 * derived from its viewing keys, under a name derived from them too: without those keys the store tells nothing about
 * the wallet, not even that it is there.
 *
 * `MemoryStore` (the default) keeps it for the life of the process: Node, scripts and the MCP server. `IndexedDbStore`
 * keeps it in the browser, so a reload resumes the scan from the last block instead of reading the vault from its start.
 */
export interface KeyValueStore {
  get(key: string): Promise<Uint8Array | undefined>;
  set(key: string, value: Uint8Array): Promise<void>;
  delete(key: string): Promise<void>;
}

/** A store in memory, for the life of the process. */
export class MemoryStore implements KeyValueStore {
  private readonly values = new Map<string, Uint8Array>();

  async get(key: string): Promise<Uint8Array | undefined> {
    return this.values.get(key)?.slice();
  }

  async set(key: string, value: Uint8Array): Promise<void> {
    this.values.set(key, value.slice());
  }

  async delete(key: string): Promise<void> {
    this.values.delete(key);
  }
}

/** One store per process for clients given none: subclients and every client of a vault share its events. */
export const defaultStore: KeyValueStore = new MemoryStore();

/** A store in the browser's IndexedDB: one database, one object store of byte values. */
export class IndexedDbStore implements KeyValueStore {
  private db?: Promise<IDBDatabase>;

  constructor(
    readonly dbName = "stealth",
    readonly storeName = "scan",
    private readonly idb: IDBFactory = globalThis.indexedDB,
  ) {
    if (!idb) throw new Error("This environment has no IndexedDB.");
  }

  private open(): Promise<IDBDatabase> {
    this.db ??= new Promise<IDBDatabase>((resolve, reject) => {
      const req = this.idb.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(this.storeName)) req.result.createObjectStore(this.storeName);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("IndexedDB could not be opened."));
    }).catch((e: unknown) => {
      this.db = undefined;
      throw e;
    });
    return this.db;
  }

  private async run<T>(mode: IDBTransactionMode, op: (s: IDBObjectStore) => IDBRequest): Promise<T> {
    const db = await this.open();
    return new Promise<T>((resolve, reject) => {
      const tx = db.transaction(this.storeName, mode);
      const req = op(tx.objectStore(this.storeName));
      tx.oncomplete = () => resolve(req.result as T);
      tx.onerror = () => reject(tx.error ?? req.error ?? new Error("IndexedDB refused the request."));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB aborted the request."));
    });
  }

  async get(key: string): Promise<Uint8Array | undefined> {
    const v = await this.run<unknown>("readonly", (s) => s.get(key));
    if (v instanceof Uint8Array) return v;
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    return undefined;
  }

  async set(key: string, value: Uint8Array): Promise<void> {
    await this.run("readwrite", (s) => s.put(value, key));
  }

  async delete(key: string): Promise<void> {
    await this.run("readwrite", (s) => s.delete(key));
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// A scan's cache in a store
// ---------------------------------------------------------------------------------------------------------------------

/** Whose scan: the chain, the vault, and the key sets in the order they are scanned. */
export interface ScanOwner {
  chainId: number;
  vault: Address;
  keys: PrivacyKeys[];
}

/**
 * Version 2 (docs/bnb/indexing-plan.md, step 7). The vault's events are binary (records.ts): each sealed epoch as
 * the indexer served it, under its SHA-256, written once; and one record of the blocks after them, rewritten at most
 * every minute. The owner's record, encrypted as before, also keeps the trees (frontiers, roots, the witnesses of the
 * wallet's leaves), so that a reload hashes nothing again. Version 1 (every event in JSON, the owner's record without
 * trees) is still read, and replaced at the next save.
 */
const VERSION = 2;
const V1 = 1;

/** bigint as { $n: "decimal" } in JSON. */
const replacer = (_: string, v: unknown) => (typeof v === "bigint" ? { $n: v.toString() } : v);
const reviver = (_: string, v: unknown) =>
  v !== null && typeof v === "object" && Object.keys(v).length === 1 && typeof (v as { $n?: unknown }).$n === "string" ? BigInt((v as { $n: string }).$n) : v;

const encode = (value: unknown) => utf8ToBytes(JSON.stringify(value, replacer));
const decode = (bytes: Uint8Array) => JSON.parse(new TextDecoder().decode(bytes), reviver) as unknown;

const vaultId = (o: ScanOwner) => `${o.chainId}:${o.vault.toLowerCase()}`;
const eventsKeyV1 = (o: ScanOwner) => `events:${vaultId(o)}`;
const eventsKey = (o: ScanOwner) => `events-v2:${vaultId(o)}`;
const epochKey = (o: ScanOwner, sha256: string) => `epoch:${vaultId(o)}:${sha256.toLowerCase()}`;

/** Per store, what this process knows is written there: epoch files, and each vault's epoch list as last written. */
const written = new WeakMap<KeyValueStore, { epochs: Set<string>; lists: Map<string, string[]>; v1Gone: Set<string> }>();
function writtenIn(store: KeyValueStore) {
  let w = written.get(store);
  if (!w) {
    w = { epochs: new Set(), lists: new Map(), v1Gone: new Set() };
    written.set(store, w);
  }
  return w;
}

/** The key that encrypts the owner's part, and the name it is stored under, both from the viewing keys. */
function secretsOf(o: ScanOwner): { key: Uint8Array; name: string } {
  const ikm = concatBytes(...o.keys.map((k) => k.viewPrivateKey));
  const salt = utf8ToBytes(`${o.chainId}:${o.vault.toLowerCase()}`);
  return {
    key: hkdf(sha256, ikm, salt, utf8ToBytes("stealth/v1/scan-store/key"), 32),
    name: `notes:${bytesToHex(hkdf(sha256, ikm, salt, utf8ToBytes("stealth/v1/scan-store/name"), 16))}`,
  };
}

/** The vault's events as version 2 keeps them, or undefined when something is missing or damaged. */
async function loadEvents(store: KeyValueStore, owner: ScanOwner, raw: Uint8Array): Promise<ScanCache | undefined> {
  const { meta, records } = decodeEnvelope(raw);
  const m = meta as { v?: unknown; block?: unknown; epochs?: unknown };
  if (m.v !== VERSION || typeof m.block !== "string" || !Array.isArray(m.epochs)) return undefined;
  const block = BigInt(m.block);
  const logs: VaultLog[] = [];
  const epochs: StoredEpoch[] = [];
  let next: bigint | undefined;
  for (const x of m.epochs as { n?: unknown; fromBlock?: unknown; toBlock?: unknown; sha256?: unknown }[]) {
    if (typeof x.n !== "number" || typeof x.fromBlock !== "string" || typeof x.toBlock !== "string" || typeof x.sha256 !== "string") return undefined;
    const bytes = await store.get(epochKey(owner, x.sha256));
    if (!bytes) return undefined;
    const file = decodeRecords(bytes);
    if (file.fromBlock !== BigInt(x.fromBlock) || file.toBlock !== BigInt(x.toBlock) || (next !== undefined && file.fromBlock !== next)) return undefined;
    next = file.toBlock + 1n;
    for (const l of file.logs) logs.push(l);
    epochs.push({ n: x.n, fromBlock: file.fromBlock, toBlock: file.toBlock, sha256: x.sha256 as Hex });
  }
  const rest = decodeRecords(records);
  if (next !== undefined && rest.fromBlock !== next) return undefined;
  for (const l of rest.logs) logs.push(l);
  const w = writtenIn(store);
  for (const e of epochs) w.epochs.add(epochKey(owner, e.sha256));
  w.lists.set(eventsKey(owner), epochs.map((e) => epochKey(owner, e.sha256)));
  return { block, logs, ...(epochs.length > 0 && { epochs }), stored: { block, count: logs.length } };
}

/**
 * The cache `saveScanCache` kept for `owner`, or undefined. The events are taken as stored (a scan checks the tree they
 * give against the vault); the owner's leaves and trees only when they decrypt with its keys and do not run past the
 * events.
 */
export async function loadScanCache(store: KeyValueStore, owner: ScanOwner): Promise<ScanCache | undefined> {
  let cache: ScanCache | undefined;
  const raw = await store.get(eventsKey(owner));
  if (raw) cache = await loadEvents(store, owner, raw).catch(() => undefined);
  if (!cache) {
    // Version 1: every event in JSON. Read once; the next save writes version 2 and removes it.
    const old = await store.get(eventsKeyV1(owner));
    if (!old) return undefined;
    const events = decode(old) as { v?: number; block?: unknown; logs?: unknown };
    if (events.v !== V1 || typeof events.block !== "bigint" || !Array.isArray(events.logs)) return undefined;
    cache = { block: events.block, logs: events.logs as VaultLog[] };
  }
  const { key, name } = secretsOf(owner);
  const sealed = await store.get(name);
  if (sealed && sealed.length > 24) {
    try {
      const plain = xchacha20poly1305(key, sealed.slice(0, 24)).decrypt(sealed.slice(24));
      const mine = decode(plain) as {
        v?: number;
        known?: KnownLeaves;
        recent?: { from?: unknown; block?: unknown; logs?: unknown };
        tail?: { block?: unknown; logs?: unknown };
        trees?: { block?: unknown; list?: unknown };
      };
      const ok = mine.v === VERSION || mine.v === V1;
      // The events this wallet read after the last full save (see `saveRecentScan`), when they follow on from it.
      const r = mine.recent;
      if (ok && r && typeof r.from === "bigint" && typeof r.block === "bigint" && Array.isArray(r.logs) && r.from <= cache.block + 1n && r.block > cache.block) {
        cache.logs = [...cache.logs, ...(r.logs as VaultLog[]).filter((l) => l.blockNumber > cache!.block)];
        cache.block = r.block;
      }
      const t = mine.tail;
      if (ok && t && typeof t.block === "bigint" && Array.isArray(t.logs) && t.block > cache.block) {
        cache.tail = { block: t.block, logs: (t.logs as VaultLog[]).filter((l) => l.blockNumber > cache!.block) };
      }
      const known = mine.known;
      if (ok && known && typeof known.block === "bigint" && known.block <= cache.block && Array.isArray(known.owned) && known.owned.length === owner.keys.length) {
        cache.known = known;
      }
      const trees = mine.trees;
      if (mine.v === VERSION && trees && trees.block === cache.block && Array.isArray(trees.list)) cache.trees = { block: trees.block, list: trees.list as TreeState[] };
    } catch {
      // Another wallet's, or damaged: the scan tries every leaf again.
    }
  }
  return cache;
}

/**
 * Keeps the vault's events of `cache`: its epochs not written yet, once each, then the events after them. Removes the
 * version 1 record and the epochs no longer listed.
 */
async function saveEvents(store: KeyValueStore, owner: ScanOwner, cache: ScanCache): Promise<void> {
  const w = writtenIn(store);
  const epochs = cache.epochs ?? [];
  for (const e of epochs) {
    const k = epochKey(owner, e.sha256);
    if (w.epochs.has(k)) continue;
    if (!e.bytes) throw new Error("an epoch to keep without its bytes");
    await store.set(k, e.bytes);
    w.epochs.add(k);
    e.bytes = undefined;
  }
  const last = epochs[epochs.length - 1];
  const from = last ? last.toBlock + 1n : 0n;
  const meta = { v: VERSION, block: cache.block.toString(), epochs: epochs.map((e) => ({ n: e.n, fromBlock: e.fromBlock.toString(), toBlock: e.toBlock.toString(), sha256: e.sha256 })) };
  await store.set(eventsKey(owner), encodeEnvelope(meta, encodeRecords(cache.logs, from, cache.block)));
  const listed = epochs.map((e) => epochKey(owner, e.sha256));
  for (const k of w.lists.get(eventsKey(owner)) ?? []) {
    if (listed.includes(k)) continue;
    await store.delete(k);
    w.epochs.delete(k);
  }
  w.lists.set(eventsKey(owner), listed);
  if (!w.v1Gone.has(eventsKeyV1(owner))) {
    await store.delete(eventsKeyV1(owner));
    w.v1Gone.add(eventsKeyV1(owner));
  }
}

/** The owner's record, encrypted with its keys. */
async function saveOwner(store: KeyValueStore, owner: ScanOwner, body: Record<string, unknown>) {
  const { key, name } = secretsOf(owner);
  const nonce = randomBytes(24);
  await store.set(name, concatBytes(nonce, xchacha20poly1305(key, nonce).encrypt(encode({ v: VERSION, ...body }))));
}

/** Keeps `cache` for `owner`: the events as they are, the owner's leaves and trees encrypted. */
export async function saveScanCache(store: KeyValueStore, owner: ScanOwner, cache: ScanCache): Promise<void> {
  if (cache.block < 0n) return;
  await saveEvents(store, owner, cache);
  if (!cache.known) return;
  await saveOwner(store, owner, { known: cache.known, ...(cache.trees && cache.trees.block === cache.block && { trees: cache.trees }) });
}

/**
 * Keeps what `owner` read since the last full save (`saveScanCache`, whose block is `since`): the events after it, the
 * owner's leaves and the trees, encrypted in the owner's record only. Small, so it is written at every change: a reload
 * then shows what the session last read, whatever the time since the last full save of the vault's events.
 */
export async function saveRecentScan(store: KeyValueStore, owner: ScanOwner, cache: ScanCache, since: bigint, recent: VaultLog[]): Promise<void> {
  if (cache.block < 0n) return;
  await saveOwner(store, owner, {
    ...(cache.known && { known: cache.known }),
    recent: { from: since + 1n, block: cache.block, logs: recent },
    ...(cache.tail && cache.tail.block > cache.block && { tail: cache.tail }),
    ...(cache.trees && cache.trees.block === cache.block && { trees: cache.trees }),
  });
}

/** Forgets what `owner` kept: its leaves, and with `events`, the vault's events every wallet of the device shares. */
export async function clearScanCache(store: KeyValueStore, owner: ScanOwner, events = false): Promise<void> {
  await store.delete(secretsOf(owner).name);
  if (!events) return;
  const w = writtenIn(store);
  for (const k of w.lists.get(eventsKey(owner)) ?? []) {
    await store.delete(k);
    w.epochs.delete(k);
  }
  w.lists.delete(eventsKey(owner));
  await store.delete(eventsKey(owner));
  await store.delete(eventsKeyV1(owner));
}
