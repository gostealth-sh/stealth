import type { Address, PublicClient } from "viem";
import {
  fetchEpoch,
  fetchManifest,
  fetchTail,
  fetchVaultLogs,
  indexerVaultLogs,
  RecordsUnavailable,
  rememberTimes,
  rpcVaultLogs,
  SCANNED_EVENTS,
  TailBelowFloor,
  type FetchedEpoch,
  type FetchedLogs,
  type IndexerTip,
  type VaultLog,
} from "./events.js";
import type { PrivacyKeys } from "./keys.js";
import type { OwnedNote } from "./note.js";
import { decodeRecords, recordsHeader } from "./records.js";
import { checkRoot, indexerHidesSwapNotes, type StoredEpoch } from "./scanner.js";
import { loadScanCache, saveRecentScan, saveScanCache, type KeyValueStore, type ScanOwner } from "./storage.js";
import type { StreamBlock } from "./stream.js";
import { VaultState, type ScanResult } from "./vault-state.js";

/**
 * A wallet's view of the vault, kept between refreshes (docs/bnb/indexing-plan.md, step 6): the state of
 * vault-state.ts, the unconfirmed tail applied on top of it, and the cache it is kept in. It lives where the scans run,
 * a Web Worker in a browser: the page asks it for results, never for the events or the trees.
 *
 * - `sync` reads what is new (from the indexer up to its tip, else the chain), applies it, and checks the root on-chain,
 *   with an address's public balance in the same eth_call; the chain is read whole when the indexer's events give a
 *   root the vault does not know.
 * - `push` applies a block the indexer's stream pushed, with no request; "gap" when it does not follow on.
 * - `sync({ verify: false })` asks the indexer alone for what is new, and nothing of the RPC.
 *
 * From an indexer that serves them (step 7), the events come as binary records: the sealed epochs after what is held,
 * fetched whole (the same files for everyone, cached for good), then /v2/tail. The first read of a session starts the
 * tail at the first block of the TAIL_CHUNK_NOTES-note stretch holding the last note held (every wallet last synced
 * anywhere in it asks the same), not at the block after it; later reads of the session start at the block after the last
 * confirmed one, as every wallet following the indexer does. The epochs are kept in the cache as fetched, and the trees
 * as frontiers with the wallet's witnesses, so a reload neither downloads nor hashes them again.
 */
export interface VaultSyncParams {
  client: PublicClient;
  vault: Address;
  /** The vault's first block. */
  fromBlock: bigint;
  indexerUrl?: string;
  /** Whose notes: the key sets tried on every leaf, and where the cache is kept. */
  owner: ScanOwner;
  store?: KeyValueStore;
}

/** What a sync or a pushed block leaves: each key set's results, and how far they go. */
export interface SyncOutcome {
  results: ScanResult[];
  /** The public balance read with the root check, when one was asked for. */
  publicBalance?: bigint;
  /** The last block applied. */
  through: bigint;
  /** Whether the root was checked on-chain by this call. */
  verified: boolean;
}

/** Notes per stretch a resuming wallet's first tail starts at the beginning of (docs/bnb/indexing-plan.md, 5.2). */
export const TAIL_CHUNK_NOTES = 4096;

/** Epoch files fetched at once. */
const EPOCH_CONCURRENCY = 4;

/** What the indexer served from a block on: the events, its head and tip, and the sealed epochs among them. */
interface Served {
  logs: VaultLog[];
  head: bigint;
  tip?: IndexerTip;
  epochs: FetchedEpoch[];
}

/** The least time between two saves of the cache: each writes the events after the sealed epochs. */
export const CACHE_SAVE_MS = 60_000;

/** A view of the vault (a seam tests replace). */
export function openVaultSync(p: VaultSyncParams): VaultSync {
  return new VaultSync(p);
}

export class VaultSync {
  private state: VaultState;
  /** The events applied as the tail, after the state's confirmed block. */
  private tail: VaultLog[] = [];
  /** The last block applied; -1 before the first sync. */
  through = -1n;
  private loaded = false;
  private savedAt = 0;
  /** The last full save: its block, and how many of the state's events it held. */
  private full?: { block: bigint; count: number };
  /** What the owner's record last kept (see `save`). */
  private recentAt?: string;
  private lock: Promise<unknown> = Promise.resolve();
  /** The sealed epochs the state's events start with, as kept in the cache, and how many of those events they hold. */
  private epochs: StoredEpoch[] = [];
  private epochEvents = 0;
  /** Whether the indexer was read in this session: later reads start where the last one ended. */
  private inSession = false;
  /** Whether the indexer serves binary records; undefined until asked. */
  private binary?: boolean;

  constructor(private readonly p: VaultSyncParams) {
    this.state = new VaultState(p.owner.keys);
  }

  /** The key sets this view is for. */
  get keys(): PrivacyKeys[] {
    return this.p.owner.keys;
  }

  private locked<T>(f: () => Promise<T>): Promise<T> {
    const run = this.lock.then(f, f);
    this.lock = run.catch(() => undefined);
    return run;
  }

  /** Loads the cache once. A store that fails gives nothing: the first sync reads the vault from its start. */
  private async load() {
    if (this.loaded) return;
    this.loaded = true;
    if (!this.p.store) return;
    const cache = await loadScanCache(this.p.store, this.p.owner).catch(() => undefined);
    if (!cache || cache.block < this.p.fromBlock) return;
    try {
      // The block times the kept events carry: a history restored from the cache shows them too.
      rememberTimes(this.p.vault, cache.logs);
      if (cache.tail) rememberTimes(this.p.vault, cache.tail.logs);
      await this.state.apply(cache.logs, cache.block, cache.known);
      // The trees as they were kept: nothing to hash again. Only when they match the events, leaf for leaf.
      if (cache.trees && cache.trees.block === cache.block) this.state.installTrees(cache.trees.list);
      this.epochs = cache.epochs ?? [];
      const last = this.epochs[this.epochs.length - 1];
      this.epochEvents = last ? cache.logs.filter((l) => l.blockNumber <= last.toBlock).length : 0;
      // The vault's events as stored: written again only when the next full save is due, not at the first change.
      if (cache.stored) {
        this.full = cache.stored;
        this.savedAt = Date.now();
      }
      this.through = cache.block;
      // The unconfirmed blocks last read, shown as they were: the next sync reads them again. Nothing is hashed yet.
      if (cache.tail) {
        this.state.mark(false);
        await this.state.apply(cache.tail.logs);
        this.tail = cache.tail.logs;
        this.through = cache.tail.block;
      }
    } catch {
      // A damaged cache: the vault is read from its start.
      this.reset();
    }
  }

  /** The results the kept cache gives, with no request at all; undefined when nothing is kept. */
  restore(now?: number): Promise<ScanResult[] | undefined> {
    return this.locked(async () => {
      await this.load();
      return this.state.block < 0n ? undefined : this.state.results(now);
    });
  }

  /** The results as they stand. */
  results(now?: number): ScanResult[] {
    return this.state.results(now);
  }

  /**
   * Reads what is new and applies it. With `verify` (the default), checks the root the events give on-chain, with
   * `balanceOf`'s balance in the same eth_call, and reads the chain whole when the vault does not know it. Without,
   * asks the indexer alone (nothing of the RPC), and changes nothing when it serves no tip.
   */
  sync(o: { balanceOf?: Address; verify?: boolean; now?: number } = {}): Promise<SyncOutcome> {
    return this.locked(async () => {
      await this.load();
      if (o.verify === false) return this.syncServed(o.now);
      const { client, vault, fromBlock, indexerUrl } = this.p;
      let resume = this.state.block >= fromBlock;
      let read = await this.read(resume ? this.state.block + 1n : fromBlock);
      // A state past the chain's head (a chain started again): the vault is read from its start.
      if (resume && read.through < this.state.block) {
        this.reset();
        resume = false;
        read = await this.read(fromBlock);
      }
      await this.take(read);
      // Whatever the source, the root the events give must be one the vault knows. An indexer that dropped or altered
      // a note fails here, and the chain is read directly instead. The events are read up to a whole block, so the tree
      // ends where an operation ended: the vault keeps only the root an operation leaves behind, never the one between
      // a transaction's two pairs, so no proof names such a root. An indexer that serves a swap's note but not the
      // swap's events would match the root and hide the note, so that counts as wrong too. A state that no longer
      // matches (a reorganised chain) is dropped the same way.
      const check = await checkRoot(client, vault, this.state.root(), o.balanceOf);
      let known = check.known;
      // Unconfirmed blocks whose root the RPC does not know yet (its node a block behind the indexer's, or a block that
      // changed): the state stands on the confirmed blocks alone when the chain knows their root, and reads the rest later.
      if (!known && read.fromIndexer && this.tail.length > 0) {
        this.state.rollback();
        this.tail = [];
        this.through = this.state.block;
        known = (await checkRoot(client, vault, this.state.root())).known;
      }
      if (!known && !read.fromIndexer && !resume) throw new Error("the rebuilt note tree does not match the chain");
      if (!known || (read.fromIndexer && (await indexerHidesSwapNotes(client, vault, this.state.unexplained)))) {
        const head = await client.getBlockNumber({ cacheTime: 0 });
        this.reset();
        await this.state.apply(await rpcVaultLogs(client, vault, fromBlock, SCANNED_EVENTS, head), head);
        this.through = head;
      } else this.keepEpochs(read.epochs ?? []);
      await this.save();
      return { results: this.state.results(o.now), ...(check.balance !== undefined && { publicBalance: check.balance }), through: this.through, verified: true };
    });
  }

  /** What is new from the indexer alone, unchecked: one request, none to the RPC. */
  private async syncServed(now?: number): Promise<SyncOutcome> {
    const { vault, indexerUrl } = this.p;
    if (indexerUrl && this.through >= 0n) {
      const served = await this.served(indexerUrl, this.state.block + 1n);
      if (served.tip && served.tip.block >= this.state.block) {
        rememberTimes(vault, served.logs);
        const confirmed = served.tip.confirmed > this.state.block ? (served.tip.confirmed < served.tip.block ? served.tip.confirmed : served.tip.block) : this.state.block;
        await this.take({ logs: served.logs, fromIndexer: true, through: served.tip.block, confirmed, tip: served.tip });
        // Unchecked: the epochs are kept once a check has passed on them (sync).
        await this.save();
      }
    }
    return { results: this.state.results(now), through: this.through, verified: false };
  }

  /**
   * A block the indexer pushed, applied on top of the tail held before its first block, with no request; "gap" when it
   * does not follow on from what is held (a block missed, or nothing synced yet): ask for what is new instead.
   */
  push(b: StreamBlock, now?: number): Promise<SyncOutcome | "gap"> {
    return this.locked(async () => {
      if (this.through < 0n || b.from > this.through + 1n || b.from <= this.state.block) return "gap";
      // Nothing new: blocks already applied.
      if (b.tip.block <= this.through && b.from > this.through) return { results: this.state.results(now), through: this.through, verified: false };
      rememberTimes(this.p.vault, b.logs);
      const logs = [...this.tail.filter((l) => l.blockNumber < b.from), ...b.logs.filter((l) => (SCANNED_EVENTS as readonly string[]).includes(l.kind))];
      const top = b.tip.confirmed < b.tip.block ? b.tip.confirmed : b.tip.block;
      await this.take({ logs, fromIndexer: true, through: b.tip.block, confirmed: top > this.state.block ? top : this.state.block, tip: b.tip });
      await this.save();
      return { results: this.state.results(now), through: this.through, verified: false };
    });
  }

  /** Every note ever paid to each of `keySets`, from the leaves held here, spent or not: no request. */
  everPaid(keySets: PrivacyKeys[]): Promise<{ note: OwnedNote; spent: boolean }[][]> {
    return this.locked(async () => {
      await this.load();
      return this.state.everPaid(keySets);
    });
  }

  /**
   * Applies events read after the state's confirmed block: the old tail taken back, the confirmed part applied for good,
   * the rest as the new tail.
   */
  private async take(read: FetchedLogs) {
    this.state.rollback();
    const settled = read.logs.filter((l) => l.blockNumber <= read.confirmed);
    const rest = read.logs.filter((l) => l.blockNumber > read.confirmed);
    await this.state.apply(settled, read.confirmed);
    this.state.mark();
    await this.state.apply(rest);
    this.tail = rest;
    this.through = read.through > this.state.block ? read.through : this.state.block;
  }

  private reset() {
    this.full = undefined;
    this.state = new VaultState(this.p.owner.keys);
    this.tail = [];
    this.through = -1n;
    this.epochs = [];
    this.epochEvents = 0;
  }

  /**
   * What is new from `from` on, through the indexer's tip: its binary records when it serves them, else /events; the
   * chain for the blocks the indexer does not serve whole, or alone when the indexer fails (as fetchVaultLogs).
   */
  private async read(from: bigint): Promise<FetchedLogs & { epochs?: FetchedEpoch[] }> {
    const { client, vault, indexerUrl } = this.p;
    if (!indexerUrl) return fetchVaultLogs(client, vault, from);
    let served: Served;
    try {
      served = await this.served(indexerUrl, from);
    } catch {
      // Indexer down or unreachable: the chain alone is slower but enough.
      return fetchVaultLogs(client, vault, from);
    }
    rememberTimes(vault, served.logs);
    if (served.tip) {
      const through = served.tip.block;
      return { logs: served.logs, fromIndexer: true, through, confirmed: served.tip.confirmed < through ? served.tip.confirmed : through, tip: served.tip, epochs: served.epochs };
    }
    // An indexer that does not follow the chain's tail: its confirmed blocks, and the chain from its head on.
    const start = served.head > from ? served.head : from;
    const through = await client.getBlockNumber({ cacheTime: 0 });
    const tail = await rpcVaultLogs(client, vault, start, SCANNED_EVENTS, through);
    return { logs: [...served.logs.filter((l) => l.blockNumber < start), ...tail], fromIndexer: true, through, confirmed: through, epochs: served.epochs };
  }

  /** The indexer's events from `from` on: binary records when it serves them, else /events. */
  private async served(url: string, from: bigint): Promise<Served> {
    if (this.binary !== false) {
      try {
        const r = await this.records(url, from);
        this.binary = true;
        this.inSession = true;
        return r;
      } catch (e) {
        if (!(e instanceof RecordsUnavailable)) throw e;
        this.binary = false;
      }
    }
    const r = await indexerVaultLogs(url, from, SCANNED_EVENTS, { tail: true });
    this.inSession = true;
    return { ...r, epochs: [] };
  }

  /**
   * The sealed epochs that end at `from` or after, whole, and /v2/tail: in a session already reading, from `from` (as
   * every wallet following the indexer); otherwise from where every wallet last synced in the same stretch of notes
   * starts (`TAIL_CHUNK_NOTES`), and never before the blocks not sealed yet. What is fetched depends on `from` and the
   * public events held, never on which notes are the wallet's.
   */
  private async records(url: string, from: bigint): Promise<Served> {
    let tail: Awaited<ReturnType<typeof fetchTail>> | undefined;
    let epochs: FetchedEpoch[] = [];
    if (this.inSession) {
      try {
        tail = await fetchTail(url, from);
      } catch (e) {
        // An epoch was sealed since: the manifest again.
        if (!(e instanceof TailBelowFloor)) throw e;
      }
    }
    if (!tail) {
      const m = await fetchManifest(url);
      const wanted = m.epochs.filter((e) => e.toBlock >= from);
      epochs = new Array(wanted.length);
      let next = 0;
      const worker = async () => {
        while (next < wanted.length) {
          const i = next++;
          epochs[i] = await fetchEpoch(url, wanted[i]!);
        }
      };
      await Promise.all(Array.from({ length: Math.min(EPOCH_CONCURRENCY, wanted.length) }, worker));
      const chunk = this.state.chunkStart(TAIL_CHUNK_NOTES);
      tail = await fetchTail(url, chunk !== undefined && chunk > m.openFrom ? chunk : m.openFrom);
    }
    const first = from > this.p.fromBlock ? from : this.p.fromBlock;
    const logs: VaultLog[] = [];
    for (const e of epochs) for (const l of decodeRecords(e.bytes).logs) if (l.blockNumber >= first) logs.push(l);
    for (const l of tail.logs) if (l.blockNumber >= first) logs.push(l);
    return { logs, head: tail.head, ...(tail.tip && { tip: tail.tip }), epochs };
  }

  /**
   * Lists the epochs fetched whole in the read just checked, when the state's events start with the epochs listed and
   * these follow on from them: the cache then keeps them as they are, written once.
   */
  private keepEpochs(fetched: FetchedEpoch[]) {
    for (const e of fetched) {
      const last = this.epochs[this.epochs.length - 1];
      const firstOther = this.state.logs[this.epochEvents];
      const follows = last ? e.fromBlock === last.toBlock + 1n : e.n === 0 && this.epochEvents === 0;
      if (!follows || e.toBlock > this.state.block || (firstOther !== undefined && firstOther.blockNumber < e.fromBlock)) return;
      const count = recordsHeader(e.bytes).count;
      const held = this.state.logs.slice(this.epochEvents, this.epochEvents + count);
      // The state holds exactly the epoch's events (a start after the epoch's first block would not).
      if (held.length !== count || (count > 0 && (held[0]!.blockNumber < e.fromBlock || held[count - 1]!.blockNumber > e.toBlock))) return;
      if (this.state.logs[this.epochEvents + count] !== undefined && this.state.logs[this.epochEvents + count]!.blockNumber <= e.toBlock) return;
      this.epochs.push({ n: e.n, fromBlock: e.fromBlock, toBlock: e.toBlock, sha256: e.sha256, ...(this.p.store && { bytes: e.bytes }) });
      this.epochEvents += count;
    }
  }

  /**
   * Keeps the confirmed state in the store: every event of the vault at most every CACHE_SAVE_MS, and in between, at each
   * change, the events since that save in the owner's own record, so that a reload shows what was last read. A store
   * that fails only costs a longer sync.
   */
  private async save(force = false) {
    const store = this.p.store;
    if (!store || this.state.block < 0n) return;
    const trees = this.state.exportTrees();
    const cache = {
      block: this.state.block,
      logs: this.state.logs,
      known: this.state.known(),
      tail: { block: this.through, logs: this.tail },
      epochs: this.epochs,
      ...(trees && { trees: { block: this.state.block, list: trees } }),
    };
    if (force || !this.full || this.full.count > this.state.logs.length || Date.now() - this.savedAt >= CACHE_SAVE_MS) {
      this.savedAt = Date.now();
      this.full = { block: this.state.block, count: this.state.logs.length };
      await saveScanCache(store, this.p.owner, cache).catch(() => undefined);
    }
    const last = this.full;
    const at = `${this.state.block}:${this.state.logs.length}:${this.through}:${this.tail.length}:${last.block}`;
    if (this.recentAt === at) return;
    this.recentAt = at;
    await saveRecentScan(store, this.p.owner, cache, last.block, this.state.logs.slice(last.count)).catch(() => undefined);
  }

  /** Saves now, whatever the time since the last save. */
  flush(): Promise<void> {
    return this.locked(() => this.save(true));
  }
}
