import { getAddress, type Address, type Hex, type PublicClient } from "viem";
import { privateVaultAbi } from "./abi.js";
import { fetchManifest, indexerVaultLogs, LOGS_BLOCK_RANGE, RecordsUnavailable, rpcVaultLogs, sha256Of, type VaultLog } from "./events.js";
import { decodeKeys, type KeyEntry } from "./records.js";
import { fetchSignal } from "./net.js";

/** Keys an address registered in the vault: what a payer needs to send it a note. */
export interface RegisteredKeys {
  opk: bigint;
  viewKey: Hex;
}

/** The canonical Multicall3, deployed on BNB Chain (and so on a fork of it). */
const MULTICALL3_ADDRESS = "0xcA11bde05977b3631167028862bE2a173976CA11" as const;
/** `keysOf` reads per Multicall3 call when the directory is checked against the vault: well under an eth_call's gas cap. */
const CHECK_BATCH = 1_000;
/** Multicalls of a bulk check in flight at once. */
const CHECK_CONCURRENCY = 4;
/** How long a directory read stays fresh for a lookup. */
export const KEY_DIRECTORY_MAX_AGE_MS = 30_000;
/** How often the whole served directory is checked against the vault again, beyond the new registrations. */
export const KEY_DIRECTORY_FULL_CHECK_MS = 24 * 60 * 60 * 1000;
/** How long an address not found waits before it is looked for again in new events. */
const MISSING_RETRY_MS = 3_000;
/** Below this many blocks to read, the RPC alone: twenty eth_getLogs at most. */
const INDEXER_MIN_BLOCKS = LOGS_BLOCK_RANGE * 20n;

/**
 * Every address's registered keys, read in bulk: looking up a recipient asks nobody anything about that recipient, as a
 * `keysOf(recipient)` read right before a send would.
 *
 * From an indexer that serves it (docs/bnb/indexing-plan.md, step 8): the directory of /v2/keys, every registration
 * in chain order, the same for everyone, its first part from the newest epoch's snapshot (an immutable file). Before
 * anything is taken from it, every address in it is checked against the vault's `keysOf` at the block the directory is
 * complete through, all of them in bulk (Multicall3, at that block), so the check names no address in particular; the
 * registrations served later are checked the same way, those owners only, and the whole directory again once a day. Any
 * difference and the directory is read from the chain alone, as without an indexer. So a lying indexer cannot make a
 * payer encrypt to keys the recipient did not register: it can only leave out a registration (an address then reads as
 * not registered, or with the keys it registered before, until the next check).
 *
 * Without one: the vault's `KeysRegistered` events, from the RPC for a short stretch, from /events for a long one (the
 * first read), checked the same way when the indexer served them. Read incrementally, from the last block read.
 */
export class KeyDirectory {
  private keys = new Map<string, RegisteredKeys>();
  /** The first block not read yet. */
  private next: bigint;
  private readAt = 0;
  private updating?: Promise<void>;
  /** The served directory: how many registrations were taken from it, through which block, and when all were checked. */
  private served?: { count: number; through: bigint; checkedAt: number };
  /** Whether the indexer serves /v2/keys; false once it did not, or once what it served did not check out. */
  private useServed?: boolean;

  constructor(
    private readonly client: PublicClient,
    private readonly vault: Address,
    private readonly deployBlock: bigint,
  ) {
    this.next = deployBlock;
  }

  /** The keys `owner` registered last, or undefined if it has none (as far as the events read show). */
  get(owner: Address): RegisteredKeys | undefined {
    return this.keys.get(owner.toLowerCase());
  }

  /** How many addresses have registered keys. */
  get size(): number {
    return this.keys.size;
  }

  /**
   * `get` after an update when the last one is older than `maxAgeMs`, or a few seconds old and `owner` was not found in
   * it (it may have registered since). The update reads every address's registrations, whichever `owner` is. From the
   * served directory, an address still not found is looked for in the blocks after it, read from the RPC in bulk: a
   * registration made in the last few blocks.
   */
  async lookup(owner: Address, indexerUrl?: string, maxAgeMs = KEY_DIRECTORY_MAX_AGE_MS): Promise<RegisteredKeys | undefined> {
    const age = Date.now() - this.readAt;
    const missing = !this.get(owner);
    if (age > maxAgeMs || (missing && age > MISSING_RETRY_MS)) {
      await this.update(indexerUrl);
      if (!this.get(owner) && this.served && this.useServed) await this.readRecent();
    }
    return this.get(owner);
  }

  /** Reads the registrations since the last update. Concurrent calls share one read. */
  update(indexerUrl?: string): Promise<void> {
    this.updating ??= this.read(indexerUrl).finally(() => (this.updating = undefined));
    return this.updating;
  }

  private async read(indexerUrl?: string): Promise<void> {
    if (indexerUrl && this.useServed !== false) {
      try {
        if (await this.readServed(indexerUrl)) {
          this.readAt = Date.now();
          return;
        }
      } catch (e) {
        // An indexer that does not serve the directory: its events, as before. One that is down: the chain, this time.
        if (e instanceof RecordsUnavailable) this.useServed = false;
      }
    }
    await this.readEvents(indexerUrl);
  }

  /**
   * The served directory: the whole of it the first time (the newest epoch's snapshot, then /v2/keys after it), the
   * registrations after the last read later. True when it was taken; false when it did not check out against the vault,
   * in which case the directory is read from the chain alone from then on.
   */
  private async readServed(url: string): Promise<boolean> {
    const base = url.replace(/\/$/, "");
    const first = !this.served;
    let entries: KeyEntry[] = [];
    let from = this.served?.count ?? 0;
    if (first) {
      const manifest = await fetchManifest(base);
      const snap = [...manifest.epochs].reverse().find((e) => e.keys.count > 0);
      if (snap) {
        const res = await fetch(`${base}/v2/epoch/${snap.keys.file}`, { signal: fetchSignal("file") });
        if (!res.ok) throw new Error(`indexer: HTTP ${res.status}`);
        const bytes = new Uint8Array(await res.arrayBuffer());
        if ((await sha256Of(bytes)) !== snap.keys.sha256.toLowerCase()) throw new Error("key snapshot: not the file the manifest names");
        const file = decodeKeys(bytes);
        if (file.from !== 0 || file.entries.length !== snap.keys.count) throw new Error("key snapshot: not the directory's start");
        entries = file.entries;
        from = entries.length;
      }
    }
    const res = await fetch(`${base}/v2/keys?from=${from}`, { signal: fetchSignal() });
    if (res.status === 404) throw new RecordsUnavailable("no /v2/keys");
    if (!res.ok) throw new Error(`indexer: HTTP ${res.status}`);
    if (!(res.headers.get("content-type") ?? "").includes("application/octet-stream")) throw new RecordsUnavailable("not a key directory");
    const rest = decodeKeys(new Uint8Array(await res.arrayBuffer()));
    if (rest.from !== from) throw new Error("key directory: not the registrations asked for");
    // A directory complete through an earlier block than the last one read: an indexer that went back. Read it whole.
    if (this.served && rest.through < this.served.through) {
      this.served = undefined;
      this.keys = new Map();
      return this.readServed(url);
    }
    entries = [...entries, ...rest.entries];
    const updated = first ? new Map<string, RegisteredKeys>() : new Map(this.keys);
    for (const e of entries) updated.set(e.owner.toLowerCase(), { opk: e.opk, viewKey: e.viewKey });
    // A later read covers the blocks after the last one: an indexer that left out a registration there (an address that
    // registered other keys) would keep the old keys in use, and a payment to them may never reach the recipient. So a
    // short stretch is compared with every KeysRegistered event of those blocks, read from the RPC unfiltered (it names
    // no address); a long one, and every read the first time and once a day, checks every address against the vault.
    const short = !first && rest.through - this.served!.through <= INDEXER_MIN_BLOCKS;
    const full = first || !short || Date.now() - this.served!.checkedAt > KEY_DIRECTORY_FULL_CHECK_MS;
    if (short && !full && !(await this.matchesEvents(rest.entries, this.served!.through + 1n, rest.through))) {
      this.useServed = false;
      this.served = undefined;
      await this.readEvents(undefined, true);
      return true;
    }
    // Every address the first time, after a long stretch and once a day; otherwise those of the new registrations, which
    // the events above already showed complete. All at the directory's block.
    const owners = full ? [...updated.keys()] : [...new Set(rest.entries.map((e) => e.owner.toLowerCase()))];
    if (!(await this.matchesVault(updated, owners, rest.through))) {
      this.useServed = false;
      this.served = undefined;
      await this.readEvents(undefined, true);
      return true;
    }
    this.keys = updated;
    this.useServed = true;
    this.served = { count: from + rest.entries.length, through: rest.through, checkedAt: full ? Date.now() : this.served!.checkedAt };
    if (rest.through + 1n > this.next) this.next = rest.through + 1n;
    return true;
  }

  /** The registrations after the served directory's block, from the RPC in bulk: a few blocks, every address's. */
  private async readRecent() {
    const head = await this.client.getBlockNumber({ cacheTime: 0 });
    if (head < this.next) return;
    const logs = await rpcVaultLogs(this.client, this.vault, this.next, ["KeysRegistered"], head);
    apply(this.keys, logs);
    this.next = head + 1n;
  }

  /**
   * The vault's KeysRegistered events since the last read: from the RPC, or for a long stretch (the first read) from the
   * indexer's /events, checked against the vault. With `whole`, the whole history from the chain alone.
   */
  private async readEvents(indexerUrl?: string, whole = false): Promise<void> {
    const head = await this.client.getBlockNumber({ cacheTime: 0 });
    if (whole) {
      const fresh = new Map<string, RegisteredKeys>();
      apply(fresh, await rpcVaultLogs(this.client, this.vault, this.deployBlock, ["KeysRegistered"], head));
      this.keys = fresh;
      this.next = head + 1n;
      this.readAt = Date.now();
      return;
    }
    if (head < this.next) {
      this.readAt = Date.now();
      return;
    }
    const logs: VaultLog[] = [];
    let from = this.next;
    let fromIndexer = false;
    // The indexer only for a long stretch (the first read): a short one costs a few eth_getLogs and needs no check.
    if (indexerUrl && head - this.next > INDEXER_MIN_BLOCKS) {
      try {
        const served = await indexerVaultLogs(indexerUrl, this.next, ["KeysRegistered"]);
        if (served.head > from) {
          logs.push(...served.logs.filter((l) => l.blockNumber <= head));
          from = served.head;
          fromIndexer = true;
        }
      } catch {
        // Indexer down or unreachable: the chain alone is slower but enough.
      }
    }
    logs.push(...(await rpcVaultLogs(this.client, this.vault, from, ["KeysRegistered"], head)));
    const updated = new Map(this.keys);
    apply(updated, logs);
    if (fromIndexer && !(await this.matchesVault(updated, [...updated.keys()], head))) {
      // Something the indexer served is not what the vault holds: the whole history again, from the chain alone.
      return this.readEvents(undefined, true);
    }
    this.keys = updated;
    this.next = head + 1n;
    this.readAt = Date.now();
  }

  /**
   * Whether `entries` are exactly the vault's KeysRegistered events of blocks `from`..`to`, in chain order, read from the
   * RPC for every address: none left out, none added, none changed.
   */
  private async matchesEvents(entries: readonly KeyEntry[], from: bigint, to: bigint): Promise<boolean> {
    if (to < from) return entries.length === 0;
    const logs = (await rpcVaultLogs(this.client, this.vault, from, ["KeysRegistered"], to))
      .filter((l) => l.kind === "KeysRegistered")
      .sort((a, b) => (a.blockNumber === b.blockNumber ? a.logIndex - b.logIndex : a.blockNumber < b.blockNumber ? -1 : 1));
    if (logs.length !== entries.length) return false;
    return logs.every((l, i) => {
      const e = entries[i]!;
      return (
        getAddress(l.args.owner as string).toLowerCase() === e.owner.toLowerCase() &&
        BigInt(l.args.opk) === e.opk &&
        (l.args.viewKey as string).toLowerCase() === e.viewKey.toLowerCase()
      );
    });
  }

  /** Whether each of `owners` holds the keys `keys` gives it in the vault at `block`, read in bulk. */
  private async matchesVault(keys: Map<string, RegisteredKeys>, owners: string[], block: bigint): Promise<boolean> {
    const batches: string[][] = [];
    for (let from = 0; from < owners.length; from += CHECK_BATCH) batches.push(owners.slice(from, from + CHECK_BATCH));
    let ok = true;
    let next = 0;
    const worker = async () => {
      while (ok && next < batches.length) {
        const batch = batches[next++]!;
        const results = await this.client.multicall({
          contracts: batch.map((owner) => ({ address: this.vault, abi: privateVaultAbi, functionName: "keysOf", args: [owner as Address] }) as const),
          allowFailure: false,
          blockNumber: block,
          multicallAddress: MULTICALL3_ADDRESS,
        });
        for (let i = 0; i < batch.length; i++) {
          const [opk, viewKey] = results[i] as readonly [bigint, Hex];
          const want = keys.get(batch[i]!);
          if (!want || opk !== want.opk || viewKey.toLowerCase() !== want.viewKey.toLowerCase()) ok = false;
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(CHECK_CONCURRENCY, batches.length) }, worker));
    return ok;
  }
}

/** The last registration of each address in `logs`, in chain order, into `keys`. */
function apply(keys: Map<string, RegisteredKeys>, logs: readonly VaultLog[]): void {
  const sorted = logs
    .filter((l) => l.kind === "KeysRegistered")
    .sort((a, b) => (a.blockNumber === b.blockNumber ? a.logIndex - b.logIndex : a.blockNumber < b.blockNumber ? -1 : 1));
  for (const l of sorted) keys.set(getAddress(l.args.owner as string).toLowerCase(), { opk: BigInt(l.args.opk), viewKey: l.args.viewKey as Hex });
}
