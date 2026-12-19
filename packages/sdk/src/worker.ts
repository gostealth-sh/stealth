import type { CompiledCircuit } from "@noir-lang/noir_js";
import { blockTimeCache, blockTimeKey } from "./events.js";
import { bytesToHex, createPublicClient, http, type Address, type PublicClient } from "viem";
import { initHash } from "./hash.js";
import type { PrivacyKeys } from "./keys.js";
import { SnapshotTree, UnreadTree, type TreeSnapshot } from "./merkle.js";
import type { OwnedNote } from "./note.js";
import { TransactProver, type Prover, type Proof } from "./prover.js";
import { IndexedDbStore, MemoryStore, type KeyValueStore } from "./storage.js";
import type { StreamBlock } from "./stream.js";
import { snapshots, type ScanResult } from "./vault-state.js";
import { VaultSync, type SyncOutcome } from "./vault-sync.js";

/**
 * The vault's state, Merkle trees and proofs in a Web Worker, so that the page stays responsive while they run: the
 * worker keeps the wallet's view of the vault (vault-sync.ts) from one refresh to the next, applies what is new, and
 * answers with results only (notes, balances, history, and each tree's root with the paths of the wallet's notes),
 * never the events or the trees' levels. A proof takes seconds of WASM.
 *
 * In the worker, `serveWorker()` (worker-entry.ts does it) answers requests. On the page, a `PrivacyWorker` sends them,
 * and a `PrivacyClient` given one (`client.worker = …`) scans and proves through it; everything else (keys, signatures,
 * the bundler) stays on the page. See the README for the wiring.
 */

/** What a worker and a page talk through: a Worker, a worker's global scope, or a MessagePort. */
export interface MessagePortLike {
  postMessage(message: unknown): void;
  addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
}

/**
 * A Web Worker as the page holds it: a PrivacyWorker given one hears of its failures (an error it did not catch, a
 * message it could not read) and terminates it.
 */
export interface WorkerLike {
  postMessage(message: unknown): void;
  addEventListener(type: "message" | "error" | "messageerror", listener: (event: { data?: unknown }) => void): void;
  terminate(): void;
}

/** A request the worker will never answer: it failed, or was terminated. */
export class PrivacyWorkerStopped extends Error {
  constructor(message = "The privacy worker stopped before it answered.", options?: { cause?: unknown }) {
    super(message, options);
    this.name = "PrivacyWorkerStopped";
  }
}

/** Whether `e` is a `PrivacyWorkerStopped`, also one that crossed a realm (by its name). */
export function isPrivacyWorkerStopped(e: unknown): boolean {
  return e instanceof PrivacyWorkerStopped || (e instanceof Error && e.name === "PrivacyWorkerStopped");
}

/** Where the worker keeps a view's cache: IndexedDB (the page's database, opened in the worker), or memory. */
export type WorkerStore = { kind: "indexeddb"; dbName: string; storeName: string } | { kind: "memory" };

/** Which view of the vault a request is about, and how the worker reaches the chain and the indexer for it. */
export interface WorkerVault {
  rpcUrl: string;
  chainId: number;
  vault: Address;
  fromBlock: bigint;
  indexerUrl?: string;
  /** The key sets tried on every leaf; none for the events alone (a payment link's status before activation). */
  keys: PrivacyKeys[];
  store: WorkerStore;
}

/** What a request asks of a view (see `VaultSync`). */
export type VaultAction =
  | { action: "restore"; now?: number }
  | { action: "sync"; balanceOf?: Address; verify?: boolean; now?: number }
  | { action: "push"; block: StreamBlock; now?: number }
  | { action: "everPaid"; keySets: PrivacyKeys[] };

type Request =
  | ({ op: "vault" } & WorkerVault & VaultAction)
  | ({ op: "release" } & WorkerVault)
  | { op: "ping" }
  | { op: "prover"; circuit: CompiledCircuit; crsBaseUrl?: string; srsSize?: number }
  | { op: "prove"; prover: number; witness: Record<string, unknown> }
  | { op: "destroy"; prover: number };

/** A key set's results as they cross: the trees apart, as their roots and the paths of the wallet's unspent notes. */
type SentResult = Omit<ScanResult, "tree" | "trees">;
type SentTree = TreeSnapshot | { size: number };
/**
 * The results as they cross, with the block times of their history's blocks (Unix milliseconds) that the worker knows:
 * it reads the events, and the page's own `blockTimeCache` never sees them.
 */
interface SentResults {
  results: SentResult[];
  trees: SentTree[];
  times?: [bigint, number][];
}
interface SentOutcome extends SentResults {
  publicBalance?: bigint;
  through: bigint;
  verified: boolean;
}

type Message = { id: number } & Request;
type Answer = { id: number; ok: true; value: unknown } | { id: number; ok: false; error: { name: string; message: string } };

/**
 * The results without their trees, and every tree once (all key sets share them): its root with the paths the unspent
 * notes need, or, unhashed (a restored cache), its size alone. With them, the times of their history's blocks that the
 * events gave the worker.
 */
function send(vault: Address, results: ScanResult[], hashed = true): SentResults {
  const times = new Map<bigint, number>();
  for (const r of results) {
    for (const e of r.history) {
      const at = blockTimeCache.get(blockTimeKey(vault, e.block));
      if (at !== undefined) times.set(e.block, at);
    }
  }
  return { results: results.map(({ tree: _t, trees: _ts, ...rest }) => rest), trees: snapshots(results, hashed), ...(times.size > 0 && { times: [...times] }) };
}

/**
 * The results as the page uses them: the trees rebuilt from their snapshots, without hashing. The block times that came
 * with them are kept in the page's `blockTimeCache`, where the client reads a history's times.
 */
function received(vault: Address, o: SentResults): ScanResult[] {
  for (const [block, at] of o.times ?? []) blockTimeCache.set(blockTimeKey(vault, block), at);
  const trees = o.trees.map((t) => ("root" in t ? new SnapshotTree(t) : new UnreadTree(t.size)));
  return o.results.map((r) => ({ ...r, trees, tree: trees[trees.length - 1]! }));
}

/**
 * The most views of the vault a worker keeps: the wallet's own, and a few of payment links and private addresses at
 * once. Beyond it, the one used least recently is dropped; it is read again from its cache if asked for again.
 */
export const WORKER_MAX_VIEWS = 8;

/** What `serveWorker` gives back: how many views it holds now. */
export interface ServedWorker {
  views(): number;
}

/**
 * Answers a page's requests in a worker. `scope` is the worker's global scope by default. `options` replace how it
 * reaches the chain, keeps caches and makes provers (tests do).
 */
export function serveWorker(
  scope: MessagePortLike = globalThis as unknown as MessagePortLike,
  options: {
    publicClient?: (rpcUrl: string) => PublicClient;
    createProver?: (circuit: CompiledCircuit, opts: { crsBaseUrl?: string; srsSize?: number }) => Promise<Prover>;
    store?: (s: WorkerStore) => KeyValueStore;
  } = {},
): ServedWorker {
  const clients = new Map<string, PublicClient>();
  const clientFor = (url: string) => {
    let c = clients.get(url);
    if (!c) {
      c = options.publicClient?.(url) ?? createPublicClient({ transport: http(url) });
      clients.set(url, c);
    }
    return c;
  };
  const stores = new Map<string, KeyValueStore>();
  const storeFor = (s: WorkerStore) => {
    const k = s.kind === "indexeddb" ? `${s.dbName}/${s.storeName}` : "memory";
    let store = stores.get(k);
    if (!store) {
      store = options.store?.(s) ?? (s.kind === "indexeddb" && globalThis.indexedDB ? new IndexedDbStore(s.dbName, s.storeName) : new MemoryStore());
      stores.set(k, store);
    }
    return store;
  };
  // One view per vault and key sets, until the page releases it or WORKER_MAX_VIEWS newer ones push it out.
  const views = new Map<string, VaultSync>();
  const viewKey = (m: WorkerVault) =>
    [m.rpcUrl, m.chainId, m.vault.toLowerCase(), m.fromBlock, m.indexerUrl ?? "", ...m.keys.map((x) => bytesToHex(x.viewPrivateKey))].join("|");
  const viewFor = (m: WorkerVault) => {
    const k = viewKey(m);
    let v = views.get(k);
    if (v) views.delete(k);
    else v = new VaultSync({ client: clientFor(m.rpcUrl), vault: m.vault, fromBlock: m.fromBlock, indexerUrl: m.indexerUrl, owner: { chainId: m.chainId, vault: m.vault, keys: m.keys }, store: storeFor(m.store) });
    // Last in the map: the most recently used.
    views.set(k, v);
    while (views.size > WORKER_MAX_VIEWS) views.delete(views.keys().next().value!);
    return v;
  };
  const provers = new Map<number, Prover>();
  let nextProver = 1;
  const createProver = options.createProver ?? ((circuit, opts) => TransactProver.create(circuit, opts));

  const outcome = (vault: Address, o: SyncOutcome): SentOutcome => ({ ...send(vault, o.results), ...(o.publicBalance !== undefined && { publicBalance: o.publicBalance }), through: o.through, verified: o.verified });

  const handle = async (m: Request): Promise<unknown> => {
    switch (m.op) {
      case "vault": {
        await initHash();
        const view = viewFor(m);
        switch (m.action) {
          case "restore": {
            const r = await view.restore(m.now);
            return r && send(m.vault, r, false);
          }
          case "sync":
            return outcome(m.vault, await view.sync({ balanceOf: m.balanceOf, verify: m.verify, now: m.now }));
          case "push": {
            const o = await view.push(m.block, m.now);
            return o === "gap" ? o : outcome(m.vault, o);
          }
          case "everPaid":
            return view.everPaid(m.keySets);
        }
        return undefined;
      }
      case "release":
        views.delete(viewKey(m));
        return undefined;
      case "ping":
        return true;
      case "prover": {
        const prover = await createProver(m.circuit, { crsBaseUrl: m.crsBaseUrl, srsSize: m.srsSize });
        const id = nextProver++;
        provers.set(id, prover);
        return id;
      }
      case "prove": {
        const prover = provers.get(m.prover);
        if (!prover) throw new Error("This prover was destroyed.");
        return prover.prove(m.witness);
      }
      case "destroy": {
        await provers.get(m.prover)?.destroy();
        provers.delete(m.prover);
        return undefined;
      }
    }
  };

  scope.addEventListener("message", (event) => {
    const m = event.data as Message;
    if (typeof m?.id !== "number" || typeof m.op !== "string") return;
    handle(m).then(
      (value) => scope.postMessage({ id: m.id, ok: true, value } satisfies Answer),
      (e: unknown) =>
        scope.postMessage({
          id: m.id,
          ok: false,
          error: { name: e instanceof Error ? e.name : "Error", message: e instanceof Error ? e.message : String(e) },
        } satisfies Answer),
    );
  });
  return { views: () => views.size };
}

/** What the page's side of a view gives back: as `VaultSync`'s, the trees rebuilt from their snapshots. */
export interface WorkerOutcome extends Omit<SyncOutcome, "results"> {
  results: ScanResult[];
}

/**
 * The page's side of a worker that runs `serveWorker`: the vault's views and provers that run there. Give it to a
 * PrivacyClient as `client.worker`. `rpcUrl` is the RPC the worker reads the vault through: the same as the page's.
 *
 * Given a Worker itself (see `WorkerLike`), it handles the worker's failure: the requests waiting fail with
 * `PrivacyWorkerStopped`, the worker is terminated, `onFailure` is called once, and every later request fails at once. A
 * PrivacyClient then goes on without it. `ready` tells whether a new worker answers; `terminate` stops it.
 */
export class PrivacyWorker {
  private nextId = 1;
  private readonly pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  /** Why it stopped, once it did. */
  private stoppedBy?: PrivacyWorkerStopped;

  constructor(
    private readonly port: MessagePortLike | WorkerLike,
    readonly rpcUrl: string,
    private readonly opts: { onFailure?: (event: unknown) => void } = {},
  ) {
    // A Worker's own failures; a MessagePort has none of these events.
    if (typeof (port as WorkerLike).terminate === "function") {
      const failed = (event: unknown) => {
        if (this.stop(new PrivacyWorkerStopped(undefined, { cause: event }))) this.opts.onFailure?.(event);
      };
      (port as WorkerLike).addEventListener("error", failed);
      (port as WorkerLike).addEventListener("messageerror", failed);
    }
    port.addEventListener("message", (event) => {
      const a = event.data as Answer;
      const p = typeof a?.id === "number" ? this.pending.get(a.id) : undefined;
      if (!p) return;
      this.pending.delete(a.id);
      if (a.ok) p.resolve(a.value);
      else {
        const e = new Error(a.error.message);
        e.name = a.error.name;
        p.reject(e);
      }
    });
  }

  /** Whether it stopped: failed, or terminated. */
  get stopped(): boolean {
    return this.stoppedBy !== undefined;
  }

  /** Stops it: the requests waiting fail with `reason`, and a Worker is terminated. False when it had stopped already. */
  private stop(reason: PrivacyWorkerStopped): boolean {
    if (this.stoppedBy) return false;
    this.stoppedBy = reason;
    try {
      (this.port as Partial<WorkerLike>).terminate?.();
    } catch {
      // Terminated already.
    }
    const waiting = [...this.pending.values()];
    this.pending.clear();
    for (const p of waiting) p.reject(reason);
    return true;
  }

  /** Stops the worker: what waits for it fails with `PrivacyWorkerStopped`, and nothing more is sent to it. */
  terminate(): void {
    this.stop(new PrivacyWorkerStopped("The privacy worker was stopped."));
  }

  /**
   * Whether the worker answers within `timeoutMs`: a new one answers once its module has loaded. One that does not is
   * terminated.
   */
  async ready(timeoutMs = 20_000): Promise<boolean> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<false>((resolve) => {
      timer = setTimeout(() => resolve(false), timeoutMs);
    });
    const answered = await Promise.race([this.call<boolean>({ op: "ping" }).then((v) => v === true, () => false), late]);
    clearTimeout(timer);
    if (!answered) this.terminate();
    return answered;
  }

  private call<T>(request: Request): Promise<T> {
    if (this.stoppedBy) return Promise.reject(this.stoppedBy);
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      try {
        this.port.postMessage({ id, ...request });
      } catch (e) {
        // A request that cannot be sent (one the structured clone refuses): this one fails, the worker goes on.
        this.pending.delete(id);
        reject(e as Error);
      }
    });
  }

  /** The kept cache's results of a view, with no request; undefined when nothing is kept. */
  async restore(v: Omit<WorkerVault, "rpcUrl">, now?: number): Promise<ScanResult[] | undefined> {
    const a = await this.call<SentResults | undefined>({ op: "vault", rpcUrl: this.rpcUrl, ...v, action: "restore", now });
    return a && received(v.vault, a);
  }

  /** `VaultSync.sync` in the worker. */
  async sync(v: Omit<WorkerVault, "rpcUrl">, o: { balanceOf?: Address; verify?: boolean; now?: number } = {}): Promise<WorkerOutcome> {
    const a = await this.call<SentOutcome>({ op: "vault", rpcUrl: this.rpcUrl, ...v, action: "sync", ...o });
    return { ...a, results: received(v.vault, a) };
  }

  /** `VaultSync.push` in the worker: the block's events cross, nothing else. */
  async push(v: Omit<WorkerVault, "rpcUrl">, block: StreamBlock, now?: number): Promise<WorkerOutcome | "gap"> {
    const a = await this.call<SentOutcome | "gap">({ op: "vault", rpcUrl: this.rpcUrl, ...v, action: "push", block, now });
    return a === "gap" ? a : { ...a, results: received(v.vault, a) };
  }

  /** `VaultSync.everPaid` in the worker. */
  everPaid(v: Omit<WorkerVault, "rpcUrl">, keySets: PrivacyKeys[]): Promise<{ note: OwnedNote; spent: boolean }[][]> {
    return this.call({ op: "vault", rpcUrl: this.rpcUrl, ...v, action: "everPaid", keySets });
  }

  /** Drops a view the worker keeps (a payment link's, a private address's) once the page is done with it. */
  async release(v: Omit<WorkerVault, "rpcUrl">): Promise<void> {
    await this.call<void>({ op: "release", rpcUrl: this.rpcUrl, ...v });
  }

  /** A prover of `circuit` in the worker. `crsBaseUrl` and `srsSize` as for `TransactProver.create`, which the worker calls. */
  async prover(circuit: CompiledCircuit, opts: { crsBaseUrl?: string; srsSize?: number }): Promise<Prover> {
    const id = await this.call<number>({ op: "prover", circuit, crsBaseUrl: opts.crsBaseUrl, srsSize: opts.srsSize });
    return {
      prove: (witness) => this.call<Proof>({ op: "prove", prover: id, witness }),
      destroy: () => this.call<void>({ op: "destroy", prover: id }),
    };
  }
}
