import { bytesToHex, hexToBytes, type Address, type Hex } from "viem";
import { ciphertextHeader, tryDecryptNote, viewTag, type SpendMemo } from "./encryption.js";
import type { VaultLog } from "./events.js";
import { FIELD } from "./field.js";
import { noteCommitment, noteNullifier, noteStub } from "./hash.js";
import { buildHistory, type HistoryEntry, type OwnedEvent, type SpendRecord } from "./history.js";
import type { PrivacyKeys } from "./keys.js";
import { IncrementalTree, SnapshotTree, UnreadTree, type TreeSnapshot, type TreeState, type TreeView } from "./merkle.js";
import type { OwnedNote } from "./note.js";
import type { LineageNote } from "./provenance.js";

/**
 * What a wallet holds of the vault between blocks (docs/bnb/indexing-plan.md, 5.5): the trees as frontiers with the
 * witnesses of its own leaves, the spent nullifiers, the exits and swaps by id, its own notes and history, and each
 * leaf's public data for other keys (payment links). Events are applied once, as they come, in whole blocks: a refresh
 * that brings nothing new costs nothing, and one that brings a block costs that block. A tail of unconfirmed blocks is
 * applied after `mark()` and taken back by `rollback()`, so that a block that changed is applied again as it is now.
 */

/** A scan's result for one set of keys. */
export interface ScanResult {
  /** The current tree (the last of `trees`). */
  tree: TreeView;
  /** Every tree so far: the contract starts a new one when one fills up. */
  trees: TreeView[];
  /** Our notes that are not spent yet, of every asset. */
  notes: OwnedNote[];
  /** The private BNB balance, in wei: the sum of the BNB notes. */
  balance: bigint;
  /** The private balance per asset (0n = BNB, otherwise the token's address as a bigint). BNB is always there. */
  balances: Map<bigint, bigint>;
  /** Everything that happened to our notes, newest first (see history.ts). */
  history: HistoryEntry[];
  /** Every note of ours of the first tree, spent or not, as a provenance proof names them (see provenance.ts). */
  lineage: LineageNote[];
}

/** Which leaves were each key set's in an earlier scan, up to `block`: they need no trial decryption again. */
export interface KnownLeaves {
  block: bigint;
  /** Per key set, in the scan's order: `${tree}:${index}` of each leaf that is one of its notes, spent or not. */
  owned: string[][];
}

/** One leaf's public data, and how the note came about. */
export interface LeafRecord {
  block: bigint;
  logIndex: number;
  txHash: Hex;
  tree: number;
  index: number;
  commitment: bigint;
  source: OwnedEvent["source"];
  shieldedBy?: Address;
  /** A shield's amount and asset, from its Shielded or TokenShielded event. */
  shield?: { amount: bigint; asset: bigint };
  /** A swap's end: its id, and what it gave back (SwapSettled or SwapRefunded). */
  swap?: { id: bigint; amount: bigint; asset: bigint };
  /** The ciphertext the note is read from: the leaf's own, or, for a swap's note, its record's. */
  ciphertext?: Hex;
}

/**
 * Whether `leaf` is a note of `keys`, read as the vault wrote it: the ciphertext decrypted, a shield's or a swap's amount
 * and asset taken from its event, and the commitment recomputed, so a ciphertext cannot claim another amount or asset.
 */
export function tryLeaf(leaf: LeafRecord, keys: PrivacyKeys): (OwnedNote & { memo?: SpendMemo }) | null {
  if (!leaf.ciphertext) return null;
  const pt = tryDecryptNote(keys.viewPrivateKey, hexToBytes(leaf.ciphertext));
  if (!pt) return null;
  // A swap's note: the event says what came back, which only the end of the swap could know.
  const shares = leaf.swap ? leaf.swap.amount : pt.shares === 0n && leaf.shield ? leaf.shield.amount : pt.shares;
  const asset = leaf.swap ? leaf.swap.asset : pt.asset || (leaf.shield?.asset ?? 0n);
  // A ciphertext says whatever its writer wants, and anyone can write to a public view key. The hash refuses values
  // outside the field, and one such note must not stop the scan.
  if (pt.rho >= FIELD || pt.r >= FIELD || shares >= FIELD || asset >= FIELD) return null;
  const note: OwnedNote = {
    opk: keys.opk,
    rho: pt.rho,
    r: pt.r,
    shares,
    asset,
    index: leaf.index,
    tree: leaf.tree,
    nk: keys.nk,
    createdBlock: leaf.block,
    createdLogIndex: leaf.logIndex,
  };
  return noteCommitment(noteStub(note.opk, note.rho, note.r), shares, asset) === leaf.commitment ? { ...note, memo: pt.memo } : null;
}

/** PKCS #8 header of a raw X25519 private key (RFC 8410), for WebCrypto. */
const X25519_PKCS8 = hexToBytes("0x302e020100300506032b656e04220420");
/** Leaves derived at once: bounds the promises in flight. */
const TAG_BATCH = 512;

/**
 * For each ciphertext, which key sets' view tag it matches, with WebCrypto's X25519; undefined where the platform has
 * none (every pair is then tried in full). A pair whose secret cannot be derived (a low-order point) never matches, as
 * tryDecryptNote reads it.
 */
export async function tagMatches(ciphertexts: (Hex | undefined)[], keySets: PrivacyKeys[]): Promise<boolean[][] | undefined> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || keySets.length === 0) return undefined;
  if (ciphertexts.length === 0) return [];
  let privs: CryptoKey[];
  try {
    privs = await Promise.all(
      keySets.map((k) => subtle.importKey("pkcs8", new Uint8Array([...X25519_PKCS8, ...k.viewPrivateKey]), { name: "X25519" }, false, ["deriveBits"])),
    );
  } catch {
    return undefined;
  }
  const out: boolean[][] = [];
  for (let from = 0; from < ciphertexts.length; from += TAG_BATCH) {
    const batch = ciphertexts.slice(from, from + TAG_BATCH);
    const rows = await Promise.all(
      batch.map(async (c) => {
        const none = keySets.map(() => false);
        const header = c ? ciphertextHeader(hexToBytes(c)) : undefined;
        if (!header) return none;
        let pub: CryptoKey;
        try {
          pub = await subtle.importKey("raw", new Uint8Array(header.ephPub), { name: "X25519" }, false, []);
        } catch {
          return none;
        }
        return Promise.all(
          privs.map(async (priv) => {
            try {
              return viewTag(new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pub } as never, priv, 256))) === header.tag;
            } catch {
              return false;
            }
          }),
        );
      }),
    );
    out.push(...rows);
  }
  return out;
}

/** A note of ours, with its nullifier. */
interface Held {
  note: OwnedNote;
  nullifier: bigint;
}

/** One set of keys' share of the state. */
interface Mine {
  owned: OwnedEvent[];
  held: Held[];
  records: SpendRecord[];
  lineage: LineageNote[];
  /** `${tree}:${index}` of each of its leaves, and the block of each. */
  positions: { at: string; block: bigint }[];
}

/** An empty-ciphertext note that no shield and no recorded swap of its transaction explains. */
export interface UnexplainedNote {
  key: string;
  block: bigint;
}

/** What `mark` keeps to put the state back. */
interface Mark {
  trees: IncrementalTree[];
  leaves: number;
  unexplained: number;
  logs: number;
  mine: { owned: number; held: number; records: number; lineage: number; positions: number }[];
  undo: (() => void)[];
  block: bigint;
}

const key = (e: VaultLog) => `${e.transactionHash}:${e.args.index}`;

export class VaultState {
  /** The last block applied outside a tail; -1 before any. */
  block = -1n;
  /** The events applied outside a tail, in chain order: what a cache keeps. */
  readonly logs: VaultLog[] = [];
  trees: IncrementalTree[] = [new IncrementalTree()];
  readonly leaves: LeafRecord[] = [];
  readonly unexplained: UnexplainedNote[] = [];
  private readonly spentBy = new Map<bigint, VaultLog>();
  private readonly exitCreated = new Map<bigint, VaultLog>();
  private readonly exitPaid = new Map<bigint, VaultLog>();
  private readonly exitStops = new Map<bigint, VaultLog[]>();
  private readonly swapRecorded = new Map<bigint, VaultLog>();
  private readonly swapEnded = new Map<bigint, VaultLog>();
  private readonly mine: Mine[];
  private markAt?: Mark;
  /** Notes other keys found, by their view key: where each stopped, and what it found (see `everPaid`). */
  private readonly paidTo = new Map<string, { upTo: number; found: Held[] }>();

  constructor(readonly keySets: PrivacyKeys[]) {
    this.mine = keySets.map(() => ({ owned: [], held: [], records: [], lineage: [], positions: [] }));
  }

  /** Whether a tail is applied (see `mark`). */
  get marked(): boolean {
    return this.markAt !== undefined;
  }

  /** The root of the current tree. */
  root(): bigint {
    return this.trees[this.trees.length - 1]!.root();
  }

  /**
   * Applies `logs`, whole blocks in chain order after the last applied. Outside a tail they are kept (`logs`) and `block`
   * moves to `through`. With `known`, a leaf up to its block is tried only with the key sets it was found to be one of.
   */
  async apply(logs: VaultLog[], through?: bigint, known?: KnownLeaves): Promise<void> {
    const sorted = [...logs].sort((a, b) => (a.blockNumber === b.blockNumber ? a.logIndex - b.logIndex : a.blockNumber < b.blockNumber ? -1 : 1));
    const shields = new Map<string, { amount: bigint; from: Address; asset: bigint }>();
    const swapNotes = new Map<string, { id: bigint; amount: bigint; asset: bigint }>();
    const recordedHere = new Set<bigint>();
    for (const e of sorted) {
      const a = e.args;
      switch (e.kind) {
        case "Shielded":
        case "TokenShielded":
          shields.set(key(e), { amount: a.amount as bigint, from: a.from as Address, asset: e.kind === "TokenShielded" ? BigInt(a.token as string) : 0n });
          break;
        case "SwapRecorded":
          this.put(this.swapRecorded, a.id as bigint, e);
          recordedHere.add(a.id as bigint);
          break;
        case "SwapSettled":
        case "SwapRefunded": {
          const settled = e.kind === "SwapSettled";
          this.put(this.swapEnded, a.id as bigint, e);
          swapNotes.set(key(e), { id: a.id as bigint, amount: (settled ? a.out : a.amountIn) as bigint, asset: BigInt((settled ? a.assetOut : a.assetIn) as string) });
          break;
        }
        case "NullifierSpent":
          this.put(this.spentBy, a.nullifier as bigint, e);
          break;
        case "ExitCreated":
        case "TokenExitCreated":
          this.put(this.exitCreated, a.exitId as bigint, e);
          break;
        case "ExitPaid":
        case "TokenExitPaid":
          this.put(this.exitPaid, a.exitId as bigint, e);
          break;
        case "ExitStopped":
        case "ExitResumed":
          this.put(this.exitStops, a.exitId as bigint, [...(this.exitStops.get(a.exitId as bigint) ?? []), e]);
          break;
      }
    }

    // The leaves, with the trees' ends, and which key sets may own each.
    const items = sorted.filter((e) => e.kind === "NoteAdded" || e.kind === "TreeCompleted");
    const knownSets = known && known.owned.length === this.keySets.length ? known.owned.map((o) => new Set(o)) : undefined;
    const isKnown = (e: VaultLog) => knownSets !== undefined && e.blockNumber <= known!.block;
    const ciphertextOf = (e: VaultLog) => {
      const swap = swapNotes.get(key(e));
      return swap ? (this.swapRecorded.get(swap.id)?.args.ciphertext as Hex | undefined) : (e.args.ciphertext as Hex);
    };
    const fresh = items.filter((e) => e.kind === "NoteAdded" && !isKnown(e));
    const candidates = await tagMatches(fresh.map(ciphertextOf), this.keySets);
    let n = -1;

    for (const e of items) {
      if (e.kind === "TreeCompleted") {
        this.trees.push(new IncrementalTree());
        continue;
      }
      const t = this.trees.length - 1;
      const tree = this.trees[t]!;
      const index = Number(e.args.index);
      // Notes are inserted in pairs; a single note is padded with an empty leaf that emits no event.
      if (index === tree.size + 1 && tree.size % 2 === 1) tree.append(0n);
      if (index !== tree.size) throw new Error(`gap in note tree ${t} at ${index}`);
      const shield = shields.get(key(e));
      const swap = swapNotes.get(key(e));
      const leaf: LeafRecord = {
        block: e.blockNumber,
        logIndex: e.logIndex,
        txHash: e.transactionHash,
        tree: t,
        index,
        commitment: e.args.commitment as bigint,
        source: shield ? "shield" : swap ? "swap" : "transact",
        ...(shield && { shieldedBy: shield.from, shield: { amount: shield.amount, asset: shield.asset } }),
        ...(swap && { swap }),
        ciphertext: ciphertextOf(e),
      };
      this.leaves.push(leaf);
      if (e.args.ciphertext === "0x" && !shield && !(swap && (recordedHere.has(swap.id) || this.swapRecorded.has(swap.id)))) {
        this.unexplained.push({ key: key(e), block: e.blockNumber });
      }
      const old = isKnown(e);
      if (!old) n++;
      const at = `${t}:${index}`;
      const found = this.keySets.map((keys, k) => {
        if (old ? !knownSets![k]!.has(at) : candidates && !candidates[n]![k]) return null;
        return tryLeaf(leaf, keys);
      });
      tree.append(leaf.commitment, found.some((f) => f !== null));
      found.forEach((mine, k) => mine && this.own(k, leaf, mine));
    }
    if (!this.markAt) {
      for (const e of logs) this.logs.push(e);
      if (through !== undefined && through > this.block) this.block = through;
    }
  }

  /** Records `note` as one of key set `k`'s. */
  private own(k: number, leaf: LeafRecord, found: OwnedNote & { memo?: SpendMemo }) {
    const m = this.mine[k]!;
    const { memo, ...note } = found;
    m.positions.push({ at: `${leaf.tree}:${leaf.index}`, block: leaf.block });
    // A spend's change note (even an empty one) records what the spend did; a sent note sits just before it, in the
    // same pair and of the same asset.
    if (memo && leaf.source === "transact") {
      m.records.push({ txHash: leaf.txHash, memo, sentIndex: memo.kind === "sent" ? leaf.index - 1 : undefined, ...(note.asset ? { asset: note.asset } : {}) });
    }
    if (note.shares === 0n) return;
    const nullifier = noteNullifier(note.nk, leaf.commitment, note.index);
    m.owned.push({
      block: leaf.block,
      logIndex: leaf.logIndex,
      txHash: leaf.txHash,
      amount: note.shares,
      asset: note.asset,
      nullifier,
      source: leaf.source,
      shieldedBy: leaf.shieldedBy,
      swapId: leaf.swap?.id,
    });
    m.held.push({ note, nullifier });
    if (leaf.tree === 0) m.lineage.push({ nk: note.nk, cm: leaf.commitment, index: note.index, asset: note.asset });
  }

  private put<K, V>(m: Map<K, V>, k: K, v: V) {
    if (this.markAt) {
      const had = m.has(k);
      const prev = m.get(k);
      this.markAt.undo.push(() => (had ? m.set(k, prev as V) : m.delete(k)));
    }
    m.set(k, v);
  }

  /** Starts a tail: what is applied from now on is taken back by `rollback`. */
  mark(hash = true): void {
    if (this.markAt) throw new Error("a tail is applied already");
    // Hashed first: the copies a rollback puts back must not hash the same leaves again at every tail. Not for a tail
    // restored from a cache, which shows notes before anything is hashed.
    if (hash) for (const t of this.trees) t.root();
    this.markAt = {
      trees: this.trees.map((t) => t.clone()),
      leaves: this.leaves.length,
      unexplained: this.unexplained.length,
      logs: this.logs.length,
      mine: this.mine.map((m) => ({ owned: m.owned.length, held: m.held.length, records: m.records.length, lineage: m.lineage.length, positions: m.positions.length })),
      undo: [],
      block: this.block,
    };
  }

  /** Takes back the tail applied since `mark`. */
  rollback(): void {
    const at = this.markAt;
    if (!at) return;
    for (let i = at.undo.length - 1; i >= 0; i--) at.undo[i]!();
    this.trees = at.trees;
    this.leaves.length = at.leaves;
    this.unexplained.length = at.unexplained;
    this.logs.length = at.logs;
    this.mine.forEach((m, k) => {
      const l = at.mine[k]!;
      m.owned.length = l.owned;
      m.held.length = l.held;
      m.records.length = l.records;
      m.lineage.length = l.lineage;
      m.positions.length = l.positions;
    });
    this.block = at.block;
    this.markAt = undefined;
  }

  /**
   * The trees outside the tail as a cache keeps them (frontiers, roots, the witnesses of the wallet's leaves), so that a
   * reload hashes nothing again; undefined while leaves wait to be hashed.
   */
  exportTrees(): TreeState[] | undefined {
    const trees = this.markAt ? this.markAt.trees : this.trees;
    const out: TreeState[] = [];
    for (const t of trees) {
      const s = t.exportState();
      if (!s) return undefined;
      out.push(s);
    }
    return out;
  }

  /**
   * Puts kept trees (`exportTrees`, at the same block) in place of the ones the events just applied would hash: only when
   * they match them, tree by tree, in size and in the leaves tracked and their values. Outside a tail. Whether they did.
   */
  installTrees(kept: TreeState[]): boolean {
    if (this.markAt || kept.length !== this.trees.length) return false;
    try {
      const trees = kept.map((s) => IncrementalTree.fromState(s));
      const same = trees.every((t, i) => {
        const live = this.trees[i]!;
        const tracked = live.tracked();
        return t.size === live.size && t.depth === live.depth && t.tracked().length === tracked.length && tracked.every((k) => t.leaf(k) === live.leaf(k));
      });
      if (!same) return false;
      this.trees = trees;
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Where a wallet that resumes asks the indexer to start (docs/bnb/indexing-plan.md, 5.2): the block of the first
   * note of the `chunk`-note stretch holding the last note applied outside the tail, counted from the vault's first note.
   * Every wallet synced anywhere in that stretch asks the same; undefined before any note.
   */
  chunkStart(chunk: number): bigint | undefined {
    const held = this.markAt ? this.markAt.leaves : this.leaves.length;
    if (held === 0) return undefined;
    return this.leaves[Math.floor((held - 1) / chunk) * chunk]!.block;
  }

  /** Each key set's leaves outside the tail, for a cache (see `KnownLeaves`). */
  known(): KnownLeaves {
    const upTo = this.markAt?.mine;
    return { block: this.block, owned: this.mine.map((m, k) => m.positions.slice(0, upTo ? upTo[k]!.positions : undefined).map((p) => p.at)) };
  }

  /** Each key set's notes, balances and history as they stand, with `now` (Unix seconds) for the exits' states. */
  results(now?: number): ScanResult[] {
    const trees = this.trees as TreeView[];
    return this.mine.map((m) => {
      const notes = m.held.filter((h) => !this.spentBy.has(h.nullifier)).map((h) => h.note);
      const balances = new Map<bigint, bigint>([[0n, 0n]]);
      for (const n of notes) balances.set(n.asset, (balances.get(n.asset) ?? 0n) + n.shares);
      return {
        tree: trees[trees.length - 1]!,
        trees,
        notes,
        balance: balances.get(0n)!,
        balances,
        history: this.history(m, now),
        lineage: m.lineage.slice(),
      };
    });
  }

  /** The history of one key set's notes, from the vault's events that name them only. */
  private history(m: Mine, now?: number): HistoryEntry[] {
    const spent: VaultLog[] = [];
    for (const o of m.owned) {
      const s = this.spentBy.get(o.nullifier);
      if (s) spent.push(s);
    }
    const nullifiers = spent.map((s) => s.args.nullifier as bigint);
    const exits = nullifiers.flatMap((nf) => this.exitCreated.get(nf) ?? []);
    const exitIds = exits.map((e) => e.args.exitId as bigint);
    const swapIds = new Set([...nullifiers.filter((nf) => this.swapRecorded.has(nf)), ...m.owned.flatMap((o) => (o.swapId !== undefined ? [o.swapId] : []))]);
    return buildHistory({
      owned: m.owned,
      spent,
      exits,
      exitsPaid: exitIds.flatMap((id) => this.exitPaid.get(id) ?? []),
      exitStops: exitIds.flatMap((id) => this.exitStops.get(id) ?? []),
      records: m.records,
      now,
      swapsRecorded: [...swapIds].flatMap((id) => this.swapRecorded.get(id) ?? []),
      swapEnds: [...swapIds].flatMap((id) => this.swapEnded.get(id) ?? []),
    });
  }

  /**
   * Every note ever paid to each set of keys, spent or not, from the leaves held here: no request, and each leaf is tried
   * once per set of keys across calls (the leaves of a tail again each time). Notes of zero shares are listed too.
   */
  async everPaid(keySets: PrivacyKeys[]): Promise<{ note: OwnedNote; spent: boolean }[][]> {
    const settled = this.markAt ? this.markAt.leaves : this.leaves.length;
    const out: { note: OwnedNote; spent: boolean }[][] = [];
    for (const keys of keySets) {
      const id = bytesToHex(keys.viewPrivateKey);
      let kept = this.paidTo.get(id);
      if (!kept || kept.upTo > settled) kept = { upTo: 0, found: [] };
      kept.found.push(...(await this.findIn(this.leaves.slice(kept.upTo, settled), keys)));
      kept.upTo = settled;
      this.paidTo.set(id, kept);
      const tail = await this.findIn(this.leaves.slice(settled), keys);
      out.push([...kept.found, ...tail].map((h) => ({ note: h.note, spent: this.spentBy.has(h.nullifier) })));
    }
    return out;
  }

  private async findIn(leaves: LeafRecord[], keys: PrivacyKeys): Promise<Held[]> {
    const candidates = await tagMatches(
      leaves.map((l) => l.ciphertext),
      [keys],
    );
    const found: Held[] = [];
    leaves.forEach((leaf, i) => {
      if (candidates && !candidates[i]![0]) return;
      const mine = tryLeaf(leaf, keys);
      if (!mine) return;
      const { memo: _memo, ...note } = mine;
      found.push({ note, nullifier: noteNullifier(note.nk, leaf.commitment, note.index) });
    });
    return found;
  }
}

/**
 * `results` whose trees no longer change with the state: each tree's root, size and the paths of the unspent notes
 * (`hashed`), or, without hashing anything, its size alone (`UnreadTree`: a spend reads the notes again first).
 */
export function frozen(results: ScanResult[], hashed = true): ScanResult[] {
  const live = results[0]?.trees ?? [];
  // Trees that are not this state's (a fixed tree) are kept as they are.
  if (!live.every((t) => t instanceof IncrementalTree)) return results;
  const trees = snapshots(results, hashed).map((t) => ("root" in t ? new SnapshotTree(t) : new UnreadTree(t.size)));
  return results.map((r) => ({ ...r, trees, tree: trees[trees.length - 1]! }));
}

/** Each tree of `results` (all key sets share them) as data: with the paths their unspent notes need, or its size alone. */
export function snapshots(results: ScanResult[], hashed = true): (TreeSnapshot | { size: number })[] {
  const live = (results[0]?.trees ?? []) as IncrementalTree[];
  if (!hashed) return live.map((t) => ({ size: t.size }));
  const needed = live.map(() => [] as number[]);
  for (const r of results) for (const n of r.notes) needed[n.tree ?? 0]?.push(n.index);
  return live.map((t, i) => t.snapshot(needed[i]!));
}
