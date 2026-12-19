import { getAddress, type Address } from "viem";
import { NATIVE_ASSET } from "./asset.js";
import type { VaultLog } from "./events.js";
import { noteCommitment, noteNullifier, noteStub, ownerKey, poseidon2 } from "./hash.js";
import { MerkleTree, TREE_DEPTH } from "./merkle.js";
import type { WalletKey } from "./wallet-key.js";

// Provenance proofs (docs/bnb/provenance.md, circuits/crates/provenance). Everything here mirrors the circuit's
// hashes; a change on either side must be made on both.

/** Notes in a lineage, dummies apart: the circuit's SLOTS. */
export const PROVENANCE_SLOTS = 20;
/** Depth of the blocklist tree: the circuit's BLOCK_DEPTH. */
export const BLOCK_DEPTH = 20;

/** record = H(DOMAIN_RECORD, cm, kind, parent). */
export const DOMAIN_RECORD = 10n;
/** Transaction id = H(DOMAIN_TX, nullifiers[0], nullifiers[1], nullifiers[2]). */
export const DOMAIN_TX = 11n;
/** Blocklist leaf = H(DOMAIN_BLOCKED, value, next). */
export const DOMAIN_BLOCKED = 12n;
/** A dummy input's secrets = H(DOMAIN_DUMMY, nk, seed, slot, i). Not used by the circuit, only by wallets. */
export const DOMAIN_DUMMY = 13n;

export const KIND_ENTRY = 1n;
export const KIND_DERIVED = 2n;

/** 2^160: above every address, the blocklist's last `next`. */
export const ADDRESS_END = 1n << 160n;

/**
 * Fewer addresses than this left outside a blocklist and a proof against it would say too much: a verifier that lists
 * every origin but a few learns the user's origin from a proof that passes.
 */
export const MIN_ALLOWED_ORIGINS = 20;

export function recordHash(cm: bigint, kind: bigint, parent: bigint): bigint {
  return poseidon2([DOMAIN_RECORD, cm, kind, parent]);
}

export function transactionId(nullifiers: readonly [bigint, bigint, bigint]): bigint {
  return poseidon2([DOMAIN_TX, ...nullifiers]);
}

export function blockedLeaf(value: bigint, next: bigint): bigint {
  return poseidon2([DOMAIN_BLOCKED, value, next]);
}

/**
 * The secrets of a dummy input, derived from the wallet's nk, a seed unique to the transaction (the nullifier of its
 * first real input) and the input's slot (0, 1 or 2). A wallet finds them again later, which a provenance proof needs:
 * it must show that each input it cannot trace to a note was a dummy of zero value. Nobody without nk can tell these
 * nullifiers from any other.
 */
export function dummySecrets(nk: bigint, seed: bigint, slot: number): { nk: bigint; rho: bigint; r: bigint } {
  const h = (i: bigint) => poseidon2([DOMAIN_DUMMY, nk, seed, BigInt(slot), i]);
  return { nk: h(0n), rho: h(1n), r: h(2n) };
}

/** The commitment and nullifier of the dummy `dummySecrets` gives, in `asset`, as the transact circuit builds them. */
export function dummyNote(walletKey: WalletKey, nk: bigint, seed: bigint, slot: number, asset: bigint) {
  const d = dummySecrets(nk, seed, slot);
  const stub = noteStub(ownerKey(d.nk, walletKey), d.rho, d.r);
  const cm = noteCommitment(stub, 0n, asset);
  return { nk: d.nk, stub, asset, cm, nullifier: noteNullifier(d.nk, cm, 0) };
}

// ---------------------------------------------------------------------------------------------------------------
// The registry: the record of every leaf of the vault's tree, from its events.
// ---------------------------------------------------------------------------------------------------------------

export interface RegistryNote {
  index: number;
  cm: bigint;
  kind: bigint;
  /** An entry's origin address. */
  origin?: Address;
  /** A derived note's transaction: the nullifiers it spent. */
  spent?: [bigint, bigint, bigint];
}

export interface Registry {
  tree: MerkleTree;
  notes: Map<number, RegistryNote>;
  /** Every spend's nullifiers, by its first one: an exit's or a swap's id. */
  spends: Map<bigint, [bigint, bigint, bigint]>;
  /** The last block whose events it holds. */
  block: bigint;
}

/**
 * Builds the registry from the vault's events, as anyone can: leaf i holds the record of the vault's leaf i.
 * - A shield's note (`Shielded`, `TokenShielded`): an entry, whose parent is the address that shielded.
 * - A spend's four notes: derived, whose parent is the spend's id, H of the three `NullifierSpent` the vault emitted
 *   just before them in the same call.
 * - A swap's note (`SwapSettled`, `SwapRefunded`): derived from the spend that recorded the swap, the one whose first
 *   nullifier is the swap's id.
 * Pads are 0. Only the first tree of the vault is covered: a vault past 2^24 leaves needs a registry per tree.
 */
export function buildRegistry(logs: readonly VaultLog[]): Registry {
  const sorted = [...logs].sort((a, b) => (a.blockNumber === b.blockNumber ? a.logIndex - b.logIndex : a.blockNumber < b.blockNumber ? -1 : 1));
  const key = (l: VaultLog) => `${l.transactionHash}:${l.args.index}`;
  const origins = new Map<string, Address>();
  const swapIds = new Map<string, bigint>();
  for (const l of sorted) {
    if (l.kind === "Shielded" || l.kind === "TokenShielded") origins.set(key(l), getAddress(l.args.from as string));
    if (l.kind === "SwapSettled" || l.kind === "SwapRefunded") swapIds.set(key(l), l.args.id as bigint);
  }

  // The leaves in order, inserted at once at the end (see `MerkleTree.insertMany`).
  const leaves: bigint[] = [];
  const notes = new Map<number, RegistryNote>();
  // Each spend by its first nullifier, which is also the id of a swap it recorded.
  const spends = new Map<bigint, [bigint, bigint, bigint]>();
  let pending: bigint[] = [];
  let current: [bigint, bigint, bigint] | undefined;
  let outputs = 0;
  let block = 0n;

  for (const l of sorted) {
    block = l.blockNumber;
    if (l.kind === "TreeCompleted") throw new Error("the vault started a second tree: the registry covers the first one only");
    if (l.kind === "NullifierSpent") {
      pending.push(l.args.nullifier as bigint);
      continue;
    }
    if (l.kind !== "NoteAdded") continue;
    const index = Number(l.args.index);
    const cm = l.args.commitment as bigint;
    const origin = origins.get(key(l));
    const swapId = swapIds.get(key(l));
    let note: RegistryNote;
    if (origin) {
      note = { index, cm, kind: KIND_ENTRY, origin };
    } else if (swapId !== undefined) {
      // A swap is recorded by a spend before it settles or is refunded, so that spend is already known.
      const spent = spends.get(swapId);
      if (!spent) throw new Error(`swap ${swapId} ended at leaf ${index} without the spend that recorded it`);
      note = { index, cm, kind: KIND_DERIVED, spent };
    } else {
      if (pending.length > 0) {
        // Three nullifiers, four notes.
        if (pending.length !== 3) throw new Error(`a spend with ${pending.length} nullifiers at leaf ${index}`);
        current = [pending[0]!, pending[1]!, pending[2]!];
        spends.set(current[0], current);
        outputs = 4;
        pending = [];
      }
      if (!current || outputs === 0) throw new Error(`leaf ${index} has no shield, swap or spend behind it`);
      note = { index, cm, kind: KIND_DERIVED, spent: current };
      if (--outputs === 0) current = undefined;
    }
    // Notes come in pairs; a single note is padded with an empty leaf that emits no event (as the scanner does).
    if (index === leaves.length + 1 && leaves.length % 2 === 1) leaves.push(0n);
    if (index !== leaves.length) throw new Error(`gap in the registry at leaf ${index}`);
    notes.set(index, note);
    leaves.push(recordHash(cm, note.kind, note.kind === KIND_ENTRY ? BigInt(note.origin!) : transactionId(note.spent!)));
  }
  // The vault inserts pairs, so the last single note has its pad too.
  if (leaves.length % 2 === 1) leaves.push(0n);
  const tree = new MerkleTree(TREE_DEPTH);
  tree.insertMany(leaves);
  return { tree, notes, spends, block };
}

/** The distinct addresses that shielded into the vault. */
export function registryOrigins(registry: Registry): Set<Address> {
  const out = new Set<Address>();
  for (const n of registry.notes.values()) if (n.origin) out.add(n.origin);
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// The blocklist: the verifier's addresses, as a sorted linked list in a tree.
// ---------------------------------------------------------------------------------------------------------------

export interface Blocklist {
  tree: MerkleTree;
  /** The leaves' values in order: 0, then the addresses ascending. Leaf i is (values[i], values[i + 1] or END). */
  values: bigint[];
  root: bigint;
  has(address: Address): boolean;
}

export function buildBlocklist(addresses: readonly Address[]): Blocklist {
  const sorted = [...new Set(addresses.map((a) => BigInt(getAddress(a))))].filter((v) => v !== 0n).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (sorted.length + 1 > 2 ** BLOCK_DEPTH) throw new Error(`a blocklist holds at most ${2 ** BLOCK_DEPTH - 1} addresses`);
  const values = [0n, ...sorted];
  const tree = new MerkleTree(BLOCK_DEPTH);
  tree.insertMany(values.map((v, i) => blockedLeaf(v, values[i + 1] ?? ADDRESS_END)));
  const set = new Set(sorted);
  return { tree, values, root: tree.root(), has: (a) => set.has(BigInt(getAddress(a))) };
}

/** The leaf of `blocklist` around `address`, which must not be in it. */
function lowLeaf(blocklist: Blocklist, address: bigint) {
  const v = blocklist.values;
  let lo = 0;
  let hi = v.length - 1;
  // The last value below `address`: values[0] = 0 is below every origin.
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (v[mid]! < address) lo = mid;
    else hi = mid - 1;
  }
  const next = v[lo + 1] ?? ADDRESS_END;
  if (next === address) throw new ProvenanceError("blocked", `origin ${getAddress(`0x${address.toString(16).padStart(40, "0")}`)} is in the list`);
  return { index: lo, value: v[lo]!, next, path: blocklist.tree.path(lo) };
}

/** How many of the vault's origins a proof against `blocklist` leaves possible. */
export function allowedOrigins(registry: Registry, blocklist: Blocklist): number {
  let n = 0;
  for (const a of registryOrigins(registry)) if (!blocklist.has(a)) n++;
  return n;
}

// ---------------------------------------------------------------------------------------------------------------
// The witness: the lineage of one exit.
// ---------------------------------------------------------------------------------------------------------------

export class ProvenanceError extends Error {
  constructor(
    readonly reason: "blocked" | "foreign" | "too-long" | "unknown-dummy" | "not-in-registry" | "too-few-origins",
    message: string,
  ) {
    super(message);
    this.name = "ProvenanceError";
  }
}

/** A note the wallet owned, spent or not: what the circuit needs to name it by its nullifier. */
export interface LineageNote {
  nk: bigint;
  cm: bigint;
  index: number;
  asset: bigint;
}

/**
 * The inputs of the provenance circuit for the spend whose nullifiers are `exitNullifiers`, usually the exit an
 * exchange received. Walks back from it through the wallet's own spends to the shields its funds came from.
 * @param owned Every note of the wallet, spent or not, of every key set it has.
 * @throws ProvenanceError when the lineage holds an origin in the list, a note received from another wallet (whose
 *   past the wallet does not know), an input the wallet cannot open, or more than PROVENANCE_SLOTS notes.
 */
export function provenanceWitness(p: {
  registry: Registry;
  blocklist: Blocklist;
  exitNullifiers: readonly [bigint, bigint, bigint];
  owned: readonly LineageNote[];
  walletKey: WalletKey;
  /** Refuse a list that leaves fewer origins possible than this. */
  minAllowedOrigins?: number;
}): Record<string, unknown> {
  const allowed = allowedOrigins(p.registry, p.blocklist);
  const min = p.minAllowedOrigins ?? MIN_ALLOWED_ORIGINS;
  if (allowed < min) throw new ProvenanceError("too-few-origins", `the list leaves ${allowed} possible origins, fewer than ${min}: a proof would reveal too much`);

  const byNullifier = new Map(p.owned.map((n) => [noteNullifier(n.nk, n.cm, n.index), n] as const));

  // Collect the lineage: every owned note the exit descends from, and how each spend's inputs resolve.
  type Ref = { slot: LineageNote } | { dummy: ReturnType<typeof dummyNote> };
  const lineage = new Map<bigint, LineageNote>();
  const resolve = (spent: readonly [bigint, bigint, bigint]): Ref[] => {
    const real = spent.map((nf) => byNullifier.get(nf));
    // The seed of the spend's dummies: its first real input (see transaction.ts).
    const seedIndex = real.findIndex((n) => n !== undefined);
    return spent.map((nf, slot): Ref => {
      const own = real[slot];
      if (own) {
        visit(nf, own);
        return { slot: own };
      }
      if (seedIndex < 0) throw new ProvenanceError("foreign", "a spend in the lineage spent none of this wallet's notes");
      const seed = real[seedIndex]!;
      const seedNf = spent[seedIndex]!;
      for (const asset of new Set([seed.asset, NATIVE_ASSET])) {
        const d = dummyNote(p.walletKey, seed.nk, seedNf, slot, asset);
        if (d.nullifier === nf) return { dummy: d };
      }
      throw new ProvenanceError(
        "unknown-dummy",
        "a spend in the lineage has an input this wallet cannot open: a note of another wallet",
      );
    });
  };
  const rows = new Map<bigint, Ref[]>();
  const visit = (nf: bigint, n: LineageNote) => {
    if (lineage.has(nf)) return;
    lineage.set(nf, n);
    if (lineage.size > PROVENANCE_SLOTS) throw new ProvenanceError("too-long", `the lineage holds more than ${PROVENANCE_SLOTS} notes`);
    const record = p.registry.notes.get(n.index);
    if (!record || record.cm !== n.cm) throw new ProvenanceError("not-in-registry", `note ${n.index} is not in the registry`);
    if (record.kind === KIND_DERIVED) rows.set(nf, resolve(record.spent!));
  };
  const exitRow = resolve(p.exitNullifiers);

  // Ancestors after descendants: a spend's inputs were created before its outputs, so a higher leaf index comes first.
  const order = [...lineage.entries()].sort(([, a], [, b]) => b.index - a.index);
  const slotOf = new Map(order.map(([nf], i) => [nf, i] as const));

  const S = PROVENANCE_SLOTS;
  const zeros = (n: number) => Array.from({ length: n }, () => "0");
  const w = {
    registry_root: hex(p.registry.tree.root()),
    blocklist_root: hex(p.blocklist.root),
    exit_nullifiers: p.exitNullifiers.map(hex),
    kind: zeros(S),
    nk: zeros(S),
    cm: zeros(S),
    index: zeros(S),
    registry_path: Array.from({ length: S }, () => zeros(TREE_DEPTH)),
    origin: Array.from({ length: S }, () => "1"),
    low_value: zeros(S),
    low_next: Array.from({ length: S }, () => hex(ADDRESS_END)),
    low_index: zeros(S),
    low_path: Array.from({ length: S }, () => zeros(BLOCK_DEPTH)),
    parent_nullifiers: Array.from({ length: S }, () => zeros(3)),
    reference: Array.from({ length: S + 1 }, () => [S, S, S].map(String)),
    dummy_nk: Array.from({ length: S + 1 }, () => zeros(3)),
    dummy_stub: Array.from({ length: S + 1 }, () => zeros(3)),
    dummy_asset: Array.from({ length: S + 1 }, () => zeros(3)),
    dummy_index: Array.from({ length: S + 1 }, () => zeros(3)),
  };

  const fillRow = (r: number, refs: Ref[], spent: readonly bigint[]) => {
    refs.forEach((ref, i) => {
      if ("slot" in ref) {
        w.reference[r]![i] = String(slotOf.get(spent[i]!)!);
      } else if ("dummy" in ref) {
        w.dummy_nk[r]![i] = hex(ref.dummy.nk);
        w.dummy_stub[r]![i] = hex(ref.dummy.stub);
        w.dummy_asset[r]![i] = hex(ref.dummy.asset);
      }
    });
  };

  order.forEach(([nf, n], j) => {
    const record = p.registry.notes.get(n.index)!;
    w.kind[j] = String(record.kind);
    w.nk[j] = hex(n.nk);
    w.cm[j] = hex(n.cm);
    w.index[j] = String(n.index);
    w.registry_path[j] = p.registry.tree.path(n.index).map(hex);
    if (record.kind === KIND_ENTRY) {
      const origin = BigInt(record.origin!);
      const low = lowLeaf(p.blocklist, origin);
      w.origin[j] = hex(origin);
      w.low_value[j] = hex(low.value);
      w.low_next[j] = hex(low.next);
      w.low_index[j] = String(low.index);
      w.low_path[j] = low.path.map(hex);
    } else {
      w.parent_nullifiers[j] = record.spent!.map(hex);
      fillRow(j, rows.get(nf)!, record.spent!);
    }
  });
  fillRow(S, exitRow, p.exitNullifiers);
  return w;
}

const hex = (v: bigint) => `0x${v.toString(16)}`;
