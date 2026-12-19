import { merkleNode } from "./hash.js";

export const TREE_DEPTH = 24;

/**
 * PoseidonMerkleTree.ROOT_VALIDITY: how long the vault keeps knowing a root after an operation replaced it. A proof
 * names a root; it lands while that root is the current one, a full tree's final root, or was replaced less than this
 * long ago. Only the root an operation leaves behind is kept: the root between the two pairs of one transaction is
 * never known, so a wallet proves against a tree read up to a block, never up to the middle of a transaction.
 */
export const ROOT_VALIDITY_SECONDS = 60 * 60;

/**
 * How long a root the vault knows stays usable for a proof: forever (`Infinity`) while it is the current root or a
 * full tree's final root (it then stays known for ROOT_VALIDITY_SECONDS after it is replaced), the rest of its hour
 * once replaced, 0 when the vault does not know it. `replacedAt` is the vault's `rootReplacedAt(root)`, `now` the
 * chain's time, both in Unix seconds.
 */
export function rootTimeLeft(p: { known: boolean; final: boolean; replacedAt: bigint; now: number }): number {
  if (!p.known) return 0;
  if (p.final || p.replacedAt === 0n) return Infinity;
  const left = Number(p.replacedAt) + ROOT_VALIDITY_SECONDS - p.now;
  return left > 0 ? left : 0;
}

/**
 * Client-side mirror of PoseidonMerkleTree.sol: append-only, empty leaves are 0.
 * Keeps every level so paths are cheap; fill it from NoteAdded events in leaf order.
 */
export class MerkleTree {
  readonly zeros: bigint[];
  private readonly levels: bigint[][];

  constructor(readonly depth = TREE_DEPTH) {
    // Every tree of this depth shares them: hashed once per process.
    this.zeros = zerosOf(depth);
    this.levels = Array.from({ length: depth + 1 }, () => []);
  }

  get size(): number {
    return this.levels[0]!.length;
  }

  insert(leaf: bigint): number {
    const index = this.size;
    if (index >= 2 ** this.depth) throw new Error("tree full");
    this.levels[0]!.push(leaf);
    let pos = index;
    for (let d = 0; d < this.depth; d++) {
      const parent = pos >> 1;
      const left = this.node(d, parent * 2);
      const right = this.node(d, parent * 2 + 1);
      this.levels[d + 1]![parent] = merkleNode(left, right);
      pos = parent;
    }
    return index;
  }

  /**
   * Appends `leaves` in order, as many `insert` calls would, hashing each changed node once: about two hashes per leaf
   * instead of `depth`. Returns the index of the first.
   */
  insertMany(leaves: readonly bigint[]): number {
    const start = this.size;
    if (leaves.length === 0) return start;
    if (start + leaves.length > 2 ** this.depth) throw new Error("tree full");
    const bottom = this.levels[0]!;
    for (const leaf of leaves) bottom.push(leaf);
    let from = start;
    let to = bottom.length - 1;
    for (let d = 0; d < this.depth; d++) {
      from >>= 1;
      to >>= 1;
      const up = this.levels[d + 1]!;
      for (let p = from; p <= to; p++) up[p] = merkleNode(this.node(d, p * 2), this.node(d, p * 2 + 1));
    }
    return start;
  }

  /** Every level, leaves first: what `MerkleTree.fromLevels` rebuilds the tree from without hashing (a Web Worker's answer). */
  levelsSnapshot(): bigint[][] {
    return this.levels.map((l) => l.slice());
  }

  /** The tree whose levels are `levels`, as `levelsSnapshot` gave them. Trusts them: they are not hashed again. */
  static fromLevels(levels: bigint[][], depth = TREE_DEPTH): MerkleTree {
    if (levels.length !== depth + 1) throw new Error("not the levels of a tree of this depth");
    const tree = new MerkleTree(depth);
    levels.forEach((l, d) => {
      const level = tree.levels[d]!;
      for (const v of l) level.push(v);
    });
    return tree;
  }

  leaf(index: number): bigint | undefined {
    return this.levels[0]![index];
  }

  root(): bigint {
    return this.node(this.depth, 0);
  }

  /** Sibling of the node on the path from `index` to the root, bottom to top. */
  path(index: number): bigint[] {
    if (index >= this.size) throw new Error("leaf not in tree");
    const siblings: bigint[] = [];
    let pos = index;
    for (let d = 0; d < this.depth; d++) {
      siblings.push(this.node(d, pos ^ 1));
      pos >>= 1;
    }
    return siblings;
  }

  private node(level: number, index: number): bigint {
    return this.levels[level]![index] ?? this.zeros[level]!;
  }
}

/** What a spend needs of a tree: its root, its size, and the path and leaf of the notes it spends. */
export interface TreeView {
  readonly depth: number;
  readonly zeros: bigint[];
  readonly size: number;
  root(): bigint;
  /** Sibling of the node on the path from `index` to the root, bottom to top. */
  path(index: number): bigint[];
  leaf(index: number): bigint | undefined;
}

/** The empty subtree's root at each level, 0 to `depth`. */
const zerosCache = new Map<number, bigint[]>();
function zerosOf(depth: number): bigint[] {
  let z = zerosCache.get(depth);
  if (!z) {
    z = [];
    let current = 0n;
    for (let i = 0; i < depth; i++) {
      z.push(current);
      current = merkleNode(current, current);
    }
    z.push(current);
    zerosCache.set(depth, z);
  }
  return z;
}

/** A tracked leaf's witness: the leaf, and its path's siblings as known so far (undefined: still an empty subtree). */
interface Witness {
  leaf: bigint;
  path: (bigint | undefined)[];
}

/** An `IncrementalTree` as data: what crosses a worker's boundary, or is kept, with the witnesses of its tracked leaves. */
export interface TreeSnapshot {
  depth: number;
  size: number;
  root: bigint;
  /** Per tracked leaf: its index, its value and its path, bottom to top. */
  witnesses: [number, bigint, bigint[]][];
}

/** An `IncrementalTree` as kept between sessions (`exportState`): null where a path's sibling is still an empty subtree. */
export interface TreeState {
  depth: number;
  size: number;
  frontier: bigint[];
  root: bigint;
  witnesses: [number, bigint, (bigint | null)[]][];
}

/**
 * The note tree as a wallet needs it, without its levels: the frontier (one node per level, about two hashes per new
 * leaf, as `MerkleTree.insertMany`) and the witnesses of the leaves it tracks, its own notes, kept up to date as leaves
 * come (Zcash's incremental witnesses). Memory is O(depth) per tracked leaf, whatever the number of leaves. Leaves are
 * hashed when the root or a path is first asked for, so a wallet restoring its notes shows them before any hashing.
 * Root and paths are those of `MerkleTree` over the same leaves (test/incremental-tree.test.ts).
 */
export class IncrementalTree implements TreeView {
  readonly zeros: bigint[];
  private hashed = 0;
  /** frontier[d]: the node at level d of index (hashed >> d) - 1, kept while that index is even (a left sibling to come). */
  private frontier: bigint[];
  private rootValue: bigint;
  private pending: bigint[] = [];
  private readonly witnesses = new Map<number, Witness>();

  constructor(readonly depth = TREE_DEPTH) {
    this.zeros = zerosOf(depth);
    this.frontier = new Array(depth).fill(0n);
    this.rootValue = this.zeros[depth]!;
  }

  get size(): number {
    return this.hashed + this.pending.length;
  }

  /** Appends `leaf`; with `track`, keeps its witness. Returns its index. */
  append(leaf: bigint, track = false): number {
    const index = this.size;
    if (index >= 2 ** this.depth) throw new Error("tree full");
    this.pending.push(leaf);
    if (track) this.witnesses.set(index, { leaf, path: new Array(this.depth).fill(undefined) });
    return index;
  }

  root(): bigint {
    this.flush();
    return this.rootValue;
  }

  path(index: number): bigint[] {
    this.flush();
    const w = this.witnesses.get(index);
    if (!w) throw new Error(index < this.size ? `leaf ${index} is not one this tree keeps a path for` : "leaf not in tree");
    return w.path.map((v, d) => v ?? this.zeros[d]!);
  }

  /** A tracked leaf's value; undefined for any other. */
  leaf(index: number): bigint | undefined {
    return this.witnesses.get(index)?.leaf;
  }

  /** The indexes of the tracked leaves. */
  tracked(): number[] {
    return [...this.witnesses.keys()];
  }

  /** A copy that changes on its own. */
  clone(): IncrementalTree {
    const t = new IncrementalTree(this.depth);
    t.hashed = this.hashed;
    t.frontier = this.frontier.slice();
    t.rootValue = this.rootValue;
    t.pending = this.pending.slice();
    for (const [i, w] of this.witnesses) t.witnesses.set(i, { leaf: w.leaf, path: w.path.slice() });
    return t;
  }

  /** The tree as data, with the witnesses of `only` (every tracked leaf by default). */
  snapshot(only?: Iterable<number>): TreeSnapshot {
    this.flush();
    const keep = only ? new Set(only) : undefined;
    const witnesses: TreeSnapshot["witnesses"] = [];
    for (const [i, w] of this.witnesses) if (!keep || keep.has(i)) witnesses.push([i, w.leaf, this.path(i)]);
    return { depth: this.depth, size: this.hashed, root: this.rootValue, witnesses };
  }

  /**
   * The tree as it is kept between sessions: the frontier, the root and every tracked witness, with no leaf to hash again.
   * Undefined while leaves wait to be hashed: keeping them would hash them now.
   */
  exportState(): TreeState | undefined {
    if (this.pending.length > 0) return undefined;
    const witnesses: TreeState["witnesses"] = [];
    for (const [i, w] of this.witnesses) witnesses.push([i, w.leaf, w.path.map((v) => v ?? null)]);
    return { depth: this.depth, size: this.hashed, frontier: this.frontier.slice(), root: this.rootValue, witnesses };
  }

  /** A tree from `exportState`: it goes on from there as if its leaves had been appended here. */
  static fromState(s: TreeState): IncrementalTree {
    const t = new IncrementalTree(s.depth);
    if (s.frontier.length !== s.depth || s.size < 0 || s.size > 2 ** s.depth) throw new Error("not a tree state");
    t.hashed = s.size;
    t.frontier = s.frontier.slice();
    t.rootValue = s.root;
    for (const [i, leaf, path] of s.witnesses) {
      if (path.length !== s.depth || i >= s.size) throw new Error("not a tree state");
      t.witnesses.set(i, { leaf, path: path.map((v) => v ?? undefined) });
    }
    return t;
  }

  /** Hashes the pending leaves: each new node once, level by level, and every tracked path's siblings in range. */
  private flush(): void {
    const n = this.pending.length;
    if (n === 0) return;
    const start = this.hashed;
    const end = start + n;
    let cur = this.pending;
    let lo = start;
    const ws = [...this.witnesses.entries()];
    for (let d = 0; d < this.depth; d++) {
      const hi = lo + cur.length - 1;
      for (const [i, w] of ws) {
        const sib = (i >> d) ^ 1;
        if (sib >= lo && sib <= hi) w.path[d] = cur[sib - lo];
        // A left sibling just before the batch: complete, kept in the frontier (lo odd). A right one there was kept when made.
        else if (sib === lo - 1 && lo & 1) w.path[d] = this.frontier[d];
      }
      const next: bigint[] = [];
      for (let p = lo >> 1; p <= hi >> 1; p++) {
        const left = 2 * p >= lo ? cur[2 * p - lo]! : this.frontier[d]!;
        const right = 2 * p + 1 <= hi ? cur[2 * p + 1 - lo]! : this.zeros[d]!;
        next.push(merkleNode(left, right));
      }
      const k = end >> d;
      if (k & 1 && k - 1 >= lo) this.frontier[d] = cur[k - 1 - lo]!;
      cur = next;
      lo >>= 1;
    }
    this.rootValue = cur[0]!;
    this.hashed = end;
    this.pending = [];
  }
}

/** A tree a worker sent (`TreeSnapshot`): its root and size, and the paths of the leaves it tracked. */
export class SnapshotTree implements TreeView {
  readonly zeros: bigint[];
  readonly depth: number;
  readonly size: number;
  private readonly rootValue: bigint;
  private readonly witnesses: Map<number, [bigint, bigint[]]>;

  constructor(s: TreeSnapshot) {
    this.depth = s.depth;
    this.zeros = zerosOf(s.depth);
    this.size = s.size;
    this.rootValue = s.root;
    this.witnesses = new Map(s.witnesses.map(([i, leaf, path]) => [i, [leaf, path]]));
  }

  root(): bigint {
    return this.rootValue;
  }

  path(index: number): bigint[] {
    const w = this.witnesses.get(index);
    if (!w) throw new Error(index < this.size ? `leaf ${index} is not one this tree keeps a path for` : "leaf not in tree");
    return w[1].slice();
  }

  leaf(index: number): bigint | undefined {
    return this.witnesses.get(index)?.[0];
  }
}

/**
 * A tree known only by its size, before its leaves are hashed (a balance restored from the store): its root reads as 0,
 * which the vault never knows, so a spend reads the notes again before it is signed, and it gives no path.
 */
export class UnreadTree implements TreeView {
  readonly zeros: bigint[];
  constructor(
    readonly size: number,
    readonly depth = TREE_DEPTH,
  ) {
    this.zeros = zerosOf(depth);
  }
  root(): bigint {
    return 0n;
  }
  path(): bigint[] {
    throw new Error("This tree's leaves are not hashed yet: read the notes again first.");
  }
  leaf(): bigint | undefined {
    return undefined;
  }
}
