import { beforeAll, describe, expect, it } from "vitest";
import { initHash } from "../src/hash.js";
import { IncrementalTree, MerkleTree, SnapshotTree } from "../src/merkle.js";

// The incremental tree (frontier and tracked witnesses) gives the root and paths of the full tree over the same leaves,
// however the leaves come in batches, and whichever leaves it tracks.

beforeAll(async () => {
  await initHash();
});

/** A deterministic pseudo-random sequence. */
function rng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s;
  };
}

describe("IncrementalTree", () => {
  it("matches MerkleTree's root and tracked paths at every batch, for batches of every size", () => {
    for (const [depth, seed] of [
      [5, 1],
      [8, 2],
      [24, 3],
    ] as const) {
      const r = rng(seed);
      const full = new MerkleTree(depth);
      const inc = new IncrementalTree(depth);
      const tracked = new Set<number>();
      expect(inc.root()).toBe(full.root());
      const total = Math.min(2 ** depth, 90);
      while (full.size < total) {
        const batch = Math.min(1 + (r() % 9), total - full.size);
        for (let i = 0; i < batch; i++) {
          const leaf = BigInt(r()) * 1_000_003n + 7n;
          const track = r() % 4 === 0;
          const index = inc.append(leaf, track);
          full.insert(leaf);
          if (track) tracked.add(index);
        }
        // Sometimes several batches before the tree is read.
        if (r() % 3 === 0) continue;
        expect(inc.root()).toBe(full.root());
        for (const i of tracked) {
          expect(inc.path(i)).toEqual(full.path(i));
          expect(inc.leaf(i)).toBe(full.leaf(i));
        }
      }
      expect(inc.root()).toBe(full.root());
      expect(inc.size).toBe(full.size);
    }
  });

  it("fills a small tree to the last leaf", () => {
    const full = new MerkleTree(3);
    const inc = new IncrementalTree(3);
    for (let i = 0; i < 8; i++) {
      inc.append(BigInt(i + 1), i === 0 || i === 7);
      full.insert(BigInt(i + 1));
    }
    expect(inc.root()).toBe(full.root());
    expect(inc.path(0)).toEqual(full.path(0));
    expect(inc.path(7)).toEqual(full.path(7));
    expect(() => inc.append(9n)).toThrow("tree full");
  });

  it("keeps a clone apart, refuses a path it does not track, and crosses as a snapshot", () => {
    const inc = new IncrementalTree(6);
    inc.append(11n, true);
    inc.append(0n);
    const copy = inc.clone();
    inc.append(12n, true);
    inc.append(13n);
    const full = new MerkleTree(6);
    for (const v of [11n, 0n]) full.insert(v);
    expect(copy.root()).toBe(full.root());
    expect(copy.path(0)).toEqual(full.path(0));
    for (const v of [12n, 13n]) full.insert(v);
    expect(inc.root()).toBe(full.root());
    expect(() => inc.path(1)).toThrow(/not one this tree keeps/);
    expect(() => inc.path(9)).toThrow("leaf not in tree");
    const s = new SnapshotTree(structuredClone(inc.snapshot()));
    expect(s.root()).toBe(full.root());
    expect(s.size).toBe(4);
    expect(s.path(2)).toEqual(full.path(2));
    expect(s.leaf(0)).toBe(11n);
    expect(s.zeros).toEqual(full.zeros);
  });
});
