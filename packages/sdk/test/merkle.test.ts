import { beforeAll, describe, expect, it } from "vitest";
import { initHash } from "../src/hash.js";
import { MerkleTree } from "../src/merkle.js";

beforeAll(async () => {
  await initHash();
});

describe("MerkleTree.insertMany", () => {
  it("gives the tree that one insert per leaf gives, in one batch or several", () => {
    const leaves = Array.from({ length: 37 }, (_, i) => BigInt(i * 7 + 1));
    const one = new MerkleTree(8);
    for (const l of leaves) one.insert(l);
    const batch = new MerkleTree(8);
    expect(batch.insertMany(leaves)).toBe(0);
    const parts = new MerkleTree(8);
    parts.insertMany(leaves.slice(0, 5));
    expect(parts.insertMany(leaves.slice(5, 6))).toBe(5);
    parts.insertMany(leaves.slice(6));
    for (const t of [batch, parts]) {
      expect(t.size).toBe(one.size);
      expect(t.root()).toBe(one.root());
      expect(t.path(13)).toEqual(one.path(13));
      expect(t.path(36)).toEqual(one.path(36));
    }
  });

  it("refuses more leaves than the tree holds", () => {
    expect(() => new MerkleTree(2).insertMany([1n, 2n, 3n, 4n, 5n])).toThrow("tree full");
  });
});
