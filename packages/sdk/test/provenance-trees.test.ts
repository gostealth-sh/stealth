import { beforeAll, describe, expect, it, vi } from "vitest";
import { getAddress, type Address, type Hex } from "viem";
import type { VaultLog } from "../src/events.js";

// The proof of origin's two trees, the registry of every note and the blocklist, are built with insertMany: about two
// hashes per leaf rather than one per level (24 for the registry, 20 for the blocklist), with the same roots. Every
// MerkleTree shares its depth's empty-subtree hashes instead of hashing them again. Counted by the hashes made; the
// timings, with BENCH=1.

const counter = vi.hoisted(() => ({ merkleNode: 0 }));
vi.mock("../src/hash.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/hash.js")>();
  return {
    ...real,
    merkleNode: (l: bigint, r: bigint) => {
      counter.merkleNode++;
      return real.merkleNode(l, r);
    },
  };
});

const { initHash } = await import("../src/hash.js");
const { MerkleTree, TREE_DEPTH } = await import("../src/merkle.js");
const { BLOCK_DEPTH, blockedLeaf, buildBlocklist, buildRegistry, KIND_DERIVED, KIND_ENTRY, recordHash, transactionId, ADDRESS_END } = await import("../src/provenance.js");

beforeAll(async () => {
  await initHash();
});

const tx = (n: number) => `0x${n.toString(16).padStart(64, "0")}` as Hex;
const address = (n: number) => getAddress(`0x${(0x1000 + n).toString(16).padStart(40, "0")}`);

/**
 * A vault's events: `shields` shields from distinct addresses, then one spend of three nullifiers and four notes. With
 * the leaves the registry must hold, as the vault inserts them (each shield's note and its pad).
 */
function vault(shields: number) {
  const logs: VaultLog[] = [];
  const leaves: bigint[] = [];
  let index = 0;
  for (let i = 0; i < shields; i++) {
    const cm = BigInt(1000 + i);
    const block = BigInt(i + 1);
    logs.push({ kind: "Shielded", blockNumber: block, logIndex: 0, transactionHash: tx(i + 1), args: { from: address(i), index: BigInt(index), amount: 1n } });
    logs.push({ kind: "NoteAdded", blockNumber: block, logIndex: 1, transactionHash: tx(i + 1), args: { index: BigInt(index), commitment: cm } });
    leaves.push(recordHash(cm, KIND_ENTRY, BigInt(address(i))), 0n);
    index += 2;
  }
  const nullifiers = [7n, 8n, 9n] as const;
  const block = BigInt(shields + 1);
  const spend = tx(shields + 1);
  nullifiers.forEach((nullifier, i) => logs.push({ kind: "NullifierSpent", blockNumber: block, logIndex: i, transactionHash: spend, args: { nullifier } }));
  for (let i = 0; i < 4; i++) {
    const cm = BigInt(9000 + i);
    logs.push({ kind: "NoteAdded", blockNumber: block, logIndex: 3 + i, transactionHash: spend, args: { index: BigInt(index + i), commitment: cm } });
    leaves.push(recordHash(cm, KIND_DERIVED, transactionId(nullifiers)));
  }
  return { logs, leaves };
}

/** The root of `leaves` inserted one by one. */
function rootOf(leaves: bigint[], depth: number): bigint {
  const tree = new MerkleTree(depth);
  for (const l of leaves) tree.insert(l);
  return tree.root();
}

/** The hashes `f` makes. */
function hashes(f: () => void): number {
  const before = counter.merkleNode;
  f();
  return counter.merkleNode - before;
}

describe("the registry", () => {
  it("has the root of its leaves inserted one by one, for about two hashes per leaf", () => {
    const { logs, leaves } = vault(100);
    let registry!: ReturnType<typeof buildRegistry>;
    const made = hashes(() => {
      registry = buildRegistry(logs);
    });
    expect(registry.tree.size).toBe(leaves.length);
    expect(registry.tree.root()).toBe(rootOf(leaves, TREE_DEPTH));
    expect(registry.spends.get(7n)).toEqual([7n, 8n, 9n]);
    expect(made).toBeLessThan(leaves.length + 2 * TREE_DEPTH);
  }, 30_000);

  it("is the same with no event at all, and with a single shield", () => {
    expect(buildRegistry([]).tree.root()).toBe(rootOf([], TREE_DEPTH));
    const one = vault(1);
    const single = one.logs.filter((l) => l.kind === "Shielded" || l.kind === "NoteAdded").slice(0, 2);
    expect(buildRegistry(single).tree.root()).toBe(rootOf(one.leaves.slice(0, 2), TREE_DEPTH));
  });
});

describe("the blocklist", () => {
  it("has the root of its leaves inserted one by one, for about two hashes per leaf", () => {
    const addresses: Address[] = Array.from({ length: 100 }, (_, i) => address(100 - i));
    let list!: ReturnType<typeof buildBlocklist>;
    const made = hashes(() => {
      list = buildBlocklist(addresses);
    });
    const values = [0n, ...addresses.map((a) => BigInt(a)).sort((a, b) => (a < b ? -1 : 1))];
    expect(list.root).toBe(rootOf(values.map((v, i) => blockedLeaf(v, values[i + 1] ?? ADDRESS_END)), BLOCK_DEPTH));
    expect(made).toBeLessThan(values.length + 2 * BLOCK_DEPTH);
  }, 30_000);
});

describe("a MerkleTree", () => {
  it("shares its depth's empty-subtree hashes rather than hashing them again", () => {
    new MerkleTree(TREE_DEPTH);
    expect(hashes(() => new MerkleTree(TREE_DEPTH))).toBe(0);
  });
});

describe.runIf(process.env.BENCH === "1")("timings (BENCH=1)", () => {
  it("builds a registry of 2,000 notes and a blocklist of 2,000 addresses", () => {
    const { logs, leaves } = vault(1_000);
    let t = performance.now();
    buildRegistry(logs);
    const registryMs = performance.now() - t;
    const addresses = Array.from({ length: 2_000 }, (_, i) => address(i));
    t = performance.now();
    buildBlocklist(addresses);
    const blocklistMs = performance.now() - t;
    console.log(`registry of ${leaves.length} leaves: ${registryMs.toFixed(0)} ms; blocklist of ${addresses.length}: ${blocklistMs.toFixed(0)} ms`);
  });
});
