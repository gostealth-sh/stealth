import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { getAddress, type PublicClient } from "viem";
import type { VaultLog } from "../src/events.js";
import { initHash } from "../src/hash.js";
import { MerkleTree } from "../src/merkle.js";
import { buildRegistry } from "../src/provenance.js";
import { fetchRegistry } from "../src/provenance-proof.js";

// fetchRegistry builds the provenance registry from the indexer's notes and the RPC's other events, and checks the notes
// against the vault: their tree's root must be known and its size the vault's. An indexer that keeps the leaf count is caught.

const VAULT = getAddress("0x00000000000000000000000000000000000057a1");
const BAD = getAddress("0x0000000000000000000000000000000000000bad");
const CLEAN = getAddress("0x00000000000000000000000000000000000c1ea9");
const CM = [111n, 222n];

const tx = (n: number) => `0x${n.toString(16).padStart(64, "0")}` as const;

/** Two shields: the first from a blocklisted address, the second from a clean one. */
function honestLogs(): VaultLog[] {
  return CM.flatMap((cm, i) => [
    { kind: "Shielded" as const, blockNumber: BigInt(i + 1), logIndex: 0, transactionHash: tx(i + 1), args: { from: i === 0 ? BAD : CLEAN, index: BigInt(2 * i), amount: 10n } },
    { kind: "NoteAdded" as const, blockNumber: BigInt(i + 1), logIndex: 1, transactionHash: tx(i + 1), args: { index: BigInt(2 * i), commitment: cm, ciphertext: "0x" } },
  ]);
}

/** The indexer serves `served`; the chain (getLogs, isKnownRoot, nextLeafIndex) holds the honest events. */
function serve(served: VaultLog[]): PublicClient {
  const honest = honestLogs();
  const events = served.map((l) => ({
    block: l.blockNumber.toString(),
    logIndex: l.logIndex,
    txHash: l.transactionHash,
    kind: l.kind,
    args: Object.fromEntries(Object.entries(l.args).map(([k, v]) => [k, typeof v === "bigint" ? v.toString() : v])),
  }));
  vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ events, next: null, head: "1000" })));
  const noteTree = new MerkleTree();
  for (const cm of CM) {
    noteTree.insert(cm);
    noteTree.insert(0n);
  }
  const size = BigInt(buildRegistry(honest).tree.size);
  return {
    getBlockNumber: async () => 1000n,
    getLogs: async ({ fromBlock, toBlock }: { fromBlock: bigint; toBlock: bigint }) =>
      honest
        .filter((l) => l.blockNumber >= fromBlock && l.blockNumber <= toBlock)
        .map((l) => ({ eventName: l.kind, args: l.args, blockNumber: l.blockNumber, logIndex: l.logIndex, transactionHash: l.transactionHash })),
    readContract: async ({ functionName, args }: { functionName: string; args?: unknown[] }) => {
      if (functionName === "nextLeafIndex") return size;
      if (functionName === "isKnownRoot") return args![0] === noteTree.root();
      throw new Error(`unexpected read ${functionName}`);
    },
  } as unknown as PublicClient;
}

beforeAll(async () => {
  await initHash();
});

describe("fetchRegistry and an indexer that keeps the leaf count", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("control: an honest indexer gives the honest registry", async () => {
    const got = await fetchRegistry({ client: serve(honestLogs()), vault: VAULT, deployBlock: 0n, indexerUrl: "https://indexer.test" });
    expect(got.registry.tree.root()).toBe(buildRegistry(honestLogs()).tree.root());
    expect(got.registry.notes.get(0)?.origin).toBe(BAD);
  });

  it("does not return a registry built on an altered commitment", async () => {
    const served = honestLogs().map((l) => (l.kind === "NoteAdded" && l.args.index === 0n ? { ...l, args: { ...l.args, commitment: 999n } } : l));
    const honestRoot = buildRegistry(honestLogs()).tree.root();
    const got = await fetchRegistry({ client: serve(served), vault: VAULT, deployBlock: 0n, indexerUrl: "https://indexer.test" }).catch((e: Error) => e);
    expect(got instanceof Error || got.registry.tree.root() === honestRoot).toBe(true);
  });

  it("does not return a registry whose shield origin the indexer rewrote", async () => {
    const served = honestLogs().map((l) => (l.kind === "Shielded" && l.args.from === BAD ? { ...l, args: { ...l.args, from: CLEAN } } : l));
    const got = await fetchRegistry({ client: serve(served), vault: VAULT, deployBlock: 0n, indexerUrl: "https://indexer.test" }).catch((e: Error) => e);
    // A blocklisted origin must not become a clean one: verifyProvenanceProof uses this registry as the truth.
    expect(got instanceof Error || got.registry.notes.get(0)?.origin === BAD).toBe(true);
  });
});
