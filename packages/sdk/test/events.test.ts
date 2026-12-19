import { beforeAll, describe, expect, it, vi } from "vitest";
import { parseEther, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient } from "../src/client.js";
import { blockTimeCache, blockTimeKey, LOGS_BLOCK_RANGE, rpcVaultLogs } from "../src/events.js";
import { initHash } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import type { ScanResult } from "../src/scanner.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";

// The scans PrivacyClient.refresh gets, set by a test.
let nextScans: ScanResult[] = [];
vi.mock("../src/vault-sync.js", async (original) => ({
  ...(await original<typeof import("../src/vault-sync.js")>()),
  openVaultSync: () => ({ through: 0n, sync: async () => ({ results: nextScans, through: 0n, verified: true }), restore: async () => undefined, push: async () => "gap", everPaid: async () => [] }),
}));

beforeAll(async () => {
  await initHash();
});

/** An RPC that holds one NoteAdded per block from 1 to `blocks` and refuses queries returning more than `limit`. */
function cappedClient(blocks: bigint, limit: number) {
  const ranges: [bigint, bigint][] = [];
  const client = {
    getBlockNumber: async () => blocks,
    getLogs: async ({ events, fromBlock, toBlock }: { events: { name: string }[]; fromBlock: bigint; toBlock: bigint }) => {
      ranges.push([fromBlock, toBlock]);
      if (!events.some((e) => e.name === "NoteAdded")) return [];
      const count = Number(toBlock - fromBlock + 1n);
      if (count > limit) throw new Error(`logs matched by query exceeds limit of ${limit}`);
      return Array.from({ length: count }, (_, i) => ({
        eventName: "NoteAdded",
        blockNumber: fromBlock + BigInt(i),
        logIndex: 0,
        transactionHash: "0x00",
        args: { index: fromBlock + BigInt(i) },
      }));
    },
  } as unknown as PublicClient;
  return { client, ranges };
}

describe("rpcVaultLogs", () => {
  it("splits a range the RPC refuses as too large, and returns every log once, in order", async () => {
    const { client, ranges } = cappedClient(25_000n, 3_000);
    const logs = await rpcVaultLogs(client, "0x0000000000000000000000000000000000000001", 1n, ["NoteAdded"]);
    expect(logs).toHaveLength(25_000);
    expect(logs.map((l) => l.blockNumber)).toEqual(Array.from({ length: 25_000 }, (_, i) => BigInt(i + 1)));
    expect(ranges.length).toBeLessThan(20);
  });

  it("never asks for more than LOGS_BLOCK_RANGE blocks at once (public RPCs refuse over 10,000)", async () => {
    const { client, ranges } = cappedClient(12_000n, 1_000_000);
    const logs = await rpcVaultLogs(client, "0x0000000000000000000000000000000000000001", 1n, ["NoteAdded"]);
    expect(logs).toHaveLength(12_000);
    expect(ranges).toHaveLength(3);
    expect(ranges.every(([from, to]) => to - from + 1n <= LOGS_BLOCK_RANGE)).toBe(true);
  });

  it("reads every kind in one query per range", async () => {
    const { client, ranges } = cappedClient(100n, 10_000);
    const logs = await rpcVaultLogs(client, "0x0000000000000000000000000000000000000001", 1n, ["NoteAdded", "Shielded"]);
    expect(logs).toHaveLength(100);
    expect(ranges).toHaveLength(1);
  });

  it("splits a range a proxy gave up on", async () => {
    let failed = false;
    const client = {
      getBlockNumber: async () => 10n,
      getLogs: async ({ fromBlock, toBlock }: { fromBlock: bigint; toBlock: bigint }) => {
        if (toBlock - fromBlock > 5n) {
          failed = true;
          throw new Error("HTTP request failed. Status: 502. Details: Application failed to respond");
        }
        return [];
      },
    } as unknown as PublicClient;
    await expect(rpcVaultLogs(client, "0x0000000000000000000000000000000000000001", 1n, ["NoteAdded"])).resolves.toEqual([]);
    expect(failed).toBe(true);
  });

  it("passes other errors through", async () => {
    const client = {
      getBlockNumber: async () => 10n,
      getLogs: async () => {
        throw new Error("connection refused");
      },
    } as unknown as PublicClient;
    await expect(rpcVaultLogs(client, "0x0000000000000000000000000000000000000001", 1n, ["NoteAdded"])).rejects.toThrow("connection refused");
  });
});


describe("isRegistered", () => {
  it("needs this client's own keys: without them it is false even for a registered address", async () => {
    const client = {
      readContract: async () => [123n, "0x" + "11".repeat(32)],
    } as unknown as PublicClient;
    const c = new PrivacyClient(client, { vault: "0x0000000000000000000000000000000000000001", entryPoint: "0x0000000000000000000000000000000000000004", deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    expect(await c.isRegistered("0x00000000000000000000000000000000000000aa")).toBe(false);
  });
});

describe("block times from the indexer", () => {
  it("come with the indexer's events and are kept, so no block is read for a date", async () => {
    const { blockTimeCache, blockTimeKey, fetchVaultLogs } = await import("../src/events.js");
    const vault = "0x00000000000000000000000000000000000000aa" as const;
    const served = {
      events: [{ block: "120", logIndex: 0, txHash: "0x01", kind: "NoteAdded", args: { index: "4", commitment: "7", ciphertext: "0x" }, at: 1_794_000_000 }],
      next: null,
      head: "130",
    };
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async () => new Response(JSON.stringify(served))) as typeof fetch;
    let blocksRead = 0;
    const client = {
      getBlockNumber: async () => 130n,
      getLogs: async () => [],
      getBlock: async () => {
        blocksRead++;
        return { timestamp: 0n };
      },
    } as unknown as PublicClient;
    try {
      const { logs, fromIndexer } = await fetchVaultLogs(client, vault, 0n, "https://indexer.example", ["NoteAdded"]);
      expect(fromIndexer).toBe(true);
      expect(logs[0]!.at).toBe(1_794_000_000);
      expect(blockTimeCache.get(blockTimeKey(vault, 120n))).toBe(1_794_000_000_000);
      expect(blocksRead).toBe(0);
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it("come with the RPC's logs when it returns blockTimestamp, and are kept", async () => {
    const vault = "0x00000000000000000000000000000000000000ab" as const;
    const client = {
      getBlockNumber: async () => 10n,
      getLogs: async () => [
        { eventName: "NoteAdded", blockNumber: 7n, logIndex: 0, transactionHash: "0x01", args: { index: 0n }, blockTimestamp: 1_794_000_100n },
        { eventName: "NoteAdded", blockNumber: 8n, logIndex: 0, transactionHash: "0x02", args: { index: 1n } },
      ],
    } as unknown as PublicClient;
    const logs = await rpcVaultLogs(client, vault, 0n, ["NoteAdded"]);
    expect(logs.map((l) => l.at)).toEqual([1_794_000_100, undefined]);
    expect(blockTimeCache.get(blockTimeKey(vault, 7n))).toBe(1_794_000_100_000);
    expect(blockTimeCache.has(blockTimeKey(vault, 8n))).toBe(false);
  });
});

describe("block times of the history", () => {
  it("are never read for exactly the blocks of the wallet's own history", async () => {
    const vault = "0x00000000000000000000000000000000000000ac" as const;
    const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
    const history = [
      { kind: "received", amount: parseEther("2"), block: 4242n, logIndex: 1, txHash: `0x${"aa".repeat(32)}`, asset: 0n },
      { kind: "sent", amount: -parseEther("1"), block: 4300n, logIndex: 3, txHash: `0x${"bb".repeat(32)}`, asset: 0n },
    ];
    const tree = new MerkleTree();
    const scan = (h: unknown[]) => ({ tree, trees: [tree], notes: [], balance: 0n, balances: new Map([[0n, 0n]]), history: h, lineage: [] }) as unknown as ScanResult;
    nextScans = [scan(history), scan([])];
    // A time the events carried (the indexer's, or the RPC's blockTimestamp) is used; no other is looked up.
    blockTimeCache.set(blockTimeKey(vault, 4300n), 1_794_000_000_000);
    const blocksRead: (bigint | undefined)[] = [];
    const publicClient = {
      chain: { id: 56 },
      getBalance: async () => 0n,
      getBlock: async ({ blockNumber }: { blockNumber?: bigint } = {}) => {
        blocksRead.push(blockNumber);
        return { timestamp: 1_800_000_000n };
      },
    } as unknown as PublicClient;
    const client = new PrivacyClient(publicClient, { vault, entryPoint: vault, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    Object.assign(client, { keys: keysFromSeed(new Uint8Array(32).fill(3), walletKeyFromPublicKey(account.publicKey)) });
    const { history: items } = await client.refresh(account.address);
    expect(blocksRead).toEqual([]);
    // Newest first.
    expect(items.map((e) => [e.block, e.at])).toEqual([
      [4300n, 1_794_000_000_000],
      [4242n, undefined],
    ]);
  });
});
