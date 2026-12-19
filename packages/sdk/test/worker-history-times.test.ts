import { beforeAll, describe, expect, it, vi } from "vitest";
import { bytesToHex, getAddress, type Address, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { encryptNote } from "../src/encryption.js";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { MemoryStore } from "../src/storage.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import type { MessagePortLike } from "../src/worker.js";
import { addMulticall } from "./client-fakes.js";

// A history read through the worker keeps its times. The worker reads the events, and with them the block times
// (blockTimeCache, events.ts); in a browser it runs on its own module graph, so the page's cache never saw them, and the
// history lost `at`. Each module graph here is loaded apart (vi.resetModules), as a worker's is. No block is read from
// the chain for a time: the RPC fake refuses getBlock.

const RPC = "https://rpc.test";
const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
/** The block times the fake RPC returns with its logs, Unix seconds. */
const timeOf = (block: bigint) => 1_794_000_000 + Number(block);

beforeAll(async () => {
  await initHash();
});

function channel(): [MessagePortLike, MessagePortLike] {
  const listeners: ((e: { data: unknown }) => void)[][] = [[], []];
  const end = (me: number): MessagePortLike => ({
    postMessage: (m) => setTimeout(() => listeners[1 - me]!.forEach((l) => l({ data: structuredClone(m) })), 0),
    addEventListener: (_type, l) => listeners[me]!.push(l),
  });
  return [end(0), end(1)];
}

/** A vault holding notes for `keys`, whose RPC returns `blockTimestamp` with its logs, and never a block. */
function chain(keys: ReturnType<typeof keysFromSeed>, amounts: bigint[]) {
  const tree = new MerkleTree();
  const logs = amounts.map((shares, i) => {
    const cm = noteCommitment(noteStub(keys.opk, BigInt(i + 1), 1n), shares);
    const index = tree.insert(cm);
    tree.insert(0n);
    const blockNumber = BigInt(10 * (i + 1));
    return {
      eventName: "NoteAdded",
      blockNumber,
      blockTimestamp: BigInt(timeOf(blockNumber)),
      logIndex: 0,
      transactionHash: `0x${(i + 1).toString(16).padStart(64, "0")}`,
      args: { index: BigInt(index), commitment: cm, ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho: BigInt(i + 1), r: 1n, shares })) },
    };
  });
  const client = () =>
    addMulticall(
      {
        chain: { id: 56 },
        getBlockNumber: async () => 100n,
        getBalance: async () => 0n,
        getBlock: async () => {
          throw new Error("a block was read for its time");
        },
        getLogs: async ({ events, fromBlock, toBlock }: { events: { name: string }[]; fromBlock: bigint; toBlock: bigint }) =>
          events.some((e) => e.name === "NoteAdded") ? logs.filter((l) => l.blockNumber >= fromBlock && l.blockNumber <= toBlock) : [],
        readContract: async ({ functionName, args }: { functionName: string; args: [bigint] }) => (functionName === "getEthBalance" ? 0n : args[0] === tree.root()),
      },
      { head: () => 100n, time: () => 0n },
    ) as unknown as PublicClient;
  return { client };
}

/** A fresh module graph's SDK: its own blockTimeCache, as a worker's or a reloaded page's. */
async function freshGraph() {
  vi.resetModules();
  const [client, worker, hash] = await Promise.all([import("../src/client.js"), import("../src/worker.js"), import("../src/hash.js")]);
  await hash.initHash();
  return { ...client, ...worker };
}

const keysFor = (fill: number) => keysFromSeed(new Uint8Array(32).fill(fill), walletKeyFromPublicKey(account.publicKey));

async function pageClient(publicClient: PublicClient, vault: Address, store: MemoryStore, keys: ReturnType<typeof keysFor>) {
  const page = await freshGraph();
  const client = new page.PrivacyClient(publicClient, { vault, entryPoint: vault, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
  Object.assign(client, { keys });
  client.store = store;
  return { page, client };
}

describe("a history read through a worker on its own module graph", () => {
  it("carries the block times the worker read with the events", async () => {
    const vault = getAddress("0x00000000000000000000000000000000000000a1");
    const keys = keysFor(5);
    const c = chain(keys, [5n, 6n]);
    const [pagePort, workerPort] = channel();
    (await freshGraph()).serveWorker(workerPort, { publicClient: c.client });
    const { page, client } = await pageClient(c.client(), vault, new MemoryStore(), keys);
    client.worker = new page.PrivacyWorker(pagePort, RPC);
    const b = await client.refresh(account.address);
    expect(b.history.length).toBeGreaterThan(0);
    for (const h of b.history) expect(h.at).toBe(timeOf(h.block) * 1000);
  });

  it("carries them for a balance restored from the cache the worker kept, in a worker started after a reload", async () => {
    const vault = getAddress("0x00000000000000000000000000000000000000a2");
    const keys = keysFor(6);
    const c = chain(keys, [5n, 6n]);
    const store = new MemoryStore();
    {
      const [pagePort, workerPort] = channel();
      (await freshGraph()).serveWorker(workerPort, { publicClient: c.client, store: () => store });
      const { page, client } = await pageClient(c.client(), vault, new MemoryStore(), keys);
      client.worker = new page.PrivacyWorker(pagePort, RPC);
      await client.refresh(account.address);
    }
    // After a reload: a new worker and a new page, nothing read yet.
    const [pagePort, workerPort] = channel();
    (await freshGraph()).serveWorker(workerPort, { publicClient: c.client, store: () => store });
    const { page, client } = await pageClient(c.client(), vault, new MemoryStore(), keys);
    client.worker = new page.PrivacyWorker(pagePort, RPC);
    const restored = await client.restore();
    expect(restored!.history.length).toBeGreaterThan(0);
    for (const h of restored!.history) expect(h.at).toBe(timeOf(h.block) * 1000);
  });

  it("carries them for a balance restored on the page's own thread after a reload", async () => {
    const vault = getAddress("0x00000000000000000000000000000000000000a3");
    const keys = keysFor(7);
    const c = chain(keys, [5n, 6n]);
    const store = new MemoryStore();
    await (await pageClient(c.client(), vault, store, keys)).client.refresh(account.address);
    const { client } = await pageClient(c.client(), vault, store, keys);
    const restored = await client.restore();
    expect(restored!.history.length).toBeGreaterThan(0);
    for (const h of restored!.history) expect(h.at).toBe(timeOf(h.block) * 1000);
  });
});
