import { beforeAll, describe, expect, it } from "vitest";
import { bytesToHex, getAddress, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient } from "../src/client.js";
import { encryptNote } from "../src/encryption.js";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { MerkleTree, SnapshotTree } from "../src/merkle.js";
import type { Prover } from "../src/prover.js";
import { scanNotesFor } from "../src/scanner.js";
import { loadScanCache } from "../src/storage.js";
import { MemoryStore } from "../src/storage.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { addMulticall } from "./client-fakes.js";
import { PrivacyWorker, serveWorker, type MessagePortLike } from "../src/worker.js";

const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const RPC = "https://rpc.test";
const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");

beforeAll(async () => {
  await initHash();
});

/** Two ends of a channel, each message structured-cloned as postMessage does: a class instance arrives as a plain object. */
function channel(): [MessagePortLike, MessagePortLike] {
  const listeners: ((e: { data: unknown }) => void)[][] = [[], []];
  const end = (me: number): MessagePortLike => ({
    postMessage: (m) => setTimeout(() => listeners[1 - me]!.forEach((l) => l({ data: structuredClone(m) })), 0),
    addEventListener: (_type, l) => listeners[me]!.push(l),
  });
  return [end(0), end(1)];
}

/** A vault holding notes of `shares` for `keys`. */
function chain(keys: ReturnType<typeof keysFromSeed>, amounts: bigint[]) {
  const tree = new MerkleTree();
  const logs = amounts.map((shares, i) => {
    const cm = noteCommitment(noteStub(keys.opk, BigInt(i + 1), 1n), shares);
    const index = tree.insert(cm);
    tree.insert(0n);
    return {
      eventName: "NoteAdded",
      blockNumber: BigInt(10 * (i + 1)),
      logIndex: 0,
      transactionHash: `0x${(i + 1).toString(16).padStart(64, "0")}`,
      args: { index: BigInt(index), commitment: cm, ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho: BigInt(i + 1), r: 1n, shares })) },
    };
  });
  const urls: string[] = [];
  const client = (url = RPC) => {
    urls.push(url);
    return addMulticall({
      chain: { id: 56 },
      getBlockNumber: async () => 100n,
      getBalance: async () => 0n,
      getLogs: async ({ events, fromBlock, toBlock }: { events: { name: string }[]; fromBlock: bigint; toBlock: bigint }) =>
        events.some((e) => e.name === "NoteAdded") ? logs.filter((l) => l.blockNumber >= fromBlock && l.blockNumber <= toBlock) : [],
      readContract: async ({ functionName, args }: { functionName: string; args: [bigint] }) => (functionName === "getEthBalance" ? 0n : args[0] === tree.root()),
    }, { head: () => 100n, time: () => 0n }) as unknown as PublicClient;
  };
  return { client, urls, tree };
}

describe("a PrivacyWorker", () => {
  it("keeps the vault's view in the worker: the same notes and tree as a scan here, the paths of its notes, and the cache kept", async () => {
    const keys = keysFromSeed(new Uint8Array(32).fill(4), walletKeyFromPublicKey(account.publicKey));
    const c = chain(keys, [5n, 6n]);
    const [page, worker] = channel();
    const store = new MemoryStore();
    serveWorker(worker, { publicClient: c.client, store: () => store });
    const w = new PrivacyWorker(page, RPC);
    const view = { chainId: 56, vault: VAULT, fromBlock: 0n, keys: [keys], store: { kind: "memory" } as const };
    const { results, verified, through } = await w.sync(view);
    const [here] = await scanNotesFor(c.client(), VAULT, [keys], 0n);
    const scan = results[0]!;
    expect(scan.notes).toEqual(here!.notes);
    expect(scan.tree).toBeInstanceOf(SnapshotTree);
    expect(scan.tree.root()).toBe(c.tree.root());
    expect(scan.tree.path(0)).toEqual(c.tree.path(0));
    expect(scan.tree.path(2)).toEqual(c.tree.path(2));
    expect(scan.trees.at(-1)).toBe(scan.tree);
    expect([verified, through]).toEqual([true, 100n]);
    expect(c.urls[0]).toBe(RPC);
    // The cache is the worker's to keep: saved by the first sync.
    const kept = await loadScanCache(store, { chainId: 56, vault: VAULT, keys: [keys] });
    expect(kept?.block).toBe(100n);
    expect(kept?.known?.owned).toEqual([["0:0", "0:2"]]);
    // The next sync builds on the view the worker holds: nothing new, nothing rebuilt.
    const again = await w.sync(view);
    expect(again.results[0]!.notes).toEqual(scan.notes);
  });

  it("proves in the worker, and passes the prover's errors on", async () => {
    const [page, worker] = channel();
    const made: { crsBaseUrl?: string; srsSize?: number }[] = [];
    serveWorker(worker, {
      createProver: async (_circuit, opts): Promise<Prover> => {
        made.push(opts);
        return {
          prove: async (w) => {
            if (w.fail) throw new Error("the witness does not satisfy the circuit");
            return { proof: "0x1234", publicInputs: [7n] };
          },
          destroy: async () => undefined,
        };
      },
    });
    const prover = await new PrivacyWorker(page, RPC).prover({ bytecode: "", abi: {} } as never, { crsBaseUrl: "https://app.test/crs" });
    expect(made).toEqual([{ crsBaseUrl: "https://app.test/crs" }]);
    // The provenance circuit asks for a larger CRS than the transact circuit: the size reaches the worker's prover.
    await new PrivacyWorker(page, RPC).prover({ bytecode: "", abi: {} } as never, { crsBaseUrl: "https://app.test/crs", srsSize: 2 ** 17 });
    expect(made[1]).toEqual({ crsBaseUrl: "https://app.test/crs", srsSize: 2 ** 17 });
    expect(await prover.prove({ x: "1" })).toEqual({ proof: "0x1234", publicInputs: [7n] });
    await expect(prover.prove({ fail: true })).rejects.toThrow("does not satisfy");
    await prover.destroy();
    await expect(prover.prove({ x: "1" })).rejects.toThrow("destroyed");
  });

  it("serves a PrivacyClient's scans", async () => {
    const keys = keysFromSeed(new Uint8Array(32).fill(4), walletKeyFromPublicKey(account.publicKey));
    const c = chain(keys, [5n, 6n]);
    const [page, worker] = channel();
    serveWorker(worker, { publicClient: c.client });
    const client = new PrivacyClient(c.client(), { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    Object.assign(client, { keys });
    client.store = new MemoryStore();
    client.worker = new PrivacyWorker(page, RPC);
    const before = c.urls.length;
    const b = await client.refresh(account.address);
    expect(b.privateBalance).toBe(11n);
    // The worker read the vault through its own client.
    expect(c.urls.length).toBe(before + 1);
  });
});
