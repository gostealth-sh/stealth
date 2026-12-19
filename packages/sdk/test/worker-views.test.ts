import { beforeAll, describe, expect, it } from "vitest";
import { getAddress, parseEther, type PublicClient } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { initHash } from "../src/hash.js";
import { keysFromSeed, type PrivacyKeys } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { privateAddressKeys } from "../src/private-address.js";
import { PrivacyWorker, serveWorker, WORKER_MAX_VIEWS, type MessagePortLike, type WorkerVault } from "../src/worker.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { account, addMulticall } from "./client-fakes.js";
import { fakeClient, notesFor, scanOf } from "./client-fakes.js";

// The worker's views of the vault do not pile up for the life of the page: a sub-client (a payment link's, the private
// address's) releases its view when it is done, and past WORKER_MAX_VIEWS the least recently used is dropped.

const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const RPC = "https://rpc.test";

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

/** An empty vault. */
const emptyChain = () =>
  addMulticall(
    {
      chain: { id: 56 },
      getBlockNumber: async () => 100n,
      getBalance: async () => 0n,
      getLogs: async () => [],
      readContract: async ({ functionName }: { functionName: string }) => (functionName === "getEthBalance" ? 0n : true),
    },
    { head: () => 100n, time: () => 0n },
  ) as unknown as PublicClient;

const keysFor = (fill: number) => keysFromSeed(new Uint8Array(32).fill(fill), walletKeyFromPublicKey(account.publicKey));
const viewOf = (keys: PrivacyKeys[]): Omit<WorkerVault, "rpcUrl"> => ({ chainId: 56, vault: VAULT, fromBlock: 0n, keys, store: { kind: "memory" } });

describe("a worker's views", () => {
  it("drops a view the page releases", async () => {
    const [page, worker] = channel();
    const served = serveWorker(worker, { publicClient: emptyChain });
    const w = new PrivacyWorker(page, RPC);
    await w.sync(viewOf([keysFor(1)]));
    await w.sync(viewOf([keysFor(2)]));
    expect(served.views()).toBe(2);
    await w.release(viewOf([keysFor(2)]));
    expect(served.views()).toBe(1);
  });

  it("keeps at most WORKER_MAX_VIEWS, dropping the least recently used", async () => {
    const [page, worker] = channel();
    const served = serveWorker(worker, { publicClient: emptyChain });
    const w = new PrivacyWorker(page, RPC);
    for (let i = 0; i < WORKER_MAX_VIEWS + 4; i++) {
      await w.sync(viewOf([keysFor(10 + i)]));
      // The wallet's own view, used between the others, is never the one pushed out.
      await w.sync(viewOf([keysFor(1)]));
    }
    expect(served.views()).toBe(WORKER_MAX_VIEWS);
  });
});

describe("a sub-client done with its view", () => {
  /** A client whose worker answers every scan with nothing, and records what it is asked to release. */
  function withRecordingWorker() {
    const f = fakeClient();
    const released: PrivacyKeys[][] = [];
    const empty = scanOf([], new MerkleTree());
    Object.assign(f.client, {
      worker: {
        sync: async () => ({ results: [empty, empty], through: 100n, verified: true }),
        release: async (v: { keys: PrivacyKeys[] }) => void released.push(v.keys),
      },
    });
    return { ...f, released };
  }

  it("releases it after claiming a payment link, even an empty one", async () => {
    const { client, keys, released } = withRecordingWorker();
    // The link's wallet is made on the client's chain: the fake one names an RPC for it (never reached).
    Object.assign(client.publicClient.chain!, { rpcUrls: { default: { http: ["http://127.0.0.1:1"] } } });
    await expect(client.claimLink(generatePrivateKey(), { private: true })).rejects.toThrow(/empty/);
    expect(released).toHaveLength(1);
    expect(released[0]![0]!.opk).not.toBe(keys.opk);
  });

  it("releases it after collecting the private address, even when that fails", async () => {
    const { client, keys, released } = withRecordingWorker();
    const tree = new MerkleTree();
    // Less than the gas to collect it.
    const inbox = scanOf(notesFor(privateAddressKeys(keys), tree, [1n]), tree);
    Object.assign(client, { scan: scanOf(notesFor(keys, tree, [parseEther("1")]), tree), inboxScan: inbox });
    await expect(client.collectPrivateAddress()).rejects.toThrow(/less than the gas/);
    expect(released).toHaveLength(1);
    expect(released[0]![0]!.opk).toBe(privateAddressKeys(keys).opk);
  });
});
