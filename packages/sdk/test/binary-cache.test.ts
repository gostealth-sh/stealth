import { createHash } from "node:crypto";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { bytesToHex, getAddress, stringToBytes, type Hex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { encryptNote } from "../src/encryption.js";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { encodeRecords } from "../src/records.js";
import { loadScanCache, MemoryStore, saveScanCache, type ScanOwner } from "../src/storage.js";
import type { VaultState } from "../src/vault-state.js";
import { openVaultSync } from "../src/vault-sync.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { addMulticall } from "./client-fakes.js";
import { indexerAnswer } from "./indexer-fake.js";
import { servedJson, syntheticVault } from "./synthetic-vault.js";

// The cache in binary (docs/bnb/indexing-plan.md, step 7): sealed epochs kept as fetched, written once; the trees
// kept in the owner's encrypted record, so a reload neither downloads the epochs nor hashes the leaves again; the
// version 1 cache read once and replaced.

const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const me = () => keysFromSeed(new Uint8Array(32).fill(3), walletKeyFromPublicKey(account.publicKey));

beforeAll(async () => {
  await initHash();
});
afterEach(() => vi.unstubAllGlobals());

const chain = (tip: () => bigint) =>
  addMulticall(
    {
      chain: { id: 56 },
      getBlockNumber: async () => tip(),
      getLogs: async () => [],
      readContract: async ({ functionName }: { functionName: string }) => (functionName === "getEthBalance" ? 0n : true),
    },
    { head: tip, time: () => 0n },
  ) as unknown as PublicClient;

/** A vault of 300 operations with one sealed epoch, two of its notes the wallet's; an indexer serving it. */
function served(keys: ReturnType<typeof me>) {
  const own = new Set([10, 900]);
  const { logs, lastBlock } = syntheticVault({
    ops: 300,
    note: (leaf) => {
      if (!own.has(leaf)) return undefined;
      const rho = BigInt(leaf + 1);
      return { cm: noteCommitment(noteStub(keys.opk, rho, 1n), 4n), ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho, r: 1n, shares: 4n })) };
    },
  });
  const notes = logs.filter((l) => l.kind === "NoteAdded").map((l) => l.blockNumber);
  const end = notes[499]!;
  const file = encodeRecords(logs, 1n, end);
  const sha = `0x${createHash("sha256").update(file).digest("hex")}`;
  const count = notes.filter((b) => b <= end).length;
  const manifest = {
    epochNotes: 500,
    epochs: [{ n: 0, fromBlock: "1", toBlock: end.toString(), firstNote: 0, notes: count, bytes: file.length, sha256: sha, file: "epoch-0.bin", keys: { count: 0, bytes: 0, sha256: "0x00", file: "keys-0.bin" } }],
    openFrom: (end + 1n).toString(),
    openFirstNote: count,
    confirmed: lastBlock.toString(),
  };
  const tip = { block: lastBlock.toString(), hash: "0x01", at: 0, leafCount: 0, treeNumber: 0, root: "1", confirmed: lastBlock.toString() };
  const urls: string[] = [];
  vi.stubGlobal("fetch", async (url: string) => {
    urls.push(new URL(url).pathname);
    return indexerAnswer(url, { events: logs.map(servedJson) as never, head: (lastBlock + 1n).toString(), tip }, { manifest, files: new Map([["epoch-0.bin", file]]) });
  });
  return { urls, lastBlock, sha };
}

describe("the binary cache", () => {
  it("keeps the epochs as fetched, once, and the trees: a reload fetches no epoch and hashes nothing", async () => {
    const keys = me();
    const { urls, lastBlock, sha } = served(keys);
    const store = new MemoryStore();
    const owner: ScanOwner = { chainId: 56, vault: VAULT, keys: [keys] };
    const open = () => openVaultSync({ client: chain(() => lastBlock), vault: VAULT, fromBlock: 1n, indexerUrl: "https://idx.test", owner, store });
    const first = open();
    expect((await first.sync()).results[0]!.balance).toBe(8n);
    await first.flush();
    expect(urls).toEqual(["/v2/epochs", "/v2/epoch/epoch-0.bin", "/v2/tail"]);
    const values = (store as unknown as { values: Map<string, Uint8Array> }).values;
    expect([...values.keys()].filter((k) => k.startsWith("epoch:"))).toEqual([`epoch:56:${VAULT.toLowerCase()}:${sha}`]);
    // No JSON event record any more; nothing in the clear names the wallet's leaves.
    expect(values.has(`events:56:${VAULT.toLowerCase()}`)).toBe(false);

    urls.length = 0;
    const again = open();
    expect((await again.restore())![0]!.balance).toBe(8n);
    // Restored with its trees: none has a leaf left to hash.
    expect((again as unknown as { state: VaultState }).state.exportTrees()).toBeDefined();
    expect(urls).toEqual([]);
    const o = await again.sync();
    expect(o.results[0]!.balance).toBe(8n);
    expect(o.results[0]!.notes.map((n) => n.index)).toEqual([10, 900]);
    // The paths of the notes are those of the tree rebuilt from scratch.
    const fresh = openVaultSync({ client: chain(() => lastBlock), vault: VAULT, fromBlock: 1n, indexerUrl: "https://idx.test", owner, store: new MemoryStore() });
    const r = (await fresh.sync()).results[0]!;
    expect(o.results[0]!.tree.root()).toBe(r.tree.root());
    for (const n of r.notes) expect(o.results[0]!.tree.path(n.index)).toEqual(r.tree.path(n.index));
    expect(urls.filter((u) => u.startsWith("/v2/epoch/"))).toEqual(["/v2/epoch/epoch-0.bin"]);
  });

  it("reads a version 1 cache once and replaces it", async () => {
    const keys = me();
    const owner: ScanOwner = { chainId: 56, vault: VAULT, keys: [keys] };
    const store = new MemoryStore();
    const tx = `0x${"01".repeat(32)}` as Hex;
    const ciphertext = bytesToHex(encryptNote(keys.viewPublicKey, { rho: 1n, r: 1n, shares: 9n }));
    const log = { kind: "NoteAdded", blockNumber: { $n: "5" }, logIndex: 0, transactionHash: tx, args: { index: { $n: "0" }, commitment: { $n: noteCommitment(noteStub(keys.opk, 1n, 1n), 9n).toString() }, ciphertext } };
    const v1Key = `events:56:${VAULT.toLowerCase()}`;
    await store.set(v1Key, stringToBytes(JSON.stringify({ v: 1, block: { $n: "5" }, logs: [log] })));
    const cache = await loadScanCache(store, owner);
    expect(cache?.block).toBe(5n);
    expect(cache?.logs[0]!.args.commitment).toBe(BigInt(log.args.commitment.$n));
    await saveScanCache(store, owner, cache!);
    expect(await store.get(v1Key)).toBeUndefined();
    expect((await loadScanCache(store, owner))?.logs).toEqual(cache!.logs);
  });
});
