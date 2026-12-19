import { appendFileSync } from "node:fs";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { bytesToHex, getAddress, type Hex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient } from "../src/client.js";
import { encryptNote } from "../src/encryption.js";
import type { VaultLog } from "../src/events.js";
import { FIELD } from "../src/field.js";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { privateAddressKeys } from "../src/private-address.js";
import { emptyScanCache, scanVault } from "../src/scanner.js";
import { MemoryStore, saveScanCache } from "../src/storage.js";
import { openVaultSync } from "../src/vault-sync.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { addMulticall } from "./client-fakes.js";

// Benchmark, not run by default (BENCH=1): the CPU of a refresh over a vault of N synthetic notes (BENCH_NOTES, 100,000
// by default) when one new block comes, the way it was (the whole tree rebuilt from every leaf at each refresh) and with
// the state kept between refreshes (docs/bnb/indexing-plan.md, step 6: under 50 ms at 100k notes); and the first
// refresh after a reload, whose cache keeps the trees (step 7).

const N = Number(process.env.BENCH_NOTES ?? 100_000);
const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const INDEXER = "https://indexer-bench.test";
const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
let me: ReturnType<typeof keysFromSeed>;

beforeAll(async () => {
  await initHash();
  me = keysFromSeed(new Uint8Array(32).fill(1), walletKeyFromPublicKey(account.publicKey));
});
afterEach(() => vi.unstubAllGlobals());

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const field = () => BigInt(bytesToHex(random(31)));

/** N notes in pairs, one block per pair, ten of them the wallet's: the events, and where the wallet's notes are. */
function vault() {
  const logs: VaultLog[] = [];
  const mine: string[] = [];
  for (let i = 0; i < N; i++) {
    const own = i % Math.floor(N / 10) === 0;
    const n = own ? ownNote(1000n + BigInt(i), i) : foreignNote();
    if (own) mine.push(`0:${i}`);
    logs.push({ kind: "NoteAdded", blockNumber: BigInt(1 + (i >> 1)), logIndex: i & 1, transactionHash: `0x${i.toString(16).padStart(64, "0")}` as Hex, args: { index: BigInt(i), commitment: n.cm, ciphertext: n.ciphertext } });
  }
  return { logs, last: BigInt(1 + (N >> 1)), mine };
}

const ownNote = (shares: bigint, i: number) => {
  const rho = BigInt(i + 1);
  return { cm: noteCommitment(noteStub(me.opk, rho, 1n), shares), ciphertext: bytesToHex(encryptNote(me.viewPublicKey, { rho, r: 1n, shares })) };
};
const foreignNote = () => ({ cm: field() % FIELD, ciphertext: bytesToHex(random(306)) });

/** The indexer's answers as blocks come: each `grow()` adds a block of two notes, someone else's. */
function indexer(last: bigint) {
  const blocks: { block: bigint; events: unknown[] }[] = [];
  let leaves = N;
  const grow = (mine = false) => {
    const block = last + BigInt(blocks.length + 1);
    const events = [0, 1].map((k) => {
      const n = mine && k === 0 ? ownNote(5n, leaves) : foreignNote();
      return { block: block.toString(), logIndex: k, txHash: `0x${block.toString(16).padStart(64, "0")}`, kind: "NoteAdded", args: { index: String(leaves++), commitment: n.cm.toString(), ciphertext: n.ciphertext } };
    });
    blocks.push({ block, events });
  };
  const tip = () => last + BigInt(blocks.length);
  const fetch = async (url: string) => {
    const from = BigInt(new URL(url).searchParams.get("from") ?? "0");
    const events = blocks.filter((b) => b.block >= from).flatMap((b) => b.events);
    return new Response(JSON.stringify({ events, next: null, head: (tip() + 1n).toString(), tip: { block: tip().toString(), hash: "0x01", at: 0, leafCount: leaves, treeNumber: 0, root: "1", confirmed: tip().toString() } }));
  };
  return { grow, fetch, tip };
}

/** An RPC that knows every root (the benchmark does not check the tree's content) and holds no logs of its own. */
function chain(tip: () => bigint) {
  return addMulticall(
    {
      chain: { id: 56 },
      getBlockNumber: async () => tip(),
      getLogs: async () => [],
      readContract: async ({ functionName }: { functionName: string }) => (functionName === "getEthBalance" ? 0n : true),
    },
    { head: tip, time: () => 0n },
  ) as unknown as PublicClient;
}

const cpuMs = async (f: () => Promise<unknown>) => {
  const t = process.cpuUsage();
  await f();
  const d = process.cpuUsage(t);
  return (d.user + d.system) / 1000;
};

describe.skipIf(!process.env.BENCH)(`a refresh over ${N} notes`, () => {
  it("with the state kept between refreshes, against the whole tree rebuilt at each", async () => {
    const { logs, last, mine } = vault();
    const keys = [me, privateAddressKeys(me)];
    // A cache as a wallet keeps it: every event up to \`last\`, and which leaves are its notes (no trial decryption again).
    const cache = { ...emptyScanCache(), block: last, logs, known: { block: last, owned: [mine, []] } };

    // Before: each refresh rebuilds the trees from every leaf, for one new block.
    const before: number[] = [];
    for (let i = 0; i < 2; i++) {
      const idx = indexer(last);
      idx.grow();
      vi.stubGlobal("fetch", idx.fetch);
      before.push(await cpuMs(() => scanVault(chain(idx.tip), VAULT, keys, 0n, INDEXER, undefined, { ...cache, logs: [...logs] })));
    }

    // After: the view the client keeps. Restoring it hashes nothing; its first refresh hashes the tree once; each next
    // one applies one new block.
    const idx = indexer(last);
    vi.stubGlobal("fetch", idx.fetch);
    const store = new MemoryStore();
    const owner = { chainId: 56, vault: VAULT, keys };
    await saveScanCache(store, owner, cache);
    // The last session's view: it hashed the trees once and kept them (step 7), as a client's view saves its cache.
    const previous = openVaultSync({ client: chain(idx.tip), vault: VAULT, fromBlock: 0n, indexerUrl: INDEXER, owner, store });
    const seeded = await cpuMs(() => previous.sync({ verify: false }).then(() => previous.flush()));
    const client = new PrivacyClient(chain(idx.tip), { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    Object.assign(client, { keys: me });
    client.store = store;
    client.indexerUrl = INDEXER;
    const restore = await cpuMs(() => client.restore());
    idx.grow(true);
    const first = await cpuMs(() => client.refresh(account.address));
    const after: number[] = [];
    for (let i = 0; i < 5; i++) {
      idx.grow();
      after.push(await cpuMs(() => client.refresh(account.address)));
    }
    const b = await client.refresh(account.address);
    const round = (x: number) => Math.round(x * 10) / 10;
    const line = JSON.stringify({ notes: N, beforeMs: before.map(round), seededMs: round(seeded), restoreMs: round(restore), firstRefreshMs: round(first), refreshMs: after.map(round) });
    if (process.env.BENCH_OUT) appendFileSync(process.env.BENCH_OUT, `${line}\n`);
    else console.log(line);
    expect(b.notes.length).toBe(11);
    expect(Math.max(...after)).toBeLessThan(50);
    // The trees were kept: the first refresh after a reload hashes one block, not every leaf (3.4 s before step 7).
    expect(first).toBeLessThan(500);
  }, 900_000);
});
