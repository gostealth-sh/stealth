import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { getAddress, parseEther, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { initHash } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { MerkleTree, ROOT_VALIDITY_SECONDS, rootTimeLeft } from "../src/merkle.js";
import { ROOT_MARGIN_SECONDS } from "../src/client.js";
import type { ScanResult } from "../src/scanner.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { fakeClient, notesFor, NOW, scanOf } from "./client-fakes.js";

// The vault keeps a root known for ROOT_VALIDITY (an hour) after an operation replaced it, and keeps only the root an
// operation leaves behind: a proof must name the root of a tree read up to a block, and must land within the hour.

let scans: ScanResult[][] = [];
let scanned = 0;
vi.mock("../src/vault-sync.js", async (original) => {
  const real = await original<typeof import("../src/vault-sync.js")>();
  return {
    ...real,
    openVaultSync: (p: Parameters<typeof real.openVaultSync>[0]) => {
      const view = real.openVaultSync(p);
      const sync = view.sync.bind(view);
      // A test that queues no scan reads the real view.
      view.sync = async (o) => {
        if (scans.length === 0) return sync(o);
        scanned++;
        return { results: scans.length > 1 ? scans.shift()! : scans[0]!, through: 0n, verified: true };
      };
      return view;
    },
  };
});

beforeAll(async () => {
  await initHash();
});

beforeEach(() => {
  scans = [];
  scanned = 0;
});

const DAVE = getAddress("0x00000000000000000000000000000000000000dd");

describe("the vault's root validity, in the SDK", () => {
  it("pins ROOT_VALIDITY_SECONDS to PoseidonMerkleTree.ROOT_VALIDITY, and no SDK file reasons about the old ring of roots", () => {
    const source = readFileSync(new URL("../../../contracts/src/PoseidonMerkleTree.sol", import.meta.url), "utf8");
    expect(source).toMatch(/uint256 public constant ROOT_VALIDITY = 1 hours;/);
    expect(ROOT_VALIDITY_SECONDS).toBe(3600);
    const dir = new URL("../src/", import.meta.url);
    for (const f of readdirSync(dir, { recursive: true }) as string[]) {
      if (f.endsWith(".ts")) expect(readFileSync(new URL(f, dir), "utf8"), f).not.toMatch(/ROOT_HISTORY_SIZE/);
    }
  });

  it("rootTimeLeft: the current and final roots without end, a replaced one for the rest of its hour, an unknown one none", () => {
    const now = 1_800_000_000;
    expect(rootTimeLeft({ known: true, final: false, replacedAt: 0n, now })).toBe(Infinity);
    expect(rootTimeLeft({ known: true, final: true, replacedAt: BigInt(now - 10_000), now })).toBe(Infinity);
    expect(rootTimeLeft({ known: true, final: false, replacedAt: BigInt(now - 600), now })).toBe(3000);
    expect(rootTimeLeft({ known: true, final: false, replacedAt: BigInt(now - 3600), now })).toBe(0);
    expect(rootTimeLeft({ known: false, final: false, replacedAt: 0n, now })).toBe(0);
  });

  /** A client with 3 BNB whose scan's root was replaced `ago` seconds before the chain's time. */
  function replacedAgo(ago: bigint) {
    const f = fakeClient({ rootReplacedAt: NOW - ago });
    const tree = new MerkleTree();
    const notes = notesFor(f.keys, tree, [parseEther("3")]);
    Object.assign(f.client, { scan: scanOf(notes, tree), inboxScan: scanOf([], tree) });
    // What a scan of the latest block finds: the same notes under one more operation, so another root.
    const fresh = new MerkleTree();
    const again = notesFor(f.keys, fresh, [parseEther("3")]);
    notesFor(f.keys, fresh, [1n]);
    scans = [[scanOf(again, fresh), scanOf([], fresh)]];
    return { ...f, staleRoot: tree.root(), freshRoot: fresh.root() };
  }

  const rootOf = (sent: { op: { signature: `0x${string}` } }[]) => BigInt(`0x${sent[0]!.op.signature.slice(2 + 64 * 2, 2 + 64 * 3)}`);

  it("proves against the scanned root when it has more than ROOT_MARGIN_SECONDS of its hour left", async () => {
    const { client, sent, staleRoot } = replacedAgo(BigInt(ROOT_VALIDITY_SECONDS - ROOT_MARGIN_SECONDS - 60));
    await client.unshield(parseEther("1"), DAVE);
    expect(scanned).toBe(0);
    expect(sent).toHaveLength(1);
    expect(rootOf(sent)).toBe(staleRoot);
  });

  it("reads the notes again before signing when the scanned root has less than ROOT_MARGIN_SECONDS left", async () => {
    const { client, sent, freshRoot } = replacedAgo(BigInt(ROOT_VALIDITY_SECONDS - ROOT_MARGIN_SECONDS + 60));
    await client.unshield(parseEther("1"), DAVE);
    expect(scanned).toBe(1);
    expect(sent).toHaveLength(1);
    expect(rootOf(sent)).toBe(freshRoot);
  });

  it("reads the notes again when the vault no longer knows the scanned root (a scan restored from the store)", async () => {
    const f = replacedAgo(0n);
    f.chain.rootKnown = false;
    await f.client.unshield(parseEther("1"), DAVE);
    expect(scanned).toBe(1);
    expect(rootOf(f.sent)).toBe(f.freshRoot);
  });

  it("reads the notes again and proves once more when the bundler reports UnknownRoot", async () => {
    const f = replacedAgo(0n);
    f.chain.rootReplacedAt = 0n;
    f.chain.unknownRoots.add(f.staleRoot);
    await f.client.unshield(parseEther("1"), DAVE);
    expect(scanned).toBe(1);
    expect(f.sent).toHaveLength(1);
    expect(rootOf(f.sent)).toBe(f.freshRoot);
  });
});

describe("the scanner proves only against a root at a block boundary", () => {
  const VAULT = "0x00000000000000000000000000000000000000aa";
  const keys = () => keysFromSeed(new Uint8Array(32).fill(5), walletKeyFromPublicKey(privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d").publicKey));

  /**
   * A shield (block 5: leaf 0, its pad unwritten) and a private transaction (block 6: four notes, leaves 2 to 5). The
   * vault keeps the root each operation leaves behind, never the one between the transaction's two pairs.
   */
  function chain() {
    const cms = [11n, 22n, 33n, 44n, 55n];
    const t = new MerkleTree();
    t.insert(cms[0]!);
    t.insert(0n);
    const afterShield = t.root();
    t.insert(cms[1]!);
    t.insert(cms[2]!);
    const between = t.root();
    t.insert(cms[3]!);
    t.insert(cms[4]!);
    const afterTransaction = t.root();
    const noteAdded = (index: number, block: bigint, cm: bigint) => ({
      eventName: "NoteAdded",
      blockNumber: block,
      logIndex: index,
      transactionHash: `0x${block.toString(16).padStart(64, "0")}`,
      args: { index: BigInt(index), commitment: cm, ciphertext: "0x" },
    });
    const logs = [noteAdded(0, 5n, cms[0]!), noteAdded(2, 6n, cms[1]!), noteAdded(3, 6n, cms[2]!), noteAdded(4, 6n, cms[3]!), noteAdded(5, 6n, cms[4]!)];
    const kept = new Set([afterShield, afterTransaction]);
    const client = {
      getBlockNumber: async () => 100n,
      getLogs: async ({ events, fromBlock, toBlock }: { events: { name: string }[]; fromBlock: bigint; toBlock: bigint }) =>
        events.some((e) => e.name === "NoteAdded") ? logs.filter((l) => l.blockNumber >= fromBlock && l.blockNumber <= toBlock) : [],
      readContract: async ({ functionName, args }: { functionName: string; args: [bigint] }) => {
        if (functionName !== "isKnownRoot") throw new Error(`unexpected read ${functionName}`);
        return kept.has(args[0]);
      },
    } as unknown as PublicClient;
    return { client, between, afterTransaction };
  }

  it("rebuilds the tree up to a whole block: the transaction's root, which the vault keeps", async () => {
    const { scanNotes } = await import("../src/scanner.js");
    const { client, afterTransaction } = chain();
    const scan = await scanNotes(client, VAULT, keys());
    expect(scan.tree.root()).toBe(afterTransaction);
  });

  it("drops an indexer that cuts a transaction in half, whose root the vault never kept, and reads the chain", async () => {
    const { scanNotes } = await import("../src/scanner.js");
    const { client, between, afterTransaction } = chain();
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              head: "7",
              next: null,
              events: [
                { block: "5", logIndex: 0, txHash: "0x05", kind: "NoteAdded", args: { index: "0", commitment: "11", ciphertext: "0x" } },
                { block: "6", logIndex: 2, txHash: "0x06", kind: "NoteAdded", args: { index: "2", commitment: "22", ciphertext: "0x" } },
                { block: "6", logIndex: 3, txHash: "0x06", kind: "NoteAdded", args: { index: "3", commitment: "33", ciphertext: "0x" } },
              ],
            }),
          ),
      ),
    );
    try {
      const scan = await scanNotes(client, VAULT, keys(), 0n, "http://indexer");
      expect(between).not.toBe(afterTransaction);
      expect(scan.tree.root()).toBe(afterTransaction);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
