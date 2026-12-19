import { readFileSync } from "node:fs";
import { BackendType } from "@aztec-foundation/bb.js";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import { getAddress, parseEther, type Address, type Hex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { VaultLog } from "../src/events.js";
import { initHash } from "../src/hash.js";
import { keysFromSeed, type PrivacyKeys } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { commitmentOf, newNote, nullifierOf, type OwnedNote } from "../src/note.js";
import {
  ADDRESS_END,
  allowedOrigins,
  buildBlocklist,
  buildRegistry,
  KIND_DERIVED,
  KIND_ENTRY,
  provenanceWitness,
  ProvenanceError,
  type LineageNote,
} from "../src/provenance.js";
import { decodeProvenanceProof, encodeProvenanceProof, verifyProvenanceProof, type ProvenanceProof } from "../src/provenance-proof.js";
import { PROVENANCE_SRS_SIZE, TransactProver } from "../src/prover.js";
import { buildTransact, directExt, type Transaction } from "../src/transaction.js";
import { walletKeyFromPublicKey, type WalletKey } from "../src/wallet-key.js";

const circuit = JSON.parse(readFileSync(new URL("../src/circuits/provenance.json", import.meta.url), "utf8")) as CompiledCircuit;
const domain = { name: "Private", version: "1", chainId: 31337, verifyingContract: "0x000000000000000000000000000000000000f1c7" } as const;

const ORIGIN = getAddress("0x00000000000000000000000000000000000c1ea9");
const BAD = getAddress("0x0000000000000000000000000000000000000bad");
const EXCHANGE = getAddress("0x00000000000000000000000000000000000e8c4a");
const VAULT = getAddress("0x00000000000000000000000000000000000057a1");

interface Wallet {
  keys: PrivacyKeys;
  walletKey: WalletKey;
  notes: OwnedNote[];
}

function wallet(privateKey: Hex, seedByte: number): Wallet {
  const walletKey = walletKeyFromPublicKey(privateKeyToAccount(privateKey).publicKey);
  return { keys: keysFromSeed(new Uint8Array(32).fill(seedByte), walletKey), walletKey, notes: [] };
}

/** A vault replayed in memory: its tree and the events it would emit. */
class Chain {
  tree = new MerkleTree();
  logs: VaultLog[] = [];
  private block = 1n;

  private log(kind: VaultLog["kind"], args: Record<string, unknown>, tx: Hex, logIndex: number) {
    this.logs.push({ kind, blockNumber: this.block, logIndex, transactionHash: tx, args });
  }

  private txHash(): Hex {
    return `0x${this.block.toString(16).padStart(64, "0")}`;
  }

  /** `shield` from `from`: the note, then a pad. */
  shield(w: Wallet, from: Address, amount: bigint): OwnedNote {
    const note = newNote(w.keys.opk, amount);
    const index = this.tree.insert(commitmentOf(note));
    this.tree.insert(0n);
    const tx = this.txHash();
    this.log("Shielded", { from, index: BigInt(index), amount }, tx, 0);
    this.log("NoteAdded", { index: BigInt(index), commitment: commitmentOf(note), ciphertext: "0x" }, tx, 1);
    this.block++;
    const owned = { ...note, index, nk: w.keys.nk };
    w.notes.push(owned);
    return owned;
  }

  /** A spend: its three nullifiers, then its four notes, as PrivateVault._transact emits them. */
  spend(w: Wallet, inputs: OwnedNote[], outputs: { to: Wallet; amount: bigint }[], exit = 0n): Transaction {
    const made = outputs.map((o) => ({ to: o.to, note: newNote(o.to.keys.opk, o.amount) }));
    const { tx } = buildTransact({
      tree: this.tree,
      inputs,
      outputs: made.map((m) => ({ note: m.note })),
      exitAmount: exit,
      ext: directExt(exit > 0n ? EXCHANGE : undefined),
      walletKey: w.walletKey,
      domain,
    });
    const hash = this.txHash();
    tx.nullifiers.forEach((nf, i) => this.log("NullifierSpent", { nullifier: nf }, hash, i));
    tx.commitments.forEach((cm, i) => {
      const index = this.tree.insert(cm);
      this.log("NoteAdded", { index: BigInt(index), commitment: cm, ciphertext: "0x" }, hash, 3 + i);
      const m = made[i];
      if (m) m.to.notes.push({ ...m.note, index, nk: m.to.keys.nk });
    });
    if (exit > 0n) {
      this.log("ExitCreated", { exitId: tx.nullifiers[0], recipient: EXCHANGE, amount: exit, exitFee: 0n, gasFee: 0n, payableAt: 0n }, hash, 7);
    }
    this.block++;
    return tx;
  }

  /** A client and an indexer that serve this chain, as `fetchRegistry` reads them. */
  serve(): PublicClient {
    const events = this.logs.map((l) => ({
      block: l.blockNumber.toString(),
      logIndex: l.logIndex,
      txHash: l.transactionHash,
      kind: l.kind,
      args: Object.fromEntries(Object.entries(l.args).map(([k, v]) => [k, typeof v === "bigint" ? v.toString() : v])),
    }));
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ events, next: null, head: "1000" })));
    const leaves = BigInt(this.tree.size);
    const root = this.tree.root();
    const logs = this.logs;
    return {
      getBlockNumber: async () => 1000n,
      // The chain's events, every kind (the client keeps the ones it asked for).
      getLogs: async ({ fromBlock, toBlock }: { fromBlock: bigint; toBlock: bigint }) =>
        logs
          .filter((l) => l.blockNumber >= fromBlock && l.blockNumber <= toBlock)
          .map((l) => ({ eventName: l.kind, args: l.args, blockNumber: l.blockNumber, logIndex: l.logIndex, transactionHash: l.transactionHash })),
      readContract: async ({ functionName, args }: { functionName: string; args?: unknown[] }) => {
        if (functionName === "nextLeafIndex") return leaves;
        if (functionName === "isKnownRoot") return args![0] === root;
        throw new Error(`unexpected read ${functionName}`);
      },
    } as unknown as PublicClient;
  }
}

const lineage = (w: Wallet): LineageNote[] => w.notes.map((n) => ({ nk: n.nk, cm: commitmentOf(n), index: n.index, asset: n.asset }));
const exitOf = (tx: Transaction) => tx.nullifiers as unknown as [bigint, bigint, bigint];
const spendable = (w: Wallet, chain: Chain) => w.notes.filter((n) => !chain.logs.some((l) => l.kind === "NullifierSpent" && l.args.nullifier === nullifierOf(n)));

let alice: Wallet;
let bob: Wallet;

beforeAll(async () => {
  await initHash();
});

function fresh() {
  alice = wallet("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", 1);
  bob = wallet("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", 2);
  return new Chain();
}

/** Alice shields from ORIGIN, sends to herself in two notes, then exits all of it to the exchange. */
function aliceHistory() {
  const chain = fresh();
  const a = chain.shield(alice, ORIGIN, parseEther("5"));
  chain.spend(alice, [a], [
    { to: alice, amount: parseEther("3") },
    { to: alice, amount: parseEther("2") },
  ]);
  const notes = spendable(alice, chain);
  expect(notes).toHaveLength(2);
  const exit = chain.spend(alice, notes, [], parseEther("5"));
  return { chain, exit };
}

describe("registry", () => {
  it("names each leaf's parent: the shielding address, or the spend it came out of", () => {
    const { chain, exit } = aliceHistory();
    const registry = buildRegistry(chain.logs);
    expect(registry.tree.root()).not.toBe(chain.tree.root());
    expect(registry.tree.size).toBe(chain.tree.size);
    expect(registry.notes.get(0)).toMatchObject({ kind: KIND_ENTRY, origin: ORIGIN });
    expect(registry.notes.has(1)).toBe(false); // the shield's pad
    for (const i of [2, 3, 4, 5]) expect(registry.notes.get(i)?.kind).toBe(KIND_DERIVED);
    expect(registry.notes.get(6)?.spent).toEqual(exit.nullifiers);
  });

  it("pads after a last single note, and refuses a spend of other than three nullifiers", () => {
    const chain = fresh();
    chain.shield(alice, ORIGIN, parseEther("1"));
    chain.logs.push({ kind: "Shielded", blockNumber: 51n, logIndex: 0, transactionHash: "0x51", args: { from: BAD, index: 2n, amount: 1n } });
    chain.logs.push({ kind: "NoteAdded", blockNumber: 51n, logIndex: 1, transactionHash: "0x51", args: { index: 2n, commitment: 23n, ciphertext: "0x" } });
    const registry = buildRegistry(chain.logs);
    expect(registry.notes.get(2)?.origin).toBe(BAD);
    expect(registry.tree.size).toBe(4);

    const tx: Hex = `0x${"0f".repeat(32)}`;
    const push = (kind: VaultLog["kind"], logIndex: number, args: Record<string, unknown>) =>
      chain.logs.push({ kind, blockNumber: 52n, logIndex, transactionHash: tx, args });
    push("NullifierSpent", 0, { nullifier: 11n });
    push("NullifierSpent", 1, { nullifier: 12n });
    push("NoteAdded", 2, { index: 4n, commitment: 21n, ciphertext: "0x" });
    expect(() => buildRegistry(chain.logs)).toThrow("a spend with 2 nullifiers");
  });

  it("refuses a note it cannot explain", () => {
    const chain = fresh();
    chain.logs.push({ kind: "NoteAdded", blockNumber: 1n, logIndex: 0, transactionHash: "0x01", args: { index: 0n, commitment: 7n, ciphertext: "0x" } });
    expect(() => buildRegistry(chain.logs)).toThrow("no shield, swap or spend");
  });
});

describe("blocklist", () => {
  it("is a sorted list from 0 to 2^160", () => {
    const list = buildBlocklist([BAD, getAddress("0x0000000000000000000000000000000000000002"), BAD]);
    expect(list.values).toEqual([0n, 2n, 0xbadn]);
    expect(list.has(BAD)).toBe(true);
    expect(list.has(ORIGIN)).toBe(false);
    expect(ADDRESS_END).toBe(2n ** 160n);
  });
});

describe("dummies", () => {
  it("are derived from the spend's first real input, so the same spend gives the same nullifiers", () => {
    const chain = fresh();
    const a = chain.shield(alice, ORIGIN, parseEther("1"));
    const build = () =>
      buildTransact({ tree: chain.tree, inputs: [a], outputs: [], exitAmount: parseEther("1"), ext: directExt(EXCHANGE), walletKey: alice.walletKey, domain }).tx.nullifiers;
    const [first, second] = [build(), build()];
    expect(first).toEqual(second);
    expect(new Set(first).size).toBe(3);
  });
});

describe("provenance witness", () => {
  it("leaves out a list that would single out the user", () => {
    const { chain, exit } = aliceHistory();
    const registry = buildRegistry(chain.logs);
    expect(allowedOrigins(registry, buildBlocklist([BAD]))).toBe(1);
    expect(() => provenanceWitness({ registry, blocklist: buildBlocklist([BAD]), exitNullifiers: exitOf(exit), owned: lineage(alice), walletKey: alice.walletKey })).toThrow(
      ProvenanceError,
    );
  });

  it("refuses an origin in the list", () => {
    const { chain, exit } = aliceHistory();
    const p = { registry: buildRegistry(chain.logs), blocklist: buildBlocklist([ORIGIN]), exitNullifiers: exitOf(exit), owned: lineage(alice), walletKey: alice.walletKey };
    expect(() => provenanceWitness({ ...p, minAllowedOrigins: 0 })).toThrow("is in the list");
  });

  it("cannot trace funds received from another wallet", () => {
    const chain = fresh();
    const b = chain.shield(bob, ORIGIN, parseEther("2"));
    chain.spend(bob, [b], [{ to: alice, amount: parseEther("2") }]);
    const exit = chain.spend(alice, spendable(alice, chain), [], parseEther("2"));
    const p = { registry: buildRegistry(chain.logs), blocklist: buildBlocklist([BAD]), exitNullifiers: exitOf(exit), owned: lineage(alice), walletKey: alice.walletKey };
    expect(() => provenanceWitness({ ...p, minAllowedOrigins: 0 })).toThrow(/cannot open|spent none/);
  });

  it("cannot open an input that is neither its note nor its derived dummy", () => {
    const { chain, exit } = aliceHistory();
    const nullifiers = [...exitOf(exit)] as [bigint, bigint, bigint];
    nullifiers[2] = 12345n; // an input the wallet does not know
    const p = { registry: buildRegistry(chain.logs), blocklist: buildBlocklist([BAD]), exitNullifiers: nullifiers, owned: lineage(alice), walletKey: alice.walletKey };
    expect(() => provenanceWitness({ ...p, minAllowedOrigins: 0 })).toThrow("cannot open");
  });
});

describe("provenance proofs", () => {
  let prover: TransactProver;
  beforeAll(async () => {
    prover = await TransactProver.create(circuit, { backend: BackendType.Wasm, aztecCdn: true, srsSize: PROVENANCE_SRS_SIZE });
  }, 120_000);
  afterAll(async () => {
    await prover?.destroy();
  });

  it("proves and verifies that an exit's funds come from an origin outside the list", async () => {
    const { chain, exit } = aliceHistory();
    const registry = buildRegistry(chain.logs);
    const blocklist = buildBlocklist([BAD]);
    const witness = provenanceWitness({ registry, blocklist, exitNullifiers: exitOf(exit), owned: lineage(alice), walletKey: alice.walletKey, minAllowedOrigins: 0 });

    const t0 = performance.now();
    const proof = await prover.prove(witness);
    const ms = Math.round(performance.now() - t0);
    console.log(`provenance proof (WASM, one thread): ${ms} ms`);

    expect(proof.publicInputs).toEqual([registry.tree.root(), blocklist.root, ...exit.nullifiers]);
    expect(await prover.verify(proof)).toBe(true);
    // The same proof against another list, or another exit, does not verify.
    const otherList = { ...proof, publicInputs: [...proof.publicInputs.slice(0, 1), buildBlocklist([BAD, ORIGIN]).root, ...proof.publicInputs.slice(2)] };
    expect(await prover.verify(otherList).catch(() => false)).toBe(false);
  }, 300_000);

  it("travels as a file that a verifier checks against the chain and its own list", async () => {
    const { chain, exit } = aliceHistory();
    const registry = buildRegistry(chain.logs);
    const blocklist = buildBlocklist([BAD]);
    const witness = provenanceWitness({ registry, blocklist, exitNullifiers: exitOf(exit), owned: lineage(alice), walletKey: alice.walletKey, minAllowedOrigins: 0 });
    const made: ProvenanceProof = {
      chainId: 56,
      vault: VAULT,
      block: registry.block,
      exitId: exit.nullifiers[0],
      registryRoot: registry.tree.root(),
      blocklistRoot: blocklist.root,
      exitNullifiers: exitOf(exit),
      proof: (await prover.prove(witness)).proof,
    };
    const file = encodeProvenanceProof(made);
    const proof = decodeProvenanceProof(file);
    expect(proof).toEqual(made);

    const client = chain.serve();
    const check = (p: ProvenanceProof, list: Address[] = [BAD]) =>
      verifyProvenanceProof({ client, vault: VAULT, deployBlock: 0n, chainId: 56, proof: p, list, indexerUrl: "https://indexer.test", aztecCdn: true });
    try {
      const result = await check(proof);
      expect(result.exit).toMatchObject({ id: exit.nullifiers[0], recipient: EXCHANGE, amount: parseEther("5"), asset: 0n });
      expect(result.listed).toBe(1);

      await expect(check(proof, [BAD, ORIGIN])).rejects.toThrow("another list");
      await expect(check({ ...proof, chainId: 1 })).rejects.toThrow("another network");
      await expect(check({ ...proof, registryRoot: proof.registryRoot + 1n })).rejects.toThrow("does not match the vault's history");
      await expect(check({ ...proof, exitId: 5n })).rejects.toThrow("not about an exit");
      // A proof whose bytes were altered.
      const bytes = proof.proof.slice(2);
      const flipped = `0x${bytes.slice(0, 200)}${bytes[200] === "0" ? "1" : "0"}${bytes.slice(201)}` as Hex;
      await expect(check({ ...proof, proof: flipped })).rejects.toThrow("not valid");
    } finally {
      vi.unstubAllGlobals();
    }
  }, 300_000);

  it("refuses a file that is not a proof", () => {
    expect(() => decodeProvenanceProof("{}")).toThrow("not a provenance proof");
    expect(() => decodeProvenanceProof("not json")).toThrow("not a provenance proof");
  });
});
