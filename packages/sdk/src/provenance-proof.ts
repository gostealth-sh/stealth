import { getAddress, type Address, type Hex, type PublicClient } from "viem";
import { privateVaultAbi } from "./abi.js";
import { fetchVaultLogs, rpcVaultLogs, type VaultEvent, type VaultLog } from "./events.js";
import { MerkleTree, TREE_DEPTH } from "./merkle.js";
import { buildBlocklist, buildRegistry, type Registry } from "./provenance.js";

// Reading the registry from the chain, and the file a provenance proof travels in (docs/bnb/provenance.md).

/** An exit as the vault recorded it: who it paid and what. */
export interface ExitRecord {
  id: bigint;
  recipient: Address;
  /** 0n for BNB, otherwise the token's address as a bigint. */
  asset: bigint;
  /** What the recipient received, in the asset's base units. */
  amount: bigint;
  txHash: Hex;
  block: bigint;
}

/**
 * Every event the registry and the exits are built from but the notes themselves: the shields' origins, the spends'
 * nullifiers, the swaps' ends and the exits. Always read from the RPC, never from an indexer, so an indexer cannot
 * rewrite an origin or an exit.
 */
const FROM_RPC = ["Shielded", "TokenShielded", "NullifierSpent", "TreeCompleted", "SwapSettled", "SwapRefunded", "ExitCreated", "TokenExitCreated"] as const satisfies readonly VaultEvent[];

/**
 * Builds the registry from the vault's events up to `atBlock` (the latest block with an event, unset), and checks it
 * against the vault at that block. The notes (`NoteAdded`, the bulk of the events) may come from the indexer: their
 * tree is rebuilt and its root must be one the vault knows (`isKnownRoot`), with as many leaves as the vault
 * (`nextLeafIndex`), so an indexer that altered, dropped or added a note is caught. Every other event it uses comes
 * from the RPC (see `FROM_RPC`). Also returns the vault's exits, by id.
 */
export async function fetchRegistry(p: {
  client: PublicClient;
  vault: Address;
  deployBlock: bigint;
  indexerUrl?: string;
  atBlock?: bigint;
}): Promise<{ registry: Registry; exits: Map<bigint, ExitRecord> }> {
  // One end for both reads, so a block mined between them is in neither.
  const head = p.atBlock ?? (await p.client.getBlockNumber({ cacheTime: 0 }));
  const [{ logs: notes }, events] = await Promise.all([
    fetchVaultLogs(p.client, p.vault, p.deployBlock, p.indexerUrl, ["NoteAdded"], head),
    rpcVaultLogs(p.client, p.vault, p.deployBlock, FROM_RPC, head),
  ]);
  const fromRpc = new Set<VaultEvent>(FROM_RPC);
  const upTo = [
    ...notes.filter((l) => l.kind === "NoteAdded" && l.blockNumber <= head),
    ...events.filter((l) => fromRpc.has(l.kind) && l.blockNumber <= head),
  ];
  const registry = buildRegistry(upTo);
  const block = p.atBlock ?? registry.block;
  const leaves = await p.client.readContract({ address: p.vault, abi: privateVaultAbi, functionName: "nextLeafIndex", blockNumber: block });
  if (Number(leaves) !== registry.tree.size) {
    throw new Error(`the vault's events give ${registry.tree.size} leaves, the vault has ${leaves} at block ${block}`);
  }
  // The vault's own tree, from the same notes: leaf i is note i's commitment, a pad is 0.
  const noteTree = new MerkleTree(TREE_DEPTH);
  noteTree.insertMany(Array.from({ length: registry.tree.size }, (_, i) => registry.notes.get(i)?.cm ?? 0n));
  const known = await p.client.readContract({ address: p.vault, abi: privateVaultAbi, functionName: "isKnownRoot", args: [noteTree.root()], blockNumber: block });
  if (!known) throw new Error(`the vault's events give a tree of notes the vault does not have at block ${block}`);
  return { registry: { ...registry, block }, exits: exitsOf(upTo) };
}

function exitsOf(logs: readonly VaultLog[]): Map<bigint, ExitRecord> {
  const out = new Map<bigint, ExitRecord>();
  for (const l of logs) {
    if (l.kind !== "ExitCreated" && l.kind !== "TokenExitCreated") continue;
    const id = l.args.exitId as bigint;
    out.set(id, {
      id,
      recipient: getAddress(l.args.recipient as string),
      asset: l.kind === "TokenExitCreated" ? BigInt(l.args.token as string) : 0n,
      amount: l.args.amount as bigint,
      txHash: l.transactionHash,
      block: l.blockNumber,
    });
  }
  return out;
}

/** What a user hands to a verifier. Everything in it but the proof is public on-chain or chosen by the verifier. */
export interface ProvenanceProof {
  chainId: number;
  vault: Address;
  /** The block the registry was built up to: the verifier rebuilds it there. */
  block: bigint;
  /** The exit it is about: its id, the first of its nullifiers. */
  exitId: bigint;
  registryRoot: bigint;
  blocklistRoot: bigint;
  exitNullifiers: [bigint, bigint, bigint];
  /** The UltraHonk proof (EVM target), as the provenance circuit's prover returns it. */
  proof: Hex;
}

const KIND = "stealth-provenance";
const VERSION = 1;

export function encodeProvenanceProof(p: ProvenanceProof): string {
  const hex = (v: bigint) => `0x${v.toString(16)}`;
  return JSON.stringify(
    {
      kind: KIND,
      version: VERSION,
      chainId: p.chainId,
      vault: p.vault,
      block: p.block.toString(),
      exitId: hex(p.exitId),
      registryRoot: hex(p.registryRoot),
      blocklistRoot: hex(p.blocklistRoot),
      exitNullifiers: p.exitNullifiers.map(hex),
      proof: p.proof,
    },
    null,
    2,
  );
}

export function decodeProvenanceProof(text: string): ProvenanceProof {
  let j: Record<string, unknown>;
  try {
    j = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new Error("This is not a provenance proof file.");
  }
  if (j.kind !== KIND) throw new Error("This is not a provenance proof file.");
  if (j.version !== VERSION) throw new Error(`Unsupported provenance proof version ${String(j.version)}.`);
  const big = (v: unknown) => {
    if (typeof v !== "string" || !/^(0x[0-9a-fA-F]+|\d+)$/.test(v)) throw new Error("The proof file is damaged.");
    return BigInt(v);
  };
  const nfs = j.exitNullifiers;
  if (!Array.isArray(nfs) || nfs.length !== 3) throw new Error("The proof file is damaged.");
  if (typeof j.proof !== "string" || !/^0x[0-9a-fA-F]+$/.test(j.proof)) throw new Error("The proof file is damaged.");
  if (typeof j.chainId !== "number" || typeof j.vault !== "string") throw new Error("The proof file is damaged.");
  return {
    chainId: j.chainId,
    vault: getAddress(j.vault),
    block: big(j.block),
    exitId: big(j.exitId),
    registryRoot: big(j.registryRoot),
    blocklistRoot: big(j.blocklistRoot),
    exitNullifiers: [big(nfs[0]), big(nfs[1]), big(nfs[2])],
    proof: j.proof as Hex,
  };
}

/** The circuit's public inputs for a proof, in order. */
export function provenancePublicInputs(p: ProvenanceProof): bigint[] {
  return [p.registryRoot, p.blocklistRoot, ...p.exitNullifiers];
}

/** What a verifier learns from a valid provenance proof. */
export interface ProvenanceVerification {
  exit: ExitRecord;
  /** How many addresses the list held. */
  listed: number;
}

/**
 * Checks a provenance proof as its verifier: rebuilds the registry from the chain at the proof's block, builds the tree
 * of its own `list`, finds the exit the proof names and checks its nullifiers, then verifies the proof. Throws, with
 * the reason, when any of it does not hold.
 */
export async function verifyProvenanceProof(p: {
  client: PublicClient;
  vault: Address;
  deployBlock: bigint;
  chainId: number;
  proof: ProvenanceProof;
  list: readonly Address[];
  indexerUrl?: string;
  /** Where the CRS is served; required unless `aztecCdn` (see `TransactProver.create`). */
  crsBaseUrl?: string;
  aztecCdn?: boolean;
}): Promise<ProvenanceVerification> {
  const { proof } = p;
  if (proof.chainId !== p.chainId || proof.vault.toLowerCase() !== p.vault.toLowerCase()) {
    throw new Error("This proof belongs to another network or deployment.");
  }
  const blocklist = buildBlocklist(p.list);
  if (blocklist.root !== proof.blocklistRoot) throw new Error("This proof was made against another list of addresses.");
  const { registry, exits } = await fetchRegistry({ client: p.client, vault: p.vault, deployBlock: p.deployBlock, indexerUrl: p.indexerUrl, atBlock: proof.block });
  if (registry.tree.root() !== proof.registryRoot) throw new Error("This proof does not match the vault's history at its block.");
  const exit = exits.get(proof.exitId);
  const spent = registry.spends.get(proof.exitId);
  if (!exit || !spent || spent.some((nf, i) => nf !== proof.exitNullifiers[i])) throw new Error("This proof is not about an exit of the vault.");

  const [{ provenanceCircuit }, { PROVENANCE_SRS_SIZE, TransactProver }] = await Promise.all([import("./provenance-circuit.js"), import("./prover.js")]);
  const verifier = await TransactProver.create(provenanceCircuit, { crsBaseUrl: p.crsBaseUrl, aztecCdn: p.aztecCdn, srsSize: PROVENANCE_SRS_SIZE });
  try {
    const ok = await verifier.verify({ proof: proof.proof, publicInputs: provenancePublicInputs(proof) }).catch(() => false);
    if (!ok) throw new Error("The proof is not valid.");
  } finally {
    await verifier.destroy();
  }
  return { exit, listed: blocklist.values.length - 1 };
}
