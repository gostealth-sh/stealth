import { parseAbi, type Address, type Hex, type PublicClient } from "viem";
import type { TreeState } from "./merkle.js";
import { privateVaultAbi } from "./abi.js";
import { fetchVaultLogs, rpcVaultLogs, SCANNED_EVENTS, type FetchedLogs, type VaultLog } from "./events.js";
import type { PrivacyKeys } from "./keys.js";
import type { OwnedNote } from "./note.js";
import { VaultState, type KnownLeaves, type ScanResult, type UnexplainedNote } from "./vault-state.js";

export type { KnownLeaves, ScanResult } from "./vault-state.js";

/**
 * Rebuilds the note tree from the vault's events and finds the caller's unspent notes.
 * Notes arrive two ways:
 * - `NoteAdded` from `transact`: the ciphertext holds rho, r, the amount and the asset. A transaction adds four
 *   leaves (two pairs).
 * - `NoteAdded` from `shield` or `shieldToken`: the ciphertext holds them too; one that carries amount 0 takes the
 *   amount of the `Shielded` or `TokenShielded` event of the same transaction that names the same leaf index, and a
 *   token shield whose ciphertext names no asset takes the event's token.
 * - `NoteAdded` from a swap's end: its ciphertext came earlier with `SwapRecorded`, which `SwapSettled` or `SwapRefunded`
 *   of the same leaf names by the swap's id, and those give the note's amount and asset. A late refund lands in a later
 *   transaction than its record.
 * Every note's commitment is recomputed from what was decrypted, so a ciphertext cannot claim another amount or asset.
 * The contract inserts leaves in pairs and pads single notes with an empty leaf, which the scan restores.
 * Events are replayed in chain order; `TreeCompleted` closes a tree and the next leaves start a new one at 0.
 */
export async function scanNotes(
  client: PublicClient,
  vault: Address,
  keys: PrivacyKeys,
  fromBlock = 0n,
  indexerUrl?: string,
  /** Unix seconds that decide whether an exit is still held; now by default. */
  now?: number,
): Promise<ScanResult> {
  return (await scanNotesFor(client, vault, [keys], fromBlock, indexerUrl, now))[0]!;
}

/** `scanNotes` for several sets of keys (the user's own and their private address), reading the events once. */
export async function scanNotesFor(
  client: PublicClient,
  vault: Address,
  keys: PrivacyKeys[],
  fromBlock = 0n,
  indexerUrl?: string,
  now?: number,
  /** What an earlier scan kept: the scan resumes after its block, and updates it (see `ScanCache`). */
  cache?: ScanCache,
): Promise<ScanResult[]> {
  return (await scanVault(client, vault, keys, fromBlock, indexerUrl, now, cache)).results;
}

/**
 * What a scan keeps for the next one, updated in place by `scanVault`: the vault's events up to `block`, and which of
 * their leaves were each key set's notes. The next scan reads only the blocks after `block`, and tries only the new
 * leaves with every key set. Start one with `emptyScanCache()`; persist it with storage.ts.
 */
export interface ScanCache {
  /** The last block whose events `logs` holds, a confirmed one; -1 for none. */
  block: bigint;
  logs: VaultLog[];
  known?: KnownLeaves;
  /**
   * Blocks read after `block` that were not confirmed yet, up to the tail's `block`: shown after a reload, and read again
   * by the next sync, so that one which changed is replaced.
   */
  tail?: { block: bigint; logs: VaultLog[] };
  /**
   * The sealed epochs `logs` starts with, in order and following on from each other, as the indexer served them: kept as
   * they are, written once (records.ts). `bytes` only until they are written.
   */
  epochs?: StoredEpoch[];
  /** The trees after block `block` (VaultState.exportTrees): a reload puts them back instead of hashing every leaf. */
  trees?: { block: bigint; list: TreeState[] };
  /** The vault's events as the store holds them (version 2), before the owner's recent ones: no need to write them again. */
  stored?: { block: bigint; count: number };
}

/** A sealed epoch a cache holds (see `ScanCache.epochs`). */
export interface StoredEpoch {
  n: number;
  fromBlock: bigint;
  toBlock: bigint;
  sha256: Hex;
  bytes?: Uint8Array;
}

export function emptyScanCache(): ScanCache {
  return { block: -1n, logs: [] };
}

/**
 * The scan `cache` holds, rebuilt here with no request at all: what a wallet shows at once, before `scanNotesFor` reads
 * what is new. Its tree is not checked against the vault (the scan that filled the cache did that). Undefined for an
 * empty cache.
 */
export async function scanFromCache(cache: ScanCache, keys: PrivacyKeys[], now?: number): Promise<ScanResult[] | undefined> {
  if (cache.block < 0n) return undefined;
  return (await buildScan(cache.logs, keys, now, cache.known)).results;
}

/** Multicall3's getter of an address's balance, read in the same eth_call as the root check (see `ScanOptions`). */
const MULTICALL3_ADDRESS = "0xcA11bde05977b3631167028862bE2a173976CA11" as const;
const getEthBalanceAbi = parseAbi(["function getEthBalance(address addr) view returns (uint256 balance)"]);

export interface ScanOptions {
  /**
   * An address whose public balance is read in the same eth_call as the root check: a refresh then makes one request
   * to the RPC. The caller's own address, which the RPC sees with its balance anyway.
   */
  balanceOf?: Address;
  /**
   * Events already in hand from the block after the cache's on (a block the indexer pushed, with the unconfirmed ones
   * the client holds): nothing is read.
   */
  served?: FetchedLogs;
  /**
   * False: the rebuilt root is not checked now, and nothing at all is asked of the RPC. For a block the indexer pushed:
   * the client checks the root on its own fixed schedule, and before anything is signed.
   */
  verify?: boolean;
}

/** What `scanVault` gives back. */
export interface VaultScan {
  logs: VaultLog[];
  results: ScanResult[];
  publicBalance?: bigint;
  /** The last block read. */
  through: bigint;
  /** The events after the cache's block (not confirmed yet), which the client holds to apply the next pushed block on. */
  unconfirmed: VaultLog[];
  /** Whether the rebuilt root was checked on-chain in this scan. */
  verified: boolean;
}

/**
 * `scanNotesFor`, returning also the events it read and checked: other keys can then be tried on them (`notesEverPaid`)
 * without reading the vault again. With no keys, it only reads and checks the events.
 *
 * With an indexer that serves its tip, the events come from it up to the tip's block, unconfirmed ones included, and
 * no block is read from the chain: the chain is asked one thing, whether it knows the root they give (with
 * `balanceOf`'s balance, in the same eth_call). The cache keeps only the confirmed blocks, so the next scan reads the
 * unconfirmed ones again and a block that changed is replaced.
 */
export async function scanVault(
  client: PublicClient,
  vault: Address,
  keys: PrivacyKeys[],
  fromBlock = 0n,
  indexerUrl?: string,
  now?: number,
  cache?: ScanCache,
  opts: ScanOptions = {},
): Promise<VaultScan> {
  // A cache resumes the scan after its block: only the events since are read.
  let resume = cache !== undefined && cache.block >= fromBlock;
  if (opts.served && !resume) throw new Error("served events need the cache they follow");
  let read = opts.served ?? (await fetchVaultLogs(client, vault, resume ? cache!.block + 1n : fromBlock, indexerUrl, SCANNED_EVENTS));
  // A cache past the chain's head (a chain started again): the vault is read from its start.
  if (!opts.served && resume && read.through < cache!.block) {
    resume = false;
    read = await fetchVaultLogs(client, vault, fromBlock, indexerUrl, SCANNED_EVENTS);
  }
  let logs = resume ? [...cache!.logs, ...read.logs] : read.logs;
  let confirmed = read.confirmed;
  let through = read.through;
  let built = await buildScan(logs, keys, now, resume ? cache!.known : undefined);
  if (opts.verify === false) {
    if (cache) keep(cache, logs, read.confirmed, built.owned);
    return { logs, results: built.results, through: read.through, unconfirmed: logs.filter((l) => l.blockNumber > read.confirmed), verified: false };
  }
  // Whatever the source, the rebuilt tree must match a root the contract knows. An indexer that dropped or
  // altered a note fails here, and the chain is read directly instead. Every key set rebuilds the same tree.
  // The events are read up to a whole block, so the tree ends where an operation ended: the vault keeps only
  // the root an operation leaves behind, never the one between a transaction's two pairs, so a tree cut inside a
  // transaction fails here too, and no proof names such a root.
  // An indexer that serves a swap's note but not the swap's events would match the root and hide the note, so that
  // counts as wrong too. A cache that no longer matches (a reorganised chain) is dropped the same way.
  const check = await checkRoot(client, vault, rootOf(built), opts.balanceOf);
  let known = check.known;
  let publicBalance = check.balance;
  // Unconfirmed blocks whose root the RPC does not know yet (its node a block behind the indexer's, or a block that
  // changed): the scan stands on the confirmed blocks alone when the chain knows their root, and reads the rest later.
  if (!known && read.fromIndexer && read.tip && read.confirmed < read.through) {
    const settled = logs.filter((l) => l.blockNumber <= read.confirmed);
    const without = await buildScan(settled, keys, now, resume ? cache!.known : undefined);
    if ((await checkRoot(client, vault, rootOf(without))).known) {
      logs = settled;
      built = without;
      known = true;
      through = read.confirmed;
    }
  }
  if (!known && !read.fromIndexer && !resume) throw new Error("the rebuilt note tree does not match the chain");
  if (!known || (read.fromIndexer && (await indexerHidesSwapNotes(client, vault, built.unexplained)))) {
    const head = await client.getBlockNumber({ cacheTime: 0 });
    logs = await rpcVaultLogs(client, vault, fromBlock, SCANNED_EVENTS, head);
    built = await buildScan(logs, keys, now);
    confirmed = head;
    through = head;
  }
  if (cache) keep(cache, logs, confirmed, built.owned);
  return {
    logs,
    results: built.results,
    ...(publicBalance !== undefined && { publicBalance }),
    through,
    unconfirmed: logs.filter((l) => l.blockNumber > confirmed),
    verified: true,
  };
}

/** Keeps in `cache` only what can no longer change: the blocks after `confirmed` are read again next time. */
function keep(cache: ScanCache, logs: VaultLog[], confirmed: bigint, owned: string[][]) {
  cache.block = confirmed;
  cache.logs = logs.filter((l) => l.blockNumber <= confirmed);
  cache.known = { block: confirmed, owned };
}

/** The root of the last tree `built` holds. */
const rootOf = (built: { root: bigint }) => built.root;

/**
 * Whether the vault knows `root`; with `balanceOf`, that address's balance too, in the same eth_call (Multicall3).
 * Only global values and the caller's own address: every wallet synced to the same block asks the same root.
 */
export async function checkRoot(client: PublicClient, vault: Address, root: bigint, balanceOf?: Address): Promise<{ known: boolean; balance?: bigint }> {
  if (balanceOf === undefined) {
    return { known: await client.readContract({ address: vault, abi: privateVaultAbi, functionName: "isKnownRoot", args: [root] }) };
  }
  const [known, balance] = (await client.multicall({
    contracts: [
      { address: vault, abi: privateVaultAbi, functionName: "isKnownRoot", args: [root] },
      { address: MULTICALL3_ADDRESS, abi: getEthBalanceAbi, functionName: "getEthBalance", args: [balanceOf] },
    ],
    allowFailure: true,
    multicallAddress: MULTICALL3_ADDRESS,
  })) as [{ status: string; result?: unknown; error?: unknown }, { status: string; result?: unknown }];
  if (known.status !== "success") throw known.error ?? new Error("isKnownRoot failed");
  // A Multicall3 without getEthBalance (a bare local chain): the caller reads the balance on its own.
  return { known: known.result as boolean, ...(balance.status === "success" && { balance: balance.result as bigint }) };
}

/**
 * Every note ever paid to each set of keys in `logs` (from scanVault), spent or not, with whether it is spent: the same
 * reading of each leaf as a scan, without hashing the tree, so that many sets of keys cost one trial decryption per note
 * each. Notes of zero shares are listed too: a note was paid to the keys all the same.
 */
export async function notesEverPaid(logs: VaultLog[], keySets: PrivacyKeys[]): Promise<{ note: OwnedNote; spent: boolean }[][]> {
  const state = new VaultState([]);
  await state.apply(logs);
  return state.everPaid(keySets);
}

/** How many blocks of unexplained notes one scan asks the chain about: each is a request, and such notes cost little to make. */
const MAX_BLOCKS_TO_CHECK = 20;

/**
 * Each block's swap ends as the chain gave them, by `${vault}:${block}`: a block asked about once is not asked again, so a
 * wallet refreshing its balance does not repeat the same requests. A swap's end is in the same transaction as its note,
 * so a block that holds the note already holds the end.
 */
const swapEndsCache = new Map<string, VaultLog[]>();

/**
 * Whether an indexer served a swap's note without the events that make it readable. A swap's note has an empty ciphertext,
 * but so can anyone's shield or private transaction, and those notes are nobody's: they must not send every wallet back
 * over the whole chain. So only the blocks of notes nothing explains are asked about, the newest first.
 */
export async function indexerHidesSwapNotes(client: PublicClient, vault: Address, unexplained: UnexplainedNote[]): Promise<boolean> {
  const key = (l: VaultLog) => `${l.transactionHash}:${l.args.index}`;
  const keys = new Set(unexplained.map((u) => u.key));
  const blocks = [...new Set(unexplained.map((u) => u.block))].sort((a, b) => (a < b ? 1 : -1)).slice(0, MAX_BLOCKS_TO_CHECK);
  for (const block of blocks) {
    const cacheKey = `${vault.toLowerCase()}:${block}`;
    let ends = swapEndsCache.get(cacheKey);
    if (!ends) {
      ends = await rpcVaultLogs(client, vault, block, ["SwapSettled", "SwapRefunded"], block);
      swapEndsCache.set(cacheKey, ends);
    }
    if (ends.some((e) => keys.has(key(e)))) return true;
  }
  return false;
}

/**
 * The vault's state from `logs` alone (see vault-state.ts): the trees, each key set's notes and history. With `known`,
 * a leaf up to its block is tried only with the key sets it was found to be one of.
 */
async function buildScan(logs: VaultLog[], keySets: PrivacyKeys[], now?: number, known?: KnownLeaves) {
  const state = new VaultState(keySets);
  await state.apply(logs, undefined, known);
  return { results: state.results(now), root: state.root(), owned: state.known().owned, unexplained: state.unexplained };
}
