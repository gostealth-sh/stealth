import type { Address, Hex, PublicClient } from "viem";
import { privateVaultAbi } from "./abi.js";
import { SWAP_EVENTS, SWAP_SETTING_EVENTS } from "./swap.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { fetchSignal } from "./net.js";
import { decodeEnvelope, decodeRecords, parseManifest, recordsHeader, toHex, type EpochInfo, type EpochManifest } from "./records.js";

/**
 * The vault events a wallet scans, in the shape viem returns them. `ExitCreated` and `ExitPaid` are BNB exits (and the gas of every ERC-4337 spend that
 * pays no token out), `ExitStopped` and `ExitResumed` cover exits of every asset.
 */
export const SCANNED_EVENTS = [
  "NoteAdded",
  "Shielded",
  "TokenShielded",
  "NullifierSpent",
  "TreeCompleted",
  "ExitCreated",
  "ExitPaid",
  "TokenExitCreated",
  "TokenExitPaid",
  "ExitStopped",
  "ExitResumed",
  ...SWAP_EVENTS,
] as const;
export type ScannedEvent = (typeof SCANNED_EVENTS)[number];

/** The vault events about the listed tokens and their limits. */
export const TOKEN_EVENTS = ["TokenListed", "TokenLimitsSet", "TokenEntriesPaused"] as const;

/** Every vault event the indexer serves: the scanned ones plus those for the pool's stats and the token list. */
export type VaultEvent =
  | ScannedEvent
  | (typeof TOKEN_EVENTS)[number]
  | (typeof SWAP_SETTING_EVENTS)[number]
  | "MinShieldSet"
  | "TokenMinShieldSet"
  | "VaultUpdated"
  | "FeesSwept"
  | "KeysRegistered"
  | "TokenFeeRecipientSet"
  | "TokenFeesSwept"
  | "TokenBookUpdated";

export interface VaultLog {
  kind: VaultEvent;
  blockNumber: bigint;
  logIndex: number;
  transactionHash: Hex;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  args: Record<string, any>;
  /** The block's time in Unix seconds, when the source gave it (the indexer does; an RPC may, as `blockTimestamp`). */
  at?: number;
}

/**
 * Block times known so far, in Unix milliseconds, by `${vault}:${block}` in lower case: from the events read, the
 * indexer's or the RPC's when it returns `blockTimestamp`. A block's time never changes, so it is kept.
 */
export const blockTimeCache = new Map<string, number>();
export const blockTimeKey = (vault: Address, block: bigint) => `${vault.toLowerCase()}:${block}`;

/** Keeps the block times `logs` carry (see `blockTimeCache`). */
export function rememberTimes(vault: Address, logs: VaultLog[]): void {
  keepTimes(vault, logs);
}

function keepTimes(vault: Address, logs: VaultLog[]): void {
  for (const l of logs) if (l.at !== undefined) blockTimeCache.set(blockTimeKey(vault, l.blockNumber), l.at * 1000);
}

/** Arguments the indexer serves as decimal strings. */
const NUMERIC = new Set([
  "index",
  "commitment",
  "amount",
  "nullifier",
  "treeNumber",
  "finalRoot",
  "exitId",
  "exitFee",
  "gasFee",
  "payableAt",
  "totalBacking",
  "pendingExitTotal",
  "opk",
  "largeExitThreshold",
  "windowCap",
  "backing",
  "pendingExits",
  "id",
  "amountIn",
  "minOut",
  "out",
  "deadline",
  "maxSwapIn",
  "maxGasFee",
  "until",
  "minShield",
]);

/**
 * Blocks per eth_getLogs. BNB Chain's public RPCs refuse ranges over 10,000 blocks (or serve no logs at all), and busy
 * ranges of that size already fail: half of it stays well inside.
 */
export const LOGS_BLOCK_RANGE = 5_000n;

/** Ranges read at once. */
const LOGS_CONCURRENCY = 4;

/**
 * An RPC error that a smaller query may avoid: too many logs or blocks, or a proxy that gave up on a heavy query
 * ("Application failed to respond", a 502 or a timeout).
 */
function isTooLarge(e: unknown): boolean {
  const text = `${e instanceof Error ? e.message : String(e)} ${(e as { details?: string })?.details ?? ""}`;
  return /exceed|too many|limit|range|too large|query returned more|failed to respond|temporarily unavailable|timeout|timed out|502|503/i.test(text);
}

/**
 * Reads `[fromBlock, toBlock]` in ranges of at most `blockRange` blocks, a few at a time, and splits any range the
 * RPC refuses as too large in half until each part fits. Results come back in block order.
 */
export async function chunkedLogs<T>(
  read: (from: bigint, to: bigint) => Promise<T[]>,
  fromBlock: bigint,
  toBlock: bigint,
  blockRange: bigint = LOGS_BLOCK_RANGE,
): Promise<T[]> {
  if (toBlock < fromBlock) return [];
  const range = async (from: bigint, to: bigint): Promise<T[]> => {
    try {
      return await read(from, to);
    } catch (e) {
      if (to <= from || !isTooLarge(e)) throw e;
      const mid = from + (to - from) / 2n;
      return [...(await range(from, mid)), ...(await range(mid + 1n, to))];
    }
  };
  const ranges: [bigint, bigint][] = [];
  for (let from = fromBlock; from <= toBlock; from += blockRange) {
    ranges.push([from, from + blockRange - 1n < toBlock ? from + blockRange - 1n : toBlock]);
  }
  const out: T[][] = new Array(ranges.length);
  let next = 0;
  const worker = async () => {
    while (next < ranges.length) {
      const i = next++;
      const [from, to] = ranges[i]!;
      out[i] = await range(from, to);
    }
  };
  await Promise.all(Array.from({ length: Math.min(LOGS_CONCURRENCY, ranges.length) }, worker));
  return out.flat();
}

/**
 * Reads the events straight from the chain, every kind in one eth_getLogs per range (see `chunkedLogs`). Block times
 * the RPC returns with its logs (`blockTimestamp`) are carried as `at` and kept in `blockTimeCache`.
 */
export async function rpcVaultLogs(
  client: PublicClient,
  vault: Address,
  fromBlock: bigint,
  kinds: readonly VaultEvent[] = SCANNED_EVENTS,
  toBlock?: bigint,
): Promise<VaultLog[]> {
  // Uncached: viem keeps the block number for a few seconds, which would miss a transaction just mined.
  const to = toBlock ?? (await client.getBlockNumber({ cacheTime: 0 }));
  const events = privateVaultAbi.filter((item) => item.type === "event" && (kinds as readonly string[]).includes(item.name));
  const logs = await chunkedLogs(
    async (from, until) => {
      const logs = await client.getLogs({ address: vault, events, fromBlock: from, toBlock: until });
      return logs
        .filter((l) => l.eventName !== undefined && l.args !== undefined)
        .map((l) => ({
          kind: l.eventName as VaultEvent,
          blockNumber: l.blockNumber!,
          logIndex: l.logIndex!,
          transactionHash: l.transactionHash!,
          args: l.args as Record<string, unknown>,
          ...(typeof l.blockTimestamp === "bigint" && { at: Number(l.blockTimestamp) }),
        }));
    },
    fromBlock,
    to,
  );
  keepTimes(vault, logs);
  return logs;
}

/**
 * The indexer's newest block read whole, and the vault's tree after it (GET /v2/head, and `tip` on /events), as the
 * indexer read them from the chain. Never relied on as it is: a wallet computes the root from the events and checks it
 * on-chain.
 */
export interface IndexerTip {
  block: bigint;
  hash: Hex;
  /** The block's time, Unix seconds. */
  at: number;
  leafCount: number;
  treeNumber: number;
  root: bigint;
  /** The last confirmed block: events after it may still change, and are read again. */
  confirmed: bigint;
  /** When the indexer read the block, Unix milliseconds (its clock). */
  seenAt?: number;
}

/** A tip as the indexer serves it (decimal strings), or undefined for anything else. */
export function parseTip(t: unknown): IndexerTip | undefined {
  const x = t as { block?: unknown; hash?: unknown; at?: unknown; leafCount?: unknown; treeNumber?: unknown; root?: unknown; confirmed?: unknown; seenAt?: unknown } | null | undefined;
  if (!x || typeof x.block !== "string" || typeof x.root !== "string" || typeof x.confirmed !== "string") return undefined;
  try {
    const tip: IndexerTip = {
      block: BigInt(x.block),
      hash: (typeof x.hash === "string" ? x.hash : "0x") as Hex,
      at: Number(x.at ?? 0),
      leafCount: Number(x.leafCount ?? 0),
      treeNumber: Number(x.treeNumber ?? 0),
      root: BigInt(x.root),
      confirmed: BigInt(x.confirmed),
      ...(typeof x.seenAt === "number" && { seenAt: x.seenAt }),
    };
    return tip.confirmed <= tip.block ? tip : undefined;
  } catch {
    return undefined;
  }
}

/** An event as the indexer serves it: arguments as decimal strings where they are numbers. */
export interface ServedEvent {
  block: string;
  logIndex: number;
  txHash: Hex;
  kind: string;
  args: Record<string, unknown>;
  at?: number;
  unconfirmed?: boolean;
}

/** A served event as the SDK reads events (see `VaultLog`). */
export function servedLog(e: ServedEvent): VaultLog {
  const args = Object.fromEntries(Object.entries(e.args).map(([k, v]) => [k, NUMERIC.has(k) ? BigInt(v as string) : v]));
  return { kind: e.kind as VaultEvent, blockNumber: BigInt(e.block), logIndex: e.logIndex, transactionHash: e.txHash, args, ...(typeof e.at === "number" && { at: e.at }) };
}

/**
 * Reads the events from an indexer (services/indexer). It serves the same block ranges to everyone, so it never
 * learns whose notes these are. Only `kinds` are asked for (a list fixed in this SDK, the same for every wallet); an
 * indexer that ignores the parameter serves them all, and the rest are dropped here.
 *
 * By default it returns events strictly before `head`, the first block the indexer has not confirmed, and the caller
 * reads `head` onwards itself. With `tail`, when the indexer serves its `tip`, the events run up to the tip's block,
 * the unconfirmed ones included: the caller then reads no block from the chain, and reads the blocks after
 * `tip.confirmed` again next time, so that one which changed is replaced.
 */
export async function indexerVaultLogs(
  url: string,
  fromBlock: bigint,
  kinds: readonly VaultEvent[] = SCANNED_EVENTS,
  opts: { tail?: boolean } = {},
): Promise<{ logs: VaultLog[]; head: bigint; tip?: IndexerTip }> {
  const base = url.replace(/\/$/, "");
  const logs: VaultLog[] = [];
  let after: string | null = null;
  let head = 0n;
  let tip: IndexerTip | undefined;
  for (;;) {
    const q = `from=${fromBlock}${after ? `&after=${after}` : ""}&kinds=${kinds.join(",")}`;
    const res = await fetch(`${base}/events?${q}`, { signal: fetchSignal() });
    if (!res.ok) throw new Error(`indexer: HTTP ${res.status}`);
    const page = (await res.json()) as { events: ServedEvent[]; next: string | null; head: string; tip?: unknown };
    if (!after) {
      head = BigInt(page.head);
      tip = opts.tail ? parseTip(page.tip) : undefined;
    }
    for (const e of page.events) {
      const block = BigInt(e.block);
      if ((tip ? block > tip.block : block >= head) || !(kinds as readonly string[]).includes(e.kind)) continue;
      logs.push(servedLog(e));
    }
    if (!page.next) break;
    after = page.next;
  }
  return { logs, head, ...(tip && { tip }) };
}

/** What `fetchVaultLogs` read: the events, through which block, and how much of it is confirmed. */
export interface FetchedLogs {
  logs: VaultLog[];
  /** Whether part of them came from the indexer: the result must then still be checked against the chain. */
  fromIndexer: boolean;
  /** The last block read. */
  through: bigint;
  /** The last block whose events cannot change any more; the blocks after it are read again next time. */
  confirmed: bigint;
  /** The indexer's tip, when the events up to `through` came from it whole. */
  tip?: IndexerTip;
}

/**
 * Events from the indexer, and from the chain only what the indexer does not serve: nothing when it serves its tip
 * (the unconfirmed blocks included), else the blocks from its confirmed head on. Only the chain without an indexer, or
 * when it does not answer. `toBlock`: the last block to read, the latest when unset.
 */
export async function fetchVaultLogs(
  client: PublicClient,
  vault: Address,
  fromBlock: bigint,
  indexerUrl?: string,
  kinds: readonly VaultEvent[] = SCANNED_EVENTS,
  toBlock?: bigint,
): Promise<FetchedLogs> {
  if (indexerUrl) {
    try {
      const served = await indexerVaultLogs(indexerUrl, fromBlock, kinds, { tail: true });
      const logs = toBlock === undefined ? served.logs : served.logs.filter((l) => l.blockNumber <= toBlock);
      keepTimes(vault, logs);
      if (served.tip && (toBlock === undefined || toBlock <= served.tip.block)) {
        const through = toBlock ?? served.tip.block;
        return { logs, fromIndexer: true, through, confirmed: served.tip.confirmed < through ? served.tip.confirmed : through, tip: served.tip };
      }
      // Without a tip, or asked past it: the chain from the first block the indexer does not serve whole.
      const start = served.tip ? served.tip.block + 1n : served.head > fromBlock ? served.head : fromBlock;
      const kept = served.tip ? logs : logs.filter((l) => l.blockNumber < start);
      const through = toBlock ?? (await client.getBlockNumber({ cacheTime: 0 }));
      const tail = await rpcVaultLogs(client, vault, start, kinds, through);
      return { logs: [...kept, ...tail], fromIndexer: true, through, confirmed: through };
    } catch {
      // Indexer down or unreachable: the chain alone is slower but enough.
    }
  }
  const through = toBlock ?? (await client.getBlockNumber({ cacheTime: 0 }));
  return { logs: await rpcVaultLogs(client, vault, fromBlock, kinds, through), fromIndexer: false, through, confirmed: through };
}

// ---------------------------------------------------------------------------------------------------------------------
// The binary records: sealed epochs and /v2/tail (records.ts)
// ---------------------------------------------------------------------------------------------------------------------

/** A sealed epoch as fetched: its range, its hash, and its bytes (kept in the cache as they are). */
export interface FetchedEpoch {
  n: number;
  fromBlock: bigint;
  toBlock: bigint;
  sha256: Hex;
  bytes: Uint8Array;
}

/** The indexer does not serve the binary records (an older one): the caller reads /events. */
export class RecordsUnavailable extends Error {}
/** /v2/tail refused a start before its floor (an epoch was sealed since): the caller reads the manifest again. */
export class TailBelowFloor extends Error {}

export async function sha256Of(bytes: Uint8Array): Promise<Hex> {
  const subtle = globalThis.crypto?.subtle;
  const digest = subtle ? new Uint8Array(await subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>)) : nobleSha256(bytes);
  return toHex(digest);
}

/** GET /v2/epochs. `RecordsUnavailable` when the indexer has no such endpoint, or answers with anything else. */
export async function fetchManifest(url: string): Promise<EpochManifest> {
  const res = await fetch(`${url.replace(/\/$/, "")}/v2/epochs`, { signal: fetchSignal() });
  if (res.status === 404) throw new RecordsUnavailable("no /v2/epochs");
  if (!res.ok) throw new Error(`indexer: HTTP ${res.status}`);
  try {
    return parseManifest(await res.json());
  } catch {
    throw new RecordsUnavailable("not a manifest");
  }
}

/** A sealed epoch's file, refused unless it is the one the manifest names (its SHA-256 and its range). */
export async function fetchEpoch(url: string, e: EpochInfo): Promise<FetchedEpoch> {
  const res = await fetch(`${url.replace(/\/$/, "")}/v2/epoch/${e.file}`, { signal: fetchSignal("file") });
  if (!res.ok) throw new Error(`indexer: HTTP ${res.status}`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  if ((await sha256Of(bytes)) !== e.sha256.toLowerCase()) throw new Error(`epoch ${e.n}: not the file the manifest names`);
  const h = recordsHeader(bytes);
  if (h.fromBlock !== e.fromBlock || h.toBlock !== e.toBlock) throw new Error(`epoch ${e.n}: not the blocks the manifest names`);
  return { n: e.n, fromBlock: e.fromBlock, toBlock: e.toBlock, sha256: e.sha256.toLowerCase() as Hex, bytes };
}

/**
 * GET /v2/tail?from=<block>: every scanned event from `from` on, through the tip when the indexer serves one (as
 * `indexerVaultLogs` with `tail`), else before `head`.
 */
export async function fetchTail(url: string, from: bigint): Promise<{ logs: VaultLog[]; head: bigint; tip?: IndexerTip }> {
  const res = await fetch(`${url.replace(/\/$/, "")}/v2/tail?from=${from}`, { signal: fetchSignal("file") });
  if (res.status === 404) throw new RecordsUnavailable("no /v2/tail");
  if (res.status === 400) throw new TailBelowFloor("tail start below the indexer's floor");
  if (!res.ok) throw new Error(`indexer: HTTP ${res.status}`);
  if (!(res.headers.get("content-type") ?? "").includes("application/octet-stream")) throw new RecordsUnavailable("not records");
  const { meta, records } = decodeEnvelope(new Uint8Array(await res.arrayBuffer()));
  const m = meta as { head?: unknown; tip?: unknown };
  if (typeof m.head !== "string" || !/^[0-9]+$/.test(m.head)) throw new Error("tail: no head");
  const head = BigInt(m.head);
  const tip = parseTip(m.tip);
  const file = decodeRecords(records);
  if (file.fromBlock !== from) throw new Error("tail: not the blocks asked for");
  const logs = file.logs.filter((l) => (tip ? l.blockNumber <= tip.block : l.blockNumber < head));
  return { logs, head, ...(tip && { tip }) };
}
