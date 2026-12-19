import { getAbiItem, zeroAddress, type Address, type PublicClient } from "viem";
import { feeCollectorAbi, flapTaxTokenAbi, privateVaultAbi, stealthBurnerAbi } from "./abi.js";
import { chunkedLogs, fetchVaultLogs, type VaultEvent, type VaultLog } from "./events.js";
import { BPS, EXIT_FEE_BPS, TEAM_SHARE_BPS } from "./fees.js";

export interface PoolStats {
  /** Wei of BNB backing every note: what the pool holds privately (PrivateVault.totalBacking). */
  totalShielded: bigint;
  /** Wei of exits decided and not paid yet: held for 24 hours, or due. */
  pendingExits: bigint;
  /** Leaves in the note tree: the set every private balance hides among. */
  notes: number;
  /** Private transactions (each spends three nullifiers). */
  privateTransactions: number;
  /** Shields, and the BNB they brought in. */
  shields: number;
  shieldedVolume: bigint;
  /** Exits that paid BNB out to a public address, and what their recipients received. */
  exits: number;
  exitVolume: bigint;
  /** Exit fees charged so far (1% of every exit). */
  exitFees: bigint;
  /** Gas fees private operations paid out of their notes. */
  gasFees: bigint;
  /** BNB the vault sent to the fee collector: the exit fees and what operations overpaid for gas. */
  feesSwept: bigint;
  /**
   * STEALTH burned by StealthBurner, the only contract that buys it. Left out until the burner is given: before STEALTH's
   * launch there is nothing to burn, and the exit fees wait in the vault.
   */
  burn?: {
    /**
     * STEALTH it burned, bought or held (StealthBurner.totalBurned): sent to the dead address, out of circulation for
     * good (STEALTH has no `burn`, so `totalSupply` does not fall).
     */
    total: bigint;
    /** Of `total`, what it bought on STEALTH's PancakeSwap V2 pair (its Burned events), and the BNB it spent on that. */
    bought: bigint;
    boughtBnb: bigint;
    /** Of `total`, STEALTH sent to it directly and burned as it was (its HeldBurned events). */
    held: bigint;
    /** BNB it holds now, waiting for its next buy (each buy is capped, and none happens while STEALTH is on Flap's curve). */
    pending: bigint;
    /**
     * The BNB it received, by source: `collector`, half of the BNB FeeCollector split, the vault's fees and STEALTH's
     * tax (its BurnerPaid events); `other`, the rest: the perps builder fee and anything else paid to it directly (what
     * it spent and holds, less `collector`).
     */
    received: { collector: bigint; other: bigint };
  };
  /**
   * FeeCollector's split of the BNB that reached it (its Split events): `team` and `toBurner` booked so far, and
   * `unsplit`, what arrived since the last split. All 0 until the collector is given.
   */
  split: { teamBps: number; burnBps: number; team: bigint; toBurner: bigint; unsplit: bigint };
  fees: {
    exitFeeBps: number;
    /**
     * STEALTH's tax on Flap (its `buyTaxRate` and `sellTaxRate`), in basis points of each buy and sell on its pools; 0
     * until the token is known. The whole tax is paid to FeeCollector in BNB, which splits it as every native fee.
     */
    buyTaxBps: number;
    sellTaxBps: number;
  };
  series: {
    /** BNB shielded over time (totalBacking, in BNB). */
    shielded: { t: number; value: number }[];
    notes: { t: number; value: number }[];
    /** Cumulative exit fees, in BNB. */
    exitFees: { t: number; value: number }[];
    /** Cumulative STEALTH burned by StealthBurner, bought or held; empty until the burner is given. */
    burned: { t: number; value: number }[];
  };
}

const byPosition = (a: VaultLog, b: VaultLog) =>
  a.blockNumber === b.blockNumber ? a.logIndex - b.logIndex : a.blockNumber < b.blockNumber ? -1 : 1;

/** Block timestamps read so far, per chain: a block's never changes, so each is read once. */
const timeCache = new Map<string, number>();

/** Timestamps for the given blocks; beyond `limit` distinct blocks the rest are interpolated. */
async function blockTimes(client: PublicClient, blocks: bigint[], limit = 80): Promise<Map<bigint, number>> {
  const unique = [...new Set(blocks)].sort((a, b) => (a < b ? -1 : 1));
  const step = Math.max(1, Math.ceil(unique.length / limit));
  const sampled = unique.filter((_, i) => i % step === 0 || i === unique.length - 1);
  const known = new Map<bigint, number>();
  const chain = client.chain?.id ?? 0;
  await Promise.all(
    sampled.map(async (b) => {
      const key = `${chain}:${b}`;
      let t = timeCache.get(key);
      if (t === undefined) {
        t = Number((await client.getBlock({ blockNumber: b })).timestamp) * 1000;
        timeCache.set(key, t);
      }
      known.set(b, t);
    }),
  );
  const keys = [...known.keys()].sort((a, b) => (a < b ? -1 : 1));
  const out = new Map<bigint, number>();
  for (const b of unique) {
    if (known.has(b)) {
      out.set(b, known.get(b)!);
      continue;
    }
    const hi = keys.findIndex((k) => k > b);
    // Between two sampled blocks: the first and last block are always sampled.
    const [k0, k1] = [keys[hi - 1]!, keys[hi]!];
    const f = Number(b - k0) / Number(k1 - k0);
    out.set(b, known.get(k0)! + f * (known.get(k1)! - known.get(k0)!));
  }
  return out;
}

/** FeeCollector's and StealthBurner's events, as the stats use them. */
type FeeLog =
  | { kind: "Split"; block: bigint; logIndex: number; team: bigint; burn: bigint }
  | { kind: "BurnerPaid"; block: bigint; logIndex: number; amount: bigint }
  | { kind: "Burned"; block: bigint; logIndex: number; bnb: bigint; tokens: bigint }
  | { kind: "HeldBurned"; block: bigint; logIndex: number; tokens: bigint };

const FEE_EVENTS = [
  getAbiItem({ abi: feeCollectorAbi, name: "Split" }),
  getAbiItem({ abi: feeCollectorAbi, name: "BurnerPaid" }),
  getAbiItem({ abi: stealthBurnerAbi, name: "Burned" }),
  getAbiItem({ abi: stealthBurnerAbi, name: "HeldBurned" }),
];

/**
 * The fee contracts' events read so far, per (contracts, start block): each call reads only the blocks after the last
 * one, so a page polling the stats does not read the whole history again. The indexer serves only the vault's events.
 */
const feeLogCache = new Map<string, { through: bigint; logs: FeeLog[] }>();

async function feeLogs(client: PublicClient, contracts: Address[], fromBlock: bigint): Promise<FeeLog[]> {
  const key = `${client.chain?.id}:${contracts.map((a) => a.toLowerCase()).join(",")}:${fromBlock}`;
  const cached = feeLogCache.get(key) ?? { through: fromBlock - 1n, logs: [] };
  const head = await client.getBlockNumber({ cacheTime: 0 });
  if (head > cached.through) {
    const fresh = await chunkedLogs(
      async (from, to) =>
        (await client.getLogs({ address: contracts, events: FEE_EVENTS, fromBlock: from, toBlock: to })).flatMap((l): FeeLog[] => {
          const at = { block: l.blockNumber!, logIndex: l.logIndex! };
          switch (l.eventName) {
            case "Split":
              return [{ kind: "Split", ...at, team: l.args.teamShare!, burn: l.args.burnShare! }];
            case "BurnerPaid":
              return [{ kind: "BurnerPaid", ...at, amount: l.args.amount! }];
            case "Burned":
              return [{ kind: "Burned", ...at, bnb: l.args.bnbSpent!, tokens: l.args.tokensBurned! }];
            case "HeldBurned":
              return [{ kind: "HeldBurned", ...at, tokens: l.args.amount! }];
            default:
              return [];
          }
        }),
      cached.through + 1n,
      head,
    );
    feeLogCache.set(key, { through: head, logs: [...cached.logs, ...fresh] });
  }
  return feeLogCache.get(key)!.logs;
}

/**
 * Private transactions from their NullifierSpent events: each one emits its three nullifiers one after the other before
 * anything else, so every run of consecutive NullifierSpent logs of one transaction is one private transaction, however
 * many share a bundle.
 */
export function countPrivateTransactions(spent: VaultLog[]): number {
  let runs = 0;
  let prev: VaultLog | undefined;
  for (const e of [...spent].sort(byPosition)) {
    if (!prev || prev.transactionHash !== e.transactionHash || e.logIndex !== prev.logIndex + 1) runs++;
    prev = e;
  }
  return runs;
}

const sum = (xs: bigint[]) => xs.reduce((a, x) => a + x, 0n);
const units = (wei: bigint) => Number(wei) / 1e18;

/** Where the pool's stats are read. Only the vault is needed: the fee contracts and STEALTH come with the launch. */
export interface PoolStatsSources {
  vault: Address;
  deployBlock: bigint;
  /** FeeCollector, once deployed: its split. The zero address counts as none. */
  collector?: Address;
  /** StealthBurner, once deployed: its burns, the BNB it received and holds. The zero address counts as none. */
  burner?: Address;
  /**
   * The block the fee contracts were deployed in (both in one transaction): their events are read from there (default:
   * `deployBlock`).
   */
  collectorFromBlock?: bigint;
  /** STEALTH, for its tax rates. Read from the burner when left out. */
  token?: Address;
}

const given = (a: Address | undefined) => (a && a !== zeroAddress ? a : undefined);

/** The vault events the stats are computed from. */
export const POOL_STATS_EVENTS = ["NoteAdded", "NullifierSpent", "Shielded", "ExitCreated", "FeesSwept", "VaultUpdated"] as const satisfies readonly VaultEvent[];

/**
 * The vault's events of `POOL_STATS_EVENTS` from the deploy block on, as `fetchVaultLogs` would return them: what an
 * indexer computing the stats itself gives from its own store instead of over HTTP.
 */
export type VaultLogSource = () => Promise<VaultLog[]>;

/**
 * The private BNB pool's stats from public state and events. Vault events come from `logs` when it is a function, from
 * the indexer when it is the indexer's URL (and from the chain after its head, or alone if it is down), else from the
 * chain; the fee contracts' from the chain; current totals and fee rates are always read from the contracts: the vault
 * and, once STEALTH has launched, FeeCollector, StealthBurner and STEALTH itself. With the vault alone the burn
 * figures are left out.
 */
export async function poolStats(client: PublicClient, d: PoolStatsSources, logs?: string | VaultLogSource): Promise<PoolStats> {
  const vaultAt = { address: d.vault, abi: privateVaultAbi } as const;
  const collector = given(d.collector);
  const burner = given(d.burner);
  const burnerAt = burner && ({ address: burner, abi: stealthBurnerAbi } as const);
  // STEALTH's tax rates: the token as given, or as the burner names it.
  const taxOf = async () => {
    const token = given(d.token) ?? (burnerAt ? await client.readContract({ ...burnerAt, functionName: "token" }) : undefined);
    if (!token) return undefined;
    const [buy, sell] = await Promise.all([
      client.readContract({ address: token, abi: flapTaxTokenAbi, functionName: "buyTaxRate" }),
      client.readContract({ address: token, abi: flapTaxTokenAbi, functionName: "sellTaxRate" }),
    ]);
    return { buy, sell };
  };
  const feeContracts = [collector, burner].filter((a): a is Address => !!a);
  const [vaultLogs, leaves, backing, pending, unsplit, totalBurned, burnerBalance, tax, fees] = await Promise.all([
    typeof logs === "function" ? logs() : fetchVaultLogs(client, d.vault, d.deployBlock, logs, POOL_STATS_EVENTS).then((f) => f.logs),
    client.readContract({ ...vaultAt, functionName: "nextLeafIndex" }),
    client.readContract({ ...vaultAt, functionName: "totalBacking" }),
    client.readContract({ ...vaultAt, functionName: "pendingExitTotal" }),
    collector ? client.readContract({ address: collector, abi: feeCollectorAbi, functionName: "unsplit" }) : 0n,
    burnerAt ? client.readContract({ ...burnerAt, functionName: "totalBurned" }) : 0n,
    burner ? client.getBalance({ address: burner }) : 0n,
    taxOf(),
    feeContracts.length ? feeLogs(client, feeContracts, d.collectorFromBlock ?? d.deployBlock) : [],
  ]);

  const events = [...vaultLogs].sort(byPosition);
  const of = (kind: VaultLog["kind"]) => events.filter((l) => l.kind === kind);
  const shielded = of("Shielded");
  const exits = of("ExitCreated");
  const paidOut = exits.filter((e) => (e.args.amount as bigint) > 0n);
  const updates = of("VaultUpdated");
  const noteEvents = of("NoteAdded").map((e) => ({ block: e.blockNumber, index: Number(e.args.index) })).sort((a, b) => a.index - b.index);
  const feeEvents = [...fees].sort((a, b) => (a.block === b.block ? a.logIndex - b.logIndex : a.block < b.block ? -1 : 1));
  const feeOf = <K extends FeeLog["kind"]>(kind: K) => feeEvents.filter((l): l is Extract<FeeLog, { kind: K }> => l.kind === kind);
  const bought = feeOf("Burned");
  const burns = feeEvents.filter((l): l is Extract<FeeLog, { kind: "Burned" | "HeldBurned" }> => l.kind === "Burned" || l.kind === "HeldBurned");
  const splits = feeOf("Split");
  const times = await blockTimes(client, [
    ...updates.map((e) => e.blockNumber),
    ...noteEvents.map((n) => n.block),
    ...paidOut.map((e) => e.blockNumber),
    ...burns.map((b) => b.block),
  ]);

  const cumulative = <T>(xs: T[], block: (x: T) => bigint, value: (x: T) => bigint, scale: (v: bigint) => number) => {
    let total = 0n;
    return xs.map((x) => {
      total += value(x);
      return { t: times.get(block(x))!, value: scale(total) };
    });
  };

  const boughtBnb = sum(bought.map((b) => b.bnb));
  const fromCollector = sum(feeOf("BurnerPaid").map((p) => p.amount));
  const received = boughtBnb + burnerBalance;

  return {
    totalShielded: backing,
    pendingExits: pending,
    notes: Number(leaves),
    privateTransactions: countPrivateTransactions(of("NullifierSpent")),
    shields: shielded.length,
    shieldedVolume: sum(shielded.map((e) => e.args.amount as bigint)),
    exits: paidOut.length,
    exitVolume: sum(paidOut.map((e) => e.args.amount as bigint)),
    exitFees: sum(exits.map((e) => e.args.exitFee as bigint)),
    gasFees: sum(exits.map((e) => e.args.gasFee as bigint)),
    feesSwept: sum(of("FeesSwept").map((e) => e.args.amount as bigint)),
    ...(burner && {
      burn: {
        total: totalBurned,
        bought: sum(bought.map((b) => b.tokens)),
        boughtBnb,
        held: sum(feeOf("HeldBurned").map((b) => b.tokens)),
        pending: burnerBalance,
        received: {
          collector: fromCollector,
          other: received > fromCollector ? received - fromCollector : 0n,
        },
      },
    }),
    split: {
      teamBps: Number(TEAM_SHARE_BPS),
      burnBps: Number(BPS - TEAM_SHARE_BPS),
      team: sum(splits.map((s) => s.team)),
      toBurner: sum(splits.map((s) => s.burn)),
      unsplit,
    },
    fees: {
      exitFeeBps: Number(EXIT_FEE_BPS),
      buyTaxBps: tax ? Number(tax.buy) : 0,
      sellTaxBps: tax ? Number(tax.sell) : 0,
    },
    series: {
      shielded: updates.map((e) => ({ t: times.get(e.blockNumber)!, value: units(e.args.totalBacking as bigint) })),
      // Pairs of leaves are inserted at once; count the latest index + 1 at each insertion.
      notes: noteEvents.map((n) => ({ t: times.get(n.block)!, value: n.index + 1 })),
      exitFees: cumulative(paidOut, (e) => e.blockNumber, (e) => e.args.exitFee as bigint, units),
      burned: cumulative(burns, (b) => b.block, (b) => b.tokens, units),
    },
  };
}

/** JSON with bigints as `{ "$bigint": "<decimal>" }`, so that `parseWithBigints` restores exactly those. */
export function stringifyWithBigints(value: unknown): string {
  return JSON.stringify(value, (_, v) => (typeof v === "bigint" ? { $bigint: v.toString() } : v));
}

/** The inverse of `stringifyWithBigints`. */
export function parseWithBigints<T>(json: string): T {
  return JSON.parse(json, (_, v) =>
    v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).length === 1 && typeof v.$bigint === "string" ? BigInt(v.$bigint) : v,
  ) as T;
}

/** What the indexer's GET /stats serves: the pool's stats, computed there for everyone, and the vault's pause flags. */
export interface ServedStats {
  /** The block the stats were read at. */
  block: bigint;
  /** Unix milliseconds of that read. */
  at: number;
  stats: PoolStats;
  paused: boolean;
  entriesPaused: boolean;
}

/** The pool's stats from the indexer: one request, no RPC. Undefined when the indexer has none to serve. */
export async function fetchPoolStats(indexerUrl: string, signal?: AbortSignal): Promise<ServedStats | undefined> {
  const res = await fetch(`${indexerUrl.replace(/\/$/, "")}/stats`, { signal });
  if (!res.ok) return undefined;
  return parseServedStats(await res.text());
}

/** The stats as the indexer serves them, from GET /stats or a `stats` message of its stream; undefined if unreadable. */
export function parseServedStats(text: string): ServedStats | undefined {
  try {
    return parseWithBigints<ServedStats>(text);
  } catch {
    return undefined;
  }
}
