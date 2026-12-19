import { getAddress, isAddress, type Address } from "viem";

/**
 * The vault's settings as the indexer serves them at `GET /v2/config` (services/indexer/src/vault-config.ts), read at one
 * block for everyone. Nothing here is what a spend's terms or a quote's minimum come from: a wallet shows it, and takes
 * from it only what it then checks on-chain (the token list, checked token by token; the router, checked in the quote's
 * own reads). A lying indexer can hide a token or delay a setting on screen, never move funds.
 */
export interface ServedConfig {
  chainId: number;
  vault: Address;
  /** The block every value was read at. */
  block: bigint;
  paused: boolean;
  entriesPaused: boolean;
  minShield: bigint;
  largeExitThreshold: bigint;
  swapState: { router: Address; paused: boolean; maxSwapIn: bigint; pending: bigint; maxGasFee: bigint };
  tokens: { address: Address; symbol: string | null; name: string | null; decimals: number | null; listed: boolean; entriesPaused: boolean }[];
}

const big = (v: unknown): bigint => {
  if (typeof v !== "string" || !/^\d+$/.test(v)) throw new Error("not a decimal string");
  return BigInt(v);
};
const addr = (v: unknown): Address => {
  if (typeof v !== "string" || !isAddress(v, { strict: false })) throw new Error("not an address");
  return getAddress(v);
};

/**
 * The indexer's `/v2/config`, parsed; undefined when the indexer does not serve it (an older one), cannot be reached, or
 * serves something malformed, and the caller then reads what it needs another way.
 */
export async function fetchServedConfig(indexerUrl: string, fetcher: typeof fetch = fetch): Promise<ServedConfig | undefined> {
  try {
    const res = await fetcher(`${indexerUrl.replace(/\/$/, "")}/v2/config`);
    if (!res.ok) return undefined;
    const c = (await res.json()) as Record<string, unknown>;
    const s = c.swapState as Record<string, unknown>;
    return {
      chainId: Number(c.chainId),
      vault: addr(c.vault),
      block: big(c.block),
      paused: c.paused === true,
      entriesPaused: c.entriesPaused === true,
      minShield: big(c.minShield),
      largeExitThreshold: big(c.largeExitThreshold),
      swapState: { router: addr(s.router), paused: s.paused === true, maxSwapIn: big(s.maxSwapIn), pending: big(s.pending), maxGasFee: big(s.maxGasFee) },
      tokens: (c.tokens as Record<string, unknown>[]).map((t) => ({
        address: addr(t.address),
        symbol: typeof t.symbol === "string" ? t.symbol : null,
        name: typeof t.name === "string" ? t.name : null,
        decimals: typeof t.decimals === "number" ? t.decimals : null,
        listed: t.listed === true,
        entriesPaused: t.entriesPaused === true,
      })),
    };
  } catch {
    return undefined;
  }
}
