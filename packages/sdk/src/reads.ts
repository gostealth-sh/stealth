import type { Address, PublicClient } from "viem";
import { privateVaultAbi } from "./abi.js";
import { assetAddress, NATIVE_ASSET, toAsset, type AssetLike } from "./asset.js";
import { EXIT_FEE_BPS, LARGE_EXIT_DELAY_SECONDS } from "./fees.js";
import { MULTICALL3_ADDRESS, multicall3Abi, need, type ReadResult } from "./multicall.js";

// Reads of the vault a page makes before any proof, with no key of the user's: whether an address registered its keys,
// and an asset's exit terms. Nothing here loads the prover (bb.js, noir): a page imports them from `@stealth/sdk/reads`.
// `PrivacyClient` makes the same reads through these functions.

/** The vault's `tokenConfig(token)`: listed, entries paused, large-exit threshold, window cap, minimum shield. */
export type TokenConfig = readonly [boolean, boolean, bigint, bigint, bigint];

/** The vault's `tokenBook(token)`: backing, pending exits, fees accrued, window start, window out, pending swaps. */
export type TokenBook = readonly [bigint, bigint, bigint, bigint, bigint, bigint];

/** The vault's `nativeWindow()`: the start, BNB paid out and cap of the current window of BNB exits. */
export type NativeWindow = readonly [bigint, bigint, bigint];

/** The length of an exit window (BNB's and each token's), for exit quotes: the vault's TOKEN_WINDOW. */
export const TOKEN_WINDOW_SECONDS = 24 * 60 * 60;

/** How long a `keysOf` read is kept: one read serves the screen and the action that follows it. */
const REGISTERED_TTL_MS = 60_000;

/** `keysOf(owner).opk` as last read, by public client, then by vault and lower-case address. */
const registered = new WeakMap<object, Map<string, { opk: bigint; at: number }>>();

const registeredKey = (vault: Address, owner: Address) => `${vault.toLowerCase()}:${owner.toLowerCase()}`;

function registeredOf(publicClient: PublicClient): Map<string, { opk: bigint; at: number }> {
  let kept = registered.get(publicClient);
  if (!kept) registered.set(publicClient, (kept = new Map()));
  return kept;
}

/**
 * The opk `owner` registered in `vault` (`keysOf(owner)`), 0n for none: read once and kept a minute for the same public
 * client, so that the connect screen, `PrivacyClient.activate` (or `restoreKeys`) and `isRegistered` make one read of the
 * user's own address between them when they share the public client. The read is the user's own address, which the RPC
 * already sees with the public balance.
 */
export async function readRegisteredOpk(publicClient: PublicClient, vault: Address, owner: Address): Promise<bigint> {
  const cache = registeredOf(publicClient);
  const key = registeredKey(vault, owner);
  const kept = cache.get(key);
  if (kept && Date.now() - kept.at < REGISTERED_TTL_MS) return kept.opk;
  const [opk] = await publicClient.readContract({ address: vault, abi: privateVaultAbi, functionName: "keysOf", args: [owner] });
  cache.set(key, { opk, at: Date.now() });
  return opk;
}

/** Records `opk` as what `owner` registered in `vault`, as a registration this client sent leaves it. */
export function rememberRegisteredOpk(publicClient: PublicClient, vault: Address, owner: Address, opk: bigint): void {
  registeredOf(publicClient).set(registeredKey(vault, owner), { opk, at: Date.now() });
}

/** Whether `owner` registered privacy keys in `vault`: `readRegisteredOpk` is not 0n (the same read, kept alike). */
export async function hasRegisteredKey(publicClient: PublicClient, vault: Address, owner: Address): Promise<boolean> {
  return (await readRegisteredOpk(publicClient, vault, owner)) !== 0n;
}

/** The vault's terms for exits of one asset. */
export interface ExitTerms {
  /** 0n for BNB, otherwise the token's address as a bigint. */
  asset: bigint;
  exitFeeBps: bigint;
  /**
   * An exit paying out more than this (after the exit fee, in the asset's base units) waits `delaySeconds` and the
   * guardian can stop it.
   */
  largeExitThreshold: bigint;
  delaySeconds: number;
  /**
   * Net exits paid at once per window of `seconds` are capped at `cap`; an exit that would take `used` above it waits
   * `delaySeconds` too. `used` restarts with the first exit after `resetsAt` (Unix seconds). BNB has one window, each
   * token its own.
   */
  window?: { cap: bigint; used: bigint; resetsAt: number; seconds: number };
}

/**
 * The vault's exit fee, large-exit threshold, delay and window cap for `asset` (BNB by default): BNB's threshold and
 * window, or a token's config and book, with the chain's time, in one eth_call: global values, the same for every wallet.
 */
export async function readExitTerms(publicClient: PublicClient, vault: Address, asset?: AssetLike): Promise<ExitTerms> {
  const a = toAsset(asset);
  const native = a === NATIVE_ASSET;
  const token = native ? undefined : assetAddress(a);
  const [first, second, now] = (await publicClient.multicall({
    contracts: [
      native
        ? { address: vault, abi: privateVaultAbi, functionName: "largeExitThreshold" }
        : { address: vault, abi: privateVaultAbi, functionName: "tokenConfig", args: [token] },
      native
        ? { address: vault, abi: privateVaultAbi, functionName: "nativeWindow" }
        : { address: vault, abi: privateVaultAbi, functionName: "tokenBook", args: [token] },
      { address: MULTICALL3_ADDRESS, abi: multicall3Abi, functionName: "getCurrentBlockTimestamp" },
    ] as never,
    allowFailure: true,
    multicallAddress: MULTICALL3_ADDRESS,
  })) as ReadResult[];
  const at = Number(need<bigint>(now));
  return native
    ? exitTermsOf(a, { threshold: need<bigint>(first), window: need<NativeWindow>(second) }, undefined, at)
    : exitTermsOf(a, undefined, { config: need<TokenConfig>(first), book: need<TokenBook>(second) }, at);
}

/**
 * `readExitTerms` from reads already made: BNB's threshold and window, or a token's config and book, at the chain's
 * time `now`.
 */
export function exitTermsOf(
  a: bigint,
  native?: { threshold: bigint; window: NativeWindow },
  token?: { config: TokenConfig; book: TokenBook },
  now = 0,
): ExitTerms {
  const base = { asset: a, exitFeeBps: EXIT_FEE_BPS, delaySeconds: LARGE_EXIT_DELAY_SECONDS };
  if (a === NATIVE_ASSET) {
    const [start, out, cap] = native!.window;
    return { ...base, largeExitThreshold: native!.threshold, window: windowOf(start, out, cap, now) };
  }
  const [listed, , threshold, cap] = token!.config;
  const [, , , windowStart, windowOut] = token!.book;
  if (!listed) throw new Error("The vault does not list this token.");
  return { ...base, largeExitThreshold: threshold, window: windowOf(windowStart, windowOut, cap, now) };
}

/** An exit window as the vault keeps it, at the chain's time `now`. */
function windowOf(start: bigint, out: bigint, cap: bigint, now: number): NonNullable<ExitTerms["window"]> {
  const resetsAt = Number(start) + TOKEN_WINDOW_SECONDS;
  // The vault restarts the window at the first exit at least TOKEN_WINDOW after its start.
  const used = now >= resetsAt ? 0n : out;
  return { cap, used, resetsAt, seconds: TOKEN_WINDOW_SECONDS };
}
