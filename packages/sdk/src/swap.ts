import { decodeAbiParameters, encodeAbiParameters, type Address, type Hex } from "viem";
import { BPS } from "./fees.js";

/**
 * A private swap's order, as the vault reads it (SwapLib.SwapOrder). It rides in `ext.data` after the first word, so the
 * proof binds it through `extDataHash`: nobody can change it after the wallet signs.
 */
export interface SwapOrder {
  /** The zero address for BNB. Exactly one of the swap's two assets is BNB. */
  assetOut: Address;
  /** The least to receive, in `assetOut` base units, after every fee. Below it the swap refunds. */
  minOut: bigint;
  /** Unix seconds. After it the EntryPoint refuses the operation. */
  deadline: number;
  /** H(opk, rho, r) of the note that comes back: the output, or the refund. */
  stub: bigint;
  /** That note's ciphertext: amount 0, asset `assetOut`. The events give the real amount and asset. */
  ciphertext: Hex;
}

export const SWAP_ORDER_ABI = {
  type: "tuple",
  components: [
    { name: "assetOut", type: "address" },
    { name: "minOut", type: "uint256" },
    { name: "deadline", type: "uint48" },
    { name: "stub", type: "uint256" },
    { name: "ciphertext", type: "bytes" },
  ],
} as const;

const SWAP_DATA_ABI = [{ type: "uint256" }, SWAP_ORDER_ABI] as const;

/** `ext.data` of a swap: `abi.encode(minCallGasLimit, order)`. The vault reads the first word as for any operation. */
export function encodeSwapData(minCallGasLimit: bigint, order: SwapOrder): Hex {
  return encodeAbiParameters(SWAP_DATA_ABI, [minCallGasLimit, order]);
}

export function decodeSwapData(data: Hex): { minCallGasLimit: bigint; order: SwapOrder } {
  const [minCallGasLimit, order] = decodeAbiParameters(SWAP_DATA_ABI, data);
  return { minCallGasLimit, order: { ...order, deadline: Number(order.deadline) } };
}

/** The vault's events about swaps that a wallet scans. */
export const SWAP_EVENTS = ["SwapRecorded", "SwapSettled", "SwapRefunded"] as const;

/** The vault's events about the terminal's settings. */
export const SWAP_SETTING_EVENTS = ["SwapRouterSet", "SwapLimitsSet", "SwapsPausedSet"] as const;

export { DEFAULT_SLIPPAGE_BPS, HIGH_SLIPPAGE_BPS, minOutFor } from "./slippage.js";

/** How long an order stays valid by default. Proving takes seconds; a late operation costs nothing but a new try. */
export const DEFAULT_SWAP_DEADLINE_SECONDS = 600;

/**
 * How far a quote falls from the pool's price, in basis points: `refOut` for `refIn` is the price of a very small swap,
 * `out` for `amountIn` that of this one. Both include the pool's fee, so this is the price's move alone. Never below 0: a
 * venue may fill a larger swap at a better price than a small one.
 */
export function priceImpactBps(amountIn: bigint, out: bigint, refIn: bigint, refOut: bigint): number {
  if (amountIn === 0n || refIn === 0n || refOut === 0n) return 0;
  // out / amountIn against refOut / refIn, without dividing either first.
  const expected = amountIn * refOut;
  const actual = out * refIn;
  if (actual >= expected) return 0;
  return Number(((expected - actual) * BPS) / expected);
}

/** Why the vault would refuse this swap now, for a message before anyone proves anything. */
export type SwapRefusal =
  | "no-router"
  | "swaps-paused"
  | "vault-paused"
  | "entries-closed"
  | "above-max-swap"
  | "token-not-listed"
  | "venue-not-pinned"
  | "venue-upgraded"
  | "venue-unchecked"
  | "not-one-native-side"
  | "zero-amount"
  /** A buy on a launch's bonding curve large enough to reach its graduation: the adapter's quote refuses it. */
  | "would-graduate";

const REFUSAL_TEXT: Record<SwapRefusal, string> = {
  "no-router": "Private swaps are not open yet.",
  "swaps-paused": "Private swaps are paused.",
  "vault-paused": "The vault is paused.",
  "entries-closed": "Entries to the private balance are closed right now, so this swap would only come back.",
  "above-max-swap": "This is above the most one private swap can put in.",
  "token-not-listed": "The vault does not hold this token.",
  "venue-not-pinned": "This app cannot quote this token's launchpad yet. Reload the page, or try again later.",
  "venue-upgraded": "This token's venue now runs code this app has not checked. Reload the page, or try again later.",
  "venue-unchecked": "This app could not check the code of this token's venue. Try again in a moment.",
  "not-one-native-side": "A private swap goes from BNB to a token, or from a token to BNB.",
  "zero-amount": "Enter an amount.",
  "would-graduate": "This buy would finish the token's bonding curve, which cannot fill it whole. Buy less, or wait until it trades on PancakeSwap.",
};

/** A sentence for the user. */
export function swapRefusalText(r: SwapRefusal): string {
  return REFUSAL_TEXT[r];
}
