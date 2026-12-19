/**
 * An order's slippage: the default, the level the app warns above, and the minimum it gives.
 *
 * This module imports nothing, so the web app's tests (plain `node --test`) load it directly, through the package's
 * `./slippage` export. `swap.ts` re-exports it, so the package's main entry offers the same names.
 */

/** Basis points in one: the same unit as `fees.ts`'s `BPS`, kept here so this module imports nothing. */
const BPS = 10_000n;

/** The slippage preselected on an order: 1% (owner, 2026-12-16, docs/bnb/flap-adapter.md R5). The user picks it on every order. */
export const DEFAULT_SLIPPAGE_BPS = 100;
/** Above this the app warns: 10%. */
export const HIGH_SLIPPAGE_BPS = 1_000;

/**
 * The order's minimum: what the quote says, less the slippage the user accepts, rounded down. At least 1: the vault refuses
 * a minimum of 0, which would allow a note of nothing.
 */
export function minOutFor(out: bigint, slippageBps: number): bigint {
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps >= Number(BPS)) {
    throw new Error("Slippage must be from 0% up to, but not including, 100%.");
  }
  const min = (out * (BPS - BigInt(slippageBps))) / BPS;
  return min === 0n ? 1n : min;
}
