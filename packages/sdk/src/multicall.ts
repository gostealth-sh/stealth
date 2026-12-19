import { parseAbi } from "viem";

// Multicall3: several reads in one eth_call.

/** The canonical Multicall3, deployed on BNB Chain (and so on a fork of it). */
export const MULTICALL3_ADDRESS = "0xcA11bde05977b3631167028862bE2a173976CA11" as const;

/** Multicall3's own getters: the block and its time, read in the same eth_call as the vault's values. */
export const multicall3Abi = parseAbi(["function getBlockNumber() view returns (uint256)", "function getCurrentBlockTimestamp() view returns (uint256)"]);

/** One read of a multicall made with `allowFailure`. */
export type ReadResult = { status: "success" | "failure"; result?: unknown; error?: Error };

/** A read's value, or its error thrown: for reads the caller cannot do without. */
export function need<T>(r: ReadResult | undefined): T {
  if (!r || r.status !== "success") throw r?.error ?? new Error("A read from the vault failed.");
  return r.result as T;
}
