import { defineChain, type Chain } from "viem";

/** BNB, BNB Chain's native gas token. */
export const BNB = { name: "BNB", symbol: "BNB", decimals: 18 } as const;

/** Multicall3, at its canonical address on BNB Chain as on every chain. */
const MULTICALL3 = { address: "0xcA11bde05977b3631167028862bE2a173976CA11" } as const;

export const BSC_CHAIN_ID = 56;
export const LOCAL_FORK_CHAIN_ID = 31337;

/**
 * BNB Chain (BSC), with gas in BNB. `rpcUrl` is the endpoint to use (a keyed provider in production); without one, BNB
 * Chain's public endpoint, which serves wallets and reads but no log subscription.
 */
export function bsc(rpcUrl = "https://bsc-dataseed.bnbchain.org", explorerUrl?: string): Chain {
  return defineChain({
    id: BSC_CHAIN_ID,
    name: "BNB Chain",
    nativeCurrency: BNB,
    rpcUrls: { default: { http: [rpcUrl] } },
    ...(explorerUrl && { blockExplorers: { default: { name: "Explorer", url: explorerUrl.replace(/\/$/, "") } } }),
    contracts: { multicall3: MULTICALL3 },
  });
}

/** A local anvil fork of BNB Chain, with its own chain ID so nothing on it can be taken for the real deployment. */
export function bscFork(rpcUrl = "http://127.0.0.1:8545"): Chain {
  return defineChain({
    id: LOCAL_FORK_CHAIN_ID,
    name: "BNB Chain (local fork)",
    nativeCurrency: BNB,
    rpcUrls: { default: { http: [rpcUrl] } },
    contracts: { multicall3: MULTICALL3 },
    testnet: true,
  });
}

/** The chain for `chainId`: BNB Chain or its local fork. */
export function chainFor(chainId: number, rpcUrl?: string, explorerUrl?: string): Chain {
  if (chainId === BSC_CHAIN_ID) return bsc(rpcUrl, explorerUrl);
  if (chainId === LOCAL_FORK_CHAIN_ID) return bscFork(rpcUrl);
  throw new Error(`chain ${chainId} is not BNB Chain (${BSC_CHAIN_ID}) or its local fork (${LOCAL_FORK_CHAIN_ID})`);
}
