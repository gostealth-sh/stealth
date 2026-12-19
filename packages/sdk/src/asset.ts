import { getAddress, isAddress, zeroAddress, type Address } from "viem";

/**
 * Assets. A note holds one asset: native BNB, or a token the vault lists. In notes, hashes and the circuit an asset is a
 * number: 0 for the native asset (BNB), otherwise the token's address as a uint160 (docs/bnb/multi-asset.md).
 */

/** The asset of a native (BNB) note. */
export const NATIVE_ASSET = 0n;

/** An asset as the API takes it: its number, a token's address, or nothing (or the zero address) for BNB. */
export type AssetLike = bigint | Address | undefined;

/** The asset's number: 0n for BNB, the token's address as a bigint otherwise. */
export function toAsset(asset?: AssetLike | null): bigint {
  if (asset === undefined || asset === null) return NATIVE_ASSET;
  if (typeof asset === "bigint") {
    if (asset < 0n || asset >= 1n << 160n) throw new Error("An asset is BNB (0) or a token address.");
    return asset;
  }
  if (!isAddress(asset, { strict: false })) throw new Error(`Not a token address: ${asset}`);
  return BigInt(asset);
}

/** The token's address, or the zero address for BNB. */
export function assetAddress(asset: AssetLike): Address {
  const a = toAsset(asset);
  return a === NATIVE_ASSET ? zeroAddress : getAddress(`0x${a.toString(16).padStart(40, "0")}`);
}

export function isNative(asset: AssetLike): boolean {
  return toAsset(asset) === NATIVE_ASSET;
}
