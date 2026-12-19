import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { toBytes32 } from "./field.js";
import { keysFromSeed, type PrivacyKeys } from "./keys.js";
import type { PrivateAddress } from "./private-address-link.js";

// Private addresses (see private-address-link.ts for the link): the keys behind them, derived with Poseidon2.
export * from "./private-address-link.js";

/** The keys of the `index`-th private address of the holder of `keys`, derived from them alone. */
export function privateAddressKeys(keys: PrivacyKeys, index = 0): PrivacyKeys {
  const seed = sha256(concatBytes(utf8ToBytes(`stealth/v1/private-address/${index}`), toBytes32(keys.sk)));
  return keysFromSeed(seed, keys.walletKey);
}

/** The public half of private address keys: what goes in the link. */
export function privateAddressOf(keys: PrivacyKeys): PrivateAddress {
  return { opk: keys.opk, viewKey: keys.viewPublicKey };
}

