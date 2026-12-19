import { hashMessage, hexToBytes, recoverPublicKey, toHex, type Hex } from "viem";

/**
 * The owner's wallet key: uncompressed secp256k1 coordinates, big-endian. Owner keys bind it, so spending a note
 * needs a signature by this wallet on top of the nullifier key.
 */
export interface WalletKey {
  x: Uint8Array;
  y: Uint8Array;
}

/** From an uncompressed public key (0x04 || x || y). */
export function walletKeyFromPublicKey(publicKey: Hex): WalletKey {
  const b = hexToBytes(publicKey);
  if (b.length !== 65 || b[0] !== 4) throw new Error("expected an uncompressed secp256k1 public key");
  return { x: b.slice(1, 33), y: b.slice(33, 65) };
}

/** Recovers the key that signed `message` (personal_sign), with no extra prompt. */
export async function recoverWalletKey(message: string, signature: Hex): Promise<WalletKey> {
  return walletKeyFromPublicKey(await recoverPublicKey({ hash: hashMessage(message), signature }));
}

/** [x_hi, x_lo, y_hi, y_lo] as 128-bit limbs, as the circuit hashes them. */
export function walletKeyLimbs(k: WalletKey): [bigint, bigint, bigint, bigint] {
  const half = (b: Uint8Array) => BigInt(toHex(b));
  return [half(k.x.slice(0, 16)), half(k.x.slice(16)), half(k.y.slice(0, 16)), half(k.y.slice(16))];
}
