import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToBigInt, hexToBytes, numberToBytes, type Hex } from "viem";

// Wallet signatures as key material. A wallet may write the same signature in several ways (v as 27/28 or 0/1, the
// 64-byte compact form, the high s); every key derived from a signature hashes its canonical form, so the same wallet
// reaches the same keys behind any software.

/** secp256k1's order. */
const N = secp256k1.Point.CURVE().n;

/**
 * A wallet signature in one canonical form, r ‖ s ‖ yParity with s in the lower half: the same signature written with
 * v as 27/28 or 0/1, in the 64-byte compact form (EIP-2098), or with the high s that names the same point, gives the
 * same 65 bytes. Refuses what is not a well-formed signature.
 */
export function canonicalSignature(signature: Hex): Uint8Array {
  if (typeof signature !== "string" || !/^0x([0-9a-fA-F]{128}|[0-9a-fA-F]{130})$/.test(signature)) throw new Error("That is not a wallet signature.");
  const b = hexToBytes(signature);
  const r = bytesToBigInt(b.slice(0, 32));
  let s = bytesToBigInt(b.slice(32, 64));
  let y: number;
  if (b.length === 65) {
    const v = b[64]!;
    y = v === 27 || v === 0 ? 0 : v === 28 || v === 1 ? 1 : -1;
  } else {
    y = Number(s >> 255n);
    s &= (1n << 255n) - 1n;
  }
  if (y < 0 || r === 0n || r >= N || s === 0n || s >= N) throw new Error("That is not a wallet signature.");
  if (s > N / 2n) {
    s = N - s;
    y ^= 1;
  }
  const out = new Uint8Array(65);
  out.set(numberToBytes(r, { size: 32 }), 0);
  out.set(numberToBytes(s, { size: 32 }), 32);
  out[64] = y;
  return out;
}

/** Whether two signatures are the same signature, however each is written. */
export function sameSignature(a: Hex, b: Hex): boolean {
  const x = canonicalSignature(a);
  const y = canonicalSignature(b);
  return x.every((v, i) => v === y[i]);
}

/** A canonical signature with v as 27/28, as `recoverMessageAddress` and `recoverPublicKey` read it. */
export function withV27(sig: Uint8Array): Uint8Array {
  const out = sig.slice();
  out[64] = 27 + out[64]!;
  return out;
}
