import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { bytesToHex, getAddress, keccak256, type Address } from "viem";
import { FIELD, fromBytes, toBytes32 } from "./field.js";

/**
 * Private addresses: a link anyone can pay, which does not say whom it pays.
 *
 * The keys a wallet registers on the vault are public and tied to its address, so a link carrying them would name
 * the recipient. A private address carries other keys instead: a second identity derived from the same activation,
 * with its own nullifier and viewing keys and the same wallet key. Nothing on-chain relates it to the address, notes
 * paid to it are found by the owner's app along with their own, and spending them still needs a Spend signature
 * from the wallet, as for every note.
 *
 * The link is `/pay#<owner key | viewing key | checksum>`, in the URL fragment, which browsers never send to a server.
 * The checksum makes a mistyped or cut link fail to parse instead of paying keys nobody holds.
 */

// The link's half of private-address.ts, which needs no Poseidon2: a page can parse, show and build a link without
// loading the prover (the `@stealth/sdk/private-address-link` subpath).

export const PAY_PATH = "/pay";

/** What a payer needs to create a note for the owner: the owner key and the X25519 viewing public key. */
export interface PrivateAddress {
  opk: bigint;
  viewKey: Uint8Array;
}

const CHECKSUM = 4;

function body(a: PrivateAddress): Uint8Array {
  return concatBytes(toBytes32(a.opk), a.viewKey);
}

function checksum(b: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8ToBytes("stealth/v1/pay"), b)).subarray(0, CHECKSUM);
}

function toBase64Url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(s: string): Uint8Array {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

/** The payment link of `a` on the app at `origin` (e.g. https://app.example). */
export function privateAddressUrl(origin: string, a: PrivateAddress): string {
  const b = body(a);
  return `${origin.replace(/\/$/, "")}${PAY_PATH}#${toBase64Url(concatBytes(b, checksum(b)))}`;
}

/** The private address in a URL fragment (with or without the `#`), or undefined if it is not a valid one. */
export function parsePrivateAddress(fragment: string): PrivateAddress | undefined {
  const s = fragment.replace(/^#/, "").trim();
  if (!/^[A-Za-z0-9_-]{91}$/.test(s)) return undefined;
  let bytes: Uint8Array;
  try {
    bytes = fromBase64Url(s);
  } catch {
    return undefined;
  }
  if (bytes.length !== 64 + CHECKSUM) return undefined;
  const b = bytes.subarray(0, 64);
  const sum = checksum(b);
  if (sum.some((x, i) => x !== bytes[64 + i])) return undefined;
  const opk = fromBytes(b.subarray(0, 32));
  if (opk === 0n || opk >= FIELD) return undefined;
  return { opk, viewKey: b.slice(32, 64) };
}

/**
 * A stand-in address for a private address, where the sender's records need one (the memo's `to`): a hash of its
 * keys, which names no account.
 */
export function privateAddressId(a: PrivateAddress): Address {
  return getAddress(`0x${keccak256(body(a)).slice(-40)}`);
}

/** A short fingerprint to show and compare, e.g. "ST·4F2A·91C0". */
export function privateAddressFingerprint(a: PrivateAddress): string {
  const h = bytesToHex(sha256(body(a))).slice(2, 10).toUpperCase();
  return `ST·${h.slice(0, 4)}·${h.slice(4)}`;
}
