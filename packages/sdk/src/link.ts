import { bytesToHex, concat, getAddress, hexToBytes, keccak256, numberToHex, stringToHex, type Address, type Hex } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { canonicalSignature } from "./signature.js";

/**
 * Payment links. A link is a secp256k1 private key: the sender pays a private note to the privacy keys that key
 * derives (as a wallet would derive them from its signature), and whoever holds the link can spend that note, to
 * their own private keys or to any public address. It is a bearer instrument, like cash: the sender can also take
 * it back until it is claimed.
 *
 * The key travels in the URL fragment (`/claim#<key>`), which browsers never send to the server.
 *
 * The sender finds their links again on any device without the activation signature being enough to claim them:
 * a link's key is H(link seed, nonce), where the link seed comes from a second wallet signature (`linkKeyMessage`)
 * and only the random nonce is written in the sender's change note. Whoever can read the notes sees that a link
 * exists and what it holds, but needs that second signature to open it.
 */

export const LINK_PATH = "/claim";

/** The order of secp256k1: a private key is a number from 1 to N - 1. */
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/**
 * Message the wallet signs to open its payment links, in Sign-In with Ethereum form like the activation message, and
 * as fixed: the same wallet always gets the same link seed.
 */
export function linkKeyMessage(p: { domain: string; address: Address; chainId: number; vault: Address }): string {
  const scheme = /^(localhost|127\.0\.0\.1)(:|$)/.test(p.domain) ? "http" : "https";
  return [
    `${p.domain} wants you to sign in with your Ethereum account:`,
    getAddress(p.address),
    "",
    `Open your payment links on the stealth vault ${p.vault.toLowerCase()}. This signature derives the keys of the links you make. Sign it only on ${p.domain}.`,
    "",
    `URI: ${scheme}://${p.domain}`,
    "Version: 1",
    `Chain ID: ${p.chainId}`,
    `Nonce: ${p.vault.slice(26, 42).toLowerCase()}`,
    "Issued At: 2026-01-01T00:00:00.000Z",
  ].join("\n");
}

/**
 * The link seed from a wallet's signature of `linkKeyMessage`, hashed in its canonical form (see signature.ts): the same
 * wallet opens the same links whichever way its software writes v and s.
 */
export function linkSeedFromSignature(signature: Hex): Hex {
  return keccak256(concat([stringToHex("stealth/v1/links"), bytesToHex(canonicalSignature(signature))]));
}

/** A fresh nonce for a new link. */
export function newLinkNonce(): Hex {
  return generatePrivateKey();
}

/** The link key that `seed` and `nonce` give: a valid secp256k1 private key. */
export function linkSecret(seed: Hex, nonce: Hex): Hex {
  const k = BigInt(keccak256(concat([seed, nonce])));
  return numberToHex((k % (SECP256K1_N - 1n)) + 1n, { size: 32 });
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

/** The link for `secret` on the app at `origin` (e.g. https://app.example). */
export function linkUrl(origin: string, secret: Hex): string {
  return `${origin.replace(/\/$/, "")}${LINK_PATH}#${toBase64Url(hexToBytes(secret))}`;
}

/** The link key in a URL fragment (with or without the `#`), or undefined if it is not one. */
export function parseLinkFragment(fragment: string): Hex | undefined {
  const s = fragment.replace(/^#/, "").trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(s)) return undefined;
  try {
    const bytes = fromBase64Url(s);
    if (bytes.length !== 32) return undefined;
    const key = bytesToHex(bytes) as Hex;
    return BigInt(key) > 0n && BigInt(key) < SECP256K1_N ? key : undefined;
  } catch {
    return undefined;
  }
}
