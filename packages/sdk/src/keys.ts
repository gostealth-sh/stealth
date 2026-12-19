import { x25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { bytesToHex, getAddress, hexToBytes, type Address, type Hex } from "viem";
import { FIELD, fromBytes, toBytes32, toField } from "./field.js";
import { ownerKey, poseidon2 } from "./hash.js";
import { canonicalSignature, withV27 } from "./signature.js";
import { recoverWalletKey, walletKeyFromPublicKey, type WalletKey } from "./wallet-key.js";

export interface PrivacyKeys {
  /** Root secret, never leaves the device. */
  sk: bigint;
  /** Nullifier key: proves ownership inside the circuit and derives nullifiers. */
  nk: bigint;
  /** The wallet key every spend must be signed with. */
  walletKey: WalletKey;
  /** Owner public key H(nk, wallet key), registered on-chain. */
  opk: bigint;
  /** X25519 key pair used to encrypt and find notes. */
  viewPrivateKey: Uint8Array;
  viewPublicKey: Uint8Array;
}

/**
 * Message the wallet signs to derive the privacy keys, in Sign-In with Ethereum (EIP-4361) form.
 * Its signature is the root secret of the wallet's notes: the keys from it can see every note, so it must never be
 * given to another site. (In the vault, spending also needs a per-transaction signature by the same wallet, because
 * the vault computes the signed digest itself.) The SIWE
 * form names `domain`, and wallets warn loudly when a site on any other domain asks for it.
 * Every field is fixed, so the same wallet always signs the same text and gets the same keys. Changing any of
 * them (the domain included) changes the keys: pick the domain once per deployment.
 */
export function keyDerivationMessage(p: { domain: string; address: Address; chainId: number; vault: Address }): string {
  const scheme = /^(localhost|127\.0\.0\.1)(:|$)/.test(p.domain) ? "http" : "https";
  return [
    `${p.domain} wants you to sign in with your Ethereum account:`,
    getAddress(p.address),
    "",
    `Activate privacy for the stealth vault ${p.vault.toLowerCase()}. This signature derives the keys that reveal your private balance. Sign it only on ${p.domain}.`,
    "",
    `URI: ${scheme}://${p.domain}`,
    "Version: 1",
    `Chain ID: ${p.chainId}`,
    `Nonce: ${p.vault.slice(2, 18).toLowerCase()}`,
    "Issued At: 2026-01-01T00:00:00.000Z",
  ].join("\n");
}

/** Keys from a 32+ byte secret (the hash of the key-derivation signature) and the wallet key that signed it. */
export function keysFromSeed(seed: Uint8Array, walletKey: WalletKey): PrivacyKeys {
  if (seed.length < 32) throw new Error("seed must be at least 32 bytes");
  const sk = toField(fromBytes(hkdf(sha256, seed, undefined, utf8ToBytes("stealth/v1/sk"), 64)));
  const nk = poseidon2([sk]); // nk = H(sk)
  const viewPrivateKey = hkdf(sha256, seed, undefined, utf8ToBytes("stealth/v1/view"), 32);
  return {
    sk,
    nk,
    walletKey,
    opk: ownerKey(nk, walletKey),
    viewPrivateKey,
    viewPublicKey: x25519.getPublicKey(viewPrivateKey),
  };
}

/**
 * Keys from a wallet signature of `keyDerivationMessage`. Works only if the wallet signs deterministically
 * (RFC 6979): the app signs twice on first use and compares, and refuses the wallet otherwise.
 * The seed is the hash of the signature's canonical form. The wallet key is recovered from the same signature. The
 * signature alone lets someone see the notes, and yields the nullifier key; spending them in the vault also needs the
 * wallet's `Spend` signature of each transaction, over the digest the vault computes.
 */
export async function keysFromSignature(message: string, signature: Hex): Promise<PrivacyKeys> {
  // The canonical form (see signature.ts): the same wallet gets the same keys whichever way its software writes v and s.
  const canonical = canonicalSignature(signature);
  return keysFromSeed(keccak_256(canonical), await recoverWalletKey(message, bytesToHex(withV27(canonical))));
}

/**
 * The version of the key derivation: `keyDerivationMessage` and `keysFromSeed` as they are. It changes whenever either
 * does, so keys kept under another version (see `ExportedKeys`) are not used.
 */
export const KEY_DERIVATION_VERSION = 1;

/**
 * Privacy keys in a form that can be kept and read back (JSON): what rebuilds them with no signature. The root secret
 * `sk` (nk and the private address keys come from it), the X25519 viewing private key and the wallet's public key; the
 * owner key `opk` is kept too, and must equal the one rebuilt from them.
 *
 * What they give: every note of the wallet and of its private address, so its balance and history. Not its funds:
 * spending a note in the vault also needs the wallet's `Spend` signature of that transaction, over the digest the vault
 * computes (PrivateVault `_publicInputs`), and nothing here signs. The activation signature itself is not in it, nor
 * anything that opens payment links or the perps account (each needs a signature of its own).
 */
export interface ExportedKeys {
  version: typeof KEY_DERIVATION_VERSION;
  sk: Hex;
  viewPrivateKey: Hex;
  /** Uncompressed secp256k1 public key: 0x04 || x || y. */
  walletKey: Hex;
  opk: Hex;
}

const EXPORTED_FIELDS = ["opk", "sk", "version", "viewPrivateKey", "walletKey"].join();

/** The keys as `ExportedKeys`. */
export function exportPrivacyKeys(keys: PrivacyKeys): ExportedKeys {
  return {
    version: KEY_DERIVATION_VERSION,
    sk: bytesToHex(toBytes32(keys.sk)),
    viewPrivateKey: bytesToHex(keys.viewPrivateKey),
    walletKey: bytesToHex(new Uint8Array([4, ...keys.walletKey.x, ...keys.walletKey.y])),
    opk: bytesToHex(toBytes32(keys.opk)),
  };
}

function hexOf(v: unknown, bytes: number, what: string): Hex {
  if (typeof v !== "string" || v.length !== 2 + bytes * 2 || !/^0x[0-9a-f]+$/.test(v)) throw new Error(`Malformed keys: ${what}.`);
  return v as Hex;
}

function fieldOf(v: unknown, what: string): bigint {
  const n = BigInt(hexOf(v, 32, what));
  if (n === 0n || n >= FIELD) throw new Error(`Malformed keys: ${what}.`);
  return n;
}

/**
 * The privacy keys from `ExportedKeys`, rebuilt and checked: every field present and well formed (lowercase hex of the
 * exact length, `sk` and `opk` non-zero field elements, the viewing key not zero, the wallet key an uncompressed point
 * of secp256k1), no other field, this version of the derivation, and `opk` equal to the owner key rebuilt from `sk` and
 * the wallet key. Anything else is refused. Whether they are the keys a given wallet registered is
 * `PrivacyClient.restoreKeys`'s check. Needs `initHash` first, as `keysFromSeed`.
 */
export function importPrivacyKeys(exported: unknown): PrivacyKeys {
  if (!exported || typeof exported !== "object" || Array.isArray(exported)) throw new Error("Malformed keys: not an object.");
  const e = exported as Record<string, unknown>;
  if (Object.keys(e).sort().join() !== EXPORTED_FIELDS) throw new Error("Malformed keys: unexpected fields.");
  if (e.version !== KEY_DERIVATION_VERSION) throw new Error("Keys from another version of the key derivation.");
  const sk = fieldOf(e.sk, "sk");
  const viewPrivateKey = hexToBytes(hexOf(e.viewPrivateKey, 32, "viewing key"));
  if (viewPrivateKey.every((b) => b === 0)) throw new Error("Malformed keys: viewing key.");
  const publicKey = hexOf(e.walletKey, 65, "wallet key");
  try {
    secp256k1.Point.fromBytes(hexToBytes(publicKey));
  } catch {
    throw new Error("Malformed keys: wallet key.");
  }
  const walletKey = walletKeyFromPublicKey(publicKey);
  const opk = fieldOf(e.opk, "opk");
  const nk = poseidon2([sk]);
  if (ownerKey(nk, walletKey) !== opk) throw new Error("Malformed keys: the owner key does not match the others.");
  return { sk, nk, walletKey, opk, viewPrivateKey, viewPublicKey: x25519.getPublicKey(viewPrivateKey) };
}
