import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { getAddress, type Address, type Hex } from "viem";
import { fromBytes, toBytes32 } from "./field.js";
import { NATIVE_ASSET } from "./asset.js";

/**
 * What a spend did, written by the sender into their own change note: whom they paid and, for a private send,
 * the opening of the note they created (enough to prove the payment later, see payment.ts). For a payment link,
 * the nonce its key is derived from, so the sender can open the link again from any device (see link.ts). A payment
 * to a private address is a "paid" one, whose `to` is the address's stand-in (see private-address.ts). The
 * recipient's note carries an empty memo of the same length, so it says nothing about the sender.
 * The memo's amounts are in the asset of the change note that carries it: the change of the main pair, of the same
 * asset as the note sent.
 */
export type SpendMemo =
  | { kind: "sent" | "paid"; to: Address; rho: bigint; r: bigint; shares: bigint }
  | { kind: "unshielded"; to: Address }
  | { kind: "link"; to: Address; nonce: Hex; shares: bigint };

/** What the recipient needs to rebuild and spend a note. The owner key is implied by the view key. */
export interface NotePlaintext {
  rho: bigint;
  r: bigint;
  shares: bigint;
  /**
   * The note's asset: 0n for BNB, otherwise the token's address as a bigint. Optional when encrypting (BNB); always
   * set by `tryDecryptNote`.
   */
  asset?: bigint;
  memo?: SpendMemo;
}

// Layout: ephemeral public key (32) | view tag (1) | nonce (24) | ciphertext (plaintext + 16 tag).
// Plaintext: rho (32) | r (32) | shares (32) | asset (20) | memo. `shares` is the note's amount in the asset's base
// units (the circuit's name for it); the asset is the token's address, zero for BNB.
// Memo: kind (1) | address (20) | rho (32) | r (32) | shares (32), all zero when there is none. A link puts its
// nonce where a send puts rho, and leaves r zero.
// Every ciphertext has the same length, BNB included, so the length says nothing about the asset.
const EPH = 32;
const TAG = 1;
const NONCE = 24;
const AMOUNTS = 96;
const ASSET = 20;
const MEMO = 1 + 20 + 32 * 3;
const OVERHEAD = EPH + TAG + NONCE + 16;
/**
 * The length of every note ciphertext the SDK writes (306 bytes): PrivateVault.NOTE_CIPHERTEXT_LENGTH. The vault refuses
 * a transaction's ciphertext that is neither empty nor this long, and a shield's, a token shield's or a swap order's that
 * is not exactly this long (`BadCiphertextLength`).
 */
export const NOTE_CIPHERTEXT_LENGTH = OVERHEAD + AMOUNTS + ASSET + MEMO;

/** Whether `ciphertext` (hex) is one the vault takes in a transaction: empty, or exactly NOTE_CIPHERTEXT_LENGTH bytes. */
export function isNoteCiphertextLength(ciphertext: string): boolean {
  return ciphertext === "0x" || ciphertext.length === 2 + 2 * NOTE_CIPHERTEXT_LENGTH;
}
// Memo kinds by their code, from 1. Code 3 is unused.
const MEMO_KINDS = ["sent", "unshielded", undefined, "link", "paid"] as const;

function encodeMemo(m?: SpendMemo): Uint8Array {
  const out = new Uint8Array(MEMO);
  if (!m) return out;
  out[0] = MEMO_KINDS.indexOf(m.kind) + 1;
  out.set(hexToBytes(m.to.slice(2)), 1);
  if (m.kind === "sent" || m.kind === "paid") out.set(concatBytes(toBytes32(m.rho), toBytes32(m.r), toBytes32(m.shares)), 21);
  if (m.kind === "link") out.set(concatBytes(hexToBytes(m.nonce.slice(2)), new Uint8Array(32), toBytes32(m.shares)), 21);
  return out;
}

function decodeMemo(b: Uint8Array): SpendMemo | undefined {
  const kind = b[0] === 0 ? undefined : MEMO_KINDS[b[0]! - 1];
  if (!kind) return undefined;
  const to = getAddress(`0x${bytesToHex(b.subarray(1, 21))}`);
  if (kind === "link") return { kind, to, nonce: `0x${bytesToHex(b.subarray(21, 53))}` as Hex, shares: fromBytes(b.subarray(85, 117)) };
  if (kind !== "sent" && kind !== "paid") return { kind, to };
  return { kind, to, rho: fromBytes(b.subarray(21, 53)), r: fromBytes(b.subarray(53, 85)), shares: fromBytes(b.subarray(85, 117)) };
}

function encodeAsset(asset: bigint): Uint8Array {
  if (asset < 0n || asset >= 1n << 160n) throw new Error("an asset is 0 or a token address");
  return toBytes32(asset).subarray(32 - ASSET);
}

/** Random bytes shaped like a note ciphertext, for a transaction's empty output: every output then looks alike. */
export function dummyCiphertext(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(NOTE_CIPHERTEXT_LENGTH));
}

function secrets(shared: Uint8Array, ephPub: Uint8Array) {
  return {
    key: hkdf(sha256, shared, ephPub, utf8ToBytes("stealth/v1/note-key"), 32),
    // One byte lets a wallet skip 255/256 of foreign notes without attempting decryption.
    tag: viewTag(shared),
  };
}

/** The view tag of a note ciphertext, from the x25519 secret its ephemeral key shares with the recipient's view key. */
export function viewTag(shared: Uint8Array): number {
  return sha256(concatBytes(shared, utf8ToBytes("stealth/v1/view-tag")))[0]!;
}

/**
 * A note ciphertext's ephemeral public key and view tag, read without any key: a wallet trying many view keys derives
 * each shared secret (possibly with a faster x25519 than this module's), compares `viewTag(shared)` with `tag`, and
 * decrypts only on a match. Undefined when it is not of a note ciphertext's length.
 */
export function ciphertextHeader(ciphertext: Uint8Array): { ephPub: Uint8Array; tag: number } | undefined {
  if (ciphertext.length !== NOTE_CIPHERTEXT_LENGTH) return undefined;
  return { ephPub: ciphertext.subarray(0, EPH), tag: ciphertext[EPH]! };
}

export function encryptNote(recipientViewPublicKey: Uint8Array, note: NotePlaintext): Uint8Array {
  const ephPriv = x25519.utils.randomSecretKey();
  const ephPub = x25519.getPublicKey(ephPriv);
  const { key, tag } = secrets(x25519.getSharedSecret(ephPriv, recipientViewPublicKey), ephPub);
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE));
  const plaintext = concatBytes(
    toBytes32(note.rho),
    toBytes32(note.r),
    toBytes32(note.shares),
    encodeAsset(note.asset ?? NATIVE_ASSET),
    encodeMemo(note.memo),
  );
  return concatBytes(ephPub, new Uint8Array([tag]), nonce, xchacha20poly1305(key, nonce).encrypt(plaintext));
}

/** Returns the note if it was encrypted to this view key, otherwise null. */
export function tryDecryptNote(viewPrivateKey: Uint8Array, ciphertext: Uint8Array): NotePlaintext | null {
  if (ciphertext.length !== NOTE_CIPHERTEXT_LENGTH) return null;
  const ephPub = ciphertext.subarray(0, EPH);
  let shared: Uint8Array;
  try {
    shared = x25519.getSharedSecret(viewPrivateKey, ephPub);
  } catch {
    return null;
  }
  const { key, tag } = secrets(shared, ephPub);
  if (ciphertext[EPH] !== tag) return null;
  const nonce = ciphertext.subarray(EPH + TAG, EPH + TAG + NONCE);
  try {
    const pt = xchacha20poly1305(key, nonce).decrypt(ciphertext.subarray(EPH + TAG + NONCE));
    const asset = fromBytes(pt.subarray(AMOUNTS, AMOUNTS + ASSET));
    const note: NotePlaintext = { rho: fromBytes(pt.subarray(0, 32)), r: fromBytes(pt.subarray(32, 64)), shares: fromBytes(pt.subarray(64, 96)), asset };
    const memo = decodeMemo(pt.subarray(AMOUNTS + ASSET));
    return memo ? { ...note, memo } : note;
  } catch {
    return null;
  }
}
