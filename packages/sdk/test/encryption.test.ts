import { describe, expect, it } from "vitest";
import { encodeAbiParameters, encodeEventTopics, type PublicClient } from "viem";
import { x25519 } from "@noble/curves/ed25519.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { privateVaultAbi } from "../src/abi.js";
import { FIELD, toBytes32 } from "../src/field.js";
import { dummyCiphertext, encryptNote, NOTE_CIPHERTEXT_LENGTH, tryDecryptNote } from "../src/encryption.js";
import { decodePaymentReceipt, encodePaymentReceipt, verifyPayment } from "../src/payment.js";

const viewPriv = x25519.utils.randomSecretKey();
const viewPub = x25519.getPublicKey(viewPriv);
const TO = "0x3Ff94D8cfcBc4808C62CAb1eC709Fe2ab6819c44";
const TOKEN = 0x7e57n;

/** A ciphertext built by hand from a plaintext, under the labels every wallet uses. */
function handBuilt(plaintext: Uint8Array): Uint8Array {
  const ephPriv = x25519.utils.randomSecretKey();
  const ephPub = x25519.getPublicKey(ephPriv);
  const shared = x25519.getSharedSecret(ephPriv, viewPub);
  const key = hkdf(sha256, shared, ephPub, utf8ToBytes("stealth/v1/note-key"), 32);
  const tag = sha256(concatBytes(shared, utf8ToBytes("stealth/v1/view-tag"))).subarray(0, 1);
  const nonce = new Uint8Array(24).fill(1);
  return concatBytes(ephPub, tag, nonce, xchacha20poly1305(key, nonce).encrypt(plaintext));
}

describe("note encryption", () => {
  it("carries a spend memo, and every ciphertext has the same length with or without one", () => {
    const plain = encryptNote(viewPub, { rho: 1n, r: 2n, shares: 3n });
    const sent = encryptNote(viewPub, { rho: 1n, r: 2n, shares: 3n, memo: { kind: "sent", to: TO, rho: 4n, r: 5n, shares: 6n } });
    const sold = encryptNote(viewPub, { rho: 1n, r: 2n, shares: 0n, memo: { kind: "unshielded", to: TO } });
    for (const c of [plain, sent, sold, dummyCiphertext()]) expect(c.length).toBe(NOTE_CIPHERTEXT_LENGTH);
    expect(tryDecryptNote(viewPriv, plain)).toEqual({ rho: 1n, r: 2n, shares: 3n, asset: 0n });
    expect(tryDecryptNote(viewPriv, sent)!.memo).toEqual({ kind: "sent", to: TO, rho: 4n, r: 5n, shares: 6n });
    expect(tryDecryptNote(viewPriv, sold)!.memo).toEqual({ kind: "unshielded", to: TO });
    expect(tryDecryptNote(x25519.utils.randomSecretKey(), sent)).toBeNull();
  });

  it("carries the asset, and every new ciphertext has the same length whatever the asset", () => {
    expect(NOTE_CIPHERTEXT_LENGTH).toBe(306);
    const token = encryptNote(viewPub, { rho: 1n, r: 2n, shares: 3n, asset: TOKEN, memo: { kind: "sent", to: TO, rho: 4n, r: 5n, shares: 6n } });
    const widest = encryptNote(viewPub, { rho: 1n, r: 2n, shares: 3n, asset: (1n << 160n) - 1n });
    expect(token.length).toBe(NOTE_CIPHERTEXT_LENGTH);
    expect(widest.length).toBe(NOTE_CIPHERTEXT_LENGTH);
    expect(tryDecryptNote(viewPriv, token)).toEqual({ rho: 1n, r: 2n, shares: 3n, asset: TOKEN, memo: { kind: "sent", to: TO, rho: 4n, r: 5n, shares: 6n } });
    expect(tryDecryptNote(viewPriv, widest)!.asset).toBe((1n << 160n) - 1n);
    expect(() => encryptNote(viewPub, { rho: 1n, r: 2n, shares: 3n, asset: 1n << 160n })).toThrow();
  });

  it("derives its keys under the stealth labels, and refuses any other length", () => {
    // Built by hand: the note key and view tag come from these labels, which every wallet must use alike.
    const asset = new Uint8Array(20);
    asset[19] = 0x57;
    asset[18] = 0x7e;
    const plaintext = concatBytes(toBytes32(9n), toBytes32(8n), toBytes32(7n), asset, new Uint8Array(NOTE_CIPHERTEXT_LENGTH - 57 - 96 - 20 - 16));
    const built = handBuilt(plaintext);
    expect(built.length).toBe(NOTE_CIPHERTEXT_LENGTH);
    expect(tryDecryptNote(viewPriv, built)).toEqual({ rho: 9n, r: 8n, shares: 7n, asset: TOKEN });
    expect(tryDecryptNote(viewPriv, built.subarray(0, built.length - 1))).toBeNull();
    expect(tryDecryptNote(viewPriv, concatBytes(built, new Uint8Array(1)))).toBeNull();
  });

  it("refuses a ciphertext without the asset field, even one that opens under the view key", () => {
    const memo = new Uint8Array(117);
    memo[0] = 1; // sent
    memo.set(Uint8Array.from(Buffer.from(TO.slice(2), "hex")), 1);
    const short = handBuilt(concatBytes(toBytes32(9n), toBytes32(8n), toBytes32(7n), memo));
    expect(short.length).toBe(NOTE_CIPHERTEXT_LENGTH - 20);
    expect(tryDecryptNote(viewPriv, short)).toBeNull();
  });
});

describe("payment receipts", () => {
  it("round-trip as text and refuse anything else", () => {
    const receipt = { txHash: `0x${"ab".repeat(32)}` as `0x${string}`, index: 12, to: TO as `0x${string}`, rho: 123n, r: 456n, shares: 789n };
    const text = encodePaymentReceipt(receipt, 56, "0xf3935bec6247170B28e1755c85957A72f243D84D");
    expect(decodePaymentReceipt(text)).toEqual({ receipt, chainId: 56, vault: "0xf3935bec6247170B28e1755c85957A72f243D84D" });
    expect(decodePaymentReceipt(`https://app.example/verify#${text}`).receipt).toEqual(receipt);
    expect(decodePaymentReceipt(`  http://localhost:3123/verify#${encodeURIComponent(text)}\n`).receipt).toEqual(receipt);
    expect(text.startsWith("stealth-receipt-v1.")).toBe(true);
    expect(() => decodePaymentReceipt("hello")).toThrow();
    expect(() => decodePaymentReceipt(text.replace(".7b.", ".zz."))).toThrow();
  });

  it("carry a token as a tenth part, and BNB receipts have nine", () => {
    const receipt = { txHash: `0x${"ab".repeat(32)}` as `0x${string}`, index: 12, to: TO as `0x${string}`, rho: 123n, r: 456n, shares: 789n };
    const vault = "0xf3935bec6247170B28e1755c85957A72f243D84D";
    expect(encodePaymentReceipt(receipt, 56, vault).split(".")).toHaveLength(9);
    expect(encodePaymentReceipt({ ...receipt, asset: 0n }, 56, vault)).toBe(encodePaymentReceipt(receipt, 56, vault));
    const text = encodePaymentReceipt({ ...receipt, asset: TOKEN }, 56, vault);
    expect(text.split(".")).toHaveLength(10);
    expect(decodePaymentReceipt(text).receipt).toEqual({ ...receipt, asset: TOKEN });
  });

  it("with values outside the field are answered { valid: false }, not with an error", async () => {
    const vault = "0xf3935bec6247170B28e1755c85957A72f243D84D";
    const txHash = `0x${"11".repeat(32)}` as const;
    const noteAdded = {
      address: vault,
      topics: encodeEventTopics({ abi: privateVaultAbi, eventName: "NoteAdded", args: { index: 0n } }),
      data: encodeAbiParameters([{ type: "uint256" }, { type: "bytes" }], [42n, "0x"]),
      blockNumber: 7n,
      logIndex: 0,
      transactionHash: txHash,
      transactionIndex: 0,
      blockHash: `0x${"22".repeat(32)}`,
      removed: false,
    };
    const client = {
      getTransactionReceipt: async () => ({ blockNumber: 7n, logs: [noteAdded] }),
      readContract: async () => [5n, `0x${"00".repeat(32)}`],
      getBlock: async () => ({ timestamp: 1n }),
    } as unknown as PublicClient;
    // A receipt decodes up to 64 hex digits per value, so values at or above FIELD reach the verifier.
    const receipt = { txHash, index: 0, to: TO as `0x${string}`, rho: 1n, r: 1n, shares: 1n };
    for (const bad of [{ rho: FIELD }, { r: FIELD }, { shares: (1n << 256n) - 1n }]) {
      await expect(verifyPayment(client, vault, { ...receipt, ...bad })).resolves.toMatchObject({ valid: false });
    }
  });
});
