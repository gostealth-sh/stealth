import { describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import { encryptNote, NOTE_CIPHERTEXT_LENGTH, tryDecryptNote } from "../src/encryption.js";
import { initHash } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import {
  PAY_PATH,
  parsePrivateAddress,
  privateAddressFingerprint,
  privateAddressId,
  privateAddressKeys,
  privateAddressOf,
  privateAddressUrl,
} from "../src/private-address.js";

const walletKey = { x: new Uint8Array(32).fill(7), y: new Uint8Array(32).fill(9) };

describe("private addresses", async () => {
  await initHash();
  const keys = keysFromSeed(new Uint8Array(32).fill(1), walletKey);

  it("are a second identity of the same holder: other owner and viewing keys, the same wallet key", () => {
    const pa = privateAddressKeys(keys);
    expect(pa.opk).not.toBe(keys.opk);
    expect(pa.nk).not.toBe(keys.nk);
    expect(pa.viewPublicKey).not.toEqual(keys.viewPublicKey);
    expect(pa.walletKey).toEqual(keys.walletKey);
    // The same keys give the same address every time; another index gives another.
    expect(privateAddressKeys(keys).opk).toBe(pa.opk);
    expect(privateAddressKeys(keys, 1).opk).not.toBe(pa.opk);
  });

  it("round-trip through the link, which a cut or changed character makes invalid", () => {
    const a = privateAddressOf(privateAddressKeys(keys));
    const url = privateAddressUrl("https://app.example/", a);
    expect(url.startsWith(`https://app.example${PAY_PATH}#`)).toBe(true);
    const fragment = url.slice(url.indexOf("#"));
    expect(parsePrivateAddress(fragment)).toEqual(a);
    expect(parsePrivateAddress(fragment.slice(1))).toEqual(a);
    expect(parsePrivateAddress(fragment.slice(0, -1))).toBeUndefined();
    const flipped = fragment.slice(0, 20) + (fragment[20] === "A" ? "B" : "A") + fragment.slice(21);
    expect(parsePrivateAddress(flipped)).toBeUndefined();
    expect(parsePrivateAddress("#")).toBeUndefined();
  });

  it("have a stand-in address and a fingerprint that name no account", () => {
    const a = privateAddressOf(privateAddressKeys(keys));
    expect(privateAddressId(a)).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(privateAddressFingerprint(a)).toMatch(/^ST·[0-9A-F]{4}·[0-9A-F]{4}$/);
    expect(privateAddressFingerprint(privateAddressOf(privateAddressKeys(keys, 1)))).not.toBe(privateAddressFingerprint(a));
  });
});

describe("the paid memo", () => {
  it("records a payment to a private address in the payer's change note, at the usual length", () => {
    const view = x25519.utils.randomSecretKey();
    const to = "0x3Ff94D8cfcBc4808C62CAb1eC709Fe2ab6819c44" as const;
    const memo = { kind: "paid" as const, to, rho: 5n, r: 6n, shares: 70n };
    const c = encryptNote(x25519.getPublicKey(view), { rho: 1n, r: 2n, shares: 0n, memo });
    expect(c.length).toBe(NOTE_CIPHERTEXT_LENGTH);
    expect(tryDecryptNote(view, c)!.memo).toEqual(memo);
  });
});

