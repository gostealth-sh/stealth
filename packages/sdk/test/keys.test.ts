import { beforeAll, describe, expect, it } from "vitest";
import { initHash, ownerKey, poseidon2 } from "../src/hash.js";
import { privateKeyToAccount } from "viem/accounts";
import { keysFromSeed, keysFromSignature } from "../src/keys.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";

const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const walletKey = walletKeyFromPublicKey(account.publicKey);
import { encryptNote, tryDecryptNote } from "../src/encryption.js";

beforeAll(async () => {
  await initHash();
});

describe("keys", () => {
  it("are deterministic, linked and bound to the signing wallet", async () => {
    const message = "activate";
    const sig = await account.signMessage({ message });
    const a = await keysFromSignature(message, sig);
    const b = await keysFromSignature(message, await account.signMessage({ message }));
    expect(a.opk).toBe(b.opk);
    expect(a.nk).toBe(poseidon2([a.sk]));
    expect(a.walletKey).toEqual(walletKey);
    expect(a.opk).toBe(ownerKey(a.nk, walletKey));
    expect(a.viewPublicKey).toEqual(b.viewPublicKey);
  });

  it("differ for the same nk under another wallet", () => {
    const other = walletKeyFromPublicKey(privateKeyToAccount("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a").publicKey);
    const a = keysFromSeed(new Uint8Array(32).fill(1), walletKey);
    const b = keysFromSeed(new Uint8Array(32).fill(1), other);
    expect(a.nk).toBe(b.nk);
    expect(a.opk).not.toBe(b.opk);
  });

  it("differ for different seeds", () => {
    const a = keysFromSeed(new Uint8Array(32).fill(1), walletKey);
    const b = keysFromSeed(new Uint8Array(32).fill(2), walletKey);
    expect(a.opk).not.toBe(b.opk);
  });
});

describe("note encryption", () => {
  let alice: ReturnType<typeof keysFromSeed>;
  let bob: ReturnType<typeof keysFromSeed>;
  beforeAll(() => {
    alice = keysFromSeed(new Uint8Array(32).fill(1), walletKey);
    bob = keysFromSeed(new Uint8Array(32).fill(2), walletKey);
  });
  const note = { rho: 123n, r: 456n, shares: 10n ** 24n };

  it("round-trips for the recipient", () => {
    expect(tryDecryptNote(alice.viewPrivateKey, encryptNote(alice.viewPublicKey, note))).toEqual({ ...note, asset: 0n });
  });

  it("is unreadable for anyone else", () => {
    expect(tryDecryptNote(bob.viewPrivateKey, encryptNote(alice.viewPublicKey, note))).toBeNull();
  });

  it("rejects tampering", () => {
    const ct = encryptNote(alice.viewPublicKey, note);
    ct[ct.length - 1]! ^= 1;
    expect(tryDecryptNote(alice.viewPrivateKey, ct)).toBeNull();
  });
});
