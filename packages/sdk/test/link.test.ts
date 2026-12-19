import { describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import { type Address, type Hex, type PublicClient } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { PrivacyClient } from "../src/client.js";
import { keyDerivationMessage } from "../src/keys.js";
import { encryptNote, NOTE_CIPHERTEXT_LENGTH, tryDecryptNote } from "../src/encryption.js";
import { buildHistory, type OwnedEvent } from "../src/history.js";
import type { VaultLog } from "../src/events.js";
import { LINK_PATH, linkKeyMessage, linkSecret, linkSeedFromSignature, linkUrl, newLinkNonce, parseLinkFragment } from "../src/link.js";

const LINK_ADDRESS: Address = "0x3Ff94D8cfcBc4808C62CAb1eC709Fe2ab6819c44";
const h = (n: number) => `0x${n.toString(16).padStart(64, "0")}` as Hex;
const newLinkSecret = () => linkSecret(newLinkNonce(), newLinkNonce());

describe("link keys", () => {
  const seed = linkSeedFromSignature(`0x${"11".repeat(32)}${"22".repeat(32)}1b`);

  it("come from the link seed and a nonce, the same every time", () => {
    const nonce = newLinkNonce();
    expect(linkSecret(seed, nonce)).toBe(linkSecret(seed, nonce));
    expect(linkSecret(seed, nonce)).not.toBe(linkSecret(seed, newLinkNonce()));
    expect(linkSecret(seed, nonce)).not.toBe(linkSecret(linkSeedFromSignature(`0x${"33".repeat(32)}${"44".repeat(32)}1c`), nonce));
    // Always a usable key, which the link URL carries.
    const secret = linkSecret(seed, nonce);
    expect(privateKeyToAccount(secret).address).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(parseLinkFragment(new URL(linkUrl("https://app.example", secret)).hash)).toBe(secret);
  });

  it("need a signature of their own message, not the activation one", () => {
    const p = { domain: "app.example", address: LINK_ADDRESS, chainId: 56, vault: LINK_ADDRESS } as const;
    expect(linkKeyMessage(p)).not.toBe(keyDerivationMessage(p));
    expect(linkKeyMessage(p)).toContain("app.example wants you to sign in");
    expect(linkKeyMessage(p)).toContain("payment links");
  });
});

describe("unlocking payment links", () => {
  const owner = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
  /** An activated client whose wallet is `owner` but whose signatures come from `signer`. */
  const clientSigningWith = (signer: ReturnType<typeof privateKeyToAccount>) => {
    const client = new PrivacyClient(
      { chain: { id: 56 } } as unknown as PublicClient,
      { vault: LINK_ADDRESS, entryPoint: LINK_ADDRESS, deployBlock: 0n, appDomain: "localhost" },
      {} as never,
      {} as never,
    );
    Object.assign(client, { keys: {}, wallet: { account: owner, signMessage: ({ message }: { message: string }) => signer.signMessage({ message }) } });
    return client;
  };

  it("opens the links with the activated wallet's signature", async () => {
    const client = clientSigningWith(owner);
    await client.unlockLinks();
    expect(client.linksUnlocked).toBe(true);
  });

  it("refuses a link signature that does not come from the activated wallet", async () => {
    const client = clientSigningWith(privateKeyToAccount(generatePrivateKey()));
    await expect(client.unlockLinks()).rejects.toThrow(/does not come from the connected account/);
    expect(client.linksUnlocked).toBe(false);
  });
});

describe("payment link URLs", () => {
  it("carry the secret in the fragment, and round-trip", () => {
    const secret = newLinkSecret();
    const url = linkUrl("https://app.example/", secret);
    expect(url.startsWith(`https://app.example${LINK_PATH}#`)).toBe(true);
    const fragment = url.slice(url.indexOf("#"));
    expect(fragment).toHaveLength(44);
    expect(parseLinkFragment(fragment)).toBe(secret);
    expect(parseLinkFragment(fragment.slice(1))).toBe(secret);
  });

  it("refuse anything that is not a 32-byte key", () => {
    for (const bad of ["", "#", "#abc", `#${"A".repeat(42)}`, `#${"A".repeat(44)}`, "#not+base64url/at=all12345678901234567890123"]) {
      expect(parseLinkFragment(bad)).toBeUndefined();
    }
    // Base64url of 32 zero bytes, and of 32 0xff bytes: neither is a secp256k1 key.
    expect(parseLinkFragment("A".repeat(43))).toBeUndefined();
    expect(parseLinkFragment(`${"_".repeat(42)}w`)).toBeUndefined();
  });
});

describe("the link memo", () => {
  it("keeps the link's nonce, not its key, in the sender's change note, at the usual length", () => {
    const view = x25519.utils.randomSecretKey();
    const nonce = newLinkNonce();
    const c = encryptNote(x25519.getPublicKey(view), { rho: 1n, r: 2n, shares: 0n, memo: { kind: "link", to: LINK_ADDRESS, nonce, shares: 77n } });
    expect(c.length).toBe(NOTE_CIPHERTEXT_LENGTH);
    expect(tryDecryptNote(view, c)!.memo).toEqual({ kind: "link", to: LINK_ADDRESS, nonce, shares: 77n });
  });

  it("makes the spend a link in the sender's history, with what the link holds", () => {
    const nonce = newLinkNonce();
    const owned: OwnedEvent[] = [
      { block: 1n, logIndex: 1, txHash: h(1), amount: 100n, nullifier: 11n, source: "shield" },
      { block: 2n, logIndex: 1, txHash: h(2), amount: 30n, nullifier: 12n, source: "transact" },
    ];
    const spent: VaultLog[] = [{ kind: "NullifierSpent", blockNumber: 2n, logIndex: 0, transactionHash: h(2), args: { nullifier: 11n } }];
    const exits: VaultLog[] = [
      { kind: "ExitCreated", blockNumber: 2n, logIndex: 0, transactionHash: h(2), args: { exitId: 11n, recipient: "0x0000000000000000000000000000000000000000", amount: 0n, exitFee: 0n, gasFee: 5n, payableAt: 0n } },
    ];
    const records = [{ txHash: h(2), memo: { kind: "link" as const, to: LINK_ADDRESS, nonce, shares: 65n } }];
    const link = buildHistory({ owned, spent, exits, records }).find((e) => e.txHash === h(2))!;
    expect(link.kind).toBe("link");
    expect(link.linkNonce).toBe(nonce);
    expect(link.paid).toBe(65n);
    expect(link.gasFee).toBe(5n);
    expect(link.to).toBe(LINK_ADDRESS);
    expect(link.amount).toBe(-70n);
  });
});
