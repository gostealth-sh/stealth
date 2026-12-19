import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { bytesToHex, getAddress, parseEther, type Hex } from "viem";
import { PrivacyClient } from "../src/client.js";
import { dummyCiphertext, encryptNote, isNoteCiphertextLength, NOTE_CIPHERTEXT_LENGTH } from "../src/encryption.js";
import { initHash, ownerKey } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { commitmentOf, newNote, type OwnedNote } from "../src/note.js";
import { buildTransact, directExt } from "../src/transaction.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { privateKeyToAccount } from "viem/accounts";
import { FIXTURE_CIPHERTEXT_LENGTH } from "../scripts/gen-fixture.js";

// The vault refuses a transaction's note ciphertext that is neither empty nor NOTE_CIPHERTEXT_LENGTH bytes, and a
// shield's, a token shield's or a swap order's that is not exactly that long (`BadCiphertextLength`), so every note's
// ciphertext looks alike. Every ciphertext the SDK writes must be one the vault takes.

const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const walletKey = walletKeyFromPublicKey(account.publicKey);
const bytes = (h: Hex) => (h.length - 2) / 2;

beforeAll(async () => {
  await initHash();
});

describe("note ciphertexts are empty or exactly 306 bytes", () => {
  it("the SDK's length is the vault's, and the transact fixture's", () => {
    // The vault names SwapLib's constant, which also bounds a swap order's ciphertext.
    const source = readFileSync(new URL("../../../contracts/src/PrivateVault.sol", import.meta.url), "utf8");
    expect(source).toMatch(/uint256 public constant NOTE_CIPHERTEXT_LENGTH = SwapLib\.NOTE_CIPHERTEXT_LENGTH;/);
    const swapLib = readFileSync(new URL("../../../contracts/src/libraries/SwapLib.sol", import.meta.url), "utf8");
    expect(swapLib).toMatch(/uint256 internal constant NOTE_CIPHERTEXT_LENGTH = 306;/);
    expect(NOTE_CIPHERTEXT_LENGTH).toBe(306);
    expect(FIXTURE_CIPHERTEXT_LENGTH).toBe(NOTE_CIPHERTEXT_LENGTH);
    const facts = JSON.parse(readFileSync(new URL("../../../contracts/test/fixtures/transact.json", import.meta.url), "utf8")) as { ciphertexts: Hex[] };
    expect(facts.ciphertexts).toHaveLength(4);
    for (const c of facts.ciphertexts) expect(bytes(c)).toBe(NOTE_CIPHERTEXT_LENGTH);
  });

  it("encryptNote writes 306 bytes for BNB and tokens, with every kind of memo or none", () => {
    const view = keysFromSeed(new Uint8Array(32).fill(4), walletKey).viewPublicKey;
    const to = getAddress("0x00000000000000000000000000000000000000dd");
    const memos = [
      undefined,
      { kind: "sent" as const, to, rho: 1n, r: 2n, shares: 3n },
      { kind: "paid" as const, to, rho: 1n, r: 2n, shares: 3n },
      { kind: "unshielded" as const, to },
      { kind: "link" as const, to, nonce: `0x${"ab".repeat(32)}` as Hex, shares: 5n },
    ];
    for (const asset of [0n, 0x7e57n, (1n << 160n) - 1n]) {
      for (const memo of memos) {
        expect(encryptNote(view, { rho: 7n, r: 8n, shares: parseEther("1"), asset, memo }).length).toBe(NOTE_CIPHERTEXT_LENGTH);
      }
    }
    expect(dummyCiphertext().length).toBe(NOTE_CIPHERTEXT_LENGTH);
  });

  it("a box's or a swap's receiving note carries 306 bytes", () => {
    const client = new PrivacyClient({} as never, { vault: "0x00000000000000000000000000000000000000aa" } as never, {} as never, {} as never);
    Object.assign(client, { keys: keysFromSeed(new Uint8Array(32).fill(3), walletKey) });
    expect(bytes(client.receivingNote().ciphertext)).toBe(NOTE_CIPHERTEXT_LENGTH);
  });

  it("buildTransact writes four ciphertexts the vault takes, and refuses any other length before anything is signed", () => {
    const nk = 777n;
    const mine: OwnedNote = { ...newNote(ownerKey(nk, walletKey), 5_000n), index: 0, nk };
    const tree = new MerkleTree();
    mine.index = tree.insert(commitmentOf(mine));
    tree.insert(0n);
    const domain = { name: "Private", version: "1", chainId: 31337, verifyingContract: getAddress("0x000000000000000000000000000000000000f1c7") };
    const view = keysFromSeed(new Uint8Array(32).fill(4), walletKey).viewPublicKey;
    const sealed = (n: ReturnType<typeof newNote>) => bytesToHex(encryptNote(view, { rho: n.rho, r: n.r, shares: n.shares }));
    const build = (ciphertext?: Hex) => {
      const a = newNote(999n, 3_000n);
      const b = newNote(ownerKey(nk, walletKey), 2_000n);
      return buildTransact({
        tree,
        inputs: [mine],
        outputs: [{ note: a, ciphertext: ciphertext ?? sealed(a) }, { note: b, ciphertext: sealed(b) }],
        exitAmount: 0n,
        ext: directExt(),
        walletKey,
        domain,
      });
    };
    const { tx } = build();
    for (const c of [tx.ext.ciphertext0, tx.ext.ciphertext1, tx.ext.ciphertext2, tx.ext.ciphertext3]) {
      expect(isNoteCiphertextLength(c)).toBe(true);
      expect(bytes(c)).toBe(NOTE_CIPHERTEXT_LENGTH);
    }
    // An output given no ciphertext stays empty, which the vault takes too.
    expect(build("0x" as Hex).tx.ext.ciphertext0).toBe("0x");
    for (const bad of ["0x01", bytesToHex(new Uint8Array(NOTE_CIPHERTEXT_LENGTH - 1)), bytesToHex(new Uint8Array(NOTE_CIPHERTEXT_LENGTH + 1))] as Hex[]) {
      expect(() => build(bad), bad.slice(0, 12)).toThrow(/empty or 306 bytes/);
    }
  });
});
