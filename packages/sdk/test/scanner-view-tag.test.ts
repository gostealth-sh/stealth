import { beforeAll, describe, expect, it, vi } from "vitest";
import { bytesToHex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { initHash, noteCommitment, noteStub } from "../src/hash.js";
import { encryptNote } from "../src/encryption.js";
import { keysFromSeed } from "../src/keys.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { scanNotesFor } from "../src/scanner.js";

// Every decryption the scan tries, counted: the module's own function, passed through.
const tried = vi.hoisted(() => ({ n: 0 }));
vi.mock("../src/encryption.js", async (actual) => {
  const m = await actual<typeof import("../src/encryption.js")>();
  return { ...m, tryDecryptNote: (...a: Parameters<typeof m.tryDecryptNote>) => (tried.n++, m.tryDecryptNote(...a)) };
});

const VAULT = "0x00000000000000000000000000000000000000aa";
const keysOf = (seed: number) =>
  keysFromSeed(new Uint8Array(32).fill(seed), walletKeyFromPublicKey(privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d").publicKey));

function fakeClient(added: unknown[]): PublicClient {
  return {
    getChainId: async () => 56,
    getBlockNumber: async () => 1_000n,
    getLogs: async ({ events }: { events: { name: string }[] }) => (events.some((e) => e.name === "NoteAdded") ? added.map((e) => ({ ...(e as object), eventName: "NoteAdded" })) : []),
    readContract: async () => true, // isKnownRoot
  } as unknown as PublicClient;
}

beforeAll(async () => {
  await initHash();
});

describe("scanNotes over many foreign notes", () => {
  // A wallet scans the whole vault with two sets of keys (its own and its inbox's): this module's x25519 on every leaf
  // would hold the event loop for seconds on each scan.
  it("decrypts only the leaves whose view tag matches its keys, and still finds every note of theirs", async () => {
    const mine = keysOf(21);
    const inbox = keysOf(22);
    const other = keysOf(23);
    const leaf = (index: number, owner: typeof mine, rho: bigint, shares: bigint) => ({
      blockNumber: BigInt(index + 1),
      logIndex: 0,
      transactionHash: `0x${(index + 1).toString(16)}`,
      args: {
        index: BigInt(index),
        commitment: noteCommitment(noteStub(owner.opk, rho, 1n), shares),
        ciphertext: bytesToHex(encryptNote(owner.viewPublicKey, { rho, r: 1n, shares })),
      },
    });
    const added = Array.from({ length: 200 }, (_, i) => leaf(i, i === 70 ? mine : i === 150 ? inbox : other, BigInt(i + 1), BigInt(1_000 + i)));
    tried.n = 0;
    const [a, b] = await scanNotesFor(fakeClient(added), VAULT, [mine, inbox]);
    expect(a!.notes.map((n) => [n.index, n.shares])).toEqual([[70, 1_070n]]);
    expect(b!.notes.map((n) => [n.index, n.shares])).toEqual([[150, 1_150n]]);
    // Two notes of theirs, and one in 256 of the 396 other pairs by chance: far fewer than the 400 pairs.
    expect(tried.n).toBeGreaterThanOrEqual(2);
    expect(tried.n).toBeLessThan(12);
    // Building 200 notes takes a few seconds on a loaded machine: the claim is about decryptions, not time.
  }, 30_000);
});
