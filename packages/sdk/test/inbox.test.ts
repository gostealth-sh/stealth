import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { parseEther } from "viem";
import { initHash } from "../src/hash.js";
import type { PrivacyKeys } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { nullifierOf, type OwnedNote } from "../src/note.js";
import { privateAddressKeys } from "../src/private-address.js";
import type { ScanResult } from "../src/scanner.js";
import { account, fakeClient, notesFor, scanOf } from "./client-fakes.js";

// What waits at the user's private address (the inbox) comes from the vault's events, as the user's own balance does:
// spent nullifiers are read in bulk from `NullifierSpent`, never asked about one by one. While the events lag behind a
// collection, the inbox still shows the collected note, and a second collect is refused by the vault (the bundler
// reports `NullifierAlreadySpent` when it simulates the operation) before anything is spent: the client reads the
// events again to tell whether its operation landed, and builds nothing more.

/** The notes each key set holds in the events read so far, by its owner key. */
const notesByKey = new Map<bigint, OwnedNote[]>();
let tree: MerkleTree;

vi.mock("../src/vault-sync.js", async (original) => ({
  ...(await original<typeof import("../src/vault-sync.js")>()),
  // One scan per key set, as the real scanner returns them: each set finds only its own notes.
  openVaultSync: ({ owner }: { owner: { keys: PrivacyKeys[] } }) => ({
    through: 0n,
    sync: async () => ({ results: owner.keys.map((k) => scanOf(notesByKey.get(k.opk) ?? [], tree)), through: 0n, verified: true }),
    restore: async () => undefined,
    push: async () => "gap",
    everPaid: async () => [],
  }),
}));

beforeAll(async () => {
  await initHash();
});

beforeEach(() => {
  notesByKey.clear();
  tree = new MerkleTree();
});

/** 3 BNB of the user's own, 1 BNB at the private address that the vault already marks spent: collected a moment ago. */
function collectedAMomentAgo() {
  const f = fakeClient();
  const inboxKeys = privateAddressKeys(f.keys);
  const own = notesFor(f.keys, tree, [parseEther("3")]);
  const inbox = notesFor(inboxKeys, tree, [parseEther("1")]);
  notesByKey.set(f.keys.opk, own);
  notesByKey.set(inboxKeys.opk, inbox);
  f.chain.chainSpent.add(nullifierOf(inbox[0]!));
  return { ...f, own, inbox, inboxKeys };
}

describe("the private address's inbox", () => {
  it("a second collect does not spend a note the vault already marks spent, nor any of the user's own notes", async () => {
    const { client, sent, calls, own } = collectedAMomentAgo();
    await client.refresh(account.address);
    // The events still show the inbox note unspent: the vault refuses it, the events are read again, still lagging.
    await expect(client.collectPrivateAddress()).rejects.toThrow(/spent already/);
    // Nothing was sent: not the spent note, and not the user's own notes, which the private address's scan never finds.
    expect(sent).toHaveLength(0);
    expect(client.keys!.opk).not.toBe(privateAddressKeys(client.keys!).opk);
    expect(own.every((n) => n.opk === client.keys!.opk)).toBe(true);
    // No note was asked about one by one.
    expect(calls.filter((c) => c.functionName === "nullifierSpent")).toEqual([]);
  }, 20_000);

  it("the inbox amount follows the events: the collected note counts until its NullifierSpent is read, then not", async () => {
    const { client, inboxKeys, calls } = collectedAMomentAgo();
    const lagging = await client.refresh(account.address);
    expect(lagging.inbox.amount).toBe(parseEther("1"));
    expect(lagging.inbox.notes).toHaveLength(1);
    expect(lagging.privateBalance).toBe(parseEther("3"));

    // The NullifierSpent event arrives: the scan no longer finds the note.
    notesByKey.set(inboxKeys.opk, []);
    const caughtUp = await client.refresh(account.address);
    expect(caughtUp.inbox.amount).toBe(0n);
    expect(caughtUp.inbox.notes).toEqual([]);
    expect(caughtUp.privateBalance).toBe(parseEther("3"));
    await expect(client.collectPrivateAddress()).rejects.toThrow(/Nothing is waiting/);
    expect(calls.filter((c) => c.functionName === "nullifierSpent")).toEqual([]);
  });
});
