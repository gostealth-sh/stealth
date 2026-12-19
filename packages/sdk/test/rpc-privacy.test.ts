import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { getAddress, parseEther } from "viem";
import { initHash } from "../src/hash.js";
import { MerkleTree } from "../src/merkle.js";
import { nullifierOf, type OwnedNote } from "../src/note.js";
import { privateAddressKeys } from "../src/private-address.js";
import type { ScanResult } from "../src/scanner.js";
import { account, BOB, fakeClient, notesFor, scanOf, type RecordedCall } from "./client-fakes.js";

// What the RPC node learns about a wallet's private activity. The client reads the chain through one public client,
// which also reads the owner's public balance: whatever else it asks there is tied to the owner's address and IP. So it
// reads the vault's events in bulk, and never asks about one of the wallet's notes or one of its recipients.

let nextScan: ScanResult[] = [];
vi.mock("../src/vault-sync.js", async (original) => ({
  ...(await original<typeof import("../src/vault-sync.js")>()),
  openVaultSync: () => ({ through: 0n, sync: async () => ({ results: nextScan, through: 0n, verified: true }), restore: async () => undefined, push: async () => "gap", everPaid: async () => [] }),
}));

beforeAll(async () => {
  await initHash();
});

beforeEach(() => {
  nextScan = [];
});

function withNotes() {
  const f = fakeClient();
  const tree = new MerkleTree();
  const notes: OwnedNote[] = notesFor(f.keys, tree, [parseEther("3"), parseEther("2")]);
  const inboxNotes = notesFor(privateAddressKeys(f.keys), tree, [parseEther("1")]);
  nextScan = [scanOf(notes, tree), scanOf(inboxNotes, tree)];
  return { ...f, notes, inboxNotes, tree };
}

/** Every argument of every call, as text: a nullifier or an address in any of them shows up here. */
const argsOf = (calls: RecordedCall[]) => JSON.stringify(calls.map((c) => c.args ?? null), (_, v) => (typeof v === "bigint" ? v.toString() : v)).toLowerCase();
const reads = (calls: RecordedCall[], fn: string) => calls.filter((c) => c.functionName === fn);

describe("spent notes", () => {
  it("refresh(owner) asks the owner's RPC nothing about the wallet's notes", async () => {
    const { client, calls, notes, inboxNotes } = withNotes();
    await client.refresh(account.address);
    // The same client is asked for the owner's public balance in the same refresh.
    expect(calls.some((c) => c.method === "getBalance" && c.address === account.address)).toBe(true);
    expect(reads(calls, "nullifierSpent")).toEqual([]);
    for (const n of [...notes, ...inboxNotes]) expect(argsOf(calls)).not.toContain(nullifierOf(n).toString());
  });

  it("a private spend does not ask the RPC about the nullifiers it is about to publish", async () => {
    const { client, calls, notes, sent } = withNotes();
    await client.refresh(account.address);
    calls.length = 0;
    await client.unshield(parseEther("1"), getAddress("0x00000000000000000000000000000000000000dd"));
    expect(sent).toHaveLength(1);
    expect(reads(calls, "nullifierSpent")).toEqual([]);
    for (const n of notes) expect(argsOf(calls)).not.toContain(nullifierOf(n).toString());
  });
});

describe("recipients", () => {
  it("send() takes the recipient's keys from the vault's registrations in bulk, not from keysOf(recipient)", async () => {
    const { client, calls, sent } = withNotes();
    await client.refresh(account.address);
    calls.length = 0;
    await client.send(BOB, parseEther("1"));
    expect(sent).toHaveLength(1);
    expect(reads(calls, "keysOf")).toEqual([]);
    expect(argsOf(calls)).not.toContain(BOB.slice(2).toLowerCase());
    // The registrations were read with no filter on their owner.
    expect(calls.filter((c) => c.method === "getLogs").every((c) => c.args === undefined)).toBe(true);
  });

  it("canReceive() names the address to no one", async () => {
    const { client, calls } = fakeClient();
    const carol = getAddress("0x00000000000000000000000000000000000ca401");
    expect(await client.canReceive(BOB)).toBe(true);
    expect(await client.canReceive(carol)).toBe(false);
    expect(reads(calls, "keysOf")).toEqual([]);
    expect(argsOf(calls)).not.toContain(BOB.slice(2).toLowerCase());
    expect(argsOf(calls)).not.toContain(carol.slice(2).toLowerCase());
  });

  it("send() refuses an address with no registered keys", async () => {
    const { client } = withNotes();
    await client.refresh(account.address);
    await expect(client.send(getAddress("0x00000000000000000000000000000000000ca401"), parseEther("1"))).rejects.toThrow(/not activated privacy/);
  });
});
