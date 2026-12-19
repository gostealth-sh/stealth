import { beforeAll, describe, expect, it } from "vitest";
import { decodeAbiParameters, parseEther } from "viem";
import { isSpendOutcomeUnknown } from "../src/errors.js";
import { initHash } from "../src/hash.js";
import { MerkleTree } from "../src/merkle.js";
import { nullifierOf } from "../src/note.js";
import { TRANSACTION_ABI, type Transaction } from "../src/transaction.js";
import { BOB, fakeClient, notesFor, scanOf } from "./client-fakes.js";

// Two spends started at once on one client (an MCP agent calling two tools, an SDK user with Promise.all) used to pick
// the same notes: the second was signed and sent, refused for a spent nullifier, and then, its notes shown spent by the
// first, reported as `SpendOutcomeUnknown` ("most likely went through") although it never did. A client now runs its
// spends one after the other: the second picks its notes once the first has ended.

beforeAll(async () => {
  await initHash();
});

/** A client holding four notes of 10 BNB, whose bundler marks what it takes spent, and whose event reads follow the chain. */
function clientWithFourNotes() {
  const { client, keys, chain, sent } = fakeClient();
  const tree = new MerkleTree();
  const notes = notesFor(keys, tree, [parseEther("10"), parseEther("10"), parseEther("10"), parseEther("10")]);
  const send = client.submitter.send.bind(client.submitter);
  let signatures = 0;
  const wallet = (client as unknown as { wallet: { signTypedData: (a: never) => Promise<`0x${string}`> } }).wallet;
  const sign = wallet.signTypedData.bind(wallet);
  Object.assign(client, {
    scan: scanOf(notes, tree),
    wallet: { ...wallet, signTypedData: async (a: never) => (signatures++, sign(a)) },
    // The events read again show what the chain spent.
    rescan: async () => {
      Object.assign(client, { scan: scanOf(notes.filter((n) => !chain.chainSpent.has(nullifierOf(n))), tree) });
    },
    submitter: {
      ...client.submitter,
      send: async (...args: Parameters<typeof send>) => {
        // The operation takes a moment to land, as a real one does: long enough for another spend to be prepared.
        await new Promise((resolve) => setTimeout(resolve, 50));
        const r = await send(...args);
        const [tx] = decodeAbiParameters([TRANSACTION_ABI, { type: "bytes" }], args[0].signature) as unknown as [Transaction];
        for (const nf of tx.nullifiers) chain.chainSpent.add(nf);
        return r;
      },
    },
  });
  return { client, sent, signatures: () => signatures };
}

const settle = <T>(p: Promise<T>) =>
  p.then(
    (r) => ({ ok: true as const, r }),
    (e: unknown) => ({ ok: false as const, e }),
  );

describe("two spends started at once on one client", () => {
  it("both go through, one after the other, from different notes", async () => {
    const { client, sent, signatures } = clientWithFourNotes();
    const [a, b] = await Promise.all([settle(client.unshield(parseEther("3"), BOB)), settle(client.unshield(parseEther("3"), BOB))]);
    for (const o of [a, b]) {
      if (!o.ok) expect.fail(`a spend failed: ${o.e instanceof Error ? o.e.message : String(o.e)}`);
    }
    expect(sent).toHaveLength(2);
    expect(signatures()).toBe(2);
    const spent = sent.map((s) => (decodeAbiParameters([TRANSACTION_ABI, { type: "bytes" }], s.op.signature) as unknown as [Transaction])[0].nullifiers);
    const real = (n: readonly bigint[]) => n.slice(0, 2);
    expect(real(spent[0]!).some((nf) => real(spent[1]!).includes(nf))).toBe(false);
  }, 30_000);

  it("never reports a spend that did not go through as one that may have", async () => {
    const { client } = clientWithFourNotes();
    const outcomes = await Promise.all([
      settle(client.unshield(parseEther("3"), BOB)),
      settle(client.mergeNotes()),
      settle(client.unshield(parseEther("1"), BOB)),
    ]);
    for (const o of outcomes) if (!o.ok) expect(isSpendOutcomeUnknown(o.e)).toBe(false);
  }, 30_000);

  it("a spend that fails does not hold up the next one", async () => {
    const { client, sent } = clientWithFourNotes();
    const [a, b] = await Promise.all([settle(client.unshield(parseEther("1000"), BOB)), settle(client.unshield(parseEther("3"), BOB))]);
    expect(a.ok).toBe(false);
    expect(b.ok).toBe(true);
    expect(sent).toHaveLength(1);
  }, 30_000);
});
