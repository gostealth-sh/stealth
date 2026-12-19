import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { keccak256, parseEther, toHex, type Hex } from "viem";
import { isSpendOutcomeUnknown, SpendOutcomeUnknown } from "../src/errors.js";
import { initHash } from "../src/hash.js";
import { MerkleTree } from "../src/merkle.js";
import { BOB, fakeClient, notesFor, scanOf } from "./client-fakes.js";
import { clientOnTwoBundlers, FALLBACK, PRIMARY, twoBundlers, type PrimaryAnswer } from "./two-bundlers.js";

// One payment for one signature, whatever the bundlers answer after the operation was sent.
//
// The failure this guards against (security review of 2026-12-03, R1): the primary bundler includes the operation, then
// answers a gateway error or times out. The submitter sends the same operation to the fallback, which refuses it with
// NullifierAlreadySpent, since its notes are spent now. The client used to take that refusal for a stale scan, build a
// second spend from the remaining notes, have it signed and send it: the recipient was paid twice. Now a try whose wallet
// was asked to sign is never built or signed again; a failure after the send is checked against the vault's events, and
// a spend whose notes are all spent ends as `SpendOutcomeUnknown`, which the app shows as pending.

beforeAll(async () => {
  await initHash();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

async function unshieldThrough(answer: PrimaryAnswer, opts: { unknownRoot?: number } = {}) {
  const bundlers = twoBundlers(answer, opts);
  vi.stubGlobal("fetch", bundlers.fetch);
  const { client, signatures, rescans } = clientOnTwoBundlers(bundlers.spent);
  const outcome = await client.unshield(parseEther("3"), BOB).then(
    (r) => ({ ok: true as const, r }),
    (e: unknown) => ({ ok: false as const, e }),
  );
  return { ...bundlers, signatures: signatures(), rescans: rescans(), outcome };
}

describe("a spend the primary bundler includes and answers", () => {
  it("one payment, one signature", async () => {
    const { payments, signatures, outcome } = await unshieldThrough("ok");
    expect(outcome.ok).toBe(true);
    expect(payments).toHaveLength(1);
    expect(signatures).toBe(1);
  }, 30_000);
});

describe.each([
  ["answers 502 Bad Gateway", "502"],
  ["times out", "timeout"],
] as const)("a spend the primary bundler includes, then %s", (_, answer) => {
  it("pays once: the same operation goes to the fallback, which refuses it, and no second spend is built", async () => {
    const { payments, requests } = await unshieldThrough(answer);
    const sends = requests.filter((r) => r.method === "eth_sendUserOperation");
    // The one operation, sent to the primary and then, unchanged, to the fallback.
    expect(sends.map((r) => r.url)).toEqual([PRIMARY, FALLBACK]);
    expect(sends[1]!.tx).toEqual(sends[0]!.tx);
    expect(payments).toHaveLength(1);
    expect(payments[0]!.endpoint).toBe(PRIMARY);
    expect(payments[0]!.recipient).toBe(BOB);
  }, 30_000);

  it("asks the wallet for one signature only", async () => {
    const { signatures } = await unshieldThrough(answer);
    expect(signatures).toBe(1);
  }, 30_000);

  it("reads the vault's events again and ends as an outcome unknown, not as a failure", async () => {
    const { outcome, rescans } = await unshieldThrough(answer);
    expect(outcome.ok).toBe(false);
    const e = (outcome as { e: unknown }).e;
    expect(e).toBeInstanceOf(SpendOutcomeUnknown);
    expect(isSpendOutcomeUnknown(e)).toBe(true);
    expect(rescans).toBe(1);
  }, 30_000);
});

describe("a spend refused before the wallet was asked to sign", () => {
  it("is still tried again once after the events are read again, with one signature", async () => {
    // The estimate is refused with UnknownRoot: the scan's root went out of the vault's hour, nothing was signed.
    const { payments, signatures, rescans, outcome } = await unshieldThrough("ok", { unknownRoot: 1 });
    expect(outcome.ok).toBe(true);
    expect(rescans).toBe(1);
    expect(signatures).toBe(1);
    expect(payments).toHaveLength(1);
  }, 30_000);
});

describe("a send the bundler refuses while the events show its notes unspent", () => {
  it("surfaces the refusal, after one signature, and never asks the vault about the notes", async () => {
    const { client, keys, calls } = fakeClient();
    const tree = new MerkleTree();
    const notes = notesFor(keys, tree, [parseEther("10"), parseEther("10")]);
    let rescans = 0;
    let signatures = 0;
    const wallet = (client as unknown as { wallet: { signTypedData: (a: never) => Promise<Hex> } }).wallet;
    const sign = wallet.signTypedData.bind(wallet);
    const selector = keccak256(toHex("NullifierAlreadySpent()")).slice(0, 10);
    Object.assign(client, {
      scan: scanOf(notes, tree),
      // The events read again: they still show every note unspent.
      rescan: async () => {
        rescans++;
      },
      wallet: { ...wallet, signTypedData: async (a: never) => (signatures++, sign(a)) },
      submitter: {
        ...client.submitter,
        send: async () => {
          throw new Error(`bundler eth_sendUserOperation: UserOperation reverted during simulation with reason: AA23 reverted ${selector}`);
        },
      },
    });
    const error = await client.unshield(parseEther("3"), BOB).then(
      () => undefined,
      (e: Error) => e,
    );
    expect(error).toBeDefined();
    expect(isSpendOutcomeUnknown(error)).toBe(false);
    expect(error!.message).toMatch(/spent already.*history/);
    expect(signatures).toBe(1);
    expect(rescans).toBe(1);
    expect(calls.filter((c) => c.functionName === "nullifierSpent")).toEqual([]);
  }, 30_000);
});
