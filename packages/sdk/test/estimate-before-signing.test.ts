import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { encodeAbiParameters, parseEther, zeroAddress } from "viem";
import { initHash } from "../src/hash.js";
import { commitmentOf, nullifierOf } from "../src/note.js";
import { estimateTransaction, TRANSACTION_ABI, type Transaction } from "../src/transaction.js";
import { BOB, VAULT } from "./client-fakes.js";
import { clientOnTwoBundlers, PRIMARY, twoBundlers } from "./two-bundlers.js";

// What the bundler sees of a spend before the wallet is asked to sign (security review of 2026-12-03, R3). The gas
// estimate used to carry the spend's real nullifiers, commitments, note ciphertexts and recipient: a user who then
// refused to sign had still shown the bundler which notes they hold and whom they meant to pay, and the nullifiers
// linked that request to the notes' later spend, whichever bundler sent it. It now carries random ones of the same
// sizes, so the bundler's preVerificationGas (which depends on the operation's size) is the same.

beforeAll(async () => {
  await initHash();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const estimatesOf = (requests: ReturnType<typeof twoBundlers>["requests"]) => requests.filter((r) => r.method === "eth_estimateUserOperationGas");

describe("the gas estimate sent before the wallet is asked", () => {
  it("does not hand the bundler the nullifiers of notes the user then refuses to spend, nor the recipient", async () => {
    const bundlers = twoBundlers("ok");
    vi.stubGlobal("fetch", bundlers.fetch);
    const rejecting = { signTypedData: async () => Promise.reject(new Error("User rejected the request.")) };
    const { client, notes, signatures } = clientOnTwoBundlers(bundlers.spent, rejecting);

    await expect(client.unshield(parseEther("3"), BOB)).rejects.toThrow(/rejected/);
    expect(signatures()).toBe(1);
    expect(bundlers.payments).toHaveLength(0);

    const estimates = estimatesOf(bundlers.requests);
    expect(estimates.length).toBeGreaterThan(0);
    expect(estimates[0]!.url).toBe(PRIMARY);
    const mine = new Set([...notes.map(nullifierOf), ...notes.map(commitmentOf)]);
    expect(estimates.flatMap((r) => [...r.tx!.nullifiers, ...r.tx!.commitments]).filter((v) => mine.has(v))).toEqual([]);
    for (const r of estimates) expect(r.tx!.ext.recipient).not.toBe(BOB);
  }, 30_000);

  it("has the size, root and shape of the operation then sent, and none of its notes or ciphertexts", async () => {
    const bundlers = twoBundlers("ok");
    vi.stubGlobal("fetch", bundlers.fetch);
    const { client } = clientOnTwoBundlers(bundlers.spent);
    await client.unshield(parseEther("3"), BOB);

    const [estimate] = estimatesOf(bundlers.requests);
    const sent = bundlers.requests.find((r) => r.method === "eth_sendUserOperation")!;
    // The transaction's encoding is as long; the proof is a placeholder of the real proof's length (the fake prover here
    // returns a short one, so the operations themselves are not compared by length).
    const size = (t: Transaction) => encodeAbiParameters([TRANSACTION_ABI], [t as never]).length;
    expect(size(estimate!.tx!)).toBe(size(sent.tx!));
    // The call names the operation's first nullifier (and so does its nonce): a random one too, of the same length.
    expect(estimate!.op!.callData.length).toBe(sent.op!.callData.length);
    expect(estimate!.op!.callData).not.toBe(sent.op!.callData);
    const [e, s] = [estimate!.tx!, sent.tx!];
    expect(e.root).toBe(s.root);
    // The gas fee (and the BNB leaving with it) is the estimate's provisional one, as before.
    expect([e.exitAsset, e.ext.caller, e.ext.data]).toEqual([s.exitAsset, s.ext.caller, s.ext.data]);
    expect(e.nullifiers.filter((nf) => s.nullifiers.includes(nf))).toEqual([]);
    expect(e.commitments.filter((cm) => s.commitments.includes(cm))).toEqual([]);
    for (const k of ["ciphertext0", "ciphertext1", "ciphertext2", "ciphertext3"] as const) {
      expect(e.ext[k].length).toBe(s.ext[k].length);
      if (s.ext[k] !== "0x") expect(e.ext[k]).not.toBe(s.ext[k]);
    }
    expect(e.ext.recipient).not.toBe(s.ext.recipient);
  }, 30_000);
});

describe("estimateTransaction", () => {
  const tx = {
    root: 5n,
    nullifiers: [1n, 2n, 3n],
    commitments: [4n, 5n, 6n, 7n],
    exitAsset: zeroAddress,
    exitAmount: 9n,
    feeAmount: 0n,
    ext: { recipient: zeroAddress, caller: VAULT, gasFee: 1n, maxFeePerGas: 2n, data: "0x01", ciphertext0: "0xaabb", ciphertext1: "0x", ciphertext2: "0xcc", ciphertext3: "0x" },
  } as const;

  it("keeps a zero recipient (no exit) and the vault as recipient (a swap), which the vault's checks tell apart", () => {
    expect(estimateTransaction(tx, VAULT).ext.recipient).toBe(zeroAddress);
    expect(estimateTransaction({ ...tx, ext: { ...tx.ext, recipient: VAULT } }, VAULT).ext.recipient).toBe(VAULT);
  });

  it("keeps an empty ciphertext empty and every other one at its length", () => {
    const e = estimateTransaction(tx, VAULT);
    expect([e.ext.ciphertext0.length, e.ext.ciphertext1, e.ext.ciphertext2.length, e.ext.ciphertext3]).toEqual([6, "0x", 4, "0x"]);
  });
});
