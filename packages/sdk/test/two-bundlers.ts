import { createWalletClient, decodeAbiParameters, http, keccak256, parseEther, toHex, type Address, type Hex } from "viem";
import type { PrivacyClient } from "../src/client.js";
import { MerkleTree } from "../src/merkle.js";
import { nullifierOf, type OwnedNote } from "../src/note.js";
import { bundlerSubmitter } from "../src/submitters.js";
import { TRANSACTION_ABI, type Transaction } from "../src/transaction.js";
import { account, fakeClient, notesFor, scanOf } from "./client-fakes.js";

// A chain and two ERC-4337 bundlers behind the real `bundlerSubmitter`, reached through a stubbed `fetch`. Only the
// network is replaced: the submitter's failover, the client's retry, the note selection, the transaction building and
// the wallet's EIP-712 signature are the real code.

export const PRIMARY = "https://primary.test/rpc";
export const FALLBACK = "https://fallback.test/rpc";

const NULLIFIER_ALREADY_SPENT = keccak256(toHex("NullifierAlreadySpent()")).slice(0, 10);
const UNKNOWN_ROOT = keccak256(toHex("UnknownRoot()")).slice(0, 10);

/** How the primary answers an `eth_sendUserOperation` it has taken and included. */
export type PrimaryAnswer = "ok" | "502" | "timeout";

export interface Payment {
  endpoint: string;
  recipient: Address;
  exitAmount: bigint;
  nullifiers: readonly bigint[];
}

export interface RpcRequest {
  url: string;
  method: string;
  tx?: Transaction;
  /** The operation as sent (sendUserOperation, estimateUserOperationGas). */
  op?: { callData: Hex; signature: Hex; preVerificationGas: Hex };
}

export const txOfSignature = (signature: Hex) => decodeAbiParameters([TRANSACTION_ABI, { type: "bytes" }], signature)[0] as unknown as Transaction;

/**
 * A chain whose vault marks nullifiers spent, and two bundlers in front of it. Each bundler simulates an operation as the
 * vault's validation does (`_check` refuses a spent nullifier with NullifierAlreadySpent, reported by the EntryPoint as
 * AA23) and includes it at once. The primary answers an operation it included as `primaryAnswer` says. Its first
 * `unknownRoot` gas estimates are refused with UnknownRoot, as the vault refuses a root replaced over an hour ago.
 */
export function twoBundlers(primaryAnswer: PrimaryAnswer, { unknownRoot = 0 }: { unknownRoot?: number } = {}) {
  const spent = new Set<bigint>();
  const payments: Payment[] = [];
  const requests: RpcRequest[] = [];
  const fetch = async (url: string, init: { body: string }) => {
    const { method, params } = JSON.parse(init.body) as { method: string; params: unknown[] };
    const ok = (result: unknown) => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 });
    const simulationRevert = (selector = NULLIFIER_ALREADY_SPENT) =>
      new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          error: { code: -32500, message: `UserOperation reverted during simulation with reason: AA23 reverted ${selector}` },
        }),
        { status: 200 },
      );
    const tx = method === "eth_sendUserOperation" || method === "eth_estimateUserOperationGas" ? txOfSignature((params[0] as { signature: Hex }).signature) : undefined;
    requests.push({ url, method, tx, op: tx ? (params[0] as RpcRequest["op"]) : undefined });
    if (method === "pimlico_getUserOperationGasPrice") return ok({ standard: { maxFeePerGas: "0x8f0d180", maxPriorityFeePerGas: "0x3e8" } });
    if (method === "eth_estimateUserOperationGas") {
      if (unknownRoot > 0) {
        unknownRoot--;
        return simulationRevert(UNKNOWN_ROOT);
      }
      if (tx!.nullifiers.some((nf) => spent.has(nf))) return simulationRevert();
      return ok({ preVerificationGas: "0x30d40", verificationGasLimit: "0x1", callGasLimit: "0x1" });
    }
    if (method === "eth_sendUserOperation") {
      if (tx!.nullifiers.some((nf) => spent.has(nf))) return simulationRevert();
      // Included: the nullifiers are spent and the exit is paid.
      for (const nf of tx!.nullifiers) spent.add(nf);
      payments.push({ endpoint: url, recipient: tx!.ext.recipient, exitAmount: tx!.exitAmount, nullifiers: tx!.nullifiers });
      if (url === PRIMARY && primaryAnswer === "502") return new Response("<html><body>502 Bad Gateway</body></html>", { status: 502 });
      // What fetch throws when the submitter's AbortSignal.timeout (30 s) fires, here at once rather than after 30 s.
      if (url === PRIMARY && primaryAnswer === "timeout") throw new DOMException("The operation was aborted due to timeout", "TimeoutError");
      return ok(`0x${(url === PRIMARY ? "a1" : "b2").repeat(32)}`);
    }
    if (method === "eth_getUserOperationReceipt") return ok({ success: true, receipt: { transactionHash: `0x${"cd".repeat(32)}` } });
    throw new Error(`unexpected bundler method ${method}`);
  };
  return { fetch, spent, payments, requests };
}

/**
 * An activated client on the fake chain of client-fakes.ts, holding three 10 BNB notes, sending through the real
 * `bundlerSubmitter` (primary and fallback). Its wallet is a real viem wallet on a local account; `signatures()` counts
 * the EIP-712 requests made to it, `rescans()` the reads of the vault's events.
 *
 * Stubbed, and why:
 * - the RPC (`fakePublicClient`): no chain runs here;
 * - the prover: a real proof is not needed for what is tested, and the bundlers here do not verify it;
 * - `rescan`: it stands for an event read that is up to date with the chain (`spent`), as the repository's own spend
 *   tests do; the real one would need a node serving the vault's logs.
 */
export function clientOnTwoBundlers(spent: Set<bigint>, wallet?: { signTypedData: (a: never) => Promise<Hex> }) {
  const { client, keys } = fakeClient();
  const tree = new MerkleTree();
  const notes: OwnedNote[] = notesFor(keys, tree, [parseEther("10"), parseEther("10"), parseEther("10")]);
  const real = createWalletClient({ account, transport: http("http://127.0.0.1:1") });
  let signatures = 0;
  let rescans = 0;
  const counting = new Proxy(real, {
    get(target, prop, receiver) {
      if (prop === "signTypedData") {
        return async (a: never) => {
          signatures++;
          return wallet ? wallet.signTypedData(a) : real.signTypedData(a);
        };
      }
      return Reflect.get(target, prop, receiver);
    },
  });
  Object.assign(client, {
    scan: scanOf(notes, tree),
    wallet: counting,
    submitter: bundlerSubmitter(PRIMARY, { fallbackUrl: FALLBACK }),
    rescan: async () => {
      rescans++;
      Object.assign(client, { scan: scanOf(notes.filter((n) => !spent.has(nullifierOf(n))), tree) });
    },
  });
  return { client: client as PrivacyClient, keys, notes, signatures: () => signatures, rescans: () => rescans };
}
