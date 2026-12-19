import { parseAbi, type Account, type Address, type Chain, type Hex, type PublicClient, type Transport, type WalletClient } from "viem";
import type { GasPrice, ReceiptLog, Submitter } from "./client.js";
import { DEFAULT_VERIFICATION_GAS, ENTRY_POINT_V08, preVerificationGasFor, type GasParams, type PackedUserOperation } from "./userop.js";

function rpcOp(op: PackedUserOperation, g: GasParams) {
  const hex = (v: bigint) => `0x${v.toString(16)}`;
  return {
    sender: op.sender,
    nonce: hex(op.nonce),
    callData: op.callData,
    callGasLimit: hex(g.callGasLimit),
    verificationGasLimit: hex(g.verificationGasLimit),
    preVerificationGas: hex(g.preVerificationGas),
    maxFeePerGas: hex(g.maxFeePerGas),
    maxPriorityFeePerGas: hex(g.maxPriorityFeePerGas),
    signature: op.signature,
  };
}

/**
 * An ERC-4337 bundler that speaks Pimlico's RPC: Alto, Pimlico's open-source bundler, which runs as our own instance
 * on BNB Chain, or Pimlico's hosted service, which serves BNB Chain with EntryPoint v0.8. The URL comes from the app. Prices come from
 * `pimlico_getUserOperationGasPrice`.
 * The verification gas is set here rather than estimated: a placeholder proof fails early, so the bundler would
 * estimate far less than a real proof uses. Only preVerificationGas (calldata and L1 data) comes from the bundler, plus
 * 10% and capped at the vault's MAX_PRE_VERIFICATION_GAS; an estimate above that cap is refused (`preVerificationGasFor`).
 * Every margin here raises the user's gas fee: the proof must pay for the operation's maximum cost. So they are
 * kept small, and an operation priced too low is simply not included, which costs nothing.
 */
/** How long the fallback bundler is used after the first one refused at its gateway or could not be reached. */
export const PRIMARY_RETRY_MS = 60_000;

/**
 * How long the bundler's gas price is reused. The proof binds the price (ExtData.maxFeePerGas), so a price kept too long
 * could fall below what the bundler takes; BNB Chain's price moves little in seconds.
 */
export const PRICE_TTL_MS = 15_000;

/** How long the bundler's preVerificationGas for one shape of operation is reused. */
export const ESTIMATE_TTL_MS = 60_000;

/** How often the receipt of a sent operation is asked for, at first, and for how long that pace lasts. */
export const RECEIPT_POLL_MS = 400;
export const RECEIPT_FAST_FOR_MS = 10_000;

/**
 * How often a transaction's receipt is read while waiting for it: viem's default is 4 s, about nine of BNB Chain's
 * 0.45-second blocks lost in the wait. For `waitForTransactionReceipt`'s `pollingInterval`.
 */
export const TX_RECEIPT_POLL_MS = 250;

/** How long one bundler request may take, answer included, before it counts as unreachable. */
const REQUEST_TIMEOUT_MS = 30_000;

/**
 * The JSON-RPC errors (ERC-7769) by which a bundler refuses an operation for its own validation rules rather than for
 * what the operation does: a banned opcode or storage access (ERC-7562, -32502), the sender's reputation (-32504), its
 * stake (-32505). The vault breaks some of those rules by design: its validation runs the whole transaction, which reads
 * the block's time (exits, swaps, the replaced root's stamp), and every user's operation has the vault as its sender. Our
 * bundler runs with those rules off (services/bundler/README.md, "Safe mode off"), so the first endpoint's refusal for
 * one of them sends that request to the fallback. It does not leave the first endpoint for the next requests: the
 * refusal is about one operation, not about the endpoint.
 */
export const RULE_REFUSALS: readonly number[] = [-32502, -32504, -32505];

export function bundlerSubmitter(
  bundlerUrl: string,
  opts: {
    entryPoint?: Address;
    verificationGasLimit?: bigint;
    fallbackUrl?: string;
    /**
     * Extra headers for every call. Outside a browser, `origin` lets a script use a key limited to the app's origins
     * (Pimlico's); a browser sets its own and ignores this one.
     */
    headers?: Record<string, string>;
  } = {},
): Submitter {
  const entryPoint = opts.entryPoint ?? ENTRY_POINT_V08;
  // Until when the first endpoint is left for the fallback, after it refused at its gateway or could not be reached.
  let primaryDownUntil = 0;
  type Body<T> = { result?: T; error?: string | { message?: string; code?: number }; message?: string };
  // A request that times out throws like one that cannot be reached, so it fails over the same way: a bundler that
  // takes the connection and never answers must not hang the spend.
  const call = async <T>(to: string, method: string, params: unknown[]) => {
    const signal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
    const res = await fetch(to, {
      method: "POST",
      headers: { ...opts.headers, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal,
    });
    const body = await res.json().catch((e: unknown) => {
      if (signal.aborted) throw e;
      return {};
    });
    return { res, body: body as Body<T> };
  };
  // The result and the endpoint that gave it.
  const rpcAt = async <T>(method: string, params: unknown[], prefer?: string): Promise<{ result: T; from: string }> => {
    // The first endpoint, unless it failed less than a minute ago; the other one is tried when the chosen one fails.
    // Never stuck on the fallback: one refusal by the first, a passing hiccup, must not route a whole session to a
    // fallback that may itself be down. `prefer` asks a given endpoint first instead, with the same move on failure.
    const fallback = opts.fallbackUrl;
    const first = prefer ?? (fallback !== undefined && Date.now() < primaryDownUntil ? fallback : bundlerUrl);
    const other = fallback === undefined ? undefined : first === bundlerUrl ? fallback : bundlerUrl;
    const failed = (to: string) => {
      if (to === bundlerUrl) primaryDownUntil = Date.now() + PRIMARY_RETRY_MS;
    };
    let from = first;
    const switched = async () => {
      failed(first);
      from = other!;
      const r = await call<T>(other!, method, params);
      // The first endpoint answered again while the fallback was in use: back to it from now on.
      if (other === bundlerUrl) primaryDownUntil = 0;
      return r;
    };
    let res: Response;
    let body: Body<T>;
    try {
      ({ res, body } = await call<T>(first, method, params));
    } catch (e) {
      // Not reached at all (network, DNS, TLS, timeout): the same move to the other endpoint as a gateway refusal. An
      // operation the first bundler did take is not run twice: the vault's nonce lets only one copy through.
      if (other === undefined) throw e;
      ({ res, body } = await switched());
    }
    // A gateway refusal is plain HTTP, not JSON-RPC: an origin outside the API key's allowlist, a key out of credits,
    // a rate limit. It says nothing about the operation, so the other endpoint is asked, if there is one. A JSON-RPC
    // error is the bundler's answer about the operation and is kept.
    if (!res.ok && typeof body.error !== "object" && other !== undefined) {
      ({ res, body } = await switched());
    }
    // The first endpoint refused the operation for a validation rule the vault breaks by design: the fallback, which
    // runs without those rules, is asked instead, for this request only.
    if (from === bundlerUrl && other !== undefined && typeof body.error === "object" && RULE_REFUSALS.includes(body.error.code ?? 0)) {
      from = other;
      ({ res, body } = await call<T>(other, method, params));
    }
    // A JSON-RPC error carries { error: { message } }; a gateway refusal { statusCode, error: "Forbidden", message }.
    // Both must reach the user with their message.
    if (body.error !== undefined || !res.ok) {
      const detail =
        typeof body.error === "object" ? (body.error.message ?? `error ${body.error.code}`) : (body.message ?? body.error ?? `HTTP ${res.status}`);
      throw new Error(`bundler ${method}: ${detail}`);
    }
    return { result: body.result as T, from };
  };
  const rpc = async <T>(method: string, params: unknown[]): Promise<T> => (await rpcAt<T>(method, params)).result;

  // The bundler's standard price as it is: it already sits above the base fee, and the gas fee is the gas limits times
  // this price, so a further margin would only make every operation dearer. Kept for PRICE_TTL_MS: the forms ask for it
  // while the user types (estimateGasFee), so the action that follows finds it ready instead of asking again.
  let price: { at: number; value: Promise<GasPrice> } | undefined;
  const gasPrice = (): Promise<GasPrice> => {
    if (price && Date.now() - price.at < PRICE_TTL_MS) return price.value;
    const value = rpc<{ standard: { maxFeePerGas: Hex; maxPriorityFeePerGas: Hex } }>("pimlico_getUserOperationGasPrice", []).then((p) => ({
      maxFeePerGas: BigInt(p.standard.maxFeePerGas),
      maxPriorityFeePerGas: BigInt(p.standard.maxPriorityFeePerGas),
    }));
    const entry = { at: Date.now(), value };
    price = entry;
    // A failed request is not kept: the next call asks again.
    value.catch(() => {
      if (price === entry) price = undefined;
    });
    return value;
  };

  // The bundler's preVerificationGas depends on the operation's size, which is the same for every operation of one
  // shape (a fixed-size proof and ciphertexts): the estimate of a shape is kept for ESTIMATE_TTL_MS.
  const estimates = new Map<string, { at: number; preVerificationGas: bigint }>();

  return {
    gasPrice,
    async estimate(op, provisional) {
      const shape = `${op.callData.length}:${op.signature.length}:${provisional.callGasLimit}`;
      const kept = estimates.get(shape);
      let preVerificationGas: bigint;
      if (kept && Date.now() - kept.at < ESTIMATE_TTL_MS) {
        preVerificationGas = kept.preVerificationGas;
      } else {
        // `op` carries a placeholder proof, which the vault reports as a failed signature, and zero prices, so it needs
        // no prefund (ERC-4337 lets estimation leave prices at zero).
        const est = await rpc<{ preVerificationGas: Hex }>("eth_estimateUserOperationGas", [
          rpcOp(op, { ...provisional, maxFeePerGas: 0n, maxPriorityFeePerGas: 0n }),
          entryPoint,
        ]);
        preVerificationGas = preVerificationGasFor(BigInt(est.preVerificationGas));
        estimates.set(shape, { at: Date.now(), preVerificationGas });
      }
      return {
        verificationGasLimit: opts.verificationGasLimit ?? DEFAULT_VERIFICATION_GAS,
        callGasLimit: provisional.callGasLimit,
        preVerificationGas,
      };
    },
    async send(op, gas) {
      const { result: opHash, from } = await rpcAt<Hex>("eth_sendUserOperation", [rpcOp(op, gas), entryPoint]);
      // The bundler has the receipt within a block or two of BNB Chain's 0.45-second blocks after it took the operation:
      // polls every RECEIPT_POLL_MS for the first RECEIPT_FAST_FOR_MS, then every 2 s, so that a confirmation shows at
      // once without spending a bundler request every few hundred milliseconds for two minutes. Each poll asks the
      // endpoint that took the operation: a bundler may know the receipts of its own operations only.
      for (let waited = 0; waited < 120_000; ) {
        const delay = waited < RECEIPT_FAST_FOR_MS ? RECEIPT_POLL_MS : 2_000;
        await new Promise((r) => setTimeout(r, delay));
        waited += delay;
        const { result: receipt } = await rpcAt<{ success: boolean; logs?: ReceiptLog[]; receipt: { transactionHash: Hex; logs?: ReceiptLog[] } } | null>(
          "eth_getUserOperationReceipt",
          [opHash],
          from,
        );
        if (!receipt) continue;
        const sent = { transactionHash: receipt.receipt.transactionHash, success: receipt.success };
        // The operation's own logs and the whole transaction's: a swap's end is told apart by its id in either.
        if (!receipt.logs && !receipt.receipt.logs) return sent;
        return { ...sent, logs: [...(receipt.logs ?? []), ...(receipt.receipt.logs ?? [])] };
      }
      throw new Error(`user operation ${opHash} not included after 2 minutes`);
    },
  };
}

/**
 * BNB Chain's cap on one transaction's gas (EIP-7825, BEP-652): a transaction asking more is refused before it is mined.
 */
export const TX_GAS_CAP = 16_777_216n;

/**
 * The gas limit of a direct `handleOps`: an operation needs at most its verification, call and preVerification gas
 * (about 8.1M with the SDK's defaults and a swap's call) plus the EntryPoint's own work, and the limit stays under
 * TX_GAS_CAP with room to spare.
 */
export const HANDLE_OPS_GAS = 15_000_000n;

const entryPointAbi = parseAbi([
  "struct PackedUserOperation { address sender; uint256 nonce; bytes initCode; bytes callData; bytes32 accountGasLimits; uint256 preVerificationGas; bytes32 gasFees; bytes paymasterAndData; bytes signature; }",
  "function handleOps(PackedUserOperation[] ops, address beneficiary)",
]);

/**
 * Calls EntryPoint.handleOps directly from `wallet`, which is refunded the gas out of the operation's gas fee. No
 * external service, but the wallet's address is the transaction sender: use it for tests, or knowingly as a fallback
 * that gives up privacy. `gas` fixes the limits and price, so the gas fee each operation carries.
 */
export function directSubmitter(
  publicClient: PublicClient,
  wallet: WalletClient<Transport, Chain, Account>,
  gas: GasParams,
  entryPoint: Address = ENTRY_POINT_V08,
): Submitter {
  return {
    async gasPrice() {
      return { maxFeePerGas: gas.maxFeePerGas, maxPriorityFeePerGas: gas.maxPriorityFeePerGas };
    },
    async estimate(_op, provisional) {
      return {
        verificationGasLimit: gas.verificationGasLimit,
        callGasLimit: provisional.callGasLimit > gas.callGasLimit ? provisional.callGasLimit : gas.callGasLimit,
        preVerificationGas: gas.preVerificationGas,
      };
    },
    async send(op) {
      const hash = await wallet.writeContract({
        address: entryPoint,
        abi: entryPointAbi,
        functionName: "handleOps",
        args: [[op], wallet.account.address],
        gas: HANDLE_OPS_GAS,
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash, pollingInterval: TX_RECEIPT_POLL_MS });
      return { transactionHash: hash, success: receipt.status === "success", logs: receipt.logs };
    },
  };
}
