import { afterEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import {
  bundlerSubmitter,
  ESTIMATE_TTL_MS,
  PRICE_TTL_MS,
  PRIMARY_RETRY_MS,
  RECEIPT_FAST_FOR_MS,
  RECEIPT_POLL_MS,
  RULE_REFUSALS,
  HANDLE_OPS_GAS,
  TX_GAS_CAP,
} from "../src/submitters.js";
import {
  DEFAULT_PRE_VERIFICATION_GAS,
  DEFAULT_VERIFICATION_GAS,
  MAX_PRE_VERIFICATION_GAS,
  preVerificationGasFor,
  SWAP_CALL_GAS,
  type GasParams,
  type PackedUserOperation,
} from "../src/userop.js";

function respond(status: number, body: unknown) {
  vi.stubGlobal("fetch", async () => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } }));
}

describe("bundlerSubmitter errors", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows a JSON-RPC error's message", async () => {
    respond(200, { jsonrpc: "2.0", id: 1, error: { code: -32500, message: "AA23 reverted" } });
    await expect(bundlerSubmitter("https://bundler.test").gasPrice!()).rejects.toThrow("bundler pimlico_getUserOperationGasPrice: AA23 reverted");
  });

  it("shows a gateway refusal's message, such as an origin not on the API key's allowlist", async () => {
    respond(403, { statusCode: 403, error: "Forbidden", message: "Origin is not whitelisted" });
    await expect(bundlerSubmitter("https://bundler.test").gasPrice!()).rejects.toThrow("Origin is not whitelisted");
  });

  it("falls back to the HTTP status when the body says nothing", async () => {
    vi.stubGlobal("fetch", async () => new Response("<html>bad gateway</html>", { status: 502 }));
    await expect(bundlerSubmitter("https://bundler.test").gasPrice!()).rejects.toThrow("HTTP 502");
  });

  it("moves to the fallback endpoint when the keyed one refuses the request, and stays there", async () => {
    const seen: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      seen.push(url);
      return url.includes("keyed")
        ? new Response(JSON.stringify({ statusCode: 403, error: "Forbidden", message: "Origin is not whitelisted" }), { status: 403 })
        : new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { standard: { maxFeePerGas: "0x4", maxPriorityFeePerGas: "0x1" } } }));
    });
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const s = bundlerSubmitter("https://keyed.test", { fallbackUrl: "https://public.test" });
      expect((await s.gasPrice!()).maxFeePerGas).toBe(4n);
      // The price is kept for PRICE_TTL_MS: past it, the next request still goes to the fallback (within its minute).
      vi.advanceTimersByTime(PRICE_TTL_MS);
      await s.gasPrice!();
      expect(seen).toEqual(["https://keyed.test", "https://public.test", "https://public.test"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("moves to the fallback endpoint when the keyed one cannot be reached", async () => {
    const seen: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      seen.push(url);
      if (url.includes("keyed")) throw new TypeError("fetch failed");
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { standard: { maxFeePerGas: "0x4", maxPriorityFeePerGas: "0x1" } } }));
    });
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const s = bundlerSubmitter("https://keyed.test", { fallbackUrl: "https://public.test" });
      expect((await s.gasPrice!()).maxFeePerGas).toBe(4n);
      // The price is kept for PRICE_TTL_MS: past it, the next request still goes to the fallback (within its minute).
      vi.advanceTimersByTime(PRICE_TTL_MS);
      await s.gasPrice!();
      expect(seen).toEqual(["https://keyed.test", "https://public.test", "https://public.test"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("goes back to the keyed endpoint a minute after it refused, instead of staying on the fallback", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const seen: string[] = [];
      let refuse = true;
      vi.stubGlobal("fetch", async (url: string) => {
        seen.push(url);
        if (url.includes("keyed") && refuse) return new Response(JSON.stringify({ statusCode: 429, error: "Too Many Requests", message: "slow down" }), { status: 429 });
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { standard: { maxFeePerGas: "0x4", maxPriorityFeePerGas: "0x1" } } }));
      });
      const s = bundlerSubmitter("https://keyed.test", { fallbackUrl: "https://public.test" });
      await s.gasPrice!();
      refuse = false;
      vi.advanceTimersByTime(PRIMARY_RETRY_MS - 1);
      await s.gasPrice!();
      // Past the price cache too, so that the request is made.
      vi.advanceTimersByTime(PRICE_TTL_MS);
      await s.gasPrice!();
      expect(seen).toEqual(["https://keyed.test", "https://public.test", "https://public.test", "https://keyed.test"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("asks the keyed endpoint again when the fallback in use cannot be reached", async () => {
    const seen: string[] = [];
    let keyedUp = false;
    vi.stubGlobal("fetch", async (url: string) => {
      seen.push(url);
      if (url.includes("public")) throw new TypeError("fetch failed");
      if (!keyedUp) return new Response(JSON.stringify({ statusCode: 503, error: "Unavailable", message: "down" }), { status: 503 });
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { standard: { maxFeePerGas: "0x4", maxPriorityFeePerGas: "0x1" } } }));
    });
    const s = bundlerSubmitter("https://keyed.test", { fallbackUrl: "https://public.test" });
    await expect(s.gasPrice!()).rejects.toThrow("fetch failed");
    keyedUp = true;
    expect((await s.gasPrice!()).maxFeePerGas).toBe(4n);
    expect(seen).toEqual(["https://keyed.test", "https://public.test", "https://public.test", "https://keyed.test"]);
  });

  it("bounds each bundler request with a timeout (an AbortSignal on the fetch)", async () => {
    const signals: (AbortSignal | null | undefined)[] = [];
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      signals.push(init.signal);
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { standard: { maxFeePerGas: "0x4", maxPriorityFeePerGas: "0x1" } } }));
    });
    await bundlerSubmitter("https://keyed.test").gasPrice!();
    expect(signals[0]).toBeInstanceOf(AbortSignal);
  });

  it("moves to the fallback endpoint when the keyed one times out", async () => {
    const seen: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      seen.push(url);
      if (url.includes("keyed")) throw new DOMException("The operation was aborted due to timeout", "TimeoutError");
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { standard: { maxFeePerGas: "0x4", maxPriorityFeePerGas: "0x1" } } }));
    });
    const s = bundlerSubmitter("https://keyed.test", { fallbackUrl: "https://public.test" });
    expect((await s.gasPrice!()).maxFeePerGas).toBe(4n);
    expect(seen).toEqual(["https://keyed.test", "https://public.test"]);
  });

  it("sends the extra headers, such as the app's origin a script needs for a keyed bundler", async () => {
    const sent: Record<string, string>[] = [];
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      sent.push(init.headers as Record<string, string>);
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { standard: { maxFeePerGas: "0x4", maxPriorityFeePerGas: "0x1" } } }));
    });
    await bundlerSubmitter("https://keyed.test", { headers: { origin: "https://gostealth.sh" } }).gasPrice!();
    expect(sent[0]).toEqual({ origin: "https://gostealth.sh", "content-type": "application/json" });
  });

  it("reports a network failure as it is when there is no fallback", async () => {
    vi.stubGlobal("fetch", async () => {
      throw new TypeError("fetch failed");
    });
    await expect(bundlerSubmitter("https://bundler.test").gasPrice!()).rejects.toThrow("fetch failed");
  });

  it("keeps the bundler's JSON-RPC answer about the operation, without a fallback", async () => {
    const seen: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      seen.push(url);
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32500, message: "AA23 reverted" } }));
    });
    await expect(bundlerSubmitter("https://keyed.test", { fallbackUrl: "https://public.test" }).gasPrice!()).rejects.toThrow("AA23 reverted");
    expect(seen).toEqual(["https://keyed.test"]);
  });
});

const OP: PackedUserOperation = {
  sender: "0x00000000000000000000000000000000000000aa",
  nonce: 1n,
  initCode: "0x",
  callData: "0x",
  accountGasLimits: `0x${"00".repeat(32)}`,
  preVerificationGas: 1n,
  gasFees: `0x${"00".repeat(32)}`,
  paymasterAndData: "0x",
  signature: "0x",
};
const GAS: GasParams = { verificationGasLimit: 1n, callGasLimit: 1n, preVerificationGas: 1n, maxFeePerGas: 1n, maxPriorityFeePerGas: 0n };
const OP_HASH = `0x${"ab".repeat(32)}`;
const TX_HASH = `0x${"cd".repeat(32)}`;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

describe("bundlerSubmitter receipts", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("polls the receipt from the endpoint that accepted the operation, even after the primary's retry window", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "Date"] });
    const start = Date.now();
    const receiptPolls: string[] = [];
    vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
      const { method } = JSON.parse(init.body as string) as { method: string };
      const primary = url.includes("primary");
      if (method === "eth_sendUserOperation") {
        // The primary refuses at its gateway; the fallback takes the operation.
        return primary ? json({ statusCode: 429, error: "Too Many Requests", message: "slow down" }, 429) : json({ jsonrpc: "2.0", id: 1, result: OP_HASH });
      }
      receiptPolls.push(primary ? "primary" : "fallback");
      // Only the fallback knows the operation; it is mined 70 s after it was sent (slow inclusion).
      if (primary || Date.now() - start < 70_000) return json({ jsonrpc: "2.0", id: 1, result: null });
      return json({ jsonrpc: "2.0", id: 1, result: { success: true, receipt: { transactionHash: TX_HASH } } });
    });
    const s = bundlerSubmitter("https://primary.test", { fallbackUrl: "https://fallback.test" });
    const sending = s.send(OP, GAS).then(
      (r) => ({ ok: true as const, r }),
      (e: unknown) => ({ ok: false as const, e }),
    );
    await vi.advanceTimersByTimeAsync(130_000);
    const outcome = await sending;
    expect(receiptPolls.filter((p) => p === "primary")).toEqual([]);
    expect(outcome).toEqual({ ok: true, r: { transactionHash: TX_HASH, success: true } });
  });

  it("sends an operation the keyed bundler refuses for a validation rule to the fallback, and asks the keyed one first again next time", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    for (const code of RULE_REFUSALS) {
      const calls: string[] = [];
      vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
        const { method } = JSON.parse(init.body as string) as { method: string };
        const where = url.includes("keyed") ? "keyed" : "public";
        calls.push(`${where} ${method}`);
        // The keyed bundler enforces ERC-7562: the vault's validation reads the block's time.
        if (where === "keyed") return json({ jsonrpc: "2.0", id: 1, error: { code, message: "account uses banned opcode: TIMESTAMP" } });
        if (method === "eth_sendUserOperation") return json({ jsonrpc: "2.0", id: 1, result: OP_HASH });
        return json({ jsonrpc: "2.0", id: 1, result: { success: true, receipt: { transactionHash: TX_HASH } } });
      });
      const s = bundlerSubmitter("https://keyed.test", { fallbackUrl: "https://public.test" });
      for (let i = 0; i < 2; i++) {
        const sending = s.send(OP, GAS);
        await vi.advanceTimersByTimeAsync(2_000);
        expect(await sending).toEqual({ transactionHash: TX_HASH, success: true });
      }
      // Each operation is offered to the keyed bundler first, then sent through ours; ours is polled for its receipt.
      const once = ["keyed eth_sendUserOperation", "public eth_sendUserOperation", "public eth_getUserOperationReceipt"];
      expect(calls).toEqual([...once, ...once]);
    }
  });

  it("sees a receipt within one fast poll, and slows its polls after the first seconds", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    let polls = 0;
    let minedAfterPolls = 1;
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      const { method } = JSON.parse(init.body as string) as { method: string };
      if (method === "eth_sendUserOperation") return json({ jsonrpc: "2.0", id: 1, result: OP_HASH });
      polls++;
      const mined = polls >= minedAfterPolls;
      return json({ jsonrpc: "2.0", id: 1, result: mined ? { success: true, receipt: { transactionHash: TX_HASH } } : null });
    });
    const s = bundlerSubmitter("https://bundler.test");
    // Mined before the first poll: seen RECEIPT_POLL_MS after the send, not 2 s later.
    let done = false;
    void s.send(OP, GAS).then(() => (done = true));
    await vi.advanceTimersByTimeAsync(RECEIPT_POLL_MS - 1);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(done).toBe(true);
    // Never mined in the fast window: RECEIPT_FAST_FOR_MS / RECEIPT_POLL_MS polls, then one every 2 s.
    polls = 0;
    minedAfterPolls = Infinity;
    void s.send(OP, GAS).catch(() => {});
    await vi.advanceTimersByTimeAsync(RECEIPT_FAST_FOR_MS);
    expect(polls).toBe(RECEIPT_FAST_FOR_MS / RECEIPT_POLL_MS);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(polls).toBe(RECEIPT_FAST_FOR_MS / RECEIPT_POLL_MS + 5);
    await vi.advanceTimersByTimeAsync(130_000);
  });

  it("reuses the bundler's price for PRICE_TTL_MS, and asks again after it or after a failure", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    let asked = 0;
    let fail = true;
    vi.stubGlobal("fetch", async () => {
      asked++;
      if (fail) throw new TypeError("fetch failed");
      return json({ jsonrpc: "2.0", id: 1, result: { standard: { maxFeePerGas: `0x${asked.toString(16)}`, maxPriorityFeePerGas: "0x1" } } });
    });
    const s = bundlerSubmitter("https://bundler.test");
    await expect(s.gasPrice!()).rejects.toThrow("fetch failed");
    fail = false;
    const first = await s.gasPrice!();
    expect(asked).toBe(2);
    vi.advanceTimersByTime(PRICE_TTL_MS - 1);
    expect(await s.gasPrice!()).toEqual(first);
    expect(asked).toBe(2);
    vi.advanceTimersByTime(1);
    expect((await s.gasPrice!()).maxFeePerGas).toBe(3n);
  });

  it("reuses the bundler's preVerificationGas for an operation of the same shape, for ESTIMATE_TTL_MS", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    let asked = 0;
    vi.stubGlobal("fetch", async () => {
      asked++;
      return json({ jsonrpc: "2.0", id: 1, result: { preVerificationGas: "0x100" } });
    });
    const s = bundlerSubmitter("https://bundler.test");
    await s.estimate(OP, GAS);
    await s.estimate({ ...OP, nonce: 2n }, GAS);
    expect(asked).toBe(1);
    // Another shape (a longer signature) is asked for.
    await s.estimate({ ...OP, signature: "0x1234" }, GAS);
    expect(asked).toBe(2);
    vi.advanceTimersByTime(ESTIMATE_TTL_MS);
    await s.estimate(OP, GAS);
    expect(asked).toBe(3);
  });

  it("keeps any other refusal of the operation, such as a failed validation, without asking the fallback", async () => {
    const seen: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      seen.push(url);
      return json({ jsonrpc: "2.0", id: 1, error: { code: -32500, message: "AA23 reverted" } });
    });
    await expect(bundlerSubmitter("https://keyed.test", { fallbackUrl: "https://public.test" }).send(OP, GAS)).rejects.toThrow("AA23 reverted");
    expect(seen).toEqual(["https://keyed.test"]);
  });
});

describe("preVerificationGas and the vault's cap", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("pins MAX_PRE_VERIFICATION_GAS to the vault's own constant", () => {
    const source = readFileSync(new URL("../../../contracts/src/PrivateVault.sol", import.meta.url), "utf8");
    const found = /uint256 public constant MAX_PRE_VERIFICATION_GAS = ([\d_]+);/.exec(source);
    expect(found, "MAX_PRE_VERIFICATION_GAS in PrivateVault.sol").not.toBeNull();
    expect(BigInt(found![1]!.replaceAll("_", ""))).toBe(MAX_PRE_VERIFICATION_GAS);
    // A preview never shows less than an operation can carry.
    expect(DEFAULT_PRE_VERIFICATION_GAS).toBe(MAX_PRE_VERIFICATION_GAS);
  });

  it("adds 10% to the bundler's estimate, caps it at the vault's maximum, and refuses an estimate above it", () => {
    expect(preVerificationGasFor(200_000n)).toBe(220_000n);
    expect(preVerificationGasFor(280_000n)).toBe(MAX_PRE_VERIFICATION_GAS);
    expect(preVerificationGasFor(MAX_PRE_VERIFICATION_GAS)).toBe(MAX_PRE_VERIFICATION_GAS);
    expect(() => preVerificationGasFor(MAX_PRE_VERIFICATION_GAS + 1n)).toThrow(/above the 300000 the vault allows/);
  });

  const estimating = (preVerificationGas: bigint) =>
    vi.stubGlobal("fetch", async () => json({ jsonrpc: "2.0", id: 1, result: { preVerificationGas: `0x${preVerificationGas.toString(16)}` } }));

  it("the bundler submitter proposes the capped value", async () => {
    estimating(290_000n);
    const limits = await bundlerSubmitter("https://bundler.test").estimate(OP, GAS);
    expect(limits.preVerificationGas).toBe(MAX_PRE_VERIFICATION_GAS);
  });

  it("the bundler submitter refuses an operation the vault would refuse", async () => {
    estimating(350_000n);
    await expect(bundlerSubmitter("https://bundler.test").estimate(OP, GAS)).rejects.toThrow(/nothing was signed/);
  });
});

describe("a direct handleOps on BNB Chain", () => {
  it("asks less gas than the chain's per-transaction cap, and more than the largest operation needs", () => {
    expect(TX_GAS_CAP).toBe(16_777_216n);
    expect(HANDLE_OPS_GAS).toBeLessThan(TX_GAS_CAP);
    expect(HANDLE_OPS_GAS).toBeGreaterThan(DEFAULT_VERIFICATION_GAS + SWAP_CALL_GAS + MAX_PRE_VERIFICATION_GAS);
  });
});
