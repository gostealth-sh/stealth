import { describe, expect, it } from "vitest";
import { getAddress, recoverTypedDataAddress, zeroAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  approveAsterBuilder,
  asterFeeRate,
  ASTER_API,
  ASTER_WITHDRAW_DOMAIN,
  ASTER_WITHDRAW_TYPES,
  asterAnswer,
  asterDecimal,
  asterDomain,
  AsterClient,
  AsterError,
  asterPrivacyStatus,
  asterQuery,
  asterUnits,
  asterWithdraw,
  asterWithdrawFee,
  orderParams,
  registerAsterAgent,
  setAsterPrivacy,
} from "../src/aster.js";

// Aster's signing, as the live trial of 2026-12-17 had it accepted (docs/bnb/aster-perps.md, section 6): the exact
// strings signed, who signs them, on which domain. Fixed keys, a fake fetch, no network.

const main = privateKeyToAccount("0x0123456789012345678901234567890123456789012345678901234567890123");
const agent = privateKeyToAccount("0x00000000000000000000000000000000000000000000000000000000000a9e17");
const BUILDER = "0x7De0f7699C7200B313F9cE76D9211b062Ac5Ac37";
const MESSAGE = { Message: [{ name: "msg", type: "string" }] } as const;

/** A fetch that records each request and answers `answer` (JSON, status 200 unless given). */
function recorder(answer: unknown = { code: 200, msg: "success" }, status = 200) {
  const calls: { url: string; method: string; body?: string; headers: Record<string, string> }[] = [];
  const f = (async (url: string, init: RequestInit = {}) => {
    calls.push({ url, method: init.method ?? "GET", body: init.body as string | undefined, headers: (init.headers ?? {}) as Record<string, string> });
    return new Response(typeof answer === "string" ? answer : JSON.stringify(answer), { status });
  }) as typeof fetch;
  return { f, calls };
}

/** The query string before `&signature=`, and the signature. */
function split(signed: string): { q: string; signature: Hex } {
  const i = signed.lastIndexOf("&signature=");
  return { q: signed.slice(0, i), signature: signed.slice(i + "&signature=".length) as Hex };
}

const recoverMessage = (chainId: number, msg: string, signature: Hex) => recoverTypedDataAddress({ domain: asterDomain(chainId), types: MESSAGE, primaryType: "Message", message: { msg }, signature });

// Each test runs at its own, later time: the module's nonces only grow.
let clock = 1_900_000_000_000;
const later = () => (clock += 10_000_000);

describe("registerAsterAgent", () => {
  it("signs the raw registration message with the perps key on chain 56, a trading-only agent with no IP whitelist", async () => {
    const { f, calls } = recorder();
    const now = later();
    await registerAsterAgent(main, agent.address, { fetch: f, now: () => now, expiresAt: now + 86_400_000 });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`${ASTER_API}/fapi/v3/registerAndApproveAgent`);
    expect(calls[0]!.method).toBe("POST");
    const nonce = BigInt(Math.floor(now / 1000)) * 1_000_000n;
    const msg = `user=${main.address}&nonce=${nonce}&agentName=stealth&agentAddress=${agent.address}&expired=${now + 86_400_000}&signatureChainId=56&canSpotTrade=true&canPerpTrade=true&canWithdraw=false`;
    const { q, signature } = split(calls[0]!.body!);
    expect(q).toBe(msg);
    expect(await recoverMessage(56, msg, signature)).toBe(main.address);
    expect(await recoverMessage(1666, msg, signature)).not.toBe(main.address);
    expect(calls[0]!.body).not.toMatch(/ipWhitelist|canWithdraw=true/);
  });

  it("refuses a name Aster's message could not carry", async () => {
    const { f } = recorder();
    await expect(registerAsterAgent(main, agent.address, { fetch: f, name: "a b" })).rejects.toThrow(/name/);
  });
});

describe("approveAsterBuilder", () => {
  it("signs ApproveBuilder with capitalised keys and inferred types on chain 56, in the query string", async () => {
    const { f, calls } = recorder();
    const now = later();
    await approveAsterBuilder(main, { builder: BUILDER, maxFeeRate: "0.0005", name: "stealth" }, { fetch: f, now: () => now });
    const url = new URL(calls[0]!.url);
    expect(`${url.origin}${url.pathname}`).toBe(`${ASTER_API}/fapi/v3/approveBuilder`);
    expect(calls[0]!.method).toBe("POST");
    expect(calls[0]!.body).toBeUndefined();
    const nonce = BigInt(Math.floor(now / 1000)) * 1_000_000n;
    expect([...url.searchParams.keys()]).toEqual(["builder", "maxFeeRate", "builderName", "asterChain", "user", "nonce", "signature", "signatureChainId"]);
    expect(url.searchParams.get("builder")).toBe(BUILDER);
    expect(url.searchParams.get("maxFeeRate")).toBe("0.0005");
    expect(url.searchParams.get("asterChain")).toBe("Mainnet");
    expect(url.searchParams.get("nonce")).toBe(nonce.toString());
    expect(url.searchParams.get("signatureChainId")).toBe("56");
    const signer = await recoverTypedDataAddress({
      domain: asterDomain(56),
      types: {
        ApproveBuilder: [
          { name: "Builder", type: "string" },
          { name: "MaxFeeRate", type: "string" },
          { name: "BuilderName", type: "string" },
          { name: "AsterChain", type: "string" },
          { name: "User", type: "string" },
          { name: "Nonce", type: "uint256" },
        ],
      },
      primaryType: "ApproveBuilder",
      message: { Builder: BUILDER, MaxFeeRate: "0.0005", BuilderName: "stealth", AsterChain: "Mainnet", User: main.address, Nonce: nonce },
      signature: url.searchParams.get("signature") as Hex,
    });
    expect(signer).toBe(main.address);
  });

  it("refuses a fee above stealth's 0.05% (decision D2), Aster's 0.1% included: nothing is signed", async () => {
    for (const rate of ["0.002", "0.001", "0.00051"]) {
      const { f, calls } = recorder();
      await expect(approveAsterBuilder(main, { builder: BUILDER, maxFeeRate: rate, name: "stealth" }, { fetch: f }), rate).rejects.toThrow(/0\.0005/);
      expect(calls, rate).toHaveLength(0);
    }
    expect(asterFeeRate("0.0005")).toBe("0.0005");
    expect(() => asterFeeRate("0.001")).toThrow();
  });
});

describe("AsterClient", () => {
  const client = (f: typeof fetch, now = later()) => new AsterClient({ user: main.address, agent, builder: BUILDER, feeRate: "0.0005", fetch: f, now: () => now });

  it("signs an order with the agent on chain 1666, over its parameters, the builder, the fee rate, nonce, user and signer", async () => {
    const { f, calls } = recorder({ orderId: 1, symbol: "ASTERUSDT", status: "FILLED" });
    const now = later();
    const r = await client(f, now).placeOrder({ symbol: "ASTERUSDT", side: "BUY", type: "MARKET", quantity: "14" });
    expect(r.orderId).toBe(1);
    expect(calls[0]!.url).toBe(`${ASTER_API}/fapi/v3/order`);
    expect(calls[0]!.method).toBe("POST");
    expect(calls[0]!.headers["content-type"]).toBe("application/x-www-form-urlencoded");
    const { q, signature } = split(calls[0]!.body!);
    expect(q).toBe(`symbol=ASTERUSDT&side=BUY&type=MARKET&quantity=14&builder=${BUILDER}&feeRate=0.0005&nonce=${BigInt(now) * 1000n}&user=${main.address}&signer=${agent.address}`);
    expect(await recoverMessage(1666, q, signature)).toBe(agent.address);
  });

  it("always names stealth's builder and fee rate, whatever the order", () => {
    for (const o of [
      { symbol: "BTCUSDT", side: "SELL", type: "LIMIT", quantity: "0.01", price: "90000", timeInForce: "GTC", reduceOnly: true },
      { symbol: "BTCUSDT", side: "SELL", type: "STOP_MARKET", stopPrice: "80000", closePosition: true },
      { symbol: "BTCUSDT", side: "SELL", type: "TAKE_PROFIT_MARKET", stopPrice: "99000", quantity: "0.01", reduceOnly: true, workingType: "MARK_PRICE" },
    ] as const) {
      const p = orderParams(o, BUILDER, "0.0005");
      expect(p.builder).toBe(BUILDER);
      expect(p.feeRate).toBe("0.0005");
    }
  });

  it("sends each order type with exactly the parameters Aster takes for it", () => {
    expect(orderParams({ symbol: "BTCUSDT", side: "BUY", type: "LIMIT", quantity: "0.01", price: "90000.5", timeInForce: "GTX" }, BUILDER, "0.0005")).toEqual({
      symbol: "BTCUSDT",
      side: "BUY",
      type: "LIMIT",
      timeInForce: "GTX",
      quantity: "0.01",
      price: "90000.5",
      builder: BUILDER,
      feeRate: "0.0005",
    });
    // Close-all: no quantity and no reduceOnly, which Aster refuses beside closePosition.
    expect(orderParams({ symbol: "BTCUSDT", side: "SELL", type: "STOP_MARKET", stopPrice: "80000", closePosition: true, workingType: "MARK_PRICE" }, BUILDER, "0.0005")).toEqual({
      symbol: "BTCUSDT",
      side: "SELL",
      type: "STOP_MARKET",
      stopPrice: "80000",
      closePosition: "true",
      workingType: "MARK_PRICE",
      builder: BUILDER,
      feeRate: "0.0005",
    });
    expect(orderParams({ symbol: "BTCUSDT", side: "SELL", type: "TAKE_PROFIT_MARKET", stopPrice: "99000", quantity: "0.01", reduceOnly: true }, BUILDER, "0.0005")).toMatchObject({
      quantity: "0.01",
      reduceOnly: "true",
      stopPrice: "99000",
    });
    expect(orderParams({ symbol: "BTCUSDT", side: "BUY", type: "MARKET", quantity: "1" }, BUILDER, "0.0005")).not.toHaveProperty("price");
    expect(() => orderParams({ symbol: "BTCUSDT", side: "BUY", type: "MARKET", quantity: "1e3" }, BUILDER, "0.0005")).toThrow(/quantity/);
    expect(() => orderParams({ symbol: "btc usdt", side: "BUY", type: "MARKET", quantity: "1" }, BUILDER, "0.0005")).toThrow(/symbol/);
    expect(() => orderParams({ symbol: "BTCUSDT", side: "BUY", type: "MARKET", quantity: "1" }, BUILDER, "0.01")).toThrow(/0\.0005/);
  });

  it("takes the page's order form: Aster's \"true\" flags, a limit order good till cancelled by default", () => {
    expect(orderParams({ symbol: "BTCUSDT", side: "BUY", type: "LIMIT", quantity: "1", price: "90000", reduceOnly: "true" }, BUILDER, "0.0005")).toMatchObject({ timeInForce: "GTC", reduceOnly: "true", price: "90000" });
    expect(orderParams({ symbol: "BTCUSDT", side: "SELL", type: "STOP_MARKET", quantity: "1", stopPrice: "80000", reduceOnly: "true", workingType: "MARK_PRICE" }, BUILDER, "0.0005")).toMatchObject({ stopPrice: "80000", reduceOnly: "true", workingType: "MARK_PRICE" });
    expect(orderParams({ symbol: "BTCUSDT", side: "SELL", type: "STOP_MARKET", stopPrice: "80000", closePosition: "true" }, BUILDER, "0.0005")).toMatchObject({ closePosition: "true" });
    expect(() => orderParams({ symbol: "BTCUSDT", side: "BUY", type: "MARKET", quantity: "1", price: "1" }, BUILDER, "0.0005")).toThrow(/takes no price/);
    expect(() => orderParams({ symbol: "BTCUSDT", side: "BUY", type: "LIMIT", quantity: "1" }, BUILDER, "0.0005")).toThrow(/price/);
    expect(() => orderParams({ symbol: "BTCUSDT", side: "SELL", type: "STOP_MARKET", stopPrice: "1", quantity: "1", closePosition: true }, BUILDER, "0.0005")).toThrow(/closing the position/);
  });

  it("reads leverage brackets, of every market or one, and passes the page's abort signal on", async () => {
    const one = { symbol: "BTCUSDT", brackets: [{ bracket: 1, initialLeverage: 125, notionalCap: 50000, notionalFloor: 0, maintMarginRatio: 0.004, cum: 0 }] };
    const all = recorder([one]);
    expect(await client(all.f).leverageBrackets()).toEqual([one]);
    const single = recorder(one);
    expect(await client(single.f).leverageBrackets({ symbol: "BTCUSDT" })).toEqual([one]);
    expect(single.calls[0]!.url).toContain("/fapi/v3/leverageBrackets?symbol=BTCUSDT&nonce=");
    const ctl = new AbortController();
    ctl.abort();
    const f = (async (_url: string, init?: RequestInit) => {
      init?.signal?.throwIfAborted();
      return new Response("[]");
    }) as unknown as typeof fetch;
    await expect(client(f).positions(ctl.signal)).rejects.toThrow();
    await expect(client(f).userTrades("BTCUSDT", ctl.signal)).rejects.toThrow();
  });

  it("sends reads and cancels in the URL, writes in the body", async () => {
    const { f, calls } = recorder([]);
    const c = client(f);
    await c.balances();
    await c.positions({ symbol: "BTCUSDT" });
    await c.openOrders(new AbortController().signal);
    await c.userTrades("BTCUSDT", { limit: 50 });
    await c.income({ incomeType: "FUNDING_FEE" });
    await c.commissionRate("BTCUSDT");
    for (const call of calls) {
      expect(call.method).toBe("GET");
      expect(call.body).toBeUndefined();
      const { q, signature } = split(call.url.slice(call.url.indexOf("?") + 1));
      expect(await recoverMessage(1666, q, signature)).toBe(agent.address);
    }
    expect(calls.map((c) => new URL(c.url).pathname)).toEqual(["/fapi/v3/balance", "/fapi/v3/positionRisk", "/fapi/v3/openOrders", "/fapi/v3/userTrades", "/fapi/v3/income", "/fapi/v3/commissionRate"]);
    expect(calls[1]!.url).toContain("?symbol=BTCUSDT&nonce=");
    expect(calls[2]!.url).toContain("?nonce=");
    expect(calls[3]!.url).toContain("?symbol=BTCUSDT&limit=50&nonce=");

    const w = recorder({ code: 200, msg: "success" });
    const cw = client(w.f);
    await cw.cancelOrder("BTCUSDT", 42);
    await cw.cancelAll("BTCUSDT");
    await cw.setMarginType("BTCUSDT", "CROSSED");
    expect(w.calls.map((c) => [c.method, new URL(c.url).pathname, c.body === undefined])).toEqual([
      ["DELETE", "/fapi/v3/order", true],
      ["DELETE", "/fapi/v3/allOpenOrders", true],
      ["POST", "/fapi/v3/marginType", false],
    ]);
    expect(w.calls[0]!.url).toContain("?symbol=BTCUSDT&orderId=42&nonce=");
    expect(w.calls[2]!.body).toMatch(/^symbol=BTCUSDT&marginType=CROSSED&nonce=/);
  });

  it("sets leverage, and refuses leverage Aster would", async () => {
    const { f, calls } = recorder({ leverage: 5, maxNotionalValue: "1000000", symbol: "BTCUSDT" });
    const c = client(f);
    expect((await c.setLeverage("BTCUSDT", 5)).leverage).toBe(5);
    expect(calls[0]!.body).toMatch(/^symbol=BTCUSDT&leverage=5&nonce=/);
    expect(() => c.setLeverage("BTCUSDT", 0)).toThrow(/Leverage/);
    expect(() => c.setLeverage("BTCUSDT", 1.5)).toThrow(/Leverage/);
  });

  it("opens and keeps alive the user stream's key", async () => {
    const { f, calls } = recorder({ listenKey: "pqia91ma19a5s61cv6a81va65sdf19v8a65a1a5s61cv6a81va65sdf19v8a65a1" });
    const c = client(f);
    expect(await c.listenKey()).toBe("pqia91ma19a5s61cv6a81va65sdf19v8a65a1a5s61cv6a81va65sdf19v8a65a1");
    await c.keepAliveListenKey();
    expect(calls.map((c) => [c.method, new URL(c.url).pathname])).toEqual([
      ["POST", "/fapi/v3/listenKey"],
      ["PUT", "/fapi/v3/listenKey"],
    ]);
    const bad = recorder({ listenKey: "<script>" });
    await expect(client(bad.f).listenKey()).rejects.toBeInstanceOf(AsterError);
  });

  it("gives every call a nonce above the last, even within one millisecond", async () => {
    const { f, calls } = recorder([]);
    const c = client(f);
    await Promise.all([c.balances(), c.balances(), c.balances()]);
    const nonces = calls.map((call) => BigInt(new URL(call.url).searchParams.get("nonce")!));
    expect(new Set(nonces).size).toBe(3);
    expect([...nonces].sort((a, b) => (a < b ? -1 : 1))).toEqual([nonces[0]!, nonces[0]! + 1n, nonces[0]! + 2n].sort((a, b) => (a < b ? -1 : 1)));
  });

  it("refuses the perps key as its own agent", () => {
    expect(() => new AsterClient({ user: main.address, agent: main, builder: BUILDER, feeRate: "0.0005" })).toThrow(/agent/);
  });
});

describe("Aster's errors", () => {
  const answer = (body: unknown, status: number) => asterAnswer(new Response(typeof body === "string" ? body : JSON.stringify(body), { status }));

  it("surfaces Aster's code and message, from an HTTP error or a negative code in a 200", async () => {
    await expect(answer({ code: -1022, msg: "Signature for this request is not valid." }, 400)).rejects.toMatchObject({ code: -1022, msg: "Signature for this request is not valid.", status: 400 });
    await expect(answer({ code: -5050, msg: "This function can only be used after deposit" }, 200)).rejects.toMatchObject({ code: -5050, status: 200 });
    await expect(answer("<html>bad gateway</html>", 502)).rejects.toMatchObject({ code: 502, status: 502 });
    await expect(answer({}, 503)).rejects.toMatchObject({ code: 503, msg: "HTTP 503" });
    const e = await answer({ code: -4225, msg: "Nonce Expired" }, 400).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(AsterError);
    expect((e as Error).message).toBe("Aster refused the request (-4225): Nonce Expired");
  });

  it("takes Aster's success answers as they are", async () => {
    await expect(answer({ code: 200, msg: "success" }, 200)).resolves.toEqual({ code: 200, msg: "success" });
    await expect(answer([{ asset: "USDT" }], 200)).resolves.toEqual([{ asset: "USDT" }]);
  });

  it("reach the caller of every call", async () => {
    const { f } = recorder({ code: -2019, msg: "Margin is insufficient." }, 400);
    const c = new AsterClient({ user: main.address, agent, builder: BUILDER, feeRate: "0.0005", fetch: f });
    await expect(c.placeOrder({ symbol: "BTCUSDT", side: "BUY", type: "MARKET", quantity: "1" })).rejects.toMatchObject({ code: -2019, msg: "Margin is insufficient." });
    const w = recorder({ code: -1000, msg: "This address is currently not supported. Please use a different address." }, 400);
    await expect(asterWithdraw(main, { asset: "BNB", amount: "0.015", fee: "0.00023" }, { fetch: w.f })).rejects.toMatchObject({ code: -1000 });
  });
});

describe("asterWithdraw", () => {
  it("signs Action with the perps key (Aster/1/56), to its own address, and the request's auth with the perps key on 1666, no signer", async () => {
    const { f, calls } = recorder({ withdrawId: "1234567", hash: "0x9a40" });
    const now = later();
    const r = await asterWithdraw(main, { asset: "BNB", amount: "0.015", fee: "0.00023" }, { fetch: f, now: () => now });
    expect(r).toEqual({ withdrawId: "1234567", hash: "0x9a40" });
    expect(calls[0]!.url).toBe(`${ASTER_API}/fapi/v3/aster/user-withdraw`);
    expect(calls[0]!.method).toBe("POST");
    const { q, signature } = split(calls[0]!.body!);
    const p = new URLSearchParams(q);
    expect([...p.keys()]).toEqual(["chainId", "asset", "amount", "fee", "receiver", "userNonce", "signatureType", "userSignature", "nonce", "user"]);
    const userNonce = BigInt(now) * 1000n;
    expect(Object.fromEntries(p)).toMatchObject({ chainId: "56", asset: "BNB", amount: "0.015", fee: "0.00023", receiver: main.address, userNonce: userNonce.toString(), signatureType: "EOA", user: main.address });
    expect(p.has("signer")).toBe(false);
    expect(await recoverMessage(1666, q, signature)).toBe(main.address);
    const actionSigner = await recoverTypedDataAddress({
      domain: ASTER_WITHDRAW_DOMAIN,
      types: ASTER_WITHDRAW_TYPES,
      primaryType: "Action",
      message: { type: "Withdraw", destination: main.address, "destination Chain": "BSC", token: "BNB", amount: "0.015", fee: "0.00023", nonce: userNonce, "aster chain": "Mainnet" },
      signature: p.get("userSignature") as Hex,
    });
    expect(actionSigner).toBe(main.address);
    expect(ASTER_WITHDRAW_DOMAIN).toEqual({ name: "Aster", version: "1", chainId: 56, verifyingContract: zeroAddress });
  });

  it("refuses assets and amounts it does not withdraw, before signing", async () => {
    const { f, calls } = recorder({ withdrawId: "1" });
    await expect(asterWithdraw(main, { asset: "ETH" as never, amount: "1", fee: "0" }, { fetch: f })).rejects.toThrow(/BNB and USDT/);
    await expect(asterWithdraw(main, { asset: "USDT", amount: "1e3", fee: "0" }, { fetch: f })).rejects.toThrow(/amount/);
    await expect(asterWithdraw(main, { asset: "USDT", amount: "10", fee: "-1" }, { fetch: f })).rejects.toThrow(/fee/);
    expect(calls).toHaveLength(0);
    const none = recorder({});
    await expect(asterWithdraw(main, { asset: "USDT", amount: "10", fee: "0.11" }, { fetch: none.f })).rejects.toBeInstanceOf(AsterError);
  });
});

describe("asterWithdrawFee", () => {
  it("reads Aster's public estimate for the perps account on BNB Chain, as a plain decimal", async () => {
    const { f, calls } = recorder({ code: "000000", data: { gasLimit: 200000, tokenPrice: 444.02, gasCost: 0.00023, gasUsdValue: 0.1 }, success: true });
    expect(await asterWithdrawFee("BNB", { fetch: f })).toBe("0.00023");
    const url = new URL(calls[0]!.url);
    expect(Object.fromEntries(url.searchParams)).toEqual({ chainId: "56", network: "EVM", currency: "BNB", accountType: "perp" });
    const tiny = recorder({ data: { gasCost: 2.3e-7 }, success: true });
    expect(await asterWithdrawFee("USDT", { fetch: tiny.f })).toBe("0.00000023");
    const broken = recorder({ data: {}, success: true });
    await expect(asterWithdrawFee("USDT", { fetch: broken.f })).rejects.toBeInstanceOf(AsterError);
  });
});

describe("privacy mode", () => {
  it("sends the agent-signed modify-status to the pass-through, and reads the status Aster answers", async () => {
    const { f, calls } = recorder({ status: "PRIVATE" });
    const now = later();
    const c = new AsterClient({ user: main.address, agent, builder: BUILDER, feeRate: "0.0005", fetch: f, now: () => now });
    expect(await setAsterPrivacy(c, "https://perps.example/")).toBe("PRIVATE");
    expect(calls[0]!.url).toBe("https://perps.example/aster-chain/v3/account/modify-status");
    expect(calls[0]!.method).toBe("POST");
    const { q, signature } = split(calls[0]!.body!);
    expect(q).toBe(`status=PRIVATE&nonce=${BigInt(now) * 1000n}&user=${main.address}&signer=${agent.address}`);
    expect(await recoverMessage(1666, q, signature)).toBe(agent.address);

    const s = recorder({ status: "PUBLIC" });
    const cs = new AsterClient({ user: main.address, agent, builder: BUILDER, feeRate: "0.0005", fetch: s.f });
    expect(await asterPrivacyStatus(cs)).toBe("PUBLIC");
    expect(new URL(s.calls[0]!.url).pathname).toBe("/aster-chain/v3/account/status");
    const odd = recorder({ status: "maybe" });
    await expect(setAsterPrivacy(new AsterClient({ user: main.address, agent, builder: BUILDER, feeRate: "0.0005", fetch: odd.f }), "https://perps.example")).rejects.toBeInstanceOf(AsterError);
  });
});

describe("amounts and query strings", () => {
  it("converts decimals both ways, exactly", () => {
    expect(asterUnits("0.015")).toBe(15_000_000_000_000_000n);
    expect(asterUnits("14")).toBe(14n * 10n ** 18n);
    expect(asterDecimal(14_770_000_000_000_000n)).toBe("0.01477");
    expect(asterDecimal(10n ** 18n)).toBe("1");
    expect(asterDecimal(asterUnits("123.000000000000000001"))).toBe("123.000000000000000001");
    expect(() => asterUnits("0.0000000000000000001")).toThrow(/decimal/);
    expect(() => asterUnits("0.000001", 6)).not.toThrow();
    expect(() => asterUnits("0.0000001", 6)).toThrow(/decimals/);
    expect(() => asterUnits("-1")).toThrow();
  });

  it("encodes values as Python's urlencode does", () => {
    expect(asterQuery({ a: "x y", b: "it's(*)!", c: undefined, d: getAddress(BUILDER) })).toBe(`a=x%20y&b=it%27s%28%2A%29%21&d=${BUILDER}`);
  });
});
