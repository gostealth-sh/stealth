import { afterEach, describe, expect, it, vi } from "vitest";
import { recoverTypedDataAddress } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  accountOf,
  closeWires,
  estimateLiquidationPx,
  HlError,
  HlExchange,
  hlNumber,
  bnbMidInUsdc,
  L1_EXPIRES_AFTER_MS,
  marketOf,
  nextNonce,
  NONCE_FUTURE_MS,
  placeWithBuilder,
  ticketWires,
  useNonce,
} from "../src/hyperliquid/api.js";
import { actionHash, joinSignature, l1TypedData } from "../src/hyperliquid/signing.js";
import { builderFeeRate, cancelAction, floatToWire, formatPrice, formatSize, orderAction, orderWire, plainDecimal, updateLeverageAction } from "../src/hyperliquid/wire.js";

/** A throwaway key per test, so nonces kept per signer never carry over between tests. */
const fresh = () => privateKeyToAccount(generatePrivateKey());

/** A fetch answering each call from a queue, keeping the bodies it was sent. */
function answers(queue: unknown[]) {
  const bodies: any[] = [];
  const f = (async (_url: string, init: { body: string }) => {
    bodies.push(JSON.parse(init.body));
    return new Response(JSON.stringify(queue.shift()), { status: 200 });
  }) as unknown as typeof fetch;
  return { f, bodies };
}

afterEach(() => vi.restoreAllMocks());

describe("prices and sizes on the wire", () => {
  it("floatToWire as Python's float_to_wire", () => {
    expect(floatToWire(1670.1)).toBe("1670.1");
    expect(floatToWire(0.0147)).toBe("0.0147");
    expect(floatToWire(100)).toBe("100");
    expect(floatToWire(-0)).toBe("0");
    expect(floatToWire(1e21)).toBe("1000000000000000000000");
    expect(() => floatToWire(0.000000001)).toThrow();
    expect(() => floatToWire(Number.NaN)).toThrow();
  });

  it("prices: integers as they are, otherwise 5 significant figures and 6 - szDecimals decimals", () => {
    expect(formatPrice(97123, 5)).toBe("97123");
    expect(formatPrice(123456, 0)).toBe("123456");
    expect(formatPrice(123456.7, 0)).toBe("123460");
    expect(formatPrice(1234.5678, 2)).toBe("1234.6");
    expect(formatPrice(1.234567, 2)).toBe("1.2346");
    expect(formatPrice(1.234567, 4)).toBe("1.23");
    expect(formatPrice(0.000123456, 0)).toBe("0.000123");
    expect(formatPrice(0.1 + 0.2, 2)).toBe("0.3");
    expect(formatPrice(9.99996, 1)).toBe("10");
    expect(formatPrice(1e21, 0)).toBe("1000000000000000000000");
  });

  it("a positive price below what the market takes is refused, never written as 0", () => {
    expect(() => formatPrice(1e-7, 0)).toThrow(/smallest price/);
    expect(() => formatPrice(0.0000004, 0)).toThrow(/smallest price/);
    expect(() => formatPrice(0, 2)).toThrow();
    expect(() => formatPrice(1.5, 7)).toThrow();
  });

  it("sizes are cut to szDecimals from their digits, with no float drift either way", () => {
    expect(formatSize(0.3, 1)).toBe("0.3");
    expect(formatSize(0.1 + 0.2, 1)).toBe("0.3");
    expect(formatSize(1.239, 2)).toBe("1.23");
    expect(formatSize(1.23456, 3)).toBe("1.234");
    expect(formatSize(12, 0)).toBe("12");
    expect(formatSize(2.9999999999999996, 2)).toBe("2.99");
    expect(() => formatSize(0.0004, 3)).toThrow(/rounds to nothing/);
    expect(plainDecimal(1e-7)).toBe("0.0000001");
    expect(plainDecimal(1.5e-7)).toBe("0.00000015");
  });

  it("an order wire keeps Hyperliquid's key order and refuses what is not a plain decimal", () => {
    const w = orderWire({ asset: 3, isBuy: false, price: "1", size: "2", reduceOnly: true, type: { trigger: { tpsl: "sl", triggerPx: "1.5", isMarket: true } as never }, cloid: "0x00000000000000000000000000000001" });
    expect(Object.keys(w)).toEqual(["a", "b", "p", "s", "r", "t", "c"]);
    expect(Object.keys((w.t as { trigger: object }).trigger)).toEqual(["isMarket", "triggerPx", "tpsl"]);
    for (const bad of ["1e3", "01", "1.50", "-1", " 1", "0x10"]) {
      expect(() => orderWire({ asset: 0, isBuy: true, price: bad, size: "1", reduceOnly: false, type: { limit: { tif: "Gtc" } } })).toThrow();
    }
    expect(() => orderWire({ asset: 0, isBuy: true, price: "1", size: "1", reduceOnly: false, type: { limit: { tif: "Gtc" } }, cloid: "0x01" })).toThrow();
    const a = orderAction([w], "normalTpsl", { b: "0xABCDEFabcdefABCDEFabcdefABCDEFabcdefABCD", f: 25 });
    expect(Object.keys(a)).toEqual(["type", "orders", "grouping", "builder"]);
    expect(a.builder).toEqual({ b: "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd", f: 25 });
    expect(() => orderAction([w], "na", { b: "0xABCDEFabcdefABCDEFabcdefABCDEFabcdefABCD", f: 101 })).toThrow();
    expect(Object.keys(cancelAction([{ asset: 1, oid: 2 }]).cancels[0]!)).toEqual(["a", "o"]);
    expect(Object.keys(updateLeverageAction(1, true, 5))).toEqual(["type", "asset", "isCross", "leverage"]);
  });

  it("builder fee rates", () => {
    expect(builderFeeRate(25)).toBe("0.025%");
    expect(builderFeeRate(1)).toBe("0.001%");
    expect(builderFeeRate(100)).toBe("0.1%");
    expect(() => builderFeeRate(2.5)).toThrow();
    expect(() => builderFeeRate(101)).toThrow();
  });

  it("market orders and TP/SL go through the book in the right direction", () => {
    const market = { asset: 0, szDecimals: 2, mark: 100 };
    const long = ticketWires({ market, isBuy: true, size: 1, type: "market", takeProfit: 110, stopLoss: 95 });
    expect(long.grouping).toBe("normalTpsl");
    expect(long.orders[0]).toMatchObject({ b: true, p: "105", t: { limit: { tif: "Ioc" } } });
    expect(long.orders[1]).toMatchObject({ b: false, r: true, p: "104.5", t: { trigger: { isMarket: true, triggerPx: "110", tpsl: "tp" } } });
    expect(long.orders[2]).toMatchObject({ b: false, r: true, p: "90.25", t: { trigger: { triggerPx: "95", tpsl: "sl" } } });
    const short = ticketWires({ market, isBuy: false, size: 1, type: "market", takeProfit: 90, stopLoss: 105 });
    expect(short.orders[0]).toMatchObject({ b: false, p: "95" });
    expect(short.orders[1]).toMatchObject({ b: true, p: "94.5" });
    expect(short.orders[2]).toMatchObject({ b: true, p: "110.25" });
    expect(closeWires(market, 2)[0]).toMatchObject({ b: false, r: true, s: "2" });
    expect(() => ticketWires({ market, isBuy: true, size: 1, type: "limit" })).toThrow(/limit price/);
  });
});

describe("nonces per signer", () => {
  it("two exchanges of one key never share a nonce in the same millisecond; another key starts from the clock", () => {
    vi.spyOn(Date, "now").mockReturnValue(1_700_000_000_000);
    const key = fresh();
    const a = new HlExchange(key);
    const b = new HlExchange(key);
    expect([a.nonce(), b.nonce(), a.nonce()]).toEqual([1_700_000_000_000, 1_700_000_000_001, 1_700_000_000_002]);
    expect(new HlExchange(fresh()).nonce()).toBe(1_700_000_000_000);
  });

  it("a nonce Relay chose moves the signer's own above it, and one outside Hyperliquid's window is refused", async () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);
    const key = fresh();
    const { f } = answers([{ status: "ok", response: { type: "default" } }]);
    const ex = new HlExchange(key, { fetch: f });
    await ex.sendAsset({ destination: key.address, sourceDex: "", destinationDex: "", token: "USDC", amount: "1", fromSubAccount: "", nonce: now + 5000 });
    expect(ex.nonce()).toBe(now + 5001);
    expect(() => useNonce(key.address, now + NONCE_FUTURE_MS)).toThrow(/window/);
    expect(() => useNonce(key.address, now - 3 * 24 * 3600 * 1000)).toThrow(/window/);
    expect(() => useNonce(key.address, 1.5)).toThrow(/window/);
    // A far nonce refused leaves the signer's own where they were.
    expect(nextNonce(key.address)).toBe(now + 5002);
  });
});

describe("the exchange", () => {
  it("a user action posts the nonce it signed; an L1 action posts vaultAddress null; status err throws its message", async () => {
    const { f, bodies } = answers([{ status: "ok", response: { type: "default" } }, { status: "ok", response: { type: "default" } }, { status: "err", response: "Builder fee has not been approved." }]);
    const ex = new HlExchange(fresh(), { fetch: f });
    await ex.approveBuilderFee("0xABCDEFabcdefABCDEFabcdefABCDEFabcdefABCD", 25);
    expect(bodies[0].nonce).toBe(bodies[0].action.nonce);
    expect(bodies[0].action).toMatchObject({ type: "approveBuilderFee", builder: "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd", maxFeeRate: "0.025%" });
    await ex.usdSend("0x1111111111111111111111111111111111111111", "5");
    expect(bodies[1].nonce).toBe(bodies[1].action.time);
    expect(bodies[1].nonce).toBeGreaterThan(bodies[0].nonce);
    await expect(ex.claimRewards()).rejects.toMatchObject({ message: "Builder fee has not been approved.", refused: true });
    expect(bodies[2].vaultAddress).toBeNull();
  });

  it("a batch whose main order filled while its TP/SL was refused returns the fill instead of throwing", async () => {
    const { f } = answers([{ status: "ok", response: { type: "order", data: { statuses: [{ filled: { totalSz: "1", avgPx: "100", oid: 7 } }, { error: "Invalid TP/SL price." }] } } }]);
    const wires = ticketWires({ market: { asset: 0, szDecimals: 2, mark: 100 }, isBuy: true, size: 1, type: "market", takeProfit: 90 });
    await expect(new HlExchange(fresh(), { fetch: f }).order(wires.orders, wires.grouping)).resolves.toHaveLength(2);
  });

  it("the builder-fee fallback never sends a batch again once any of it went through, nor after a lost answer", async () => {
    const wires = ticketWires({ market: { asset: 0, szDecimals: 2, mark: 100 }, isBuy: true, size: 1, type: "market", takeProfit: 110 });
    const builder = { b: "0x1111111111111111111111111111111111111111" as const, f: 25 };
    const partial = answers([
      { status: "ok", response: { type: "order", data: { statuses: [{ filled: { totalSz: "1", avgPx: "100", oid: 7 } }, { error: "Builder fee too high for trigger order." }] } } },
      { status: "ok", response: { type: "order", data: { statuses: [{ filled: { totalSz: "1", avgPx: "100", oid: 8 } }] } } },
    ]);
    const r = await placeWithBuilder(new HlExchange(fresh(), { fetch: partial.f }), wires, builder);
    expect(partial.bodies).toHaveLength(1);
    expect(r.withFee).toBe(true);

    const lost = (async () => new Response("bad gateway: builder", { status: 502 })) as unknown as typeof fetch;
    await expect(placeWithBuilder(new HlExchange(fresh(), { fetch: lost }), wires, builder)).rejects.toThrow(/may have gone through/);

    const refused = answers([{ status: "err", response: "Builder has insufficient balance to be approved." }, { status: "ok", response: { type: "order", data: { statuses: [{ resting: { oid: 9 } }] } } }]);
    const again = await placeWithBuilder(new HlExchange(fresh(), { fetch: refused.f }), wires, builder);
    expect(refused.bodies).toHaveLength(2);
    expect(refused.bodies[1].action.builder).toBeUndefined();
    expect(again.withFee).toBe(false);
  });

  it("an L1 action carries a signed expiry a minute on, posted with it; a user action carries none", async () => {
    vi.spyOn(Date, "now").mockReturnValue(1_795_776_888_000);
    const key = fresh();
    const { f, bodies } = answers([
      { status: "ok", response: { type: "order", data: { statuses: [{ resting: { oid: 1 } }] } } },
      { status: "ok", response: { type: "default" } },
    ]);
    const ex = new HlExchange(key, { fetch: f });
    await ex.order([orderWire({ asset: 0, isBuy: true, price: "100", size: "1", reduceOnly: false, type: { limit: { tif: "Gtc" } } })]);
    expect(L1_EXPIRES_AFTER_MS).toBe(60_000);
    expect(bodies[0].expiresAfter).toBe(1_795_776_888_000 + 60_000);
    // The signature is over the action with that expiry: Hyperliquid recovers this key from it, and no other expiry.
    const { action, nonce, signature, expiresAfter } = bodies[0];
    const recover = (exp: number | undefined) => recoverTypedDataAddress({ ...l1TypedData(actionHash(action, null, nonce, exp), true), signature: joinSignature(signature) });
    expect(await recover(expiresAfter)).toBe(key.address);
    expect(await recover(undefined)).not.toBe(key.address);
    expect(await recover(expiresAfter + 86_400_000)).not.toBe(key.address);
    await ex.usdSend("0x1111111111111111111111111111111111111111", "5");
    expect(bodies[1]).not.toHaveProperty("expiresAfter");
  });

  it("a retry without the builder fee reuses each order's client id, so Hyperliquid can fill only one of the two", async () => {
    const wires = ticketWires({ market: { asset: 0, szDecimals: 2, mark: 100 }, isBuy: true, size: 1, type: "market", takeProfit: 110 });
    const refused = answers([{ status: "err", response: "Builder has insufficient balance to be approved." }, { status: "ok", response: { type: "order", data: { statuses: [{ resting: { oid: 9 } }] } } }]);
    await placeWithBuilder(new HlExchange(fresh(), { fetch: refused.f }), wires, { b: "0x1111111111111111111111111111111111111111", f: 25 });
    const [first, second] = refused.bodies.map((b) => b.action.orders.map((o: { c?: string }) => o.c));
    expect(first).toHaveLength(2);
    for (const c of first) expect(c).toMatch(/^0x[0-9a-f]{32}$/);
    expect(new Set(first).size).toBe(2);
    expect(second).toEqual(first);
    // A client id the caller set is kept.
    const own = answers([{ status: "ok", response: { type: "order", data: { statuses: [{ resting: { oid: 1 } }] } } }]);
    const cloid = `0x${"ab".repeat(16)}`;
    await placeWithBuilder(new HlExchange(fresh(), { fetch: own.f }), { orders: [orderWire({ asset: 0, isBuy: true, price: "100", size: "1", reduceOnly: false, type: { limit: { tif: "Gtc" } }, cloid })], grouping: "na" });
    expect(own.bodies[0].action.orders[0].c).toBe(cloid);
  });

  it("an answer that is not JSON is reported as possibly sent, never as refused", async () => {
    const f = (async () => new Response("<html>", { status: 200 })) as unknown as typeof fetch;
    const e = await new HlExchange(fresh(), { fetch: f }).claimRewards().catch((x) => x);
    expect(e).toBeInstanceOf(HlError);
    expect(e.refused).toBe(false);
  });
});

describe("the liquidation estimate", () => {
  it("is Hyperliquid's formula with the position's own maintenance margin: equity equals maintenance at that price", () => {
    for (const [entry, size, margin, maxLev] of [[100, 10, 100, 40], [3000, 0.5, 200, 25], [0.5, 10_000, 600, 10], [97_000, 0.01, 50, 50]] as const) {
      const l = 1 / (2 * maxLev);
      for (const isLong of [true, false]) {
        const liq = estimateLiquidationPx({ entryPx: entry, size, isLong, margin, maxLeverage: maxLev })!;
        const side = isLong ? 1 : -1;
        expect(margin + side * size * (liq - entry)).toBeCloseTo(l * size * liq, 6);
        expect(isLong ? liq < entry : liq > entry).toBe(true);
      }
    }
  });

  it("is null when nothing liquidates the position, or for nonsense", () => {
    // A 1x long backed by more than its notional is never liquidated.
    expect(estimateLiquidationPx({ entryPx: 100, size: 1, isLong: true, margin: 200, maxLeverage: 40 })).toBeNull();
    expect(estimateLiquidationPx({ entryPx: 0, size: 1, isLong: true, margin: 1, maxLeverage: 40 })).toBeNull();
    expect(estimateLiquidationPx({ entryPx: 1, size: 1, isLong: true, margin: Number.NaN, maxLeverage: 40 })).toBeNull();
  });
});

describe("Hyperliquid's numbers, read strictly", () => {
  it("decimal strings only", () => {
    expect(hlNumber("12.5")).toBe(12.5);
    expect(hlNumber("-0.25")).toBe(-0.25);
    for (const bad of ["", " 1", "1e3", "0x10", "NaN", "Infinity", 1, null, true]) expect(() => hlNumber(bad)).toThrow();
  });

  it("BNB's mid as USDC base units, exactly, and no price is an error", async () => {
    expect(await bnbMidInUsdc({ fetch: answers([{ BTC: "97000.5", HYPE: "61.29", BNB: "431.3617759" }]).f })).toBe(431_361_775n);
    expect(await bnbMidInUsdc({ fetch: answers([{ BNB: "431" }]).f })).toBe(431_000_000n);
    for (const bad of [{}, { HYPE: "61.29" }, { BNB: "0" }, { BNB: "1e2" }, { BNB: 431 }, { BNB: "-1" }, null]) {
      await expect(bnbMidInUsdc({ fetch: answers([bad]).f }), JSON.stringify(bad)).rejects.toThrow(/BNB/);
    }
  });

  it("markets and accounts refuse a field that is not a number", () => {
    const ctx = { markPx: "10", midPx: null, oraclePx: "10", prevDayPx: "8", dayNtlVlm: "1000", openInterest: "5", funding: "0.0001", premium: null };
    expect(marketOf({ name: "X", szDecimals: 2, maxLeverage: 10 }, 3, ctx)).toMatchObject({ mark: 10, change: 0.25, openInterestUsd: 50, mid: null });
    expect(() => marketOf({ name: "X", szDecimals: 2, maxLeverage: 10 }, 3, { ...ctx, markPx: "abc" })).toThrow();
    const state = {
      marginSummary: { accountValue: "100", totalNtlPos: "0", totalMarginUsed: "0" },
      crossMarginSummary: { accountValue: "100" },
      crossMaintenanceMarginUsed: "0",
      withdrawable: "",
      assetPositions: [],
    };
    expect(() => accountOf(state)).toThrow();
  });
});
