import { isAddress, type Address } from "viem";

/** A perps price carries at most this many decimals, less the market's size decimals. */
export const PERP_MAX_DECIMALS = 6;
/** A price that is not an integer carries at most this many significant figures. */
export const MAX_SIG_FIGS = 5;

/**
 * A finite number written out in plain decimal digits, never in exponent notation: its shortest round-trip form, the
 * digits JavaScript prints for it, moved by the exponent. 1e-7 → "0.0000001", 1e21 → "1000000000000000000000".
 */
export function plainDecimal(x: number): string {
  if (!Number.isFinite(x)) throw new Error(`not a number: ${x}`);
  const s = String(x);
  const m = /^(-?)(\d+)(?:\.(\d+))?e([+-]\d+)$/.exec(s);
  if (!m) return s;
  const [, sign, int, frac = "", e] = m;
  const digits = int! + frac;
  const point = int!.length + Number(e);
  if (point <= 0) return `${sign}0.${"0".repeat(-point)}${digits}`;
  if (point >= digits.length) return `${sign}${digits}${"0".repeat(point - digits.length)}`;
  return `${sign}${digits.slice(0, point)}.${digits.slice(point)}`;
}

/** Removes trailing zeros, and a trailing point, from a decimal string; "-0" is "0". */
function strip(s: string): string {
  const t = s.includes(".") ? s.replace(/0+$/, "").replace(/\.$/, "") : s;
  return t === "-0" ? "0" : t;
}

/**
 * Python's `float_to_wire`: the number to 8 decimals, trailing zeros removed. Refuses a number 8 decimals would round
 * (by 1e-12 or more), as the Python SDK does.
 */
export function floatToWire(x: number): string {
  if (!Number.isFinite(x)) throw new Error(`not a number: ${x}`);
  // toFixed writes exponent notation from 1e21 on: such a number is an integer, written out in full.
  const rounded = Math.abs(x) >= 1e21 ? plainDecimal(x) : x.toFixed(8);
  if (Math.abs(Number(rounded) - x) >= 1e-12) throw new Error(`${x} does not fit 8 decimals`);
  return strip(rounded);
}

/** Python's `float_to_int_for_hashing`: a number in units of 1e-8, for actions that hash integers. */
export function floatToIntForHashing(x: number): bigint {
  // An integer is scaled exactly, as Python scales an int; a float product would lose digits above 2^53.
  if (Number.isSafeInteger(x)) return BigInt(x) * 100_000_000n;
  const scaled = x * 1e8;
  if (!Number.isFinite(scaled) || Math.abs(Math.round(scaled) - scaled) >= 1e-3) throw new Error(`${x} does not fit 8 decimals`);
  return BigInt(Math.round(scaled));
}

/**
 * A perps price as Hyperliquid takes it: an integer as it is; otherwise at most 5 significant figures and at most
 * `6 - szDecimals` decimals (the Python SDK's `round(float(f"{px:.5g}"), 6 - sz_decimals)`). Refuses a price that rounds
 * to nothing.
 */
export function formatPrice(px: number, szDecimals: number): string {
  if (!Number.isFinite(px) || !(px > 0)) throw new Error(`not a price: ${px}`);
  if (!Number.isInteger(szDecimals) || szDecimals < 0 || szDecimals > PERP_MAX_DECIMALS) throw new Error(`bad size decimals: ${szDecimals}`);
  if (Number.isInteger(px)) return plainDecimal(px);
  const sig = Number(px.toPrecision(MAX_SIG_FIGS));
  const out = Number.isInteger(sig) ? plainDecimal(sig) : strip(sig.toFixed(PERP_MAX_DECIMALS - szDecimals));
  if (!(Number(out) > 0)) throw new Error(`${px} is below the smallest price this market takes.`);
  return out;
}

/**
 * A size cut down to the market's size decimals, from its decimal digits rather than through a float product: 0.3
 * stays 0.3 and 0.1 + 0.2 becomes 0.3. Refuses a size that cuts to nothing.
 */
export function formatSize(sz: number, szDecimals: number): string {
  if (!Number.isFinite(sz) || !(sz > 0)) throw new Error(`not a size: ${sz}`);
  if (!Number.isInteger(szDecimals) || szDecimals < 0 || szDecimals > 8) throw new Error(`bad size decimals: ${szDecimals}`);
  const [int, frac = ""] = plainDecimal(sz).split(".");
  const out = strip(szDecimals === 0 ? int! : `${int}.${frac.slice(0, szDecimals)}`);
  if (!(Number(out) > 0)) throw new Error("That size rounds to nothing for this market.");
  return out;
}

export type Tif = "Gtc" | "Ioc" | "Alo";

export type OrderType = { limit: { tif: Tif } } | { trigger: { isMarket: boolean; triggerPx: string; tpsl: "tp" | "sl" } };

/**
 * One order as the wire takes it. Its keys are written in this order: the action is hashed as msgpack. A type alias, not
 * an interface, so that an order action is a `Packable` as it is.
 */
export type OrderWire = {
  a: number;
  b: boolean;
  p: string;
  s: string;
  r: boolean;
  t: OrderType;
  c?: string;
};

const DECIMAL = /^(0|[1-9]\d*)(\.\d*[1-9])?$/;

export function orderWire(o: { asset: number; isBuy: boolean; price: string; size: string; reduceOnly: boolean; type: OrderType; cloid?: string }): OrderWire {
  if (!Number.isSafeInteger(o.asset) || o.asset < 0) throw new Error(`bad asset index: ${o.asset}`);
  if (!DECIMAL.test(o.price) || !DECIMAL.test(o.size)) throw new Error("Prices and sizes go on the wire as plain decimals.");
  let t: OrderType;
  if ("limit" in o.type) t = { limit: { tif: o.type.limit.tif } };
  else {
    const { isMarket, triggerPx, tpsl } = o.type.trigger;
    if (!DECIMAL.test(triggerPx)) throw new Error("A trigger price goes on the wire as a plain decimal.");
    t = { trigger: { isMarket, triggerPx, tpsl } };
  }
  const w: OrderWire = { a: o.asset, b: o.isBuy, p: o.price, s: o.size, r: o.reduceOnly, t };
  if (o.cloid !== undefined) {
    if (!/^0x[0-9a-f]{32}$/.test(o.cloid)) throw new Error("A client order id is 16 bytes, as 0x and 32 lowercase hex digits.");
    w.c = o.cloid;
  }
  return w;
}

export type Grouping = "na" | "normalTpsl" | "positionTpsl";

/** A builder fee on an order: `f` in tenths of a basis point (25 is 0.025%). A type alias, as `OrderWire`. */
export type Builder = {
  b: Address;
  f: number;
};

/** Hyperliquid's ceiling for a perps builder fee: 0.1%, in tenths of a basis point. */
export const MAX_PERP_BUILDER_FEE = 100;

export function orderAction(orders: OrderWire[], grouping: Grouping = "na", builder?: Builder) {
  const action: { type: "order"; orders: OrderWire[]; grouping: Grouping; builder?: Builder } = { type: "order", orders, grouping };
  if (builder) {
    if (!isAddress(builder.b, { strict: false })) throw new Error("not a builder address");
    if (!Number.isInteger(builder.f) || builder.f < 0 || builder.f > MAX_PERP_BUILDER_FEE) throw new Error(`bad builder fee: ${builder.f}`);
    action.builder = { b: builder.b.toLowerCase() as Address, f: builder.f };
  }
  return action;
}

export function cancelAction(cancels: { asset: number; oid: number }[]) {
  return { type: "cancel" as const, cancels: cancels.map((c) => ({ a: c.asset, o: c.oid })) };
}

export function updateLeverageAction(asset: number, isCross: boolean, leverage: number) {
  if (!Number.isInteger(leverage) || leverage < 1) throw new Error(`bad leverage: ${leverage}`);
  return { type: "updateLeverage" as const, asset, isCross, leverage };
}

/** A builder fee rate as `approveBuilderFee` takes it, from tenths of a basis point: 25 → "0.025%". */
export function builderFeeRate(tenthsOfBps: number): string {
  if (!Number.isInteger(tenthsOfBps) || tenthsOfBps < 0 || tenthsOfBps > MAX_PERP_BUILDER_FEE) throw new Error(`bad builder fee: ${tenthsOfBps}`);
  return `${strip((tenthsOfBps / 1000).toFixed(3))}%`;
}
