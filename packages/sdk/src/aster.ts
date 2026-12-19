import { getAddress, zeroAddress, type Address, type Hex, type LocalAccount } from "viem";
import { fetchSignal } from "./net.js";

/**
 * Aster's V3 API as stealth's perps use it (docs/bnb/aster-perps.md): the perps key (Aster's "main" wallet) registers a
 * trading-only agent and approves stealth's builder, both on BNB Chain's signing domain (chain 56); the agent signs every
 * API call on Aster's API domain (chain 1666); the perps key alone signs a withdrawal, to its own address. Every
 * signature here is the one the live trial of 2026-12-17 (section 6 of that document) had accepted on mainnet: the same
 * messages, the same field order, the same encodings. Nothing here holds a key: the accounts are given.
 */

/** Aster's futures API: it answers browsers (`access-control-allow-origin: *`). */
export const ASTER_API = "https://fapi.asterdex.com";
/** Aster Chain's API: no CORS, so a browser reaches it only through the perps service's pass-through. */
export const ASTER_CHAIN_API = "https://chainapi.asterdex.com";
/** Aster's public withdrawal-fee estimate, which answers browsers (read live on 2026-12-17). */
export const ASTER_FEE_API = "https://www.asterdex.com/bapi/futures/v1/public/future/aster/estimate-withdraw-fee";

/** The chain the perps key signs agent and builder approvals on, and withdrawals for: BNB Chain. */
export const ASTER_MAIN_CHAIN_ID = 56;
/** The chain of the domain every API call is signed on, by the agent (or, for a withdrawal's auth, the perps key). */
export const ASTER_API_CHAIN_ID = 1666;

/** The EIP-712 domain of Aster's signed requests, on `chainId`. */
export function asterDomain(chainId: number) {
  return { name: "AsterSignTransaction", version: "1", chainId, verifyingContract: zeroAddress } as const;
}

/** A query string's one type: the query string itself is the message. */
export const ASTER_MESSAGE_TYPES = { Message: [{ name: "msg", type: "string" }] } as const;

/** A withdrawal's own signature (the user's `userSignature`): its domain and type, exactly as Aster's demo has them. */
export const ASTER_WITHDRAW_DOMAIN = { name: "Aster", version: "1", chainId: ASTER_MAIN_CHAIN_ID, verifyingContract: zeroAddress } as const;
export const ASTER_WITHDRAW_TYPES = {
  Action: [
    { name: "type", type: "string" },
    { name: "destination", type: "address" },
    { name: "destination Chain", type: "string" },
    { name: "token", type: "string" },
    { name: "amount", type: "string" },
    { name: "fee", type: "string" },
    { name: "nonce", type: "uint256" },
    { name: "aster chain", type: "string" },
  ],
} as const;

/** The name the app's agent is registered under. */
export const ASTER_AGENT_NAME = "stealth";
/**
 * The most this SDK lets a builder take on a futures trade: 0.05%, the fee stealth charges (docs/bnb/aster-perps.md,
 * D2). Aster itself allows up to 0.1%; nothing here signs an approval or an order above this.
 */
export const ASTER_MAX_BUILDER_FEE = "0.0005";
/** The assets a perps account withdraws to BNB Chain here. */
export type AsterAsset = "BNB" | "USDT";

// ---------------------------------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------------------------------

/** Aster refused a request: its own code (negative, as Aster numbers them; the HTTP status when it gave none) and message. */
export class AsterError extends Error {
  constructor(
    readonly code: number,
    readonly msg: string,
    readonly status: number,
  ) {
    super(`Aster refused the request (${code}): ${msg}`);
    this.name = "AsterError";
  }
}

/** Printable text, cut short: what Aster says is shown, never trusted. */
const printable = (v: unknown, max = 300) => String(v).replace(/[^\x20-\x7e]/g, "").slice(0, max);

/**
 * Aster's answer, or its refusal as an AsterError: an HTTP error, or a body `{ code, msg }` whose code is negative (Aster
 * answers some refusals with HTTP 200). A body that is not JSON is a refusal too.
 */
export async function asterAnswer<T>(res: Response): Promise<T> {
  const text = await res.text();
  let body: unknown;
  try {
    body = text ? JSON.parse(text) : {};
  } catch {
    throw new AsterError(res.status, text ? printable(text) : `HTTP ${res.status}`, res.status);
  }
  const o = body && typeof body === "object" && !Array.isArray(body) ? (body as { code?: unknown; msg?: unknown; message?: unknown }) : undefined;
  const code = typeof o?.code === "number" ? o.code : undefined;
  if (!res.ok || (code !== undefined && code < 0)) {
    const msg = o?.msg ?? o?.message;
    throw new AsterError(code ?? res.status, msg !== undefined && msg !== null ? printable(msg) : `HTTP ${res.status}`, res.status);
  }
  return body as T;
}

// ---------------------------------------------------------------------------------------------------------------------
// Query strings and nonces
// ---------------------------------------------------------------------------------------------------------------------

/** A value as a query string writes it: encodeURIComponent, and `!'()*` escaped too (Python's urlencode). */
export function asterEncode(v: string): string {
  return encodeURIComponent(v).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

/** `k=v&...` in the order given, values encoded, undefined and null left out. The signed message of an API call. */
export function asterQuery(p: Record<string, string | number | boolean | bigint | undefined | null>): string {
  return Object.entries(p)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${k}=${asterEncode(String(v))}`)
    .join("&");
}

/**
 * Nonces in microseconds, each strictly above the one before (from this module, whatever the account): an API call's
 * nonce is the time in microseconds, a registration's and a builder approval's the time in whole seconds times 10^6.
 */
let lastNonce = 0n;
function nextNonce(candidate: bigint): bigint {
  const n = candidate > lastNonce ? candidate : lastNonce + 1n;
  lastNonce = n;
  return n;
}
/** An API call's nonce: milliseconds times 1,000, strictly increasing. */
export function asterNonce(nowMs: number = Date.now()): bigint {
  return nextNonce(BigInt(Math.floor(nowMs)) * 1000n);
}
/** A main-key operation's nonce: whole seconds times 10^6, strictly increasing. */
export function asterMainNonce(nowMs: number = Date.now()): bigint {
  return nextNonce(BigInt(Math.floor(nowMs / 1000)) * 1_000_000n);
}

/** Signs `msg` as Aster's `Message{msg}` on `chainId`. */
export function signAsterMessage(account: LocalAccount, chainId: number, msg: string): Promise<Hex> {
  return account.signTypedData({ domain: asterDomain(chainId), types: ASTER_MESSAGE_TYPES, primaryType: "Message", message: { msg } });
}

/** What every request takes: where, with what, and the clock (tests). */
export interface AsterOptions {
  fetch?: typeof fetch;
  /** Aster's futures API (ASTER_API). */
  base?: string;
  now?: () => number;
}

const FORM = { "content-type": "application/x-www-form-urlencoded" } as const;
const fetchOf = (o: AsterOptions) => o.fetch ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
const baseOf = (o: AsterOptions, fallback = ASTER_API) => (o.base ?? fallback).replace(/\/+$/, "");

// ---------------------------------------------------------------------------------------------------------------------
// The perps key's own operations: agent, builder, withdrawal
// ---------------------------------------------------------------------------------------------------------------------

export interface RegisterAgentOptions extends AsterOptions {
  name?: string;
  /** When the agent stops being valid, in milliseconds. Default: a year on, as in the trial. */
  expiresAt?: number;
}

/**
 * The message the perps key signs to register `agent` (POST /fapi/v3/registerAndApproveAgent): the fields in the order
 * the trial (T2) signed them, raw (not encoded), with no IP whitelist. The agent trades and cannot withdraw.
 */
export function registerAgentParams(main: Address, agent: Address, p: { nonce: bigint; name: string; expiresAt: number }): Record<string, string> {
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(p.name)) throw new Error("An agent's name is 1 to 32 letters, digits, - or _.");
  return {
    user: getAddress(main),
    nonce: p.nonce.toString(),
    agentName: p.name,
    agentAddress: getAddress(agent),
    expired: String(Math.floor(p.expiresAt)),
    signatureChainId: String(ASTER_MAIN_CHAIN_ID),
    canSpotTrade: "true",
    canPerpTrade: "true",
    canWithdraw: "false",
  };
}

/** The raw `k=v&...` of a registration: what is signed. */
export const rawQuery = (p: Record<string, string>) => Object.entries(p).map(([k, v]) => `${k}=${v}`).join("&");

/**
 * Registers `agent` as a trading-only agent of `main`'s account: `main` signs the registration's message as
 * `Message{msg}` on chain 56 (`signatureChainId`), never 1666. Accepted before the account's first deposit (T2).
 */
export async function registerAsterAgent(main: LocalAccount, agent: Address, opts: RegisterAgentOptions = {}): Promise<{ code?: number; msg?: string }> {
  const now = opts.now?.() ?? Date.now();
  const p = registerAgentParams(main.address, agent, { nonce: asterMainNonce(now), name: opts.name ?? ASTER_AGENT_NAME, expiresAt: opts.expiresAt ?? now + 365 * 86_400_000 });
  const signature = await signAsterMessage(main, ASTER_MAIN_CHAIN_ID, rawQuery(p));
  const res = await fetchOf(opts)(`${baseOf(opts)}/fapi/v3/registerAndApproveAgent`, { method: "POST", headers: FORM, body: asterQuery({ ...p, signature }), signal: fetchSignal() });
  return asterAnswer(res);
}

/** A main-key operation's typed data: its keys capitalised, each type inferred from its value as Aster's demo does. */
export function asterMainTypedData(primaryType: string, params: Record<string, string | bigint | boolean>) {
  const message = Object.fromEntries(Object.entries(params).map(([k, v]) => [k[0]!.toUpperCase() + k.slice(1), v]));
  const fields = Object.entries(message).map(([name, v]) => ({ name, type: typeof v === "boolean" ? "bool" : typeof v === "bigint" ? "uint256" : "string" }));
  return { domain: asterDomain(ASTER_MAIN_CHAIN_ID), types: { [primaryType]: fields }, primaryType, message };
}

/** A fee rate as Aster takes it: a decimal from 0 to 0.001 (0.1%). */
export function asterFeeRate(rate: string): string {
  if (!/^(0|0?\.\d{1,8}|1)$/.test(rate) || Number(rate) > Number(ASTER_MAX_BUILDER_FEE)) throw new Error("A builder fee rate is a decimal of at most 0.0005 (0.05%).");
  return rate;
}

/**
 * Approves `builder` to charge up to `maxFeeRate` on every trade of `main`'s account (POST /fapi/v3/approveBuilder):
 * `ApproveBuilder` typed data over the parameters with their keys capitalised (builder, maxFeeRate, builderName,
 * asterChain, user as strings; nonce as uint256), on chain 56, sent in the query string with the signature and
 * `signatureChainId`, as in the trial (T3). Aster refuses it while the builder's account has no deposit.
 */
export async function approveAsterBuilder(
  main: LocalAccount,
  b: { builder: Address; maxFeeRate: string; name: string },
  opts: AsterOptions = {},
): Promise<{ code?: number; msg?: string }> {
  const params = {
    builder: getAddress(b.builder),
    maxFeeRate: asterFeeRate(b.maxFeeRate),
    builderName: b.name,
    asterChain: "Mainnet",
    user: getAddress(main.address),
    nonce: asterMainNonce(opts.now?.() ?? Date.now()),
  };
  const signature = await main.signTypedData(asterMainTypedData("ApproveBuilder", params) as never);
  const query = asterQuery({ ...params, signature, signatureChainId: ASTER_MAIN_CHAIN_ID });
  const res = await fetchOf(opts)(`${baseOf(opts)}/fapi/v3/approveBuilder?${query}`, { method: "POST", headers: FORM, signal: fetchSignal() });
  return asterAnswer(res);
}

/** A decimal amount as Aster writes it: digits, an optional fraction, nothing else. */
const DECIMAL = /^(0|[1-9]\d{0,20})(\.\d{1,18})?$/;
const decimal = (v: string, what: string) => {
  if (!DECIMAL.test(v)) throw new Error(`${what} is not a decimal amount.`);
  return v;
};

/** The withdrawal's own message (`Action`), for `main`'s account to its own address on BNB Chain. */
export function asterWithdrawAction(main: Address, w: { asset: AsterAsset; amount: string; fee: string; userNonce: bigint }) {
  return {
    type: "Withdraw",
    destination: getAddress(main),
    "destination Chain": "BSC",
    token: w.asset,
    amount: decimal(w.amount, "The amount"),
    fee: decimal(w.fee, "The fee"),
    nonce: w.userNonce,
    "aster chain": "Mainnet",
  } as const;
}

/**
 * Withdraws `amount` of `asset` from `main`'s futures account to `main`'s own address on BNB Chain (Aster refuses any
 * other receiver, T7), less `fee` (Aster's, `asterWithdrawFee`), which Aster takes from the amount. Two signatures, both
 * by the perps key: `userSignature` over `Action` (domain Aster/1/56), and the request's auth (`user` and `nonce`, no
 * `signer`) as `Message{msg}` on 1666; the agent could not (`Ip not in whitelist`, T5). Sent once: a lost answer may
 * still have been taken. Returns Aster's id of the withdrawal.
 */
export async function asterWithdraw(main: LocalAccount, w: { asset: AsterAsset; amount: string; fee: string }, opts: AsterOptions = {}): Promise<{ withdrawId: string; hash?: string }> {
  if (w.asset !== "BNB" && w.asset !== "USDT") throw new Error("Only BNB and USDT are withdrawn here.");
  const now = opts.now?.() ?? Date.now();
  const userNonce = BigInt(Math.floor(now)) * 1000n;
  const action = asterWithdrawAction(main.address, { ...w, userNonce });
  const userSignature = await main.signTypedData({ domain: ASTER_WITHDRAW_DOMAIN, types: ASTER_WITHDRAW_TYPES, primaryType: "Action", message: action });
  const p = {
    chainId: String(ASTER_MAIN_CHAIN_ID),
    asset: w.asset,
    amount: action.amount,
    fee: action.fee,
    receiver: action.destination,
    userNonce: userNonce.toString(),
    signatureType: "EOA",
    userSignature,
    nonce: asterNonce(now).toString(),
    user: getAddress(main.address),
  };
  const q = asterQuery(p);
  const signature = await signAsterMessage(main, ASTER_API_CHAIN_ID, q);
  const res = await fetchOf(opts)(`${baseOf(opts)}/fapi/v3/aster/user-withdraw`, { method: "POST", headers: FORM, body: `${q}&signature=${signature}`, signal: fetchSignal() });
  const r = await asterAnswer<{ withdrawId?: unknown; hash?: unknown }>(res);
  if (r.withdrawId === undefined || r.withdrawId === null) throw new AsterError(res.status, "the withdrawal was answered without an id", res.status);
  return { withdrawId: printable(r.withdrawId, 64), ...(typeof r.hash === "string" && { hash: printable(r.hash, 80) }) };
}

/** A non-negative number as a plain decimal string, never in exponent form. */
function plainDecimal(n: number): string {
  if (!Number.isFinite(n) || n < 0) throw new Error("not an amount");
  const s = String(n);
  return /e/i.test(s) ? n.toFixed(18).replace(/\.?0+$/, "") : s;
}

/**
 * Aster's fee to withdraw `asset` from a futures account to BNB Chain, in the asset (0.00023 BNB, about 0.1 USD, on
 * 2026-12-17), from its public estimate, which answers browsers. A decimal string, as `asterWithdraw` takes it.
 */
export async function asterWithdrawFee(asset: AsterAsset, opts: { fetch?: typeof fetch; url?: string } = {}): Promise<string> {
  if (asset !== "BNB" && asset !== "USDT") throw new Error("Only BNB and USDT are withdrawn here.");
  const url = `${opts.url ?? ASTER_FEE_API}?${asterQuery({ chainId: ASTER_MAIN_CHAIN_ID, network: "EVM", currency: asset, accountType: "perp" })}`;
  const res = await (opts.fetch ?? fetch)(url, { signal: fetchSignal() });
  const r = await asterAnswer<{ success?: unknown; data?: { gasCost?: unknown } }>(res);
  const cost = r.data?.gasCost;
  const v = typeof cost === "number" ? plainDecimal(cost) : typeof cost === "string" ? cost : undefined;
  if (r.success !== true || v === undefined || !DECIMAL.test(v)) throw new AsterError(res.status, "no withdrawal fee in Aster's answer", res.status);
  return v;
}

// ---------------------------------------------------------------------------------------------------------------------
// Decimal amounts
// ---------------------------------------------------------------------------------------------------------------------

/** A decimal string as base units of `decimals` (18 for BNB and BNB Chain's USDT). Refused with more decimals. */
export function asterUnits(v: string, decimals = 18): bigint {
  const m = DECIMAL.exec(v);
  if (!m) throw new Error("not a decimal amount");
  const frac = (m[2] ?? "").slice(1);
  if (frac.length > decimals) throw new Error("more decimals than the asset has");
  return BigInt(m[1]!) * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, "0") || "0");
}

/** Base units of `decimals` as a decimal string, with no trailing zeros. */
export function asterDecimal(units: bigint, decimals = 18): string {
  if (units < 0n) throw new Error("negative amount");
  const unit = 10n ** BigInt(decimals);
  const frac = (units % unit).toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${units / unit}${frac ? `.${frac}` : ""}`;
}

// ---------------------------------------------------------------------------------------------------------------------
// The agent's client
// ---------------------------------------------------------------------------------------------------------------------

export type AsterSide = "BUY" | "SELL";
export type AsterPositionSide = "BOTH" | "LONG" | "SHORT";
export type AsterTimeInForce = "GTC" | "IOC" | "FOK" | "GTX";

/**
 * An order: MARKET for a quantity; LIMIT for a quantity at a price (good till cancelled unless `timeInForce` says
 * otherwise); STOP_MARKET or TAKE_PROFIT_MARKET at `stopPrice`, for a quantity or closing the whole position
 * (`closePosition`, with no quantity and no reduceOnly, as Aster requires). Quantities and prices are decimal strings,
 * as Aster takes them; flags are booleans or Aster's own "true". `orderParams` refuses any field the type does not take.
 */
export interface AsterOrder {
  symbol: string;
  side: AsterSide;
  type: "MARKET" | "LIMIT" | "STOP_MARKET" | "TAKE_PROFIT_MARKET";
  quantity?: string;
  price?: string;
  stopPrice?: string;
  timeInForce?: AsterTimeInForce;
  reduceOnly?: boolean | "true";
  closePosition?: boolean | "true";
  workingType?: "MARK_PRICE" | "CONTRACT_PRICE";
  priceProtect?: boolean;
  positionSide?: AsterPositionSide;
  /** Up to 36 of `.A-Z:/a-z0-9_-`. */
  newClientOrderId?: string;
  newOrderRespType?: "ACK" | "RESULT";
}

export interface AsterOrderResult {
  orderId: number;
  clientOrderId: string;
  symbol: string;
  status: string;
  type: string;
  origType?: string;
  side: AsterSide;
  positionSide: AsterPositionSide;
  price: string;
  avgPrice: string;
  origQty: string;
  executedQty: string;
  cumQuote?: string;
  stopPrice?: string;
  reduceOnly: boolean;
  closePosition?: boolean;
  timeInForce?: string;
  workingType?: string;
  updateTime?: number;
  time?: number;
}

/** An order still open (GET /fapi/v3/openOrders): an order's fields, with when it was placed. */
export interface AsterOpenOrder extends AsterOrderResult {
  time: number;
}

/** A market's leverage brackets (GET /fapi/v3/leverageBrackets): the most leverage up to each notional. */
export interface AsterBrackets {
  symbol: string;
  brackets: { bracket: number; initialLeverage: number; notionalCap: number; notionalFloor: number; maintMarginRatio: number; cum?: number }[];
}

/** The account's own fee rates on a market (GET /fapi/v3/commissionRate), before stealth's builder fee. */
export interface AsterCommissionRate {
  symbol: string;
  makerCommissionRate: string;
  takerCommissionRate: string;
}

/** What a read takes: an abort signal alone, or a market and a signal. */
export type AsterRead = AbortSignal | { symbol?: string; signal?: AbortSignal };
const readOf = (o?: AsterRead): { symbol?: string; signal?: AbortSignal } => (o === undefined ? {} : o instanceof AbortSignal ? { signal: o } : o);

export interface AsterAssetBalance {
  asset: string;
  walletBalance: string;
  unrealizedProfit: string;
  marginBalance: string;
  maintMargin: string;
  initialMargin: string;
  availableBalance: string;
  maxWithdrawAmount: string;
  marginAvailable: boolean;
  updateTime: number;
}

export interface AsterAccountPosition {
  symbol: string;
  positionAmt: string;
  entryPrice: string;
  unrealizedProfit: string;
  leverage: string;
  isolated: boolean;
  positionSide: AsterPositionSide;
  notional: string;
  initialMargin: string;
  maintMargin: string;
  updateTime: number;
}

export interface AsterAccount {
  feeTier: number;
  canTrade: boolean;
  canDeposit: boolean;
  canWithdraw: boolean;
  totalWalletBalance: string;
  totalUnrealizedProfit: string;
  totalMarginBalance: string;
  totalInitialMargin: string;
  totalMaintMargin: string;
  availableBalance: string;
  maxWithdrawAmount: string;
  assets: AsterAssetBalance[];
  positions: AsterAccountPosition[];
}

export interface AsterBalance {
  asset: string;
  balance: string;
  crossWalletBalance: string;
  crossUnPnl: string;
  availableBalance: string;
  maxWithdrawAmount: string;
  marginAvailable: boolean;
  updateTime: number;
}

export interface AsterPosition {
  symbol: string;
  positionAmt: string;
  entryPrice: string;
  markPrice: string;
  unRealizedProfit: string;
  liquidationPrice: string;
  leverage: string;
  marginType: "isolated" | "cross";
  isolatedMargin: string;
  positionSide: AsterPositionSide;
  notional: string;
  updateTime: number;
}

export interface AsterTrade {
  id: number;
  orderId: number;
  symbol: string;
  side: AsterSide;
  positionSide: AsterPositionSide;
  price: string;
  qty: string;
  quoteQty: string;
  realizedPnl: string;
  commission: string;
  commissionAsset: string;
  buyer: boolean;
  maker: boolean;
  time: number;
}

export interface AsterIncome {
  symbol: string;
  incomeType: string;
  income: string;
  asset: string;
  info: string;
  time: number;
  tranId: string | number;
  tradeId: string;
}

export interface AsterBuilder {
  builder: string;
  maxFeeRate: string;
  builderName?: string;
}

export interface AsterClientOptions extends AsterOptions {
  /** The account: the perps address. */
  user: Address;
  /** The agent the perps key registered: it signs every call. */
  agent: LocalAccount;
  /** Stealth's builder and its fee rate (owner decision D2: 0.0005), attached to every order. */
  builder: Address;
  feeRate: string;
}

type Param = string | number | boolean | bigint | undefined;
type Method = "GET" | "POST" | "PUT" | "DELETE";

/** The order's parameters, every one Aster's type takes and none it refuses, then stealth's builder and fee rate. */
export function orderParams(o: AsterOrder, builder: Address, feeRate: string): Record<string, string> {
  const p: Record<string, Param> = { symbol: o.symbol, side: o.side, type: o.type, positionSide: o.positionSide };
  if (!/^[A-Z0-9]{2,30}$/.test(o.symbol)) throw new Error("not a symbol");
  if (o.side !== "BUY" && o.side !== "SELL") throw new Error("an order buys or sells");
  if (o.newClientOrderId !== undefined && !/^[.A-Z:/a-z0-9_-]{1,36}$/.test(o.newClientOrderId)) throw new Error("not a client order id");
  const flag = (v: boolean | "true" | undefined) => v === true || v === "true";
  const reduceOnly = flag(o.reduceOnly);
  const closePosition = flag(o.closePosition);
  const none = (fields: (keyof AsterOrder)[]) => {
    for (const f of fields) if (o[f] !== undefined) throw new Error(`a ${o.type} order takes no ${f}`);
  };
  if (o.type === "MARKET") {
    none(["price", "stopPrice", "timeInForce", "closePosition", "workingType", "priceProtect"]);
    p.quantity = decimal(o.quantity ?? "", "The quantity");
    if (reduceOnly) p.reduceOnly = "true";
  } else if (o.type === "LIMIT") {
    none(["stopPrice", "closePosition", "workingType", "priceProtect"]);
    const tif = o.timeInForce ?? "GTC";
    if (!["GTC", "IOC", "FOK", "GTX"].includes(tif)) throw new Error("not a time in force");
    p.timeInForce = tif;
    p.quantity = decimal(o.quantity ?? "", "The quantity");
    p.price = decimal(o.price ?? "", "The price");
    if (reduceOnly) p.reduceOnly = "true";
  } else if (o.type === "STOP_MARKET" || o.type === "TAKE_PROFIT_MARKET") {
    none(["price", "timeInForce"]);
    p.stopPrice = decimal(o.stopPrice ?? "", "The trigger price");
    if (closePosition) {
      if (o.quantity !== undefined || reduceOnly) throw new Error("an order closing the position takes no quantity and no reduceOnly");
      p.closePosition = "true";
    } else {
      p.quantity = decimal(o.quantity ?? "", "The quantity");
      if (reduceOnly) p.reduceOnly = "true";
    }
    if (o.workingType) p.workingType = o.workingType;
    if (o.priceProtect) p.priceProtect = "TRUE";
  } else throw new Error("not an order type the app places");
  p.newClientOrderId = o.newClientOrderId;
  p.newOrderRespType = o.newOrderRespType;
  p.builder = getAddress(builder);
  p.feeRate = asterFeeRate(feeRate);
  return Object.fromEntries(Object.entries(p).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)]));
}

/**
 * The agent's client of Aster's futures API: every call is signed by the agent as `Message{msg}` on chain 1666 over the
 * query string of its parameters followed by `nonce` (microseconds, strictly increasing), `user` and `signer`; GET and
 * DELETE send it in the URL, POST and PUT in a form body, as the trial did (T4). Every order names stealth's builder and
 * fee rate. Aster's refusals throw AsterError.
 */
export class AsterClient {
  readonly user: Address;
  readonly agent: LocalAccount;
  readonly builder: Address;
  readonly feeRate: string;
  readonly base: string;
  private readonly f: typeof fetch;
  private readonly now: () => number;

  constructor(o: AsterClientOptions) {
    this.user = getAddress(o.user);
    this.agent = o.agent;
    this.builder = getAddress(o.builder);
    this.feeRate = asterFeeRate(o.feeRate);
    this.base = baseOf(o);
    this.f = fetchOf(o);
    this.now = o.now ?? Date.now;
    if (this.agent.address.toLowerCase() === this.user.toLowerCase()) throw new Error("The agent is a key of its own, never the perps key.");
  }

  /** The signed query string of a call: its parameters, then nonce, user and signer, and the agent's signature. */
  async sign(params: Record<string, Param> = {}): Promise<string> {
    const p: Record<string, string> = {};
    for (const [k, v] of Object.entries(params)) if (v !== undefined) p[k] = String(v);
    Object.assign(p, { nonce: asterNonce(this.now()).toString(), user: this.user, signer: getAddress(this.agent.address) });
    const q = asterQuery(p);
    return `${q}&signature=${await signAsterMessage(this.agent, ASTER_API_CHAIN_ID, q)}`;
  }

  /** Any signed call, at `base` (Aster's futures API by default; Aster Chain's API or the perps service's pass-through). */
  async call<T>(method: Method, path: string, params: Record<string, Param> = {}, base: string = this.base, signal?: AbortSignal): Promise<T> {
    if (!path.startsWith("/")) throw new Error("a path starts with /");
    const signed = await this.sign(params);
    const inUrl = method === "GET" || method === "DELETE";
    const url = `${base.replace(/\/+$/, "")}${path}${inUrl ? `?${signed}` : ""}`;
    const res = await this.f(url, { method, headers: FORM, ...(!inUrl && { body: signed }), signal: fetchSignal("request", signal) });
    return asterAnswer<T>(res);
  }

  /** Places an order, always with stealth's builder and fee rate. */
  placeOrder(o: AsterOrder): Promise<AsterOrderResult> {
    return this.call("POST", "/fapi/v3/order", orderParams(o, this.builder, this.feeRate));
  }

  /** Cancels one order, by Aster's id or by the client's own. */
  cancelOrder(symbol: string, id: number | { orderId: number } | { origClientOrderId: string }): Promise<AsterOrderResult> {
    return this.call("DELETE", "/fapi/v3/order", { symbol, ...(typeof id === "number" ? { orderId: id } : id) });
  }

  /** Cancels every open order of `symbol`. */
  cancelAll(symbol: string): Promise<{ code?: number; msg?: string }> {
    return this.call("DELETE", "/fapi/v3/allOpenOrders", { symbol });
  }

  account(signal?: AbortSignal): Promise<AsterAccount> {
    return this.call("GET", "/fapi/v3/account", {}, this.base, signal);
  }

  async balances(signal?: AbortSignal): Promise<AsterBalance[]> {
    return list(await this.call<unknown>("GET", "/fapi/v3/balance", {}, this.base, signal));
  }

  /** Every market's position and setting (leverage, margin type), or one market's. */
  async positions(o?: AsterRead): Promise<AsterPosition[]> {
    const { symbol, signal } = readOf(o);
    return list(await this.call<unknown>("GET", "/fapi/v3/positionRisk", { symbol }, this.base, signal));
  }

  async openOrders(o?: AsterRead): Promise<AsterOpenOrder[]> {
    const { symbol, signal } = readOf(o);
    return list(await this.call<unknown>("GET", "/fapi/v3/openOrders", { symbol }, this.base, signal));
  }

  /** One market's fills: the last 7 days unless a window is given. */
  async userTrades(symbol: string, q: AbortSignal | { startTime?: number; endTime?: number; fromId?: number; orderId?: number; limit?: number; signal?: AbortSignal } = {}): Promise<AsterTrade[]> {
    const { signal, ...window } = q instanceof AbortSignal ? { signal: q } : q;
    return list(await this.call<unknown>("GET", "/fapi/v3/userTrades", { symbol, ...window }, this.base, signal));
  }

  async income(q: { symbol?: string; incomeType?: string; startTime?: number; endTime?: number; limit?: number } = {}, signal?: AbortSignal): Promise<AsterIncome[]> {
    return list(await this.call<unknown>("GET", "/fapi/v3/income", q, this.base, signal));
  }

  /** Every market's leverage brackets, or one market's: the most leverage per notional, which Aster's market list lacks. */
  async leverageBrackets(o?: AsterRead): Promise<AsterBrackets[]> {
    const { symbol, signal } = readOf(o);
    const r = await this.call<unknown>("GET", "/fapi/v3/leverageBrackets", { symbol }, this.base, signal);
    // One market's answer is an object, every market's a list.
    return symbol !== undefined && r !== null && typeof r === "object" && !Array.isArray(r) ? [r as AsterBrackets] : list(r);
  }

  /** The account's maker and taker fee rates on `symbol`, Aster's own (stealth's builder fee comes on top). */
  commissionRate(symbol: string, signal?: AbortSignal): Promise<AsterCommissionRate> {
    return this.call("GET", "/fapi/v3/commissionRate", { symbol }, this.base, signal);
  }

  setLeverage(symbol: string, leverage: number): Promise<{ leverage: number; maxNotionalValue: string; symbol: string }> {
    if (!Number.isSafeInteger(leverage) || leverage < 1 || leverage > 125) throw new Error("Leverage is a whole number from 1 to 125.");
    return this.call("POST", "/fapi/v3/leverage", { symbol, leverage });
  }

  setMarginType(symbol: string, marginType: "ISOLATED" | "CROSSED"): Promise<{ code?: number; msg?: string }> {
    return this.call("POST", "/fapi/v3/marginType", { symbol, marginType });
  }

  /** The user data stream's key (wss://fstream.asterdex.com/ws/<listenKey>), valid 60 minutes. */
  async listenKey(): Promise<string> {
    const r = await this.call<{ listenKey?: unknown }>("POST", "/fapi/v3/listenKey");
    if (typeof r.listenKey !== "string" || !/^[A-Za-z0-9]{1,128}$/.test(r.listenKey)) throw new AsterError(0, "no listen key in Aster's answer", 200);
    return r.listenKey;
  }

  /** Extends the user data stream's key by 60 minutes. */
  async keepAliveListenKey(): Promise<void> {
    await this.call("PUT", "/fapi/v3/listenKey");
  }

  /** The builders this account approved, and at what most. */
  async builders(): Promise<AsterBuilder[]> {
    return list(await this.call<unknown>("GET", "/fapi/v3/builder"));
  }
}

function list<T>(v: unknown): T[] {
  if (!Array.isArray(v)) throw new AsterError(0, "Aster answered with something other than a list", 200);
  return v as T[];
}

// ---------------------------------------------------------------------------------------------------------------------
// Privacy mode
// ---------------------------------------------------------------------------------------------------------------------

export type AsterPrivacy = "PUBLIC" | "PRIVATE";

const privacyOf = (r: { status?: unknown }): AsterPrivacy => {
  if (r.status !== "PRIVATE" && r.status !== "PUBLIC") throw new AsterError(0, "no privacy status in Aster's answer", 200);
  return r.status;
};

/**
 * Turns privacy mode on (T6): the agent-signed `POST /aster-chain/v3/account/modify-status status=PRIVATE`, sent to the
 * perps service's pass-through at `passThroughUrl` (Aster Chain's API has no CORS), which forwards it unchanged to
 * chainapi. Covers orders placed after it. Submitting PRIVATE again changes nothing, so it doubles as the status read
 * from a browser: returns the status Aster answers.
 */
export async function setAsterPrivacy(client: AsterClient, passThroughUrl: string): Promise<AsterPrivacy> {
  return privacyOf(await client.call<{ status?: unknown }>("POST", "/aster-chain/v3/account/modify-status", { status: "PRIVATE" }, passThroughUrl));
}

/** The account's privacy status (GET /aster-chain/v3/account/status, agent-signed), where Aster Chain's API is reachable. */
export async function asterPrivacyStatus(client: AsterClient, base: string = ASTER_CHAIN_API): Promise<AsterPrivacy> {
  return privacyOf(await client.call<{ status?: unknown }>("GET", "/aster-chain/v3/account/status", {}, base));
}
