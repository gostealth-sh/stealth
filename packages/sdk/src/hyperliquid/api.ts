import { getAddress, isAddress, type Address, type LocalAccount } from "viem";
import { fetchSignal } from "../net.js";
import type { Packable } from "./msgpack.js";
import type { UserOutcomeAction } from "./outcomes.js";
import { signL1Action, signUserAction, type HlSignature, type UserActionType } from "./signing.js";
import {
  builderFeeRate,
  cancelAction,
  formatPrice,
  formatSize,
  orderAction,
  orderWire,
  updateLeverageAction,
  type Builder,
  type Grouping,
  type OrderWire,
} from "./wire.js";

/**
 * Hyperliquid's API over fetch, with no third-party Hyperliquid SDK: public reads (/info) and signed actions
 * (/exchange). A signed action is posted once and never again: if its answer is lost, it may have gone through.
 */

export const HL_API = "https://api.hyperliquid.xyz";
export const HL_WS = "wss://api.hyperliquid.xyz/ws";

export interface HlOptions {
  /** Another base URL for the same API (a relay of it). */
  api?: string;
  fetch?: typeof fetch;
  signal?: AbortSignal;
}

/** POST /info. */
export async function hlInfo<T>(body: Record<string, unknown>, opts: HlOptions = {}): Promise<T> {
  const res = await (opts.fetch ?? fetch)(`${opts.api ?? HL_API}/info`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: fetchSignal("request", opts.signal),
  });
  if (!res.ok) throw new Error(`Hyperliquid: HTTP ${res.status}`);
  return (await res.json()) as T;
}

/** A number Hyperliquid sends as a decimal string, read strictly: "", "0x10", "1e3" or a non-string are refused. */
export function hlNumber(v: unknown): number {
  if (typeof v !== "string" || !/^-?(0|[1-9]\d*)(\.\d+)?$/.test(v)) throw new Error(`Hyperliquid sent a number that is not one: ${JSON.stringify(v)}`);
  return Number(v);
}

const orNull = (v: unknown) => (v == null ? null : hlNumber(v));

// ---------------------------------------------------------------------------------------------------------------------
// Markets
// ---------------------------------------------------------------------------------------------------------------------

export interface PerpMarket {
  name: string;
  /** The asset index orders use. */
  asset: number;
  szDecimals: number;
  maxLeverage: number;
  onlyIsolated: boolean;
  mark: number;
  mid: number | null;
  oracle: number;
  prevDay: number;
  /** Over 24 hours, as a fraction: 0.05 is 5%. */
  change: number | null;
  volume: number;
  openInterestUsd: number;
  /** The hourly funding rate. */
  funding: number;
  premium: number | null;
}

export interface MetaUniverse {
  name: string;
  szDecimals: number;
  maxLeverage: number;
  onlyIsolated?: boolean;
  isDelisted?: boolean;
  marginMode?: string;
}

export interface AssetCtx {
  markPx: string;
  midPx: string | null;
  oraclePx: string;
  prevDayPx: string;
  dayNtlVlm: string;
  openInterest: string;
  funding: string;
  premium: string | null;
}

export function marketOf(u: MetaUniverse, asset: number, c: AssetCtx): PerpMarket {
  const mark = hlNumber(c.markPx);
  const prevDay = hlNumber(c.prevDayPx);
  return {
    name: u.name,
    asset,
    szDecimals: u.szDecimals,
    maxLeverage: u.maxLeverage,
    onlyIsolated: !!u.onlyIsolated || u.marginMode === "strictIsolated" || u.marginMode === "noCross",
    mark,
    mid: orNull(c.midPx),
    oracle: hlNumber(c.oraclePx),
    prevDay,
    change: prevDay > 0 ? mark / prevDay - 1 : null,
    volume: hlNumber(c.dayNtlVlm),
    openInterestUsd: hlNumber(c.openInterest) * mark,
    funding: hlNumber(c.funding),
    premium: orNull(c.premium),
  };
}

/** Every live perp market, by 24-hour volume. */
export async function perpMarkets(opts: HlOptions = {}): Promise<PerpMarket[]> {
  const [meta, ctxs] = await hlInfo<[{ universe: MetaUniverse[] }, AssetCtx[]]>({ type: "metaAndAssetCtxs" }, opts);
  const out: PerpMarket[] = [];
  meta.universe.forEach((u, i) => {
    if (!u.isDelisted && ctxs[i]) out.push(marketOf(u, i, ctxs[i]));
  });
  return out.sort((a, b) => b.volume - a.volume);
}

/** Mid prices by coin name ("BNB", "BTC"…). */
export async function allMids(opts: HlOptions = {}): Promise<Record<string, number>> {
  const mids = await hlInfo<Record<string, string>>({ type: "allMids" }, opts);
  return Object.fromEntries(Object.entries(mids).map(([k, v]) => [k, hlNumber(v)]));
}

/**
 * BNB's mid on Hyperliquid (allMids, its BNB perp), as USDC base units (6 decimals) one BNB is worth, read exactly from
 * Hyperliquid's decimal string: the price a funding in BNB and a withdrawal to BNB are measured against. A missing or
 * zero price is an error.
 */
export async function bnbMidInUsdc(opts: HlOptions = {}): Promise<bigint> {
  const mids = await hlInfo<Record<string, unknown>>({ type: "allMids" }, opts);
  const v = mids?.BNB;
  if (typeof v !== "string" || !/^(0|[1-9]\d{0,11})(\.\d+)?$/.test(v)) throw new Error("Hyperliquid sent no price for BNB.");
  const [whole, frac = ""] = v.split(".");
  const px = BigInt(whole!) * 1_000_000n + BigInt(frac.slice(0, 6).padEnd(6, "0"));
  if (px === 0n) throw new Error("Hyperliquid sent no price for BNB.");
  return px;
}

// ---------------------------------------------------------------------------------------------------------------------
// Account
// ---------------------------------------------------------------------------------------------------------------------

export interface PerpPosition {
  coin: string;
  /** Signed size: positive long, negative short. */
  size: number;
  entryPx: number;
  positionValue: number;
  unrealizedPnl: number;
  returnOnEquity: number;
  liquidationPx: number | null;
  leverage: { type: "cross" | "isolated"; value: number };
  marginUsed: number;
  maxLeverage: number;
  /** Funding since the position opened: paid is negative, received positive. */
  fundingSinceOpen: number;
}

export interface PerpAccount {
  accountValue: number;
  totalNtlPos: number;
  marginUsed: number;
  withdrawable: number;
  crossMaintenanceMarginUsed: number;
  crossAccountValue: number;
  positions: PerpPosition[];
}

export interface ClearinghouseState {
  marginSummary: { accountValue: string; totalNtlPos: string; totalMarginUsed: string };
  crossMarginSummary: { accountValue: string };
  crossMaintenanceMarginUsed: string;
  withdrawable: string;
  assetPositions: {
    position: {
      coin: string;
      szi: string;
      entryPx: string;
      positionValue: string;
      unrealizedPnl: string;
      returnOnEquity: string;
      liquidationPx: string | null;
      leverage: { type: "cross" | "isolated"; value: number };
      marginUsed: string;
      maxLeverage: number;
      cumFunding: { sinceOpen: string };
    };
  }[];
}

export function accountOf(s: ClearinghouseState): PerpAccount {
  return {
    accountValue: hlNumber(s.marginSummary.accountValue),
    totalNtlPos: hlNumber(s.marginSummary.totalNtlPos),
    marginUsed: hlNumber(s.marginSummary.totalMarginUsed),
    withdrawable: hlNumber(s.withdrawable),
    crossMaintenanceMarginUsed: hlNumber(s.crossMaintenanceMarginUsed),
    crossAccountValue: hlNumber(s.crossMarginSummary.accountValue),
    positions: s.assetPositions.map(({ position: p }) => ({
      coin: p.coin,
      size: hlNumber(p.szi),
      entryPx: hlNumber(p.entryPx),
      positionValue: hlNumber(p.positionValue),
      unrealizedPnl: hlNumber(p.unrealizedPnl),
      returnOnEquity: hlNumber(p.returnOnEquity),
      liquidationPx: orNull(p.liquidationPx),
      leverage: p.leverage,
      marginUsed: hlNumber(p.marginUsed),
      maxLeverage: p.maxLeverage,
      // Hyperliquid counts funding paid as positive: turned so that paid reads negative.
      fundingSinceOpen: -hlNumber(p.cumFunding.sinceOpen),
    })),
  };
}

export async function perpAccount(user: Address, opts: HlOptions = {}): Promise<PerpAccount> {
  return accountOf(await hlInfo<ClearinghouseState>({ type: "clearinghouseState", user: user.toLowerCase() }, opts));
}

/** An agent wallet an account approved: it signs the account's trades, and cannot move its funds. */
export interface HlAgent {
  name: string;
  address: Address;
  /** Unix milliseconds after which Hyperliquid no longer takes its signatures. */
  validUntil: number;
}

/** The named agent wallets `user` approved (Hyperliquid's extraAgents), read strictly. */
export async function hlAgents(user: Address, opts: HlOptions = {}): Promise<HlAgent[]> {
  const list = await hlInfo<unknown>({ type: "extraAgents", user: user.toLowerCase() }, opts);
  if (!Array.isArray(list)) throw new Error("Hyperliquid sent a list of agents that is not one.");
  return list.map((a: unknown) => {
    const o = a as { name?: unknown; address?: unknown; validUntil?: unknown };
    if (typeof o?.name !== "string" || typeof o.address !== "string" || !isAddress(o.address, { strict: false })) {
      throw new Error("Hyperliquid sent an agent that is not one.");
    }
    if (typeof o.validUntil !== "number" || !Number.isSafeInteger(o.validUntil)) throw new Error("Hyperliquid sent an agent that is not one.");
    return { name: o.name, address: getAddress(o.address), validUntil: o.validUntil };
  });
}

/** The highest builder fee `user` approved for `builder`, in tenths of a basis point. */
export async function maxBuilderFee(user: Address, builder: Address, opts: HlOptions = {}): Promise<number> {
  const n = await hlInfo<unknown>({ type: "maxBuilderFee", user: user.toLowerCase(), builder: builder.toLowerCase() }, opts);
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) throw new Error("Hyperliquid sent a builder fee that is not one.");
  return n;
}

// ---------------------------------------------------------------------------------------------------------------------
// Nonces
// ---------------------------------------------------------------------------------------------------------------------

/** Hyperliquid takes a nonce no older than two days and no further ahead than one, in milliseconds. */
export const NONCE_PAST_MS = 2 * 24 * 60 * 60 * 1000;
export const NONCE_FUTURE_MS = 24 * 60 * 60 * 1000;

/** The last nonce used per signer, across every HlExchange in this process: two actions in one millisecond get two. */
const lastNonce = new Map<string, number>();

/** The next nonce for `signer`: the time in milliseconds, or one above its last nonce when that is later. */
export function nextNonce(signer: Address, now = Date.now()): number {
  const k = signer.toLowerCase();
  const n = Math.max(now, (lastNonce.get(k) ?? 0) + 1);
  lastNonce.set(k, n);
  return n;
}

/**
 * Records a nonce someone else chose for `signer` (Relay's sendAsset), so the signer's next own nonce is above it.
 * Refused outside Hyperliquid's window: a nonce far ahead would push every later action out of it.
 */
export function useNonce(signer: Address, nonce: number, now = Date.now()): void {
  if (!Number.isSafeInteger(nonce) || nonce <= now - NONCE_PAST_MS || nonce >= now + NONCE_FUTURE_MS) {
    throw new Error("That nonce is outside the window Hyperliquid takes.");
  }
  const k = signer.toLowerCase();
  lastNonce.set(k, Math.max(lastNonce.get(k) ?? 0, nonce));
}

// ---------------------------------------------------------------------------------------------------------------------
// Exchange
// ---------------------------------------------------------------------------------------------------------------------

export type OrderStatus =
  | { resting: { oid: number; cloid?: string } }
  | { filled: { totalSz: string; avgPx: string; oid: number; cloid?: string } }
  | { error: string }
  | "waitingForFill"
  | "waitingForTrigger"
  | "success";

export class HlError extends Error {
  constructor(
    message: string,
    readonly response?: unknown,
    /** Hyperliquid refused the action as a whole (status "err"): none of it went through. */
    readonly refused = false,
  ) {
    super(message);
    this.name = "HlError";
  }
}

/**
 * How long a signed L1 action (orders, cancels, leverage…) stays good: it carries `expiresAfter`, signed with it, and
 * Hyperliquid refuses it after. A relay that holds a signed order cannot send it once the user has moved on.
 */
export const L1_EXPIRES_AFTER_MS = 60_000;

/**
 * Which key an HlExchange holds. The perps master key (`master`) owns the account: it moves funds and approves (agents,
 * builder fees), and does not trade. An agent wallet (`agent`) trades for it and can move nothing. Unset, nothing is
 * refused.
 */
export type HlRole = "master" | "agent";

/** L1 actions that trade or change positions: an agent wallet's. */
const TRADING_ACTIONS = new Set(["order", "cancel", "cancelByCloid", "modify", "batchModify", "updateLeverage", "updateIsolatedMargin", "scheduleCancel", "twapOrder", "twapCancel"]);

/** Whether an order's status is an error. */
export const isOrderError = (s: OrderStatus): s is { error: string } => typeof s === "object" && s !== null && "error" in s;

/** Signs and sends actions for one key. Nonces are millisecond times, strictly increasing per signer. */
export class HlExchange {
  constructor(
    readonly account: LocalAccount,
    private readonly opts: HlOptions & { mainnet?: boolean; role?: HlRole } = {},
  ) {}

  get role(): HlRole | undefined {
    return this.opts.role;
  }

  get mainnet(): boolean {
    return this.opts.mainnet ?? true;
  }

  nonce(): number {
    return nextNonce(this.account.address);
  }

  /** Posts a signed action, once; `expiresAfter` only for an L1 action that was signed with it. */
  async post(action: Record<string, unknown>, signature: HlSignature, nonce: number, expiresAfter?: number): Promise<unknown> {
    let res: Response;
    try {
      res = await (this.opts.fetch ?? fetch)(`${this.opts.api ?? HL_API}/exchange`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action, nonce, signature, vaultAddress: null, ...(expiresAfter !== undefined && { expiresAfter }) }),
        signal: fetchSignal("request", this.opts.signal),
      });
    } catch (e) {
      // No answer (a timeout, a connection lost): Hyperliquid may have taken the action all the same.
      // Its words must not read as a timeout of a request never sent: an app could say that nothing was sent.
      throw Object.assign(new HlError("Hyperliquid did not answer. The action may have gone through: check before sending it again."), { cause: e });
    }
    const body = (await res.json().catch(() => null)) as { status?: string; response?: unknown } | null;
    if (!res.ok || !body) throw new HlError(`Hyperliquid: HTTP ${res.status}. The action may have gone through: check before sending it again.`, body);
    if (body.status !== "ok") throw new HlError(typeof body.response === "string" ? body.response : "Hyperliquid refused it.", body, true);
    return body.response;
  }

  /** Signs an L1 action good for L1_EXPIRES_AFTER_MS, and posts it with its expiry. */
  async l1(action: Packable & Record<string, unknown>): Promise<unknown> {
    if (this.role === "master" && TRADING_ACTIONS.has(action.type as string)) {
      throw new Error("The perps master key does not trade: an agent wallet it approved does.");
    }
    const nonce = this.nonce();
    const expiresAfter = Date.now() + L1_EXPIRES_AFTER_MS;
    const signature = await signL1Action(this.account, action, { nonce, mainnet: this.mainnet, expiresAfter });
    return this.post(action, signature, nonce, expiresAfter);
  }

  async user(type: UserActionType, fields: Record<string, string | number | boolean>): Promise<unknown> {
    if (this.role === "agent") throw new Error("An agent wallet trades only: moving funds or approving takes the perps master key.");
    const { action, signature, nonce } = await signUserAction(this.account, type, fields, this.mainnet);
    return this.post(action, signature, nonce);
  }

  /**
   * Sends orders and returns each one's status. Throws only when none went through: a batch whose main order filled
   * while its TP/SL was refused returns, so the caller sees the fill and does not send it again.
   */
  async order(orders: OrderWire[], grouping: Grouping = "na", builder?: Builder): Promise<OrderStatus[]> {
    const r = (await this.l1(orderAction(orders, grouping, builder))) as { data?: { statuses?: OrderStatus[] } };
    const statuses = r?.data?.statuses ?? [];
    const errors = statuses.filter(isOrderError);
    if (statuses.length && errors.length === statuses.length) throw new HlError(errors[0]!.error, r);
    return statuses;
  }

  async cancel(asset: number, oid: number): Promise<void> {
    const r = (await this.l1(cancelAction([{ asset, oid }]))) as { data?: { statuses?: (string | { error: string })[] } };
    const s = r?.data?.statuses?.[0];
    if (s && typeof s === "object" && "error" in s) throw new HlError(s.error, r);
  }

  async updateLeverage(asset: number, isCross: boolean, leverage: number): Promise<void> {
    await this.l1(updateLeverageAction(asset, isCross, leverage));
  }

  async approveBuilderFee(builder: Address, tenthsOfBps: number): Promise<void> {
    await this.user("approveBuilderFee", { maxFeeRate: builderFeeRate(tenthsOfBps), builder: builder.toLowerCase(), nonce: this.nonce() });
  }

  /**
   * Approves `agent` to trade for this account under `name`: a new approval under the same name replaces the agent that
   * held it. Signed by the master key.
   */
  async approveAgent(agent: Address, name: string): Promise<void> {
    if (!name) throw new Error("An agent needs a name: an unnamed one would replace the account's other unnamed agent.");
    await this.user("approveAgent", { agentAddress: checkedDestination(agent), agentName: name, nonce: this.nonce() });
  }

  async usdSend(destination: Address, amount: string): Promise<void> {
    await this.user("usdSend", { destination: checkedDestination(destination), amount, time: this.nonce() });
  }

  async usdClassTransfer(amount: string, toPerp: boolean): Promise<void> {
    await this.user("usdClassTransfer", { amount, toPerp, nonce: this.nonce() });
  }

  async withdraw3(destination: Address, amount: string): Promise<void> {
    await this.user("withdraw3", { destination: checkedDestination(destination), amount, time: this.nonce() });
  }

  /**
   * A sendAsset whose nonce someone else chose (Relay's withdrawal, which names it in its authorization). The nonce
   * must lie in Hyperliquid's window; the signer's own nonces then continue above it.
   */
  async sendAsset(fields: { destination: Address; sourceDex: string; destinationDex: string; token: string; amount: string; fromSubAccount: string; nonce: number }): Promise<void> {
    useNonce(this.account.address, fields.nonce);
    await this.user("sendAsset", { ...fields, destination: checkedDestination(fields.destination) });
  }

  /**
   * Splits, merges or negates outcome shares (`userOutcome`, an L1 action). They move nothing out of the account, so
   * either key may sign one; whether Hyperliquid takes an agent wallet's is to be checked on testnet
   * (docs/bnb/outcomes.md, section 6).
   */
  async userOutcome(action: UserOutcomeAction): Promise<void> {
    await this.l1(action);
  }

  /** Claims referral and builder rewards into the account. */
  async claimRewards(): Promise<void> {
    await this.l1({ type: "claimRewards" });
  }
}

function checkedDestination(a: Address): string {
  if (!isAddress(a, { strict: false })) throw new Error("not an address");
  return getAddress(a).toLowerCase();
}

// ---------------------------------------------------------------------------------------------------------------------
// Orders as the app places them
// ---------------------------------------------------------------------------------------------------------------------

/** How far from the mark a market order may fill by default: an IOC limit this far through the book. */
export const MARKET_SLIPPAGE = 0.05;

/** `slippage` if it is a fraction a market order can take (above 0, below 1), else an error. */
function checkedSlippage(slippage: number): number {
  if (!Number.isFinite(slippage) || slippage <= 0 || slippage >= 1) throw new Error("Slippage must be above 0% and below 100%.");
  return slippage;
}

export interface TicketOrder {
  market: Pick<PerpMarket, "asset" | "szDecimals" | "mark">;
  isBuy: boolean;
  /** In the coin. */
  size: number;
  type: "market" | "limit";
  /** The limit price; market orders ignore it. */
  price?: number;
  reduceOnly?: boolean;
  takeProfit?: number;
  stopLoss?: number;
  /** How far through the book a market order, and a TP/SL trigger, may fill: a fraction, `MARKET_SLIPPAGE` by default. */
  slippage?: number;
}

/**
 * The wires of an order from the ticket: a market order is an IOC limit at mark ± the slippage (5% by default), a limit
 * order GTC; take profit and stop loss ride along as reduce-only market triggers, grouped with it.
 */
export function ticketWires(o: TicketOrder): { orders: OrderWire[]; grouping: "na" | "normalTpsl" } {
  const { asset, szDecimals, mark } = o.market;
  const slippage = checkedSlippage(o.slippage ?? MARKET_SLIPPAGE);
  const size = formatSize(o.size, szDecimals);
  const px = o.type === "market" ? mark * (o.isBuy ? 1 + slippage : 1 - slippage) : o.price;
  if (px === undefined) throw new Error("Set a limit price.");
  const main = orderWire({ asset, isBuy: o.isBuy, price: formatPrice(px, szDecimals), size, reduceOnly: !!o.reduceOnly, type: { limit: { tif: o.type === "market" ? "Ioc" : "Gtc" } } });
  // A trigger closes the position: it sells a long and buys back a short, through the book by the same slippage.
  const trigger = (triggerPx: number, tpsl: "tp" | "sl") =>
    orderWire({
      asset,
      isBuy: !o.isBuy,
      price: formatPrice(triggerPx * (o.isBuy ? 1 - slippage : 1 + slippage), szDecimals),
      size,
      reduceOnly: true,
      type: { trigger: { isMarket: true, triggerPx: formatPrice(triggerPx, szDecimals), tpsl } },
    });
  const orders = [main, ...(o.takeProfit ? [trigger(o.takeProfit, "tp")] : []), ...(o.stopLoss ? [trigger(o.stopLoss, "sl")] : [])];
  return { orders, grouping: orders.length > 1 ? "normalTpsl" : "na" };
}

/** Closes a position at market: a reduce-only IOC for its whole size, through the book by `slippage` at most. */
export function closeWires(market: Pick<PerpMarket, "asset" | "szDecimals" | "mark">, positionSize: number, slippage = MARKET_SLIPPAGE): OrderWire[] {
  return ticketWires({ market, isBuy: positionSize < 0, size: Math.abs(positionSize), type: "market", reduceOnly: true, slippage }).orders;
}

/** A random client order id: 16 bytes, as Hyperliquid takes them. */
export function randomCloid(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;
}

/**
 * Sends an order with the builder fee. If Hyperliquid refuses every order of it for the builder part (no approval yet,
 * or the builder short of its 100 USDC), sends it again without the fee: the trade matters more than the fee. Never
 * when any part went through (`order` throws only when none did), and never after an answer that was lost. Each order
 * gets its client order id before the first send, and the second send reuses them: should the first have gone through
 * after all (a relay that answered a refusal and sent it anyway), Hyperliquid takes only one of the two.
 */
export async function placeWithBuilder(
  ex: HlExchange,
  wires: { orders: OrderWire[]; grouping: Grouping },
  builder?: Builder,
): Promise<{ statuses: OrderStatus[]; withFee: boolean }> {
  const orders = wires.orders.map((w) => (w.c === undefined ? { ...w, c: randomCloid() } : w));
  if (!builder) return { statuses: await ex.order(orders, wires.grouping), withFee: false };
  try {
    return { statuses: await ex.order(orders, wires.grouping, builder), withFee: true };
  } catch (e) {
    if (!(e instanceof HlError) || !e.response || !/builder/i.test(e.message)) throw e;
    return { statuses: await ex.order(orders, wires.grouping), withFee: false };
  }
}

/**
 * The estimated liquidation price of a position, by Hyperliquid's formula (docs, "Liquidations"):
 *   liq = price − side · margin_available / size / (1 − l · side),  l = 1 / (2 · maxLeverage),
 * where margin_available is `margin` less the position's own maintenance margin (l · size · price). `margin` is the
 * isolated margin, or the cross account's value less the maintenance margin its other positions use. Margin tiers are
 * not counted: a large position's real price is nearer. Null when there is no price at which it is liquidated.
 */
export function estimateLiquidationPx(p: { entryPx: number; size: number; isLong: boolean; margin: number; maxLeverage: number }): number | null {
  if (!(p.entryPx > 0) || !(p.size > 0) || !(p.maxLeverage > 0) || !Number.isFinite(p.margin)) return null;
  const side = p.isLong ? 1 : -1;
  const l = 1 / (2 * p.maxLeverage);
  const available = p.margin - l * p.size * p.entryPx;
  const px = p.entryPx - (side * available) / p.size / (1 - l * side);
  return Number.isFinite(px) && px > 0 ? px : null;
}
