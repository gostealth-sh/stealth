import { hlInfo, hlNumber, type HlOptions } from "./api.js";
import { MAX_SIG_FIGS, plainDecimal, type Builder } from "./wire.js";

/**
 * Hyperliquid's outcome markets (HIP-4): fully collateralized contracts with two sides, each a token, that settle within
 * [0, 1] quote tokens a share. Sources, read on 2026-12-07 (docs/bnb/outcomes.md, section 9): Hyperliquid's
 * documentation (Asset IDs, Info endpoint "Retrieve outcome metadata", Exchange endpoint "Split outcome" and after,
 * HIP-4 deployer actions "Builder codes") and the `outcomeMeta` and `userOutcome` schemas of the TypeScript SDK
 * `@nktkas/hyperliquid`, used as a reference for the fields the documentation's examples leave out (`questions`,
 * `quoteToken`, `sideSpecs[].token`). The live API was not read: its answers are parsed strictly, and a field missing
 * where the code relies on it is an error, never a guess.
 */

/** An outcome has exactly two sides: 0 (often Yes) and 1 (often No). */
export type OutcomeSide = 0 | 1;

/** Outcome asset IDs start here: `100_000_000 + encoding`. */
export const OUTCOME_ASSET_OFFSET = 100_000_000;

function checkedId(n: number, what: string): number {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`bad ${what}: ${n}`);
  return n;
}

function checkedSide(side: number): OutcomeSide {
  if (side !== 0 && side !== 1) throw new Error(`An outcome's side is 0 or 1, not ${side}.`);
  return side;
}

/** `10 × outcome + side`: the number behind an outcome side's coin, token and asset. */
export function outcomeEncoding(outcome: number, side: number): number {
  const enc = 10 * checkedId(outcome, "outcome") + checkedSide(side);
  if (!Number.isSafeInteger(OUTCOME_ASSET_OFFSET + enc)) throw new Error(`bad outcome: ${outcome}`);
  return enc;
}

/** The coin of an outcome side's book and trades (`l2Book`, the socket's subscriptions, fills): `#<encoding>`. */
export const outcomeCoin = (outcome: number, side: number) => `#${outcomeEncoding(outcome, side)}`;

/** The token an outcome side is held as, as balances name it (`spotClearinghouseState`): `+<encoding>`. */
export const outcomeToken = (outcome: number, side: number) => `+${outcomeEncoding(outcome, side)}`;

/** The asset ID orders and cancels name an outcome side by. */
export const outcomeAsset = (outcome: number, side: number) => OUTCOME_ASSET_OFFSET + outcomeEncoding(outcome, side);

/** The outcome and side behind a coin (`#…`) or a token (`+…`); null for anything else. */
export function parseOutcomeName(name: string): { outcome: number; side: OutcomeSide; kind: "coin" | "token" } | null {
  const m = /^([#+])(0|[1-9]\d{0,14})$/.exec(name);
  if (!m) return null;
  const enc = Number(m[2]);
  const side = enc % 10;
  if (side > 1) return null;
  return { outcome: (enc - side) / 10, side: side as OutcomeSide, kind: m[1] === "#" ? "coin" : "token" };
}

// ---------------------------------------------------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------------------------------------------------

export interface OutcomeSideSpec {
  name: string;
  /** The side's token index in `spotMeta`, when Hyperliquid names it. */
  token?: number;
}

export interface OutcomeSpec {
  outcome: number;
  /** `Recurring` for the protocol's own markets, `template:<id>` for a deployer's. */
  name: string;
  description: string;
  sides: [OutcomeSideSpec, OutcomeSideSpec];
  /** The token it is bought with and settles in ("USDC"…). */
  quoteToken: string;
  /** The deployer, for an outcome deployed from a template. */
  deployer?: string;
}

export interface OutcomeQuestion {
  question: number;
  name: string;
  description: string;
  /** The outcomes one of which settles to Yes. */
  namedOutcomes: number[];
  /** The outcome that settles to Yes when none of the named ones does. */
  fallbackOutcome: number;
  settledNamedOutcomes: number[];
}

export interface OutcomeMeta {
  outcomes: OutcomeSpec[];
  questions: OutcomeQuestion[];
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const bad = (what: string): never => {
  throw new Error(`Hyperliquid sent ${what} that is not one.`);
};
const str = (v: unknown, what: string): string => (typeof v === "string" ? v : bad(what));
const id = (v: unknown, what: string): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : bad(what));
const ids = (v: unknown, what: string): number[] => (Array.isArray(v) ? v.map((x) => id(x, what)) : bad(what));

function sideOf(v: unknown): OutcomeSideSpec {
  if (!isObj(v)) return bad("an outcome side");
  const s: OutcomeSideSpec = { name: str(v.name, "an outcome side") };
  if (v.token !== undefined) s.token = id(v.token, "an outcome side's token");
  return s;
}

/** An outcome as `outcomeMeta` and `settledOutcome` send it, read strictly. */
export function outcomeSpecOf(v: unknown): OutcomeSpec {
  if (!isObj(v)) return bad("an outcome");
  const sides = Array.isArray(v.sideSpecs) ? v.sideSpecs.map(sideOf) : bad("an outcome's sides");
  if (sides.length !== 2) return bad("an outcome with two sides");
  const spec: OutcomeSpec = {
    outcome: id(v.outcome, "an outcome id"),
    name: str(v.name, "an outcome name"),
    description: str(v.description, "an outcome description"),
    sides: [sides[0]!, sides[1]!],
    quoteToken: str(v.quoteToken, "an outcome's quote token"),
  };
  if (v.deployer !== undefined && v.deployer !== null) spec.deployer = str(v.deployer, "an outcome's deployer");
  return spec;
}

function questionOf(v: unknown): OutcomeQuestion {
  if (!isObj(v)) return bad("a question");
  return {
    question: id(v.question, "a question id"),
    name: str(v.name, "a question name"),
    description: str(v.description, "a question description"),
    namedOutcomes: ids(v.namedOutcomes, "a question's outcomes"),
    fallbackOutcome: id(v.fallbackOutcome, "a question's fallback outcome"),
    settledNamedOutcomes: ids(v.settledNamedOutcomes ?? [], "a question's settled outcomes"),
  };
}

/** `outcomeMeta`'s answer, read strictly. A missing `questions` reads as none: the documentation's example has none. */
export function outcomeMetaOf(v: unknown): OutcomeMeta {
  if (!isObj(v) || !Array.isArray(v.outcomes)) return bad("outcome metadata");
  const questions = v.questions === undefined ? [] : Array.isArray(v.questions) ? v.questions.map(questionOf) : bad("a list of questions");
  return { outcomes: v.outcomes.map(outcomeSpecOf), questions };
}

/** Every live outcome and question. Their ids change with each recurring instance: never kept across days. */
export async function outcomeMeta(opts: HlOptions = {}): Promise<OutcomeMeta> {
  return outcomeMetaOf(await hlInfo<unknown>({ type: "outcomeMeta" }, opts));
}

export interface SettledOutcome {
  spec: OutcomeSpec;
  /** What one share of side 0 paid, in quote tokens; side 1 paid `1 − settleFraction`. */
  settleFraction: number;
  /** Hyperliquid's note on the settlement ("price:76876.9"). */
  details: string;
}

/** How a settled outcome settled. */
export async function settledOutcome(outcome: number, opts: HlOptions = {}): Promise<SettledOutcome> {
  const v = await hlInfo<unknown>({ type: "settledOutcome", outcome: checkedId(outcome, "outcome") }, opts);
  if (!isObj(v)) return bad("a settled outcome");
  const settleFraction = hlNumber(v.settleFraction);
  if (!(settleFraction >= 0 && settleFraction <= 1)) return bad("a settle fraction");
  return { spec: outcomeSpecOf(v.spec), settleFraction, details: typeof v.details === "string" ? v.details : "" };
}

// ---------------------------------------------------------------------------------------------------------------------
// The protocol's recurring markets
// ---------------------------------------------------------------------------------------------------------------------

/** The name Hyperliquid gives its own recurring outcomes and questions. */
export const RECURRING = "Recurring";

/** A `key:value|key:value` description as a map; null when any part is not `key:value`. */
export function descriptionFields(description: string): Record<string, string> | null {
  const out: Record<string, string> = {};
  for (const part of description.split("|")) {
    const i = part.indexOf(":");
    if (i <= 0) return null;
    out[part.slice(0, i)] = part.slice(i + 1);
  }
  return out;
}

/** `YYYYMMDD-HHMM`, UTC, as Unix milliseconds; null if it is not one. */
export function outcomeTime(s: string): number | null {
  const m = /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})$/.exec(s);
  if (!m) return null;
  const [y, mo, d, h, mi] = m.slice(1).map(Number) as [number, number, number, number, number];
  const t = Date.UTC(y, mo - 1, d, h, mi);
  const back = new Date(t);
  // Date.UTC rolls 20260231 over into March: such a date is refused.
  if (back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d || h > 23 || mi > 59) return null;
  return t;
}

const positive = (s: string | undefined) => (s !== undefined && /^(0|[1-9]\d*)(\.\d+)?$/.test(s) && Number(s) > 0 ? Number(s) : null);

/** A recurring standalone outcome: Yes if `underlying`'s mark at `expiry` is at least `targetPrice`. */
export interface PriceBinary {
  class: "priceBinary";
  underlying: string;
  expiry: number;
  targetPrice: number;
  period: string;
}

/** A recurring question of three outcomes: below `lower`, from `lower` to below `upper`, from `upper` up. */
export interface PriceBucket {
  class: "priceBucket";
  underlying: string;
  expiry: number;
  lower: number;
  upper: number;
  period: string;
}

/**
 * A recurring outcome's or question's terms, from its description; null for anything else (a template's market, a
 * class this code does not know, a description it cannot read).
 */
export function recurringTerms(spec: { name: string; description: string }): PriceBinary | PriceBucket | null {
  if (spec.name !== RECURRING) return null;
  const f = descriptionFields(spec.description);
  if (!f || !f.underlying || !f.expiry) return null;
  const expiry = outcomeTime(f.expiry);
  if (expiry === null) return null;
  const period = f.period ?? "";
  if (f.class === "priceBinary") {
    const targetPrice = positive(f.targetPrice);
    return targetPrice === null ? null : { class: "priceBinary", underlying: f.underlying, expiry, targetPrice, period };
  }
  if (f.class === "priceBucket") {
    const [lo, hi, extra] = (f.priceThresholds ?? "").split(",");
    const lower = positive(lo);
    const upper = positive(hi);
    if (lower === null || upper === null || extra !== undefined || !(lower < upper)) return null;
    return { class: "priceBucket", underlying: f.underlying, expiry, lower, upper, period };
  }
  return null;
}

/** The bucket a question's outcome stands for (`index:0`, `index:1`, `index:2`); null if it is not one. */
export function bucketIndex(description: string): 0 | 1 | 2 | null {
  const f = descriptionFields(description);
  const i = f?.index;
  return i === "0" || i === "1" || i === "2" ? (Number(i) as 0 | 1 | 2) : null;
}

/** One outcome of the market list: a recurring binary, or one bucket of a recurring question. */
export interface OutcomeMarket {
  outcome: number;
  sides: [string, string];
  quoteToken: string;
  underlying: string;
  expiry: number;
  period: string;
  /** Side 0 settles to 1 when the underlying's mark at expiry is in [`low`, `high`); null is unbounded. */
  low: number | null;
  high: number | null;
  /** The question it belongs to, for a bucket. */
  question?: number;
  bucket?: 0 | 1 | 2;
}

/**
 * The markets the app lists: the protocol's recurring outcomes, binaries and the buckets of its questions, by expiry.
 * Deployers' markets (`template:…`) are left out: their deployer sets their fee up to twenty times the base rate, and
 * their rules are free text.
 */
export function recurringMarkets(meta: OutcomeMeta): OutcomeMarket[] {
  const byId = new Map(meta.outcomes.map((o) => [o.outcome, o]));
  const out: OutcomeMarket[] = [];
  const base = (o: OutcomeSpec) => ({ outcome: o.outcome, sides: [o.sides[0].name, o.sides[1].name] as [string, string], quoteToken: o.quoteToken });
  for (const o of meta.outcomes) {
    const t = recurringTerms(o);
    if (t?.class === "priceBinary") out.push({ ...base(o), underlying: t.underlying, expiry: t.expiry, period: t.period, low: t.targetPrice, high: null });
  }
  for (const q of meta.questions) {
    const t = recurringTerms(q);
    if (t?.class !== "priceBucket") continue;
    for (const n of q.namedOutcomes) {
      const o = byId.get(n);
      const b = o ? bucketIndex(o.description) : null;
      if (!o || b === null) continue;
      const [low, high] = b === 0 ? [null, t.lower] : b === 1 ? [t.lower, t.upper] : [t.upper, null];
      out.push({ ...base(o), underlying: t.underlying, expiry: t.expiry, period: t.period, low, high, question: q.question, bucket: b });
    }
  }
  return out.sort((a, b) => a.expiry - b.expiry || a.underlying.localeCompare(b.underlying) || (a.low ?? -1) - (b.low ?? -1));
}

// ---------------------------------------------------------------------------------------------------------------------
// Orders
// ---------------------------------------------------------------------------------------------------------------------

/** A spot price carries at most this many decimals, less the token's size decimals. */
export const SPOT_MAX_DECIMALS = 8;

/** Hyperliquid's ceiling for a spot builder fee, which outcome orders inherit: 1%, in tenths of a basis point. */
export const MAX_SPOT_BUILDER_FEE = 1000;

/**
 * An outcome price as Hyperliquid takes it, the spot rule: at most 5 significant figures and at most
 * `8 - szDecimals` decimals. A price is a probability: above 0, below 1.
 */
export function formatOutcomePrice(px: number, szDecimals: number): string {
  if (!Number.isFinite(px) || !(px > 0) || !(px < 1)) throw new Error("An outcome's price is above 0 and below 1.");
  if (!Number.isInteger(szDecimals) || szDecimals < 0 || szDecimals > SPOT_MAX_DECIMALS) throw new Error(`bad size decimals: ${szDecimals}`);
  const sig = Number(px.toPrecision(MAX_SIG_FIGS));
  const s = sig.toFixed(SPOT_MAX_DECIMALS - szDecimals);
  const out = s.includes(".") ? s.replace(/0+$/, "").replace(/\.$/, "") : s;
  if (!(Number(out) > 0) || !(Number(out) < 1)) throw new Error(`${plainDecimal(px)} is outside the prices this market takes.`);
  return out;
}

/** A builder fee for an outcome order, checked against the spot ceiling. */
export function outcomeBuilder(b: Builder): Builder {
  if (!Number.isInteger(b.f) || b.f < 0 || b.f > MAX_SPOT_BUILDER_FEE) throw new Error(`bad builder fee: ${b.f}`);
  return b;
}

// ---------------------------------------------------------------------------------------------------------------------
// userOutcome: split, merge, negate
// ---------------------------------------------------------------------------------------------------------------------

const AMOUNT = /^(0|[1-9]\d*)(\.\d*[1-9])?$/;

function amountWire(amount: string): string {
  if (!AMOUNT.test(amount) || !(Number(amount) > 0)) throw new Error("An amount goes on the wire as a plain decimal above 0.");
  return amount;
}

/**
 * The `userOutcome` actions, an L1 action each. Their keys are written in the order the action is hashed in (msgpack):
 * `type`, then the variant, its fields as the documentation lists them.
 */
export type UserOutcomeAction =
  | { type: "userOutcome"; splitOutcome: { outcome: number; amount: string } }
  | { type: "userOutcome"; mergeOutcome: { outcome: number; amount: string | null } }
  | { type: "userOutcome"; mergeQuestion: { question: number; amount: string | null } }
  | { type: "userOutcome"; negateOutcome: { question: number; outcome: number; amount: string } };

/** `amount` quote tokens into as many shares of each side. */
export const splitOutcomeAction = (outcome: number, amount: string): UserOutcomeAction => ({
  type: "userOutcome",
  splitOutcome: { outcome: checkedId(outcome, "outcome"), amount: amountWire(amount) },
});

/** `amount` shares of each side back into as many quote tokens; null merges all that pair up. */
export const mergeOutcomeAction = (outcome: number, amount: string | null): UserOutcomeAction => ({
  type: "userOutcome",
  mergeOutcome: { outcome: checkedId(outcome, "outcome"), amount: amount === null ? null : amountWire(amount) },
});

/** `amount` side-0 shares of each of a question's outcomes into as many quote tokens; null merges all. */
export const mergeQuestionAction = (question: number, amount: string | null): UserOutcomeAction => ({
  type: "userOutcome",
  mergeQuestion: { question: checkedId(question, "question"), amount: amount === null ? null : amountWire(amount) },
});

/** `amount` side-1 shares of one of a question's outcomes into as many side-0 shares of each of its others. */
export const negateOutcomeAction = (question: number, outcome: number, amount: string): UserOutcomeAction => ({
  type: "userOutcome",
  negateOutcome: { question: checkedId(question, "question"), outcome: checkedId(outcome, "outcome"), amount: amountWire(amount) },
});

// ---------------------------------------------------------------------------------------------------------------------
// Holdings
// ---------------------------------------------------------------------------------------------------------------------

export interface OutcomeHolding {
  outcome: number;
  side: OutcomeSide;
  /** Shares held. */
  total: number;
  /** Shares held by resting orders. */
  hold: number;
  /** What the shares cost, in quote tokens, as Hyperliquid counts it (`entryNtl`), when it sends it. */
  entryNtl: number | null;
}

/** The outcome shares among `spotClearinghouseState`'s balances (tokens `+<encoding>`); other balances are skipped. */
export function outcomeHoldings(balances: readonly { coin: string; total: string; hold: string; entryNtl?: string }[]): OutcomeHolding[] {
  const out: OutcomeHolding[] = [];
  for (const b of balances) {
    const p = parseOutcomeName(b.coin);
    if (!p || p.kind !== "token") continue;
    const total = hlNumber(b.total);
    if (total === 0) continue;
    out.push({ outcome: p.outcome, side: p.side, total, hold: hlNumber(b.hold), entryNtl: b.entryNtl === undefined ? null : hlNumber(b.entryNtl) });
  }
  return out;
}
