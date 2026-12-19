import { describe, expect, it } from "vitest";
import { bytesToHex, recoverTypedDataAddress, toBytes } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { HlExchange, L1_EXPIRES_AFTER_MS } from "../src/hyperliquid/api.js";
import { packb } from "../src/hyperliquid/msgpack.js";
import {
  bucketIndex,
  descriptionFields,
  formatOutcomePrice,
  mergeOutcomeAction,
  mergeQuestionAction,
  negateOutcomeAction,
  outcomeAsset,
  outcomeBuilder,
  outcomeCoin,
  outcomeEncoding,
  outcomeHoldings,
  outcomeMetaOf,
  outcomeSpecOf,
  outcomeTime,
  outcomeToken,
  parseOutcomeName,
  recurringMarkets,
  recurringTerms,
  splitOutcomeAction,
} from "../src/hyperliquid/outcomes.js";
import { actionHash, joinSignature, l1TypedData } from "../src/hyperliquid/signing.js";

const fresh = () => privateKeyToAccount(generatePrivateKey());

function answers(queue: unknown[]) {
  const bodies: any[] = [];
  const f = (async (_url: string, init: { body: string }) => {
    bodies.push(JSON.parse(init.body));
    return new Response(JSON.stringify(queue.shift()), { status: 200 });
  }) as unknown as typeof fetch;
  return { f, bodies };
}

describe("outcome identifiers (Hyperliquid docs, Asset IDs: Outcomes)", () => {
  it("the documentation's example: outcome 1, side 0", () => {
    expect(outcomeEncoding(1, 0)).toBe(10);
    expect(outcomeCoin(1, 0)).toBe("#10");
    expect(outcomeToken(1, 0)).toBe("+10");
    expect(outcomeAsset(1, 0)).toBe(100000010);
  });

  it("only sides 0 and 1, only whole non-negative outcomes", () => {
    expect(outcomeAsset(123, 1)).toBe(100001231);
    expect(() => outcomeEncoding(1, 2)).toThrow();
    expect(() => outcomeEncoding(-1, 0)).toThrow();
    expect(() => outcomeEncoding(1.5, 0)).toThrow();
  });

  it("reads coins and tokens back, and nothing else", () => {
    expect(parseOutcomeName("#10")).toEqual({ outcome: 1, side: 0, kind: "coin" });
    expect(parseOutcomeName("+1231")).toEqual({ outcome: 123, side: 1, kind: "token" });
    expect(parseOutcomeName("+0")).toEqual({ outcome: 0, side: 0, kind: "token" });
    for (const n of ["#12", "+019", "USDC", "#", "+-10", "#1e3", "@107", "BTC"]) expect(parseOutcomeName(n)).toBeNull();
  });
});

const binary = {
  outcome: 123,
  name: "Recurring",
  description: "class:priceBinary|underlying:BTC|expiry:20261208-0600|targetPrice:77363|period:1d",
  sideSpecs: [{ name: "Yes" }, { name: "No" }],
  quoteToken: "USDC",
};
const bucket = (outcome: number, index: number) => ({ outcome, name: "Recurring", description: `index:${index}`, sideSpecs: [{ name: "Yes" }, { name: "No" }], quoteToken: "USDC" });
const meta = {
  outcomes: [
    binary,
    bucket(200, 0),
    bucket(201, 1),
    bucket(202, 2),
    { outcome: 203, name: "Recurring", description: "other", sideSpecs: [{ name: "Yes" }, { name: "No" }], quoteToken: "USDC" },
    { outcome: 300, name: "template:binaryPrice", description: "perp:HYPE|threshold:40|time:20261210-1200", sideSpecs: [{ name: "template:Yes" }, { name: "template:No" }], quoteToken: "USDC", deployer: "0x0000000000000000000000000000000000000001" },
  ],
  questions: [
    {
      question: 7,
      name: "Recurring",
      description: "class:priceBucket|underlying:BTC|expiry:20261207-0745|priceThresholds:81538,81783|period:15m",
      fallbackOutcome: 203,
      namedOutcomes: [200, 201, 202],
      settledNamedOutcomes: [],
    },
  ],
};

describe("outcome metadata", () => {
  it("reads outcomeMeta strictly", () => {
    const m = outcomeMetaOf(meta);
    expect(m.outcomes).toHaveLength(6);
    expect(m.outcomes[0]).toEqual({ outcome: 123, name: "Recurring", description: binary.description, sides: [{ name: "Yes" }, { name: "No" }], quoteToken: "USDC" });
    expect(m.outcomes[5]!.deployer).toBe("0x0000000000000000000000000000000000000001");
    expect(m.questions[0]!.namedOutcomes).toEqual([200, 201, 202]);
  });

  it("refuses what is not an outcome, rather than guessing", () => {
    expect(() => outcomeSpecOf({ ...binary, sideSpecs: [{ name: "Yes" }] })).toThrow();
    expect(() => outcomeSpecOf({ ...binary, outcome: "123" })).toThrow();
    expect(() => outcomeSpecOf({ ...binary, quoteToken: undefined })).toThrow();
    expect(() => outcomeMetaOf({ outcomes: [binary], questions: {} })).toThrow();
    expect(outcomeMetaOf({ outcomes: [binary] }).questions).toEqual([]);
  });

  it("descriptions and times", () => {
    expect(descriptionFields("class:priceBinary|underlying:xyz:TSLA")).toEqual({ class: "priceBinary", underlying: "xyz:TSLA" });
    expect(descriptionFields("other")).toBeNull();
    expect(outcomeTime("20261208-0600")).toBe(Date.UTC(2026, 11, 8, 6, 0));
    expect(outcomeTime("20260231-0600")).toBeNull();
    expect(outcomeTime("20261208-2460")).toBeNull();
    expect(outcomeTime("2026128-0600")).toBeNull();
    expect(bucketIndex("index:2")).toBe(2);
    expect(bucketIndex("index:3")).toBeNull();
  });

  it("recurring terms, and nothing for a template's market", () => {
    expect(recurringTerms(binary)).toEqual({ class: "priceBinary", underlying: "BTC", expiry: Date.UTC(2026, 11, 8, 6), targetPrice: 77363, period: "1d" });
    expect(recurringTerms(meta.questions[0]!)).toEqual({ class: "priceBucket", underlying: "BTC", expiry: Date.UTC(2026, 11, 7, 7, 45), lower: 81538, upper: 81783, period: "15m" });
    expect(recurringTerms(meta.outcomes[5]!)).toBeNull();
    expect(recurringTerms({ ...binary, description: binary.description.replace("77363", "0") })).toBeNull();
    expect(recurringTerms({ name: "Recurring", description: "class:priceBucket|underlying:BTC|expiry:20261207-0745|priceThresholds:2,1|period:15m" })).toBeNull();
  });

  it("lists the recurring markets by expiry, buckets with their ranges, no template or fallback", () => {
    const list = recurringMarkets(outcomeMetaOf(meta));
    expect(list.map((m) => [m.outcome, m.low, m.high, m.question ?? null])).toEqual([
      [200, null, 81538, 7],
      [201, 81538, 81783, 7],
      [202, 81783, null, 7],
      [123, 77363, null, null],
    ]);
  });
});

describe("outcome orders", () => {
  it("prices: a probability, 5 significant figures, the spot rule's decimals", () => {
    expect(formatOutcomePrice(0.42, 0)).toBe("0.42");
    expect(formatOutcomePrice(0.123456, 0)).toBe("0.12346");
    expect(formatOutcomePrice(0.00024, 0)).toBe("0.00024");
    expect(formatOutcomePrice(0.99976, 0)).toBe("0.99976");
    expect(formatOutcomePrice(0.0000012345, 2)).toBe("0.000001");
    expect(() => formatOutcomePrice(0.0000001234, 2)).toThrow();
    expect(() => formatOutcomePrice(0.999999, 0)).toThrow();
    expect(() => formatOutcomePrice(1, 0)).toThrow();
    expect(() => formatOutcomePrice(0, 0)).toThrow();
    expect(() => formatOutcomePrice(0.000000001, 0)).toThrow();
  });

  it("a builder fee up to the spot ceiling of 1%", () => {
    const b = "0x0000000000000000000000000000000000000002" as const;
    expect(outcomeBuilder({ b, f: 25 })).toEqual({ b, f: 25 });
    expect(outcomeBuilder({ b, f: 1000 }).f).toBe(1000);
    expect(() => outcomeBuilder({ b, f: 1001 })).toThrow();
  });
});

describe("userOutcome actions", () => {
  it("keys in the documented order, as they are hashed", () => {
    const keys = (a: object): string[] => Object.entries(a).flatMap(([k, v]) => (v && typeof v === "object" ? [k, ...keys(v)] : [k]));
    expect(keys(splitOutcomeAction(5, "12.5"))).toEqual(["type", "splitOutcome", "outcome", "amount"]);
    expect(keys(mergeOutcomeAction(5, null))).toEqual(["type", "mergeOutcome", "outcome", "amount"]);
    expect(keys(mergeQuestionAction(7, "3"))).toEqual(["type", "mergeQuestion", "question", "amount"]);
    expect(keys(negateOutcomeAction(7, 201, "2"))).toEqual(["type", "negateOutcome", "question", "outcome", "amount"]);
  });

  it("packs null as msgpack nil, so 'merge all' signs what is sent", () => {
    const packed = bytesToHex(packb(mergeOutcomeAction(5, null)));
    expect(packed.endsWith(bytesToHex(toBytes("amount")).slice(2) + "c0")).toBe(true);
  });

  it("refuses amounts that are not plain decimals above 0", () => {
    for (const a of ["0", "1e3", "-1", "1.", "01", "1.50", ""]) expect(() => splitOutcomeAction(5, a)).toThrow();
    expect(() => negateOutcomeAction(7, 201, "0")).toThrow();
  });

  it("HlExchange.userOutcome signs it as an L1 action, with its expiry", async () => {
    const account = fresh();
    const { f, bodies } = answers([{ status: "ok", response: { type: "default" } }]);
    const before = Date.now();
    await new HlExchange(account, { fetch: f, role: "agent" }).userOutcome(splitOutcomeAction(5, "10"));
    const body = bodies[0]!;
    expect(body.action).toEqual({ type: "userOutcome", splitOutcome: { outcome: 5, amount: "10" } });
    expect(body.expiresAfter).toBeGreaterThanOrEqual(before + L1_EXPIRES_AFTER_MS);
    const signer = await recoverTypedDataAddress({ ...l1TypedData(actionHash(body.action, null, body.nonce, body.expiresAfter), true), signature: joinSignature(body.signature) });
    expect(signer).toBe(account.address);
  });

  it("a refusal is an error", async () => {
    const { f } = answers([{ status: "err", response: "Cannot split fallback outcome" }]);
    await expect(new HlExchange(fresh(), { fetch: f }).userOutcome(splitOutcomeAction(203, "1"))).rejects.toThrow("Cannot split fallback outcome");
  });
});

describe("outcome holdings", () => {
  it("picks the +<encoding> balances, skips the rest and the empty ones", () => {
    const h = outcomeHoldings([
      { coin: "USDC", total: "100.0", hold: "0.0" },
      { coin: "+1230", total: "25.0", hold: "5.0", entryNtl: "10.5" },
      { coin: "+2011", total: "0.0", hold: "0.0" },
      { coin: "#1230", total: "1.0", hold: "0.0" },
      { coin: "+2010", total: "3.0", hold: "0.0" },
    ]);
    expect(h).toEqual([
      { outcome: 123, side: 0, total: 25, hold: 5, entryNtl: 10.5 },
      { outcome: 201, side: 0, total: 3, hold: 0, entryNtl: null },
    ]);
  });
});
