import { afterEach, describe, expect, it, vi } from "vitest";
import { encodeFunctionData, keccak256, parseAbi, recoverTypedDataAddress, zeroAddress, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { readFileSync } from "node:fs";
import { HlExchange } from "../src/hyperliquid/api.js";
import { joinSignature, USER_ACTIONS } from "../src/hyperliquid/signing.js";
import { exitFeeOf, grossForNet } from "../src/fees.js";
import {
  boxMinShield,
  boxTerm,
  checkFundingQuote,
  fundingFloor,
  checkWithdrawQuote,
  HL_USDC_TOKEN,
  keeperFee,
  MAX_KEEPER_FEE,
  MAX_RELAY_SLIPPAGE_BPS,
  perpsInAddress,
  perpsOutAddress,
  PERPS_MAX_TERM_SECONDS,
  planFunding,
  planWithdrawal,
  RELAY_AUTH_DOMAIN,
  RELAY_AUTH_TYPES,
  RELAY_DEPOSITORY,
  RELAY_HL_DEPOSITORY,
  RELAY_ROUTER,
  refundBoxMinimum,
  RelayQuoteError,
  relayAnswerFromV3,
  relayFundingQuote,
  relayQuoteRequestFromJson,
  relayQuoteRequestToJson,
  relayOrderId,
  relayWithdrawQuote,
  signRelayAuthorization,
  withdrawFloor,
  withdrawThroughRelay,
  perpsOutToJson,
  perpsOwnerHashFor,
  type PerpsKey,
  type PerpsTerms,
} from "../src/perps.js";

/**
 * Relay's live answers for BNB Chain <-> Hyperliquid, recorded on 2026-12-15 from POST https://api.relay.link/quote with
 * placeholder addresses (test/fixtures/relay-perps): the perps account is 0x2222…, the box 0x3333…. Each hostile test
 * changes one field of a live answer, so that field is the only thing wrong in it.
 */
const fixture = (name: string) => JSON.parse(readFileSync(new URL(`./fixtures/relay-perps/${name}.json`, import.meta.url), "utf8")) as { request: Record<string, unknown>; response: any };

/** Binance-Peg USDC on BNB Chain: never an asset of a perps transfer. */
const BSC_USDC: Address = "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d";
const PERPS: Address = "0x2222222222222222222222222222222222222222";
/** The perps account the plans fund and withdraw from: a public test key (anvil's fifth), never used for anything real. */
const PERPS_ACCOUNT: PerpsKey = (() => {
  const privateKey: Hex = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a";
  return { privateKey, address: privateKeyToAccount(privateKey).address };
})();
const BOX: Address = "0x3333333333333333333333333333333333333333";
const ATTACKER: Address = "0x6666666666666666666666666666666666666666";
const BNB = zeroAddress;
/** When the quotes were recorded (their request ids start with it), Unix seconds. */
const NOW = 1_797_352_445;
const BOX_DEADLINE = NOW + 20 * 60;
/** BNB's price when the quotes were recorded, in USDC base units: what Relay's live fund-bnb answer valued 1 BNB at. */
const BNB_PRICE = 429_988_100n;
/** What the live funding pays: 0.05 BNB. */
const SPEND = 5n * 10n ** 16n;

const fundBnb = () => structuredClone(fixture("fund-bnb").response);
const withdrawBnb = () => structuredClone(fixture("withdraw-bnb").response);

const fundRequest = { amount: SPEND, perpsAddress: PERPS, refundBox: BOX, boxDeadline: BOX_DEADLINE, now: NOW };
const withdrawRequest = { amount: 20_000_000n, perpsAddress: PERPS, inBox: BOX, boxDeadline: BOX_DEADLINE, now: NOW };

const abi = parseAbi([
  "function depositNative(address depositor, bytes32 id)",
  "function depositErc20(address depositor, address token, uint256 amount, bytes32 id)",
  "function multicall((address target, bool allowFailure, uint256 value, bytes callData)[] calls, address refundTo, address nftRecipient, bytes metadata)",
  "function transfer(address to, uint256 amount)",
]);

/**
 * A live answer changed (other addresses, amounts), its order id made again as Relay would make it: wherever the old id
 * stood (the deposit's calldata, the authorization), the new one stands. A hostile answer can do the same, so every
 * check of a field holds with the id consistent.
 */
const reId = <T>(q: T): T => {
  const old = (q as any).protocol.v2.orderId as string;
  const id = relayOrderId((q as any).protocol.v2.orderData);
  return JSON.parse(JSON.stringify(q).replace(new RegExp(old.slice(2), "gi"), id.slice(2)));
};

const refused = (f: () => unknown, what?: RegExp) => {
  expect(f).toThrow(RelayQuoteError);
  if (what) expect(f).toThrow(what);
};

// ---------------------------------------------------------------------------------------------------------------------
// Funding: Relay's live answers pass
// ---------------------------------------------------------------------------------------------------------------------

describe("funding quotes of the live shape", () => {
  it("native BNB: the depository's depositNative for the refund box and the order, with the amount as its value", () => {
    const q = checkFundingQuote(fundBnb(), fundRequest);
    expect(q.call.to).toBe(RELAY_DEPOSITORY);
    expect(q.call.value).toBe(SPEND);
    expect(q.call.data).toBe(encodeFunctionData({ abi, functionName: "depositNative", args: [BOX, q.orderId] }));
    expect(q.call.data.slice(0, 10)).toBe("0x49290c1c");
    // Relay counts perps USDC in 8 decimals: 2143146200 is 21.431462 USDC.
    expect(q.out).toBe(21_431_462n);
    expect(q.minOut).toBe(21_002_832n);
    // A refund comes back in BNB, on BNB Chain.
    expect(q.refundMin).toBe(SPEND);
    expect(q.orderDeadline).toBeGreaterThan(BOX_DEADLINE);
    expect(q.feesUsd).toBeCloseTo(0.066, 5);
  });

  it("a route through Relay's router, or with an approval before the deposit, is refused", () => {
    const routed = fundBnb();
    routed.steps[0].items[0].data.to = RELAY_ROUTER;
    refused(() => checkFundingQuote(routed, fundRequest), /target/);
    const approving = fundBnb();
    approving.steps.unshift({ id: "approve", kind: "transaction", items: [{ data: { to: BSC_USDC, value: "0", data: "0x" } }] });
    refused(() => checkFundingQuote(approving, fundRequest), /steps/);
    // Relay's old ERC-20 deposit, of USDC, is not a BNB funding.
    const erc20 = fundBnb();
    erc20.steps[0].items[0].data.data = encodeFunctionData({ abi, functionName: "depositErc20", args: [BOX, BSC_USDC, SPEND, erc20.protocol.v2.orderId] });
    refused(() => checkFundingQuote(erc20, fundRequest));
    const refundInUsdc = fundBnb();
    refundInUsdc.details.refundCurrency.currency.address = BSC_USDC;
    refused(() => checkFundingQuote(refundInUsdc, fundRequest), /refund/);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Funding: hostile answers
// ---------------------------------------------------------------------------------------------------------------------

describe("hostile funding quotes", () => {
  const deposit = (depositor: Address, id: Hex) => encodeFunctionData({ abi, functionName: "depositNative", args: [depositor, id] });
  const withCall = (patch: Record<string, unknown>) => {
    const q = fundBnb();
    Object.assign(q.steps[0].items[0].data, patch);
    return q;
  };
  const id = () => fundBnb().protocol.v2.orderId as Hex;

  it("a deposit naming another depositor or order, or with bytes after it, is refused", () => {
    for (const data of [deposit(ATTACKER, id()), deposit(BOX, `0x${"11".repeat(32)}`), `${deposit(BOX, id())}00`]) {
      refused(() => checkFundingQuote(withCall({ data }), fundRequest));
    }
  });

  it("a call with another value than the amount, to the router, or to any other contract is refused", () => {
    for (const value of ["0", "1", (SPEND - 1n).toString(), (SPEND + 1n).toString()]) refused(() => checkFundingQuote(withCall({ value }), fundRequest), /value/);
    refused(() => checkFundingQuote(withCall({ to: RELAY_ROUTER }), fundRequest));
    refused(() => checkFundingQuote(withCall({ to: ATTACKER }), fundRequest));
    refused(() => checkFundingQuote(withCall({ chainId: 1 }), fundRequest), /chain/);
  });

  it("a step more, a signature step or two items are refused: the box makes one call", () => {
    const sig = fundBnb();
    sig.steps.unshift({ id: "authorize", kind: "signature", items: [{ data: {} }] });
    refused(() => checkFundingQuote(sig, fundRequest));
    const twice = fundBnb();
    twice.steps.push(twice.steps[0]);
    refused(() => checkFundingQuote(twice, fundRequest));
    const two = fundBnb();
    two.steps[0].items.push(two.steps[0].items[0]);
    refused(() => checkFundingQuote(two, fundRequest));
  });

  it("the quote's recipient, sender, input and output are checked", () => {
    const cases: ((q: any) => void)[] = [
      (q) => (q.details.recipient = ATTACKER),
      (q) => (q.details.sender = ATTACKER),
      (q) => (q.details.currencyIn.amount = (SPEND + 1n).toString()),
      (q) => (q.details.currencyIn.currency.address = BSC_USDC),
      (q) => (q.details.currencyIn.currency.chainId = 1),
      (q) => (q.details.currencyIn.currency.chainId = 99901),
      (q) => (q.details.currencyOut.currency.chainId = 56),
      (q) => (q.details.currencyOut.currency.address = BSC_USDC),
      (q) => (q.details.refundCurrency.currency.address = ATTACKER),
      (q) => (q.details.refundCurrency.currency.chainId = 1337),
    ];
    for (const c of cases) {
      const q = fundBnb();
      c(q);
      refused(() => checkFundingQuote(q, fundRequest));
    }
  });

  it("other decimals than BNB's 18 and perps USDC's 8 are refused, not rescaled by Relay's word", () => {
    const q = fundBnb();
    q.details.currencyOut.currency.decimals = 6;
    refused(() => checkFundingQuote(q, fundRequest), /decimals/);
    const r = fundBnb();
    r.details.currencyIn.currency.decimals = 6;
    refused(() => checkFundingQuote(r, fundRequest), /decimals/);
  });

  it("amounts are strict decimal strings", () => {
    for (const bad of ["2.1e9", "0x7fbeb4d8", " 2143146200", "", 2143146200, "-1"]) {
      const q = fundBnb();
      q.details.currencyOut.amount = bad;
      refused(() => checkFundingQuote(q, fundRequest));
    }
    const min = fundBnb();
    min.details.currencyOut.minimumAmount = "9990499800";
    refused(() => checkFundingQuote(min, fundRequest), /minimum/);
  });

  it("the order: who it pays, its refunds, its calls on arrival, its deadline", () => {
    const cases: [string, (o: any) => void][] = [
      ["payment recipient", (v2) => (v2.orderData.output.payments[0].recipient = ATTACKER)],
      ["payment currency", (v2) => (v2.orderData.output.payments[0].currency = BSC_USDC)],
      ["payment minimum", (v2) => (v2.orderData.output.payments[0].minimumAmount = "1")],
      ["a second payment", (v2) => v2.orderData.output.payments.push({ ...v2.orderData.output.payments[0], recipient: ATTACKER })],
      ["a call on arrival", (v2) => v2.orderData.output.calls.push({ to: ATTACKER, data: "0x" })],
      ["a BNB Chain refund elsewhere", (v2) => (v2.orderData.inputs[0].refunds[0].recipient = ATTACKER)],
      ["a Hyperliquid refund elsewhere", (v2) => (v2.orderData.inputs[0].refunds[1].recipient = ATTACKER)],
      ["a refund on another chain", (v2) => (v2.orderData.inputs[0].refunds[1].chainId = "base")],
      ["the depository", (v2) => (v2.paymentDetails.depository = ATTACKER)],
      ["the deposit's amount", (v2) => (v2.paymentDetails.amount = "1")],
      ["the deposit's chain", (v2) => (v2.paymentDetails.chainId = "elysium")],
      ["an order ending before the box's deadline", (v2) => (v2.orderData.output.deadline = BOX_DEADLINE - 1)],
      ["an order holding funds past 30 days", (v2) => (v2.orderData.inputs[0].refunds[0].deadline = NOW + 31 * 24 * 3600)],
      ["no order id", (v2) => (v2.orderId = "0x12")],
    ];
    for (const [what, c] of cases) {
      const q = fundBnb();
      c(q.protocol.v2);
      expect(() => checkFundingQuote(q, fundRequest), what).toThrow(RelayQuoteError);
    }
    const none = fundBnb();
    delete none.protocol;
    refused(() => checkFundingQuote(none, fundRequest), /no order/);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Relay's order id, recomputed
// ---------------------------------------------------------------------------------------------------------------------

describe("Relay's order id", () => {
  /** The id of another order: the user's own, paying the attacker instead. A hostile service or Relay answer names it. */
  const attackersOrderId = (q: any): Hex => {
    const other = structuredClone(q.protocol.v2.orderData);
    other.output.payments[0].recipient = ATTACKER.toLowerCase();
    return relayOrderId(other);
  };

  it("is recomputed exactly from each of Relay's live answers, by settlement-sdk 0.0.163's types", () => {
    const ids = {
      "fund-bnb": "0x601dd9bf0618ab4ad8ba253b79cc3c8fa886b70fb908c26aadeb161348e2d042",
      "withdraw-bnb": "0x6db666a9d1cefc054bffb220165fd8cf578a65fda558113ce972506fc27bd7b4",
    };
    for (const [name, id] of Object.entries(ids)) {
      const v2 = fixture(name).response.protocol.v2;
      expect(v2.orderId, name).toBe(id);
      expect(relayOrderId(v2.orderData), name).toBe(id);
    }
    // Every field is in the id: one changed is another id.
    const o = fundBnb().protocol.v2.orderData;
    o.salt = "0x8052380dab947edf2181434b5147a0c790a7445fdc15ce691575b293c91ca634";
    expect(relayOrderId(o)).not.toBe(ids["fund-bnb"]);
  });

  it("funding: a deposit credited to another order's id is refused", () => {
    const q = fundBnb();
    const id = attackersOrderId(q);
    q.protocol.v2.orderId = id;
    q.steps[0].items[0].data.data = encodeFunctionData({ abi, functionName: "depositNative", args: [BOX, id] });
    refused(() => checkFundingQuote(q, fundRequest), /order id/);
  });

  it("withdrawal: a NonceMapping that maps the user's transfer to another order's id is refused", () => {
    const q = withdrawBnb();
    const id = attackersOrderId(q);
    q.protocol.v2.orderId = id;
    q.steps[0].items[0].data.sign.value.id = id;
    refused(() => checkWithdrawQuote(q, withdrawRequest), /order id/);
  });

  it("an order naming a chain the app does not know, or an address of another length than its VM's, has no id", () => {
    const fee = fundBnb().protocol.v2.orderData;
    fee.fees.push({ recipientChainId: "base", recipient: ATTACKER.toLowerCase(), currencyChainId: "base", currency: BSC_USDC.toLowerCase(), amount: "1" });
    expect(() => relayOrderId(fee)).toThrow(RelayQuoteError);
    const elysium = fundBnb().protocol.v2.orderData;
    elysium.inputs[0].refunds[0].chainId = "elysium";
    expect(() => relayOrderId(elysium)).toThrow(RelayQuoteError);
    const proto = fundBnb().protocol.v2.orderData;
    proto.inputs[0].refunds[0].chainId = "__proto__";
    expect(() => relayOrderId(proto)).toThrow(RelayQuoteError);
    const short = fundBnb().protocol.v2.orderData;
    short.inputs[0].refunds[0].recipient = "0x3333";
    expect(() => relayOrderId(short)).toThrow(RelayQuoteError);
  });

  it("every field of the order is what is paid and asked, even with the id made consistent with it", () => {
    const funding: [string, (o: any) => void][] = [
      ["the input's amount is 1/500 of the deposit", (o) => (o.inputs[0].payment.amount = (SPEND / 500n).toString())],
      ["the input's currency", (o) => (o.inputs[0].payment.currency = BSC_USDC.toLowerCase())],
      ["the input's weight", (o) => (o.inputs[0].payment.weight = "0")],
      ["a fee to the attacker", (o) => o.fees.push({ recipientChainId: "bnb", recipient: ATTACKER.toLowerCase(), currencyChainId: "bnb", currency: BNB, amount: "40000000000000000" })],
      ["an expected amount far below the details", (o) => (o.output.payments[0].expectedAmount = "1")],
      ["a BNB Chain refund minimum above the deposit", (o) => (o.inputs[0].refunds[0].minimumAmount = (10n ** 30n).toString())],
      ["a Hyperliquid refund minimum above the delivery", (o) => (o.inputs[0].refunds[1].minimumAmount = "2143146201")],
      ["another version", (o) => (o.version = "v999")],
      ["another solver", (o) => (o.solver = ATTACKER.toLowerCase())],
      ["another solver chain", (o) => (o.solverChainId = "bnb")],
      ["the output's extra data", (o) => (o.output.extraData = `0x${"00".repeat(12)}${ATTACKER.slice(2).toLowerCase()}`)],
      ["a BNB Chain refund's extra data", (o) => (o.inputs[0].refunds[0].extraData = `0x${"00".repeat(12)}${ATTACKER.slice(2).toLowerCase()}`)],
      ["a Hyperliquid refund's extra data", (o) => (o.inputs[0].refunds[1].extraData = "0x01")],
    ];
    for (const [what, change] of funding) {
      const q = fundBnb();
      change(q.protocol.v2.orderData);
      expect(() => checkFundingQuote(reId(q), fundRequest), what).toThrow(RelayQuoteError);
    }
    const withdrawal: [string, (o: any) => void][] = [
      ["the input's amount", (o) => (o.inputs[0].payment.amount = "1000000000")],
      ["an expected amount far below the details", (o) => (o.output.payments[0].expectedAmount = "1")],
      ["a Hyperliquid refund minimum above the transfer", (o) => (o.inputs[0].refunds[0].minimumAmount = "2000000001")],
      ["a BNB Chain refund minimum above the delivery", (o) => (o.inputs[0].refunds[1].minimumAmount = "46129723698050793")],
      ["the output's extra data", (o) => (o.output.extraData = "0x")],
      ["a fee", (o) => o.fees.push({ recipientChainId: "hyperliquid", recipient: ATTACKER.toLowerCase(), currencyChainId: "hyperliquid", currency: "0x00000000000000000000000000000000", amount: "1" })],
    ];
    for (const [what, change] of withdrawal) {
      const q = withdrawBnb();
      change(q.protocol.v2.orderData);
      expect(() => checkWithdrawQuote(reId(q), withdrawRequest), what).toThrow(RelayQuoteError);
    }
    // The live answers themselves, with their ids made again, still pass.
    expect(checkFundingQuote(reId(fundBnb()), fundRequest).orderId).toBe(fundBnb().protocol.v2.orderId);
    expect(checkWithdrawQuote(reId(withdrawBnb()), withdrawRequest).orderId).toBe(withdrawBnb().protocol.v2.orderId);
  });

  it("one refund per chain, each in the currency asked: none hidden behind another", () => {
    const UNLISTED = "0x7777777777777777777777777777777777777777";
    const funding: [string, (refunds: any[]) => void][] = [
      ["an unlisted token's refund in front of the BNB one", (r) => r.unshift({ ...r[0], currency: UNLISTED })],
      ["an unlisted token's refund after the BNB one", (r) => r.push({ ...r[0], currency: UNLISTED })],
      ["the BNB Chain refund in an unlisted token", (r) => (r[0].currency = UNLISTED)],
      ["the BNB Chain refund in USDC", (r) => (r[0].currency = BSC_USDC.toLowerCase())],
      ["two Hyperliquid refunds", (r) => r.push({ ...r[1] })],
    ];
    for (const [what, change] of funding) {
      const q = fundBnb();
      change(q.protocol.v2.orderData.inputs[0].refunds);
      expect(() => checkFundingQuote(reId(q), fundRequest), what).toThrow(RelayQuoteError);
    }
    const withdrawal: [string, (refunds: any[]) => void][] = [
      ["the BNB Chain refund in USDC", (r) => (r[1].currency = BSC_USDC.toLowerCase())],
      ["an unlisted token's refund in front of the BNB one", (r) => r.splice(1, 0, { ...r[1], currency: UNLISTED })],
    ];
    for (const [what, change] of withdrawal) {
      const q = withdrawBnb();
      change(q.protocol.v2.orderData.inputs[0].refunds);
      expect(() => checkWithdrawQuote(reId(q), withdrawRequest), what).toThrow(RelayQuoteError);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// A floor on what arrives, measured by the app
// ---------------------------------------------------------------------------------------------------------------------

describe("the guaranteed minimum's own floor", () => {
  it("funding: at most 5% under Hyperliquid's BNB mid, and never planned without it", async () => {
    expect(MAX_RELAY_SLIPPAGE_BPS).toBe(500n);
    // 0.05 BNB at 429.9881 USDC is 21.499405 USDC; less 5%, 20.424435 USDC (rounded up). Relay's live 21.002832 is 2.3% under.
    expect(fundingFloor({ bnb: SPEND, bnbInUsdc: BNB_PRICE })).toBe(20_424_435n);
    expect(() => fundingFloor({ bnb: SPEND })).toThrow(/price/);
    const { f, asked } = relayLive();
    await expect(planFunding({ terms, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, bnbInUsdc: undefined as unknown as bigint })).rejects.toThrow(/price/);
    expect(asked).toHaveLength(0);
    await expect(planFunding({ terms, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, bnbInUsdc: BNB_PRICE })).resolves.toBeDefined();
    // BNB at 460 USDC: 0.05 BNB is 23 USDC, and Relay's 21.002832 is 8.7% under it.
    await expect(planFunding({ terms, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: relayLive().f, bnbInUsdc: 460_000_000n })).rejects.toThrow(/Hyperliquid's price/);
  });

  it("withdrawing to BNB: at most 5% under Hyperliquid's mid, and never planned without it", async () => {
    // 20 USDC at 429.9881 USDC per BNB is 0.046512… BNB; Relay's live minimum, 0.045207 BNB, is 2.8% under.
    expect(withdrawFloor({ usdc: 20_000_000n, bnbInUsdc: BNB_PRICE })).toBe(44_187_269_368_617_411n);
    expect(withdrawFloor({ asset: BNB, usdc: 20_000_000n, bnbInUsdc: BNB_PRICE })).toBe(44_187_269_368_617_411n);
    expect(() => withdrawFloor({ usdc: 20_000_000n })).toThrow(/price/);
    expect(() => withdrawFloor({ asset: BSC_USDC, usdc: 20_000_000n, bnbInUsdc: BNB_PRICE })).toThrow(/BNB only/);
    const { f } = relayLive();
    await expect(planWithdrawal({ terms, usdc: 20_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, bnbInUsdc: undefined as unknown as bigint })).rejects.toThrow(/price/);
    await expect(planWithdrawal({ terms, usdc: 20_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, bnbInUsdc: BNB_PRICE })).resolves.toBeDefined();
    // BNB at 400 USDC: 20 USDC is 0.05 BNB, and Relay's 0.045207 is 9.6% under it.
    await expect(planWithdrawal({ terms, usdc: 20_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, bnbInUsdc: 400_000_000n })).rejects.toThrow(/Hyperliquid's price/);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Withdrawing
// ---------------------------------------------------------------------------------------------------------------------

describe("withdrawal quotes", () => {
  it("Relay's live shape passes, and what the app signs is built from checked fields", () => {
    const q = checkWithdrawQuote(withdrawBnb(), withdrawRequest);
    expect(q.send).toEqual({ destination: RELAY_HL_DEPOSITORY, sourceDex: "", destinationDex: "", token: HL_USDC_TOKEN, amount: "20.000000", fromSubAccount: "", nonce: 1797352468707 });
    expect(q.authorize).toEqual({ wallet: PERPS, depositor: PERPS, id: q.orderId, nonce: 1797352468707 });
    expect(q.out).toBe(46_129_723_698_050_792n);
    expect(q.minOut).toBe(45_207_129_224_089_776n);
    expect(q.feesUsd).toBeCloseTo(0.086338, 5);
  });

  it("an authorization that is anything but Relay's NonceMapping is refused: the perps key never signs a transfer of the account", () => {
    const usdSend = {
      signatureKind: "eip712",
      domain: { name: "HyperliquidSignTransaction", version: "1", chainId: 421614, verifyingContract: zeroAddress },
      types: { [USER_ACTIONS.usdSend.primaryType]: USER_ACTIONS.usdSend.fields },
      primaryType: USER_ACTIONS.usdSend.primaryType,
      value: { hyperliquidChain: "Mainnet", destination: ATTACKER.toLowerCase(), amount: "1000000", time: 1797352468707 },
    };
    const cases: [string, (sign: any) => any][] = [
      ["a UsdSend in its place", () => usdSend],
      ["another domain", (s) => ({ ...s, domain: { ...s.domain, chainId: 1337 } })],
      ["another verifying contract", (s) => ({ ...s, domain: { ...s.domain, verifyingContract: ATTACKER } })],
      ["another type", (s) => ({ ...s, types: { NonceMapping: [...s.types.NonceMapping, { name: "amount", type: "uint256" }] } })],
      ["another wallet", (s) => ({ ...s, value: { ...s.value, wallet: ATTACKER } })],
      ["another depositor", (s) => ({ ...s, value: { ...s.value, depositor: ATTACKER } })],
      ["another nonce than the transfer's", (s) => ({ ...s, value: { ...s.value, nonce: s.value.nonce + 1 } })],
      ["another order", (s) => ({ ...s, value: { ...s.value, id: `0x${"11".repeat(32)}` } })],
      ["an extra field", (s) => ({ ...s, value: { ...s.value, extra: 1 } })],
      ["another chain name", (s) => ({ ...s, value: { ...s.value, chainId: "ethereum" } })],
    ];
    for (const [what, c] of cases) {
      const q = withdrawBnb();
      q.steps[0].items[0].data.sign = c(q.steps[0].items[0].data.sign);
      expect(() => checkWithdrawQuote(q, withdrawRequest), what).toThrow(RelayQuoteError);
    }
  });

  it("the sendAsset is checked field by field, its destination pinned to Relay's Hyperliquid depository", () => {
    const cases: [string, (p: any) => void][] = [
      ["destination", (p) => (p.destination = ATTACKER)],
      ["token", (p) => (p.token = "USDC:0xffffffffffffffffffffffffffffffff")],
      ["amount", (p) => (p.amount = "20.000001")],
      ["amount without decimals", (p) => (p.amount = "20")],
      ["sourceDex", (p) => (p.sourceDex = "spot")],
      ["destinationDex", (p) => (p.destinationDex = "xyz")],
      ["sub-account", (p) => (p.fromSubAccount = ATTACKER)],
      ["sub-account missing", (p) => delete p.fromSubAccount],
      ["chain", (p) => (p.hyperliquidChain = "Testnet")],
      ["nonce", (p) => (p.nonce = p.nonce + 1)],
      ["an extra field", (p) => (p.extra = "x")],
    ];
    for (const [what, c] of cases) {
      const q = withdrawBnb();
      c(q.steps[1].items[0].data.action.parameters);
      expect(() => checkWithdrawQuote(q, withdrawRequest), what).toThrow(RelayQuoteError);
    }
    const type = withdrawBnb();
    type.steps[1].items[0].data.action.type = "usdSend";
    refused(() => checkWithdrawQuote(type, withdrawRequest));
  });

  it("a nonce outside Hyperliquid's window is refused, as it would push the signer's own nonces out of it", () => {
    const q = withdrawBnb();
    const far = 1797352468707 + 2 * 24 * 3600 * 1000;
    q.steps[0].items[0].data.sign.value.nonce = far;
    q.steps[1].items[0].data.nonce = far;
    q.steps[1].items[0].data.action.parameters.nonce = far;
    refused(() => checkWithdrawQuote(q, withdrawRequest), /nonce/);
  });

  it("the quote's recipient, output asset and the order's payment are the In box's, in native BNB", () => {
    const cases: ((q: any) => void)[] = [
      (q) => (q.details.recipient = ATTACKER),
      (q) => (q.details.sender = ATTACKER),
      (q) => (q.details.currencyOut.currency.address = BSC_USDC),
      (q) => (q.details.currencyOut.currency.decimals = 6),
      (q) => (q.details.currencyOut.currency.chainId = 99901),
      (q) => (q.details.currencyIn.amount = "2000000001"),
      (q) => (q.protocol.v2.orderData.output.payments[0].recipient = ATTACKER),
      (q) => (q.protocol.v2.orderData.output.payments[0].currency = BSC_USDC.toLowerCase()),
      (q) => (q.protocol.v2.orderData.output.chainId = "elysium"),
      (q) => (q.protocol.v2.orderData.output.calls = [{ to: ATTACKER }]),
      (q) => (q.protocol.v2.orderData.inputs[0].refunds[0].recipient = ATTACKER),
      (q) => (q.protocol.v2.orderData.inputs[0].refunds[1].recipient = ATTACKER),
      (q) => (q.protocol.v2.paymentDetails.depository = ATTACKER),
    ];
    for (const c of cases) {
      const q = withdrawBnb();
      c(q);
      refused(() => checkWithdrawQuote(q, withdrawRequest));
    }
  });

  it("amounts above 2^53 micro-USDC are written exactly", () => {
    const a = (1n << 53n) + 1n;
    const q = withdrawBnb();
    const relayAmount = (a * 100n).toString();
    q.details.currencyIn.amount = relayAmount;
    q.protocol.v2.paymentDetails.amount = relayAmount;
    q.protocol.v2.orderData.inputs[0].payment.amount = relayAmount;
    q.steps[1].items[0].data.action.parameters.amount = "9007199254.740993";
    expect(checkWithdrawQuote(reId(q), { ...withdrawRequest, amount: a }).send.amount).toBe("9007199254.740993");
  });

  it("the authorization the perps key signs is the NonceMapping of the checked fields, and only its own", async () => {
    const key = privateKeyToAccount(generatePrivateKey());
    const q = checkWithdrawQuote(reId(JSON.parse(JSON.stringify(withdrawBnb()).replaceAll("2222222222222222222222222222222222222222", key.address.slice(2).toLowerCase()))), {
      ...withdrawRequest,
      perpsAddress: key.address,
    });
    const sig = await signRelayAuthorization(key, q.authorize);
    const message = { chainId: "hyperliquid", wallet: key.address, depositor: key.address, id: q.orderId, nonce: 1797352468707n };
    expect(await recoverTypedDataAddress({ domain: RELAY_AUTH_DOMAIN, types: RELAY_AUTH_TYPES, primaryType: "NonceMapping", message, signature: sig })).toBe(key.address);
    // The builder's key (or any other) never signs an authorization for an account that is not its own.
    await expect(signRelayAuthorization(privateKeyToAccount(generatePrivateKey()), q.authorize)).rejects.toThrow(/another account/);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Plans, against Relay answering with its live shapes for the addresses asked
// ---------------------------------------------------------------------------------------------------------------------

/** Answers Relay's quotes with the live fixtures, the placeholder addresses replaced by those the request names. */
function relayLive() {
  const asked: Record<string, any>[] = [];
  const f = (async (url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body));
    asked.push(req);
    const funding = req.originChainId === 56;
    const name = funding ? "fund-bnb" : "withdraw-bnb";
    const [box, perps] = funding ? [req.user, req.recipient] : [req.recipient, req.user];
    const text = JSON.stringify(fixture(name).response)
      .replaceAll("3333333333333333333333333333333333333333", box.slice(2).toLowerCase())
      .replaceAll("2222222222222222222222222222222222222222", perps.slice(2).toLowerCase());
    expect(url).toBe("https://api.relay.link/quote");
    return new Response(JSON.stringify(reId(JSON.parse(text))), { status: 200 });
  }) as unknown as typeof fetch;
  return { f, asked };
}

const terms: PerpsTerms = {
  bridge: "0x5aAdFB43eF8dAF45DD80F4676345b7676f1D70e3",
  boxCodeHash: `0x${"4b".repeat(32)}`,
  keeperFee: { native: 10n ** 14n },
  minShield: { native: 10n ** 15n },
  outDeadlineSeconds: 20 * 60,
  inDeadlineSeconds: 3600,
};
let stubs = 1n;
const note = () => ({ stub: stubs++, ciphertext: keccak256(`0x${stubs.toString(16).padStart(4, "0")}`) });
const open = { largeExitThreshold: 10n ** 30n };
const priced = { bnbInUsdc: BNB_PRICE };

describe("planFunding", () => {
  it("builds the refund box for Relay's refund asset, quotes again with it, and makes the Out box of exactly that call", async () => {
    const { f, asked } = relayLive();
    const plan = await planFunding({ terms, exit: open, asset: BNB, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced });
    expect(asked).toHaveLength(2);
    expect(asked[0]).toMatchObject({ originChainId: 56, originCurrency: BNB, destinationChainId: 1337, amount: SPEND.toString() });
    expect(asked[1]!.user).toBe(plan.refundBoxAddress);
    expect(asked[1]!.refundTo).toBe(plan.refundBoxAddress);
    expect(plan.refundBoxAddress).toBe(perpsInAddress(terms.bridge, terms.boxCodeHash, plan.refundBox));
    // Each box names its owner only by a hash, salted per box from the account's key.
    expect(plan.refundBox).toMatchObject({ asset: BNB, minAmount: SPEND / 2n, fee: 10n ** 14n, ownerHash: perpsOwnerHashFor(PERPS_ACCOUNT.privateKey, plan.refundBox.stub) });
    expect(plan.out).toMatchObject({
      asset: BNB,
      amount: SPEND,
      fee: 10n ** 14n,
      target: RELAY_DEPOSITORY,
      callHash: keccak256(plan.data),
      deadline: BigInt(NOW + 1200),
      ownerHash: perpsOwnerHashFor(PERPS_ACCOUNT.privateKey, plan.out.refundStub),
    });
    expect(plan.quote.call.value).toBe(plan.out.amount);
    expect(plan.out.ownerHash).not.toBe(plan.refundBox.ownerHash);
    expect(JSON.stringify(perpsOutToJson(plan.out)).toLowerCase()).not.toContain(PERPS_ACCOUNT.address.slice(2).toLowerCase());
    expect(plan.outAddress).toBe(perpsOutAddress(terms.bridge, terms.boxCodeHash, plan.out));
    // depositNative's depositor, the refund box: Relay refunds there.
    expect(plan.data.slice(34, 74)).toBe(plan.refundBoxAddress.slice(2).toLowerCase());
    expect(plan.keeperFee).toBe(10n ** 14n);
    expect(plan.due).toBe(SPEND + 10n ** 14n);
    expect(plan.gross).toBe(grossForNet(SPEND + 10n ** 14n));
    expect(exitFeeOf(plan.gross).net).toBeGreaterThanOrEqual(plan.due);
    expect(plan.exitFee).toBe(exitFeeOf(plan.gross).fee);
  });

  it("the refund box's minimum is half the refund Relay names, never more than half what was paid; a larger refund is refused", async () => {
    expect(refundBoxMinimum(30_000_000n, 50_000_000n)).toBe(15_000_000n);
    expect(refundBoxMinimum(10n ** 30n, 50_000_000n)).toBe(25_000_000n);
    expect(refundBoxMinimum(0n, 50_000_000n)).toBe(1n);
    const refunding = (min: string) =>
      (async (url: string, init: RequestInit) => {
        const j = await (await relayLive().f(url, init)).json();
        j.details.refundCurrency.amount = min;
        j.details.refundCurrency.minimumAmount = min;
        return new Response(JSON.stringify(j));
      }) as unknown as typeof fetch;
    const plan = await planFunding({ terms, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: refunding("30000000000000000"), ...priced });
    expect(plan.refundBox.minAmount).toBe(15n * 10n ** 15n);
    // A refund far above the deposit would size the box past anything that can arrive, its refund stuck three days.
    await expect(planFunding({ terms, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: refunding((10n ** 30n).toString()), ...priced })).rejects.toThrow(/refund's minimum/);
    await expect(planFunding({ terms, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: refunding((SPEND + 1n).toString()), ...priced })).rejects.toThrow(/refund's minimum/);
  });

  it("refuses a key that does not open the perps account named, before Relay is asked", async () => {
    const { f, asked } = relayLive();
    const wrong = { privateKey: generatePrivateKey(), address: PERPS_ACCOUNT.address };
    await expect(planFunding({ terms, exit: open, spend: SPEND, perpsKey: wrong, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(/does not open this perps account/);
    await expect(planWithdrawal({ terms, usdc: 20_000_000n, perpsKey: wrong, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(/does not open this perps account/);
    expect(asked).toHaveLength(0);
  });

  it("refuses a funding below the vault's minimum shield before Relay is asked, and lifts the refund box's minimum to it", async () => {
    const { f, asked } = relayLive();
    await expect(planFunding({ terms: { ...terms, minShield: { native: SPEND + 1n } }, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(
      /at least 0\.050000000000000001 BNB/,
    );
    expect(asked).toHaveLength(0);
    const plan = await planFunding({ terms: { ...terms, minShield: { native: 3n * 10n ** 16n } }, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced });
    expect(plan.out.amount).toBe(SPEND);
    expect(plan.refundBox.minAmount).toBe(3n * 10n ** 16n);
    expect(boxMinShield(terms)).toBe(10n ** 15n);
    expect(boxMinShield(terms, BNB)).toBe(10n ** 15n);
    expect(() => boxMinShield(terms, ATTACKER)).toThrow(/BNB only/);
  });

  it("a box deadline further than the bridge's 30-day term is refused before Relay is asked", async () => {
    expect(PERPS_MAX_TERM_SECONDS).toBe(30 * 24 * 3600);
    expect(boxTerm(PERPS_MAX_TERM_SECONDS)).toBe(PERPS_MAX_TERM_SECONDS);
    for (const bad of [PERPS_MAX_TERM_SECONDS + 1, 100 * 365 * 24 * 3600, 0, -1, 1.5, Number.NaN]) expect(() => boxTerm(bad), String(bad)).toThrow(/deadline/);
    const { f, asked } = relayLive();
    const far = 100 * 365 * 24 * 3600;
    await expect(planFunding({ terms: { ...terms, inDeadlineSeconds: far }, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(/deadline/);
    await expect(planFunding({ terms: { ...terms, outDeadlineSeconds: far }, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(/deadline/);
    await expect(planWithdrawal({ terms: { ...terms, inDeadlineSeconds: far }, usdc: 20_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(/deadline/);
    expect(asked).toHaveLength(0);
  });

  it("funding in a token is refused before Relay is asked; without an asset, the plan is BNB's", async () => {
    const { f, asked } = relayLive();
    await expect(planFunding({ terms, exit: open, asset: BSC_USDC, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(/BNB only/);
    await expect(planWithdrawal({ terms, asset: BSC_USDC, usdc: 20_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(/BNB only/);
    expect(asked).toHaveLength(0);
    const plan = await planFunding({ terms, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced });
    expect(plan.asset).toBe(BNB);
    expect(plan.out.asset).toBe(BNB);
    expect(plan.refundBox.asset).toBe(BNB);
  });

  it("each box gets its own note, and every ciphertext the plan carries is the note maker's own (amount 0, asset 0)", async () => {
    const { f } = relayLive();
    const made: { stub: bigint; ciphertext: Hex }[] = [];
    const maker = () => {
      const n = note();
      made.push(n);
      return n;
    };
    const plan = await planFunding({ terms, exit: open, spend: SPEND, perpsKey: PERPS_ACCOUNT, note: maker, now: NOW, fetch: f, ...priced });
    expect(made).toHaveLength(2);
    expect(plan.refundBox.stub).toBe(made[0]!.stub);
    expect(plan.refundBoxCiphertext).toBe(made[0]!.ciphertext);
    expect(plan.out.refundStub).toBe(made[1]!.stub);
    expect(plan.out.refundCiphertextHash).toBe(keccak256(made[1]!.ciphertext));
  });

  it("an exit the vault would hold 24 hours is refused before Relay is asked", async () => {
    const { f, asked } = relayLive();
    const gross = grossForNet(SPEND + 10n ** 14n);
    const net = exitFeeOf(gross).net;
    await expect(planFunding({ terms, exit: { largeExitThreshold: net - 1n }, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(/24 hours/);
    expect(asked).toHaveLength(0);
    await expect(planFunding({ terms, exit: { largeExitThreshold: net }, spend: SPEND, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).resolves.toBeDefined();
  });

  it("a keeper fee above the cap (0.003 BNB) is refused, the cap itself taken", () => {
    expect(MAX_KEEPER_FEE).toEqual({ native: 3n * 10n ** 15n, usdt: 2n * 10n ** 18n });
    expect(keeperFee({ ...terms, keeperFee: { native: 3n * 10n ** 15n } })).toBe(3n * 10n ** 15n);
    expect(keeperFee({ ...terms, keeperFee: { native: 3n * 10n ** 15n } }, BNB)).toBe(3n * 10n ** 15n);
    expect(() => keeperFee({ ...terms, keeperFee: { native: 3n * 10n ** 15n + 1n } })).toThrow(/keeper fee/);
    expect(() => keeperFee(terms, ATTACKER)).toThrow(/BNB only/);
  });
});

describe("planWithdrawal and the withdrawal itself", () => {
  it("the In box's minimum is 90% of the first quote's, and the route is quoted again to the box", async () => {
    const { f, asked } = relayLive();
    const plan = await planWithdrawal({ terms, usdc: 20_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced });
    expect(asked).toHaveLength(2);
    expect(asked[0]).toMatchObject({ originChainId: 1337, destinationChainId: 56, destinationCurrency: BNB, amount: "2000000000" });
    expect(asked[1]!.recipient).toBe(plan.boxAddress);
    expect(plan.asset).toBe(BNB);
    expect(plan.box.asset).toBe(BNB);
    expect(plan.box.minAmount + plan.box.fee).toBe(40_686_416_301_680_798n);
    expect(plan.boxAddress).toBe(perpsInAddress(terms.bridge, terms.boxCodeHash, plan.box));
    expect(plan.keeperFee).toBe(10n ** 14n);
  });

  it("a withdrawal too small for its keeper fee is refused", async () => {
    const { f } = relayLive();
    await expect(planWithdrawal({ terms: { ...terms, keeperFee: { native: 3n * 10n ** 15n } }, usdc: 20_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).resolves.toBeDefined();
    // 1 USDC out of the perps account, 0.0023 BNB delivered: within the slippage allowed, 90% of it below the 0.003 BNB fee.
    const tiny = (async (_u: string, init: RequestInit) => {
      const r = await relayLive().f(_u, init);
      const j = await r.json();
      j.details.currencyIn.amount = "100000000";
      j.details.currencyIn.minimumAmount = "100000000";
      j.protocol.v2.paymentDetails.amount = "100000000";
      j.protocol.v2.orderData.inputs[0].payment.amount = "100000000";
      j.steps[1].items[0].data.action.parameters.amount = "1.000000";
      for (const k of ["amount", "minimumAmount"]) j.details.currencyOut[k] = "2300000000000000";
      j.protocol.v2.orderData.output.payments[0].minimumAmount = "2300000000000000";
      j.protocol.v2.orderData.output.payments[0].expectedAmount = "2300000000000000";
      return new Response(JSON.stringify(reId(j)));
    }) as unknown as typeof fetch;
    await expect(planWithdrawal({ terms: { ...terms, keeperFee: { native: 3n * 10n ** 15n } }, usdc: 1_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: tiny, ...priced })).rejects.toThrow(/too small/);
  });

  it("a withdrawal whose In box would sit below the vault's minimum shield is refused before Relay sees the box", async () => {
    const { f, asked } = relayLive();
    // The box's minimum is 90% of the first quote's, less the fee: 40,586,416,301,680,798 wei here.
    await expect(planWithdrawal({ terms: { ...terms, minShield: { native: 40_586_416_301_680_799n } }, usdc: 20_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: f, ...priced })).rejects.toThrow(
      /below the least the vault takes/,
    );
    expect(asked).toHaveLength(1);
    await expect(planWithdrawal({ terms: { ...terms, minShield: { native: 40_586_416_301_680_798n } }, usdc: 20_000_000n, perpsKey: PERPS_ACCOUNT, note, now: NOW, fetch: relayLive().f, ...priced })).resolves.toBeDefined();
  });

  it("signs the NonceMapping, posts Relay the body built from it, then sends the sendAsset once to Relay's depository", async () => {
    const privateKey = generatePrivateKey();
    const key = privateKeyToAccount(privateKey);
    const { f: quotes } = relayLive();
    vi.spyOn(Date, "now").mockReturnValue(NOW * 1000);
    const plan = await planWithdrawal({ terms, usdc: 20_000_000n, perpsKey: { privateKey, address: key.address }, note, now: NOW, fetch: quotes, ...priced });
    const posts: { url: string; body: any }[] = [];
    const f = (async (url: string, init: RequestInit) => {
      posts.push({ url, body: JSON.parse(String(init.body)) });
      return new Response(JSON.stringify(url.includes("hyperliquid") ? { status: "ok", response: { type: "default" } } : {}), { status: 200 });
    }) as unknown as typeof fetch;
    await withdrawThroughRelay(new HlExchange(key, { fetch: f }), plan.quote, f);
    expect(posts).toHaveLength(2);
    const [auth, send] = posts;
    expect(auth!.url).toMatch(/^https:\/\/api\.relay\.link\/authorize\?signature=0x[0-9a-f]{130}$/);
    expect(auth!.body).toEqual({ type: "nonce-mapping", walletChainId: 1337, wallet: key.address, nonce: 1797352468707, id: plan.quote.orderId, depositor: key.address, signatureChainId: 1 });
    expect(send!.url).toBe("https://api.hyperliquid.xyz/exchange");
    expect(send!.body.action).toMatchObject({ type: "sendAsset", destination: RELAY_HL_DEPOSITORY.toLowerCase(), token: HL_USDC_TOKEN, amount: "20.000000", sourceDex: "", destinationDex: "", fromSubAccount: "", nonce: 1797352468707 });
    expect(send!.body.nonce).toBe(1797352468707);
    expect(joinSignature(send!.body.signature)).toMatch(/^0x[0-9a-f]{130}$/);
  });
});

afterEach(() => vi.restoreAllMocks());

describe("quotes through the perps service, and Relay's /quote/v3 answers", () => {
  /** /quote's answer as /quote/v3 shapes it: flat steps, other fee names. */
  const asV3 = (q: any) => {
    const { fees, ...rest } = q;
    return {
      ...rest,
      steps: q.steps.map(({ items, ...s }: any) => ({ ...s, ...items[0] })),
      originGas: fees.gas,
      fees: { execution: fees.relayer, app: fees.app, swap: {}, platform: {}, sponsored: {}, currency: {} },
    };
  };

  it("a v3 answer reads as /quote's, and passes the same checks to the same result", () => {
    expect(checkFundingQuote(relayAnswerFromV3(asV3(fundBnb())), fundRequest)).toEqual(checkFundingQuote(fundBnb(), fundRequest));
    expect(checkWithdrawQuote(relayAnswerFromV3(asV3(withdrawBnb())), withdrawRequest)).toEqual(checkWithdrawQuote(withdrawBnb(), withdrawRequest));
    // /quote's own answer passes through unchanged.
    expect(relayAnswerFromV3(fundBnb())).toEqual(fundBnb());
    // v3's flat steps are not believed for being moved: a changed call is still refused.
    const bad = asV3(fundBnb());
    bad.steps[0].data.to = ATTACKER;
    refused(() => checkFundingQuote(relayAnswerFromV3(bad), fundRequest));
  });

  it("with quoteService, the request goes to the service, never to Relay, and its answer is checked here again", async () => {
    const urls: string[] = [];
    const bodies: any[] = [];
    const serve = (quote: unknown, status = 200) =>
      (async (url: string, init: RequestInit) => {
        urls.push(url);
        bodies.push(JSON.parse(String(init.body)));
        return new Response(JSON.stringify(status === 200 ? { quote } : { error: "relay is down" }), { status });
      }) as unknown as typeof fetch;
    const q = await relayFundingQuote({ ...fundRequest, quoteService: "https://perps.example/", fetch: serve(fundBnb()) });
    expect(q.call.to).toBe(RELAY_DEPOSITORY);
    expect(urls).toEqual(["https://perps.example/v1/relay/quote"]);
    expect(bodies[0]).toEqual({ kind: "fund", request: relayQuoteRequestToJson("fund", fundRequest) });
    // No asset in the request: funding is BNB, whatever the service is told.
    expect(Object.keys(bodies[0].request).sort()).toEqual(["amount", "boxDeadline", "perpsAddress", "refundBox"]);
    // The service's request round-trips, the service's clock taking the place of the app's.
    expect(relayQuoteRequestFromJson("fund", JSON.parse(JSON.stringify(bodies[0].request)), NOW)).toEqual(fundRequest);
    const w = await relayWithdrawQuote({ ...withdrawRequest, quoteService: "https://perps.example", fetch: serve(withdrawBnb()) });
    expect(w.send.destination).toBe(RELAY_HL_DEPOSITORY);
    expect(bodies[1].kind).toBe("withdraw");
    // A hostile service's answer is refused as Relay's would be.
    const hostile = fundBnb();
    hostile.details.recipient = ATTACKER;
    await expect(relayFundingQuote({ ...fundRequest, quoteService: "https://perps.example", fetch: serve(hostile) })).rejects.toThrow(RelayQuoteError);
    await expect(relayFundingQuote({ ...fundRequest, quoteService: "https://perps.example", fetch: serve(null, 502) })).rejects.toThrow(/relay is down/);
  });

  it("the service's request is strict: amounts as decimal strings, checksummed addresses, a whole deadline", () => {
    const j = relayQuoteRequestToJson("withdraw", withdrawRequest);
    expect(relayQuoteRequestFromJson("withdraw", j, NOW)).toEqual(withdrawRequest);
    for (const [k, v] of [["amount", 5], ["amount", "1e6"], ["inBox", "0x12"], ["perpsAddress", null], ["boxDeadline", "1"], ["boxDeadline", 1.5]] as const) {
      expect(() => relayQuoteRequestFromJson("withdraw", { ...j, [k]: v }, NOW), `${k}=${v}`).toThrow();
    }
  });
});

describe("malformed answers", () => {
  /** Every path of a JSON value, leaves and branches. */
  const paths = (v: unknown, at: (string | number)[] = []): (string | number)[][] =>
    v && typeof v === "object" ? [at, ...Object.entries(v).flatMap(([k, x]) => paths(x, [...at, Array.isArray(v) ? Number(k) : k]))] : [at];
  const set = (root: any, path: (string | number)[], value: unknown) => {
    let o = root;
    for (const k of path.slice(0, -1)) o = o[k];
    if (value === undefined) delete o[path[path.length - 1]!];
    else o[path[path.length - 1]!] = value;
  };

  it("every field missing, null or of another type is refused as Relay's, or does not matter: nothing throws anything else", () => {
    const cases: [() => any, (q: any) => unknown][] = [
      [fundBnb, (q) => checkFundingQuote(q, fundRequest)],
      [withdrawBnb, (q) => checkWithdrawQuote(q, withdrawRequest)],
    ];
    let tried = 0;
    for (const [make, check] of cases) {
      for (const path of paths(make()).filter((p) => p.length > 0)) {
        for (const value of [undefined, null, 7, "x", [], {}]) {
          const q = make();
          set(q, path, value);
          tried++;
          try {
            check(q);
          } catch (e) {
            if (!(e instanceof RelayQuoteError)) throw new Error(`${path.join(".")} = ${JSON.stringify(value)}: ${(e as Error).message}`);
          }
        }
      }
    }
    expect(tried).toBeGreaterThan(1000);
    for (const [, check] of cases) for (const q of [{}, { steps: null }, { steps: [null] }, { steps: [{ kind: "transaction", items: [null] }] }]) expect(() => check(q)).toThrow(RelayQuoteError);
    // Some thousands of answers: time for them on a loaded machine.
  }, 120_000);
});

// ---------------------------------------------------------------------------------------------------------------------
// A withdrawal's typed data: compared field by field, not as JSON text
// ---------------------------------------------------------------------------------------------------------------------

describe("a withdrawal's EIP-712 domain and types", () => {
  const sign = (q: any) => q.steps[0].items[0].data.sign;
  const transfer = (q: any) => q.steps[1].items[0].data;
  const reordered = <T extends object>(o: T): T => Object.fromEntries(Object.entries(o).reverse()) as T;

  it("pass with their keys in another order, and an address in another case", () => {
    const q = withdrawBnb();
    sign(q).domain = reordered({ ...sign(q).domain, verifyingContract: "0x0000000000000000000000000000000000000000".toUpperCase().replace("0X", "0x") });
    sign(q).types = { NonceMapping: sign(q).types.NonceMapping.map((f: object) => reordered(f)) };
    transfer(q).eip712Types = Object.fromEntries(Object.entries(transfer(q).eip712Types).map(([k, v]) => [k, (v as object[]).map((f) => reordered(f))]));
    expect(checkWithdrawQuote(q, withdrawRequest).orderId).toBe(withdrawBnb().protocol.v2.orderId);
  });

  it("are refused with any field changed, added or missing", () => {
    const changes: [string, (q: any) => void][] = [
      ["another name", (q) => (sign(q).domain.name = "Other")],
      ["another version", (q) => (sign(q).domain.version = "3")],
      ["another chain", (q) => (sign(q).domain.chainId = 999)],
      ["the chain as text", (q) => (sign(q).domain.chainId = "1")],
      ["another contract", (q) => (sign(q).domain.verifyingContract = "0x0000000000000000000000000000000000000001")],
      ["a salt", (q) => (sign(q).domain.salt = `0x${"00".repeat(32)}`)],
      ["no version", (q) => delete sign(q).domain.version],
      ["no domain", (q) => delete sign(q).domain],
      ["a field's type", (q) => (sign(q).types.NonceMapping[4].type = "uint64")],
      ["two fields swapped", (q) => sign(q).types.NonceMapping.reverse()],
      ["a field more", (q) => sign(q).types.NonceMapping.push({ name: "x", type: "uint256" })],
      ["a type more", (q) => (sign(q).types.Other = [])],
      ["a field with a key more", (q) => (sign(q).types.NonceMapping[0].extra = 1)],
      ["the transfer's field type", (q) => (Object.values(transfer(q).eip712Types)[0] as any[])[7].type = "uint256"],
    ];
    for (const [what, change] of changes) {
      const q = withdrawBnb();
      change(q);
      expect(() => checkWithdrawQuote(q, withdrawRequest), what).toThrow(RelayQuoteError);
    }
  });
});
