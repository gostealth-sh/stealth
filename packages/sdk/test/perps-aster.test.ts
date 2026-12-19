import { describe, expect, it } from "vitest";
import { decodeFunctionData, encodeFunctionData, keccak256, parseAbi, parseEther, zeroAddress, type Address, type Hex } from "viem";
import { privateKeyToAccount, privateKeyToAddress } from "viem/accounts";
import { AsterClient, AsterError } from "../src/aster.js";
import {
  ASTER_NATIVE,
  ASTER_NO_DEPOSIT,
  ASTER_TARGET,
  asterAgentKey,
  ASTER_VAULT,
  asterArrived,
  asterDepositData,
  asterDepositProblem,
  asterTransfer,
  asterInBoxOf,
  PERPS_LATE_GRACE_SECONDS,
  type PerpsIn,
  AsterWithdrawPending,
  asterWithdrawPlanFromJson,
  asterWithdrawPlanToJson,
  asterWithdrawStep,
  asterVaultAbi,
  BNB_TRANSFER_GAS,
  BSC_USDT,
  ensureAsterSetup,
  MIN_TRANSFER_GAS_PRICE,
  perpsInAddress,
  perpsOutAddress,
  perpsOwnerHashFor,
  planAsterFunding,
  planAsterWithdrawal,
  refusedForSure,
  runAsterWithdrawal,
  TOKEN_TRANSFER_GAS,
  viemPerpsChain,
  type AsterWithdrawPlan,
  type AsterWithdrawProgress,
  type PerpsChain,
  type PerpsKey,
  type PerpsTerms,
} from "../src/perps.js";

// Perps on Aster (docs/bnb/aster-perps.md, 3.2 and 3.3): funding is one Out box whose call is Aster's depositFor for the
// perps address; withdrawing is Aster paying the perps address, then the perps key sending what arrived to an In box.

const KEY: Hex = "0x0123456789012345678901234567890123456789012345678901234567890123";
const PERPS: PerpsKey = { privateKey: KEY, address: privateKeyToAddress(KEY) };
const NOW = 1_900_000_000;
const terms: PerpsTerms = {
  bridge: "0x5aAdFB43eF8dAF45DD80F4676345b7676f1D70e3",
  boxCodeHash: `0x${"4b".repeat(32)}`,
  keeperFee: { native: 10n ** 14n, usdt: 5n * 10n ** 16n },
  minShield: { native: 10n ** 15n, usdt: 10n ** 18n },
  outDeadlineSeconds: 20 * 60,
  inDeadlineSeconds: 6 * 3600,
};
let stubs = 1n;
const note = () => ({ stub: stubs++, ciphertext: keccak256(`0x${stubs.toString(16).padStart(4, "0")}`) });
const open = { largeExitThreshold: 10n ** 30n };
const GAS_PRICE = 50_000_000n; // 0.05 gwei

describe("funding on Aster", () => {
  it("is one Out box whose call is depositFor(NATIVE, perps address, amount, 1) on Aster's vault", () => {
    const spend = parseEther("0.02");
    const plan = planAsterFunding({ terms, exit: open, spend, perpsKey: PERPS, note, now: NOW });
    expect(plan.out.target).toBe(ASTER_VAULT);
    expect(plan.out.asset).toBe(zeroAddress);
    expect(plan.out.amount).toBe(spend);
    expect(plan.out.fee).toBe(terms.keeperFee.native);
    expect(plan.out.callHash).toBe(keccak256(plan.data));
    expect(plan.out.deadline).toBe(BigInt(NOW + 20 * 60));
    expect(plan.out.ownerHash).toBe(perpsOwnerHashFor(KEY, plan.out.refundStub));
    expect(plan.outAddress).toBe(perpsOutAddress(terms.bridge, terms.boxCodeHash, plan.out));
    expect(plan.due).toBe(spend + terms.keeperFee.native);
    expect(plan.gross - plan.exitFee).toBe(plan.due);
    const d = decodeFunctionData({ abi: asterVaultAbi, data: plan.data });
    expect(d.functionName).toBe("depositFor");
    expect(d.args).toEqual([ASTER_NATIVE, PERPS.address, spend, 1n]);
    expect(plan.data.slice(0, 10)).toBe("0xcf4a0c5e");
    expect(asterDepositProblem(plan.out, plan.data)).toBeUndefined();
    expect(plan).not.toHaveProperty("refundBox");
  });

  it("takes Aster's vault, NATIVE and broker from the record when given", () => {
    const aster = { vault: "0x00000000000000000000000000000000000a57e2" as Address, native: "0x00000000000000000000000000000000000b7b7b" as Address, broker: 7n };
    const plan = planAsterFunding({ terms, exit: open, spend: parseEther("0.02"), perpsKey: PERPS, note, now: NOW, aster });
    expect(plan.out.target.toLowerCase()).toBe(aster.vault);
    expect(decodeFunctionData({ abi: asterVaultAbi, data: plan.data }).args).toEqual([expect.stringMatching(/^0x0+b7b7b$/i), PERPS.address, parseEther("0.02"), 7n]);
    expect(asterDepositProblem(plan.out, plan.data, aster)).toBeUndefined();
    expect(asterDepositProblem(plan.out, plan.data)).toMatch(/Aster's vault only/);
  });

  it("refuses an amount below the vault's minimum, or one the vault would hold for 24 hours", () => {
    expect(() => planAsterFunding({ terms, exit: open, spend: 10n ** 14n, perpsKey: PERPS, note, now: NOW })).toThrow(/at least 0.001 BNB/);
    expect(() => planAsterFunding({ terms, exit: { largeExitThreshold: 10n ** 16n }, spend: parseEther("0.02"), perpsKey: PERPS, note, now: NOW })).toThrow(/24 hours/);
    expect(() => planAsterFunding({ terms, exit: open, spend: parseEther("0.02"), perpsKey: { ...PERPS, address: ASTER_VAULT }, note, now: NOW })).toThrow(/does not open/);
  });
});

describe("asterDepositProblem: what the perps service sends", () => {
  const spend = parseEther("0.05");
  const out = (data: Hex, over: Record<string, unknown> = {}) => ({ asset: zeroAddress as Address, amount: spend, target: ASTER_VAULT, callHash: keccak256(data), ...over });
  const deposit = (currency: Address, account: Address, amount: bigint, broker: bigint) => encodeFunctionData({ abi: asterVaultAbi, functionName: "depositFor", args: [currency, account, amount, broker] });

  it("takes exactly depositFor(NATIVE, an account, the box's amount, 1)", () => {
    expect(asterDepositProblem(out(asterDepositData(PERPS.address, spend)), asterDepositData(PERPS.address, spend))).toBeUndefined();
  });

  it("refuses anything else", () => {
    const cases: [Hex, Record<string, unknown>, RegExp][] = [
      [deposit(ASTER_NATIVE, PERPS.address, spend - 1n, 1n), {}, /box's amount/],
      [deposit(ASTER_NATIVE, PERPS.address, spend, 0n), {}, /futures account/],
      [deposit(BSC_USDT, PERPS.address, spend, 1n), {}, /native BNB/],
      [deposit(ASTER_NATIVE, zeroAddress, spend, 1n), {}, /no account/],
      [`${asterDepositData(PERPS.address, spend)}00` as Hex, {}, /exactly/],
      [asterDepositData(PERPS.address, spend), { target: "0x4cD00E387622C35bDDB9b4c962C136462338BC31" }, /Aster's vault only/],
      [asterDepositData(PERPS.address, spend), { asset: BSC_USDT }, /BNB only/],
      [encodeFunctionData({ abi: parseAbi(["function deposit(address currency, uint256 amount, uint256 broker)"]), functionName: "deposit", args: [ASTER_NATIVE, spend, 1n] }), {}, /not Aster's depositFor/],
    ];
    for (const [data, over, why] of cases) expect(asterDepositProblem(out(data, over), data), String(why)).toMatch(why);
    const data = asterDepositData(PERPS.address, spend);
    expect(asterDepositProblem({ ...out(data), callHash: keccak256("0x01") }, data)).toMatch(/hash/);
    expect(asterDepositProblem(out(data), "nope")).toMatch(/hex/);
  });
});

/** Aster's fees of 2026-12-17: 0.00023 BNB, 0.11 USDT. */
const FEES = { asset: 230_000_000_000_000n, bnb: 230_000_000_000_000n };
const USDT_FEES = { asset: 110_000_000_000_000_000n, bnb: 230_000_000_000_000n };

describe("withdrawing BNB", () => {
  const amount = parseEther("0.015");
  const plan = () => planAsterWithdrawal({ terms, asset: "BNB", amount, fees: FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: 0n } });

  it("is an In box of BNB whose minimum is what arrives less the transfer's gas at its most and the keeper fee", () => {
    const p = plan();
    expect(p.main).toEqual({ amount, fee: FEES.asset, arrives: parseEther("0.01477") });
    expect(p.maxGasPrice).toBe(MIN_TRANSFER_GAS_PRICE);
    expect(p.box.asset).toBe(zeroAddress);
    expect(p.box.minAmount + p.box.fee).toBe(parseEther("0.01477") - BNB_TRANSFER_GAS * MIN_TRANSFER_GAS_PRICE);
    expect(p.box.deadline).toBe(BigInt(NOW + 6 * 3600));
    expect(p.boxAddress).toBe(perpsInAddress(terms.bridge, terms.boxCodeHash, p.box));
    expect(p.gas).toBeUndefined();
  });

  it("sends what arrived less the gas, which always reaches the box's minimum", () => {
    const p = plan();
    const seen = { token: 0n, native: p.main.arrives };
    const t = asterTransfer(p, seen, GAS_PRICE);
    expect(t).toEqual({ to: p.boxAddress, value: p.main.arrives - BNB_TRANSFER_GAS * GAS_PRICE, gas: BNB_TRANSFER_GAS, gasPrice: GAS_PRICE });
    expect(t.value >= p.box.minAmount + p.box.fee).toBe(true);
    expect(() => asterTransfer(p, seen, p.maxGasPrice + 1n)).toThrow(/expensive/);
    expect(() => asterTransfer(p, { token: 0n, native: p.main.arrives - 1n }, GAS_PRICE)).toThrow(/not reached/);
  });

  it("measures the arrival from the address's balance before, so BNB already there does not count", () => {
    const p = planAsterWithdrawal({ terms, asset: "BNB", amount, fees: FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: parseEther("1") } });
    expect(asterArrived(p, { token: 0n, native: parseEther("1") })).toBe(false);
    expect(asterArrived(p, { token: 0n, native: parseEther("1") + p.main.arrives })).toBe(true);
  });

  it("refuses what cannot cover Aster's fee, the gas and the box", () => {
    expect(() => planAsterWithdrawal({ terms, asset: "BNB", amount: FEES.asset, fees: FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: 0n } })).toThrow(/Aster's fee/);
    expect(() => planAsterWithdrawal({ terms, asset: "BNB", amount: parseEther("0.0013"), fees: FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: 0n } })).toThrow(/least the vault takes/);
  });
});

describe("withdrawing USDT", () => {
  const amount = parseEther("25");
  const need = TOKEN_TRANSFER_GAS * MIN_TRANSFER_GAS_PRICE;

  it("sends all that arrives to an In box of USDT, its gas from BNB the address already holds", () => {
    const p = planAsterWithdrawal({ terms, asset: "USDT", amount, fees: USDT_FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: need } });
    expect(p.gas).toBeUndefined();
    expect(p.box.asset).toBe(BSC_USDT);
    expect(p.box.fee).toBe(terms.keeperFee.usdt);
    expect(p.box.minAmount + p.box.fee).toBe(parseEther("24.89"));
    const t = asterTransfer(p, { token: parseEther("24.89"), native: need }, GAS_PRICE);
    expect(t.to).toBe(BSC_USDT);
    expect(t.value).toBe(0n);
    expect(decodeFunctionData({ abi: parseAbi(["function transfer(address to, uint256 amount) returns (bool)"]), data: t.data! }).args).toEqual([p.boxAddress, parseEther("24.89")]);
    expect(() => asterTransfer(p, { token: parseEther("24.89"), native: 0n }, GAS_PRICE)).toThrow(/needs .* BNB/);
  });

  it("withdraws BNB for the gas alongside, first, when the address lacks it and the account has it", () => {
    const p = planAsterWithdrawal({ terms, asset: "USDT", amount, fees: USDT_FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: 10n }, asterBnb: parseEther("0.02") });
    expect(p.gas).toBeDefined();
    expect(p.gas!.amount % 10n ** 10n).toBe(0n);
    expect(p.gas!.arrives).toBe(p.gas!.amount - USDT_FEES.bnb);
    expect(p.gas!.arrives + 10n >= need).toBe(true);
    expect(asterWithdrawStep(p, {})).toBe("withdraw-gas");
    expect(asterWithdrawStep(p, { gas: { at: NOW, id: "1" } })).toBe("withdraw");
    // Both must arrive: the USDT and the BNB for its gas.
    expect(asterArrived(p, { token: parseEther("24.89"), native: 10n })).toBe(false);
    expect(asterArrived(p, { token: parseEther("24.89"), native: 10n + p.gas!.arrives })).toBe(true);
  });

  it("says what is needed when the account has no BNB for the gas", () => {
    expect(() => planAsterWithdrawal({ terms, asset: "USDT", amount, fees: USDT_FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: 0n }, asterBnb: 0n })).toThrow(
      /takes about 0\.00031 BNB for its gas.*Add BNB to your perps account first/,
    );
  });

  it("plans the BNB for the gas when the account's BNB on Aster is unknown (the app could not read it), leaving the check to Aster (R6)", () => {
    const p = planAsterWithdrawal({ terms, asset: "USDT", amount, fees: USDT_FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: 0n } });
    expect(p.gas).toBeDefined();
    expect(p.gas!.arrives >= need).toBe(true);
    expect(asterWithdrawStep(p, {})).toBe("withdraw-gas");
  });

  it("refuses when the service takes no USDT box", () => {
    const noUsdt = { ...terms, keeperFee: { native: 10n ** 14n } };
    expect(() => planAsterWithdrawal({ terms: noUsdt, asset: "USDT", amount, fees: USDT_FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: need } })).toThrow(/no USDT/);
    expect(() => planAsterWithdrawal({ terms: { ...terms, keeperFee: { native: 1n, usdt: 3n * 10n ** 18n } }, asset: "USDT", amount, fees: USDT_FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: need } })).toThrow(/keeper fee above/);
  });
});

/** A BNB Chain for the perps address: balances it is told, transfers it records, receipts it decides. */
function fakeChain(start: { token: bigint; native: bigint }) {
  const state = { ...start, nonce: 0, mined: 0, sent: [] as Hex[], signed: 0, receipts: new Map<Hex, "success" | "reverted">() };
  const chain: PerpsChain = {
    balance: async (_o, token) => (token === zeroAddress ? state.native : state.token),
    gasPrice: async () => GAS_PRICE,
    async sign(tx) {
      state.signed++;
      const raw = `0x${(state.signed).toString(16).padStart(4, "0")}${tx.to.slice(2)}` as Hex;
      return { hash: keccak256(raw), raw, nonce: state.nonce };
    },
    async broadcast(raw) {
      state.sent.push(raw);
    },
    receipt: async (hash) => state.receipts.get(hash),
    minedNonce: async () => state.mined,
  };
  return { chain, state };
}

describe("runAsterWithdrawal", () => {
  const bnbPlan = (): AsterWithdrawPlan => planAsterWithdrawal({ terms, asset: "BNB", amount: parseEther("0.015"), fees: FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: 0n } });

  it("withdraws once, waits for the arrival, sends to the box and ends, saving each step", async () => {
    const plan = bnbPlan();
    const { chain, state } = fakeChain({ token: 0n, native: 0n });
    const withdrawn: string[][] = [];
    const saved: AsterWithdrawProgress[] = [];
    const steps: string[] = [];
    let polls = 0;
    const done = await runAsterWithdrawal({
      plan,
      chain,
      withdraw: async (asset, amount, fee) => {
        withdrawn.push([asset, amount, fee]);
        return { withdrawId: "42" };
      },
      save: (p) => void saved.push(p),
      onStep: (s) => steps.push(s),
      sleep: async () => {
        polls++;
        if (polls === 2) state.native = plan.main.arrives;
        for (const [h] of state.sent.map((r) => [keccak256(r)] as const)) state.receipts.set(h, "success");
      },
    });
    expect(withdrawn).toEqual([["BNB", "0.015", "0.00023"]]);
    expect(done.main).toMatchObject({ id: "42" });
    expect(done.done).toBe(true);
    expect(state.signed).toBe(1);
    // Signed and sent; read once unmined (then the receipt comes); read again mined.
    expect(steps).toEqual(["withdraw", "arrive", "arrive", "send", "send", "send", "done"]);
    // The withdrawal is written down before it goes, and the transfer before it is sent.
    expect(saved[0]).toEqual({ main: { at: expect.any(Number) } });
    expect(saved.some((s) => s.transfer && !s.done)).toBe(true);
  });

  it("never sends a withdrawal again once its answer was lost: it waits for the arrival", async () => {
    const plan = bnbPlan();
    const { chain } = fakeChain({ token: 0n, native: 0n });
    let calls = 0;
    let progress: AsterWithdrawProgress = {};
    const run = () =>
      runAsterWithdrawal({
        plan,
        progress,
        chain,
        withdraw: async () => {
          calls++;
          throw new TypeError("fetch failed");
        },
        save: (p) => void (progress = p),
        timeoutMs: 0,
        sleep: async () => {},
      });
    await expect(run()).rejects.toThrow(/fetch failed/);
    expect(progress.main).toEqual({ at: expect.any(Number) });
    await expect(run()).rejects.toBeInstanceOf(AsterWithdrawPending);
    expect(calls).toBe(1);
  });

  it("forgets a withdrawal Aster refused for sure, so it may be asked again", async () => {
    const plan = bnbPlan();
    const { chain } = fakeChain({ token: 0n, native: 0n });
    let progress: AsterWithdrawProgress = {};
    await expect(
      runAsterWithdrawal({ plan, chain, withdraw: async () => Promise.reject(new AsterError(-5000, "insufficient balance", 400)), save: (p) => void (progress = p) }),
    ).rejects.toBeInstanceOf(AsterError);
    expect(progress).toEqual({});
    // An HTTP 502 may have been taken: kept.
    await expect(runAsterWithdrawal({ plan, chain, withdraw: async () => Promise.reject(new AsterError(502, "HTTP 502", 502)), save: (p) => void (progress = p) })).rejects.toBeInstanceOf(AsterError);
    expect(progress.main).toBeDefined();
  });

  it("a transfer mined between the nonce read and the receipt read ends the withdrawal: never dropped as replaced", async () => {
    const plan = bnbPlan();
    const raw = `0x01${plan.boxAddress.slice(2)}` as Hex;
    let receipts = 0;
    const chain: PerpsChain = {
      // Mined: what arrived has left the perps address.
      balance: async () => 0n,
      gasPrice: async () => GAS_PRICE,
      sign: async () => {
        throw new Error("no second transfer");
      },
      broadcast: async () => {},
      // Not mined at the first look, mined by the second; the nonce read between them already counts it.
      receipt: async () => (receipts++ === 0 ? undefined : "success"),
      minedNonce: async () => (receipts === 0 ? 0 : 1),
    };
    const done = await runAsterWithdrawal({ plan, progress: { main: { at: NOW, id: "42" }, transfer: { hash: keccak256(raw), raw, nonce: 0 } }, chain, withdraw: async () => ({ withdrawId: "x" }), save: () => {}, sleep: async () => {} });
    expect(done.done).toBe(true);
  });

  it("a receipt read that fails is no answer: the adapter throws, it never says not mined", async () => {
    const account = privateKeyToAccount(KEY);
    const base = { getBalance: async () => 0n, readContract: async () => 0n, getGasPrice: async () => GAS_PRICE, getTransactionCount: async () => 0, sendRawTransaction: async () => "0x" as Hex };
    const missing = Object.assign(new Error('Transaction receipt with hash "0x01" could not be found.'), { name: "TransactionReceiptNotFoundError" });
    const notFound = viemPerpsChain({ ...base, getTransactionReceipt: async () => Promise.reject(missing) }, account);
    expect(await notFound.receipt("0x01")).toBeUndefined();
    const down = viemPerpsChain({ ...base, getTransactionReceipt: async () => Promise.reject(new Error("HTTP request failed: 503")) }, account);
    await expect(down.receipt("0x01")).rejects.toThrow(/503/);
  });

  // Security review R1: the keeper archives an In box still empty LATE_GRACE past its deadline, blanking what closing
  // it needs; a withdrawal resumed later must never send into it.
  it("seals the box again, registered, when the plan's is near its deadline at the send step; never sends into the old one", async () => {
    const plan = bnbPlan();
    const later = (Number(plan.box.deadline) + PERPS_LATE_GRACE_SECONDS + 3_600) * 1000;
    const { chain, state } = fakeChain({ token: 0n, native: plan.main.arrives });
    const registered: { box: PerpsIn; ciphertext: Hex; address: Address }[] = [];
    let progress: AsterWithdrawProgress = { main: { at: NOW, id: "42" } };
    const run = (reseal?: Parameters<typeof runAsterWithdrawal>[0]["reseal"]) =>
      runAsterWithdrawal({ plan, progress, chain, withdraw: async () => ({ withdrawId: "x" }), save: (p) => void (progress = p), now: () => later, sleep: async () => {}, timeoutMs: 0, ...(reseal && { reseal }) });
    // Without a way to seal it again: refused, nothing signed.
    await expect(run()).rejects.toThrow(/past its deadline/);
    expect(state.signed).toBe(0);
    await run({ bridge: terms.bridge, boxCodeHash: terms.boxCodeHash, register: async (box, ciphertext, address) => void registered.push({ box, ciphertext, address }) }).catch(() => {});
    expect(registered).toHaveLength(1);
    const sealed = registered[0]!;
    expect(sealed.address).not.toBe(plan.boxAddress);
    expect(sealed.address).toBe(perpsInAddress(terms.bridge, terms.boxCodeHash, sealed.box));
    expect(sealed.box.deadline).toBe(BigInt(later / 1000 + 6 * 3600));
    expect({ ...sealed.box, deadline: plan.box.deadline }).toEqual(plan.box);
    expect(sealed.ciphertext).toBe(plan.ciphertext);
    expect(progress.box).toEqual({ deadline: later / 1000 + 6 * 3600, address: sealed.address });
    // The transfer goes to the sealed box only.
    expect(state.sent.every((raw) => raw.endsWith(sealed.address.slice(2)))).toBe(true);
    expect(state.sent.length).toBeGreaterThan(0);
    expect(asterInBoxOf(plan, progress).address).toBe(sealed.address);
  });

  it("keeps a withdrawal whose outcome Aster says is unknown (-1000, -1006, -1007, a 408): never sent again", async () => {
    const plan = bnbPlan();
    const { chain } = fakeChain({ token: 0n, native: 0n });
    for (const [code, status] of [[-1000, 400], [-1006, 400], [-1007, 408], [-1007, 503], [-2000, 408]] as const) {
      let progress: AsterWithdrawProgress = {};
      await expect(
        runAsterWithdrawal({ plan, chain, withdraw: async () => Promise.reject(new AsterError(code, "status unknown", status)), save: (p) => void (progress = p) }),
        `${code} ${status}`,
      ).rejects.toBeInstanceOf(AsterError);
      expect(progress.main, `${code} ${status}`).toBeDefined();
    }
    expect(refusedForSure(new AsterError(-5000, "insufficient balance", 400))).toBe(true);
    expect(refusedForSure(new AsterError(429, "HTTP 429", 429))).toBe(true);
    expect(refusedForSure(new TypeError("fetch failed"))).toBe(false);
  });

  it("resumes a transfer written down: sends the same one again until mined, never a second", async () => {
    const plan = bnbPlan();
    const { chain, state } = fakeChain({ token: 0n, native: plan.main.arrives });
    const t = await chain.sign(asterTransfer(plan, { token: 0n, native: plan.main.arrives }, GAS_PRICE));
    let progress: AsterWithdrawProgress = { main: { at: NOW, id: "1" }, transfer: t };
    let n = 0;
    const done = await runAsterWithdrawal({
      plan,
      progress,
      chain,
      withdraw: async () => Promise.reject(new Error("never")),
      save: (p) => void (progress = p),
      sleep: async () => {
        if (++n === 2) state.receipts.set(t.hash, "success");
      },
    });
    expect(done.done).toBe(true);
    expect(state.signed).toBe(1);
    expect(state.sent.every((r) => r === t.raw)).toBe(true);
  });

  it("decides the transfer afresh when its nonce went to another transaction", async () => {
    const plan = bnbPlan();
    const { chain, state } = fakeChain({ token: 0n, native: plan.main.arrives });
    const stale = { hash: keccak256("0xdead"), raw: "0xdead" as Hex, nonce: 0 };
    state.mined = 1;
    state.nonce = 1;
    const done = await runAsterWithdrawal({
      plan,
      progress: { main: { at: NOW, id: "1" }, transfer: stale },
      chain,
      withdraw: async () => Promise.reject(new Error("never")),
      save: () => {},
      sleep: async () => {
        for (const r of state.sent) state.receipts.set(keccak256(r), "success");
      },
    });
    expect(done.done).toBe(true);
    expect(done.transfer!.nonce).toBe(1);
    expect(state.signed).toBe(1);
  });

  it("withdraws the BNB for a USDT transfer's gas first, then the USDT", async () => {
    const plan = planAsterWithdrawal({ terms, asset: "USDT", amount: parseEther("25"), fees: USDT_FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: 0n }, asterBnb: parseEther("1") });
    const { chain, state } = fakeChain({ token: 0n, native: 0n });
    const withdrawn: string[] = [];
    const done = await runAsterWithdrawal({
      plan,
      chain,
      withdraw: async (asset) => {
        withdrawn.push(asset);
        if (asset === "BNB") state.native += plan.gas!.arrives;
        else state.token += plan.main.arrives;
        return { withdrawId: asset };
      },
      save: () => {},
      sleep: async () => {
        for (const r of state.sent) state.receipts.set(keccak256(r), "success");
      },
    });
    expect(withdrawn).toEqual(["BNB", "USDT"]);
    expect(done.done).toBe(true);
  });
});

describe("a withdrawal kept on the device", () => {
  it("comes back as it was, and is refused when its box is not its struct's", () => {
    const plan = planAsterWithdrawal({ terms, asset: "USDT", amount: parseEther("25"), fees: USDT_FEES, perpsKey: PERPS, note, now: NOW, gasPrice: GAS_PRICE, balances: { token: 0n, native: 0n }, asterBnb: parseEther("1") });
    const j = JSON.parse(JSON.stringify(asterWithdrawPlanToJson(plan)));
    expect(asterWithdrawPlanFromJson(j, terms)).toEqual(plan);
    expect(() => asterWithdrawPlanFromJson({ ...j, boxAddress: ASTER_VAULT }, terms)).toThrow(/address/);
    expect(() => asterWithdrawPlanFromJson({ ...j, asset: "BNB" }, terms)).toThrow(/token/);
    expect(() => asterWithdrawPlanFromJson({ ...j, main: { ...j.main, arrives: "1" } }, terms)).toThrow(/amounts/);
    expect(() => asterWithdrawPlanFromJson(j, { ...terms, bridge: ASTER_VAULT })).toThrow(/address/);
    expect(ASTER_TARGET).toEqual({ vault: ASTER_VAULT, native: ASTER_NATIVE, broker: 1n });
  });
});

describe("the account's set-up on Aster: the agent derived from the perps key, the builder, privacy mode", () => {
  const BUILDER: Address = "0x7De0f7699C7200B313F9cE76D9211b062Ac5Ac37";
  const SERVICE = "https://perps.example";

  it("derives one agent per perps key, the same every time, never the perps key itself", () => {
    const a = asterAgentKey(PERPS);
    expect(asterAgentKey(PERPS)).toEqual(a);
    expect(a.address).toBe(privateKeyToAddress(a.privateKey));
    expect(a.address).not.toBe(PERPS.address);
    const other: Hex = "0x1123456789012345678901234567890123456789012345678901234567890123";
    expect(asterAgentKey({ privateKey: other, address: privateKeyToAddress(other) }).address).not.toBe(a.address);
    expect(() => asterAgentKey({ privateKey: other, address: PERPS.address })).toThrow(/do not match/);
  });

  /** Aster in memory: whether it knows the agent, the builders approved, the privacy status, and every call's path. */
  function aster(o: { agentKnown?: boolean; builders?: { builder: string; maxFeeRate: string }[]; deposited?: boolean } = {}) {
    const state = { agentKnown: o.agentKnown ?? false, builders: o.builders ?? [], deposited: o.deposited ?? true, privacy: "PUBLIC" };
    const calls: string[] = [];
    const answer = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
    const fetch = (async (input: string | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      calls.push(`${init?.method ?? "GET"} ${url.origin === SERVICE ? "service" : "aster"}${url.pathname}`);
      if (url.pathname === "/fapi/v3/registerAndApproveAgent") {
        state.agentKnown = true;
        return answer({ code: 200, msg: "success" });
      }
      if (url.pathname === "/fapi/v3/approveBuilder") {
        state.builders = [{ builder: url.searchParams.get("builder")!, maxFeeRate: url.searchParams.get("maxFeeRate")! }];
        return answer({ code: 200, msg: "success" });
      }
      if (!state.agentKnown) return answer({ code: -1000, msg: "No agent found" }, 400);
      if (url.pathname === "/fapi/v3/builder") return answer(state.builders);
      if (url.pathname === "/aster-chain/v3/account/modify-status") {
        if (!state.deposited) return answer({ code: ASTER_NO_DEPOSIT, msg: "Deposit first" }, 400);
        state.privacy = "PRIVATE";
        return answer({ status: "PRIVATE" });
      }
      return answer({ code: -1, msg: "unexpected" }, 400);
    }) as typeof globalThis.fetch;
    const agent = asterAgentKey(PERPS);
    const client = new AsterClient({ user: PERPS.address, agent: privateKeyToAccount(agent.privateKey), builder: BUILDER, feeRate: "0.0005", fetch, now: () => NOW * 1000 });
    return { state, calls, client, fetch };
  }

  it("a new account: registers the agent, approves the builder at 0.0005, turns privacy mode on through the service", async () => {
    const a = aster();
    const done = await ensureAsterSetup({ key: PERPS, client: a.client, passThroughUrl: SERVICE, opts: { fetch: a.fetch, now: () => NOW * 1000 } });
    expect(done).toEqual({ agent: true, builder: true, privacy: true, status: "PRIVATE" });
    expect(a.calls).toEqual([
      "GET aster/fapi/v3/builder",
      "POST aster/fapi/v3/registerAndApproveAgent",
      "GET aster/fapi/v3/builder",
      "POST aster/fapi/v3/approveBuilder",
      "POST service/aster-chain/v3/account/modify-status",
    ]);
    expect(a.state.builders[0]).toEqual({ builder: BUILDER, maxFeeRate: "0.0005" });
    // Done once: nothing is asked again.
    a.calls.length = 0;
    expect(await ensureAsterSetup({ key: PERPS, client: a.client, done, passThroughUrl: SERVICE })).toEqual({ agent: true, builder: true, privacy: true });
    expect(a.calls).toEqual([]);
  });

  it("an account set up on another device: one read, no registration or approval again", async () => {
    const a = aster({ agentKnown: true, builders: [{ builder: BUILDER.toLowerCase(), maxFeeRate: "0.001" }] });
    expect(await ensureAsterSetup({ key: PERPS, client: a.client, passThroughUrl: SERVICE, opts: { fetch: a.fetch } })).toMatchObject({ agent: true, builder: true, privacy: true });
    expect(a.calls).toEqual(["GET aster/fapi/v3/builder", "POST service/aster-chain/v3/account/modify-status"]);
  });

  it("approves again when the builder was approved below the fee rate", async () => {
    const a = aster({ agentKnown: true, builders: [{ builder: BUILDER, maxFeeRate: "0.0001" }] });
    await ensureAsterSetup({ key: PERPS, client: a.client, passThroughUrl: SERVICE, opts: { fetch: a.fetch } });
    expect(a.calls).toContain("POST aster/fapi/v3/approveBuilder");
  });

  it("before the first deposit privacy mode waits, and is made on the next call", async () => {
    const a = aster({ deposited: false });
    const first = await ensureAsterSetup({ key: PERPS, client: a.client, passThroughUrl: SERVICE, opts: { fetch: a.fetch } });
    expect(first).toEqual({ agent: true, builder: true, privacy: false });
    a.state.deposited = true;
    a.calls.length = 0;
    expect(await ensureAsterSetup({ key: PERPS, client: a.client, done: first, passThroughUrl: SERVICE })).toEqual({ agent: true, builder: true, privacy: true, status: "PRIVATE" });
    expect(a.calls).toEqual(["POST service/aster-chain/v3/account/modify-status"]);
  });

  it("refuses a client of another account, and passes on a failure that is not Aster's refusal", async () => {
    const a = aster();
    const other: Hex = "0x1123456789012345678901234567890123456789012345678901234567890123";
    await expect(ensureAsterSetup({ key: { privateKey: other, address: privateKeyToAddress(other) }, client: a.client, passThroughUrl: SERVICE })).rejects.toThrow(/another account/);
    const down = new AsterClient({ user: PERPS.address, agent: privateKeyToAccount(asterAgentKey(PERPS).privateKey), builder: BUILDER, feeRate: "0.0005", fetch: (async () => Promise.reject(new TypeError("fetch failed"))) as typeof fetch });
    await expect(ensureAsterSetup({ key: PERPS, client: down, passThroughUrl: SERVICE })).rejects.toThrow(/fetch failed/);
  });
});
