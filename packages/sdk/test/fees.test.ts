import { describe, expect, it } from "vitest";
import { decodeAbiParameters, parseEther } from "viem";
import { exitFeeOf, InsufficientFunds, MAX_AMOUNT, spendAmounts } from "../src/fees.js";
import { accountExt, gasFeeError, gasFeeFor, maxGasCost, type GasParams } from "../src/userop.js";
import { directExt, extDataHash } from "../src/transaction.js";

const VAULT = "0x00000000000000000000000000000000000000aa";
const gas: GasParams = {
  verificationGasLimit: 5_500_000n,
  callGasLimit: 150_000n,
  preVerificationGas: 123_457n,
  maxFeePerGas: 150_000_001n,
  maxPriorityFeePerGas: 1n,
};

describe("the exit fee", () => {
  it("is 1% of what leaves after the gas fee, rounded down as the vault does", () => {
    expect(exitFeeOf(parseEther("10"))).toEqual({ fee: parseEther("0.1"), net: parseEther("9.9") });
    expect(exitFeeOf(99n)).toEqual({ fee: 0n, net: 99n });
    expect(exitFeeOf(100n)).toEqual({ fee: 1n, net: 99n });
    expect(exitFeeOf(0n)).toEqual({ fee: 0n, net: 0n });
    for (const amount of [1n, 12_345n, parseEther("1234.5678"), MAX_AMOUNT - 1n]) {
      const { fee, net } = exitFeeOf(amount);
      expect(fee + net).toBe(amount);
      expect(fee).toBe((amount * 100n) / 10_000n);
    }
  });
});

describe("spend amounts", () => {
  it("a private send pays only gas: the rest is change", () => {
    const a = spendAmounts({ available: 1_000n, gasFee: 7n, sent: 300n });
    expect(a).toEqual({ asset: 0n, exitAmount: 7n, sent: 300n, exit: 0n, exitFee: 0n, net: 0n, gasFee: 7n, change: 693n, feeAmount: 0n, feeChange: 0n });
  });

  it("an unshield takes the exit fee out of the amount and the gas on top", () => {
    const a = spendAmounts({ available: parseEther("5"), gasFee: parseEther("0.001"), exit: parseEther("2") });
    expect(a.exitAmount).toBe(parseEther("2.001"));
    expect(a.exitFee).toBe(parseEther("0.02"));
    expect(a.net).toBe(parseEther("1.98"));
    expect(a.change).toBe(parseEther("2.999"));
  });

  it("'all' exits everything left after the gas, with no change", () => {
    const a = spendAmounts({ available: 10_000n, gasFee: 100n, exit: "all" });
    expect(a).toMatchObject({ exitAmount: 10_000n, exit: 9_900n, exitFee: 99n, net: 9_801n, change: 0n });
  });

  it("refuses what the notes do not cover", () => {
    expect(() => spendAmounts({ available: 100n, gasFee: 10n, sent: 91n })).toThrow(/Not enough/);
    // A typed error, so a caller can tell "too little" from any other failure without reading the message.
    expect(() => spendAmounts({ available: 100n, gasFee: 10n, sent: 91n })).toThrow(InsufficientFunds);
    expect(() => spendAmounts({ available: 100n, gasFee: 10n, exit: 91n })).toThrow(InsufficientFunds);
    expect(() => spendAmounts({ available: 1n << 122n, gasFee: 10n, sent: 1n << 121n })).toThrow(/too large/);
    expect(() => spendAmounts({ available: 1n << 122n, gasFee: 10n, sent: 1n << 121n })).not.toThrow(InsufficientFunds);
    expect(() => spendAmounts({ available: 100n, gasFee: 10n, exit: 91n })).toThrow(/Not enough/);
    expect(() => spendAmounts({ available: 5n, gasFee: 10n, exit: "all" })).toThrow(/Not enough/);
  });

  it("a BNB send can pay its gas from a fee note, as a token send does", () => {
    const a = spendAmounts({ available: 1_000n, gasFee: 7n, sent: 300n, feeAvailable: 50n, gasFromFee: true });
    expect(a).toEqual({ asset: 0n, exitAmount: 0n, sent: 300n, exit: 0n, exitFee: 0n, net: 0n, gasFee: 7n, change: 700n, feeAmount: 7n, feeChange: 43n });
    expect(() => spendAmounts({ available: 1_000n, gasFee: 7n, sent: 300n, feeAvailable: 6n, gasFromFee: true })).toThrow(/network gas/);
  });

  const TOKEN = 0x7e57n;

  it("a token send leaves nothing from the main pair: its gas comes out of the BNB fee note", () => {
    const a = spendAmounts({ available: 1_000n, gasFee: 7n, sent: 300n, asset: TOKEN, feeAvailable: 50n });
    expect(a).toEqual({ asset: TOKEN, exitAmount: 0n, sent: 300n, exit: 0n, exitFee: 0n, net: 0n, gasFee: 7n, change: 700n, feeAmount: 7n, feeChange: 43n });
  });

  it("a token unshield exits the token with its 1% fee in the token, and 'all' takes every unit", () => {
    const a = spendAmounts({ available: 10_000n, gasFee: 7n, exit: 2_000n, asset: TOKEN, feeAvailable: 7n });
    expect(a).toMatchObject({ exitAmount: 2_000n, exit: 2_000n, exitFee: 20n, net: 1_980n, change: 8_000n, feeAmount: 7n, feeChange: 0n });
    expect(spendAmounts({ available: 10_000n, gasFee: 7n, exit: "all", asset: TOKEN, feeAvailable: 9n })).toMatchObject({
      exitAmount: 10_000n,
      exit: 10_000n,
      net: 9_900n,
      change: 0n,
      feeChange: 2n,
    });
  });

  it("a token operation refuses a fee note below the gas, and a token amount above the notes", () => {
    expect(() => spendAmounts({ available: 1_000n, gasFee: 7n, sent: 1n, asset: TOKEN, feeAvailable: 6n })).toThrow(/private BNB for the network gas/);
    expect(() => spendAmounts({ available: 1_000n, gasFee: 7n, sent: 1n, asset: TOKEN })).toThrow(/private BNB/);
    expect(() => spendAmounts({ available: 1_000n, gasFee: 7n, sent: 1_001n, asset: TOKEN, feeAvailable: 7n })).toThrow(/this token/);
  });
});

describe("the gas fee", () => {
  it("is the operation's maximum cost, exactly what validateUserOp requires at least", () => {
    const expected = (5_500_000n + 150_000n + 123_457n) * 150_000_001n;
    expect(maxGasCost(gas)).toBe(expected);
    expect(gasFeeFor(gas)).toBe(expected);
    expect(gasFeeError(gasFeeFor(gas), gas)).toBeUndefined();
    expect(gasFeeError(gasFeeFor(gas) - 1n, gas)).toMatch(/below/);
    // The priority fee does not enter the vault's check: only maxFeePerGas does.
    expect(gasFeeFor({ ...gas, maxPriorityFeePerGas: 10n ** 9n })).toBe(expected);
  });

  it("goes into ext with the call gas the proof fixes as minCallGasLimit", () => {
    const ext = accountExt(VAULT, gasFeeFor(gas), gas, "0x00000000000000000000000000000000000000dd");
    expect(ext.caller).toBe(VAULT);
    expect(ext.gasFee).toBe(gasFeeFor(gas));
    expect(decodeAbiParameters([{ type: "uint256" }], ext.data)).toEqual([150_000n]);
  });

  it("binds the operation's maxFeePerGas in ext, which the proof hashes", () => {
    const ext = accountExt(VAULT, gasFeeFor(gas), gas, "0x00000000000000000000000000000000000000dd");
    expect(ext.maxFeePerGas).toBe(gas.maxFeePerGas);
    // The gas fee is the limits times that same price, so a bundler at the bound is paid at most what the gas costs.
    expect(ext.gasFee).toBe((gas.verificationGasLimit + gas.callGasLimit + gas.preVerificationGas) * ext.maxFeePerGas);
    const full = { ...ext, ciphertext0: "0x" as const, ciphertext1: "0x" as const, ciphertext2: "0x" as const, ciphertext3: "0x" as const };
    expect(extDataHash({ ...full, maxFeePerGas: ext.maxFeePerGas + 1n })).not.toBe(extDataHash(full));
    expect(directExt().maxFeePerGas).toBe(0n);
  });
});
