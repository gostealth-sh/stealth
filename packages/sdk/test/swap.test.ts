import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { decodeAbiParameters, getAddress, toHex, type Hex } from "viem";
import {
  decodeSwapData,
  encodeSwapData,
  minOutFor,
  priceImpactBps,
  swapRefusalText,
  SWAP_EVENTS,
  type SwapOrder,
  type SwapRefusal,
} from "../src/swap.js";
import { extDataHash } from "../src/transaction.js";

const fixtures = new URL("../../../contracts/test/fixtures/", import.meta.url);
const json = (name: string) => JSON.parse(readFileSync(new URL(name, fixtures), "utf8"));

describe("the order's encoding", () => {
  // contracts/test/VaultSwap.t.sol reproduces the same vector, made with `cast abi-encode`.
  const v = json("swap-vector.json");
  const order: SwapOrder = {
    assetOut: getAddress(v.assetOut),
    minOut: BigInt(v.minOut),
    deadline: Number(v.deadline),
    stub: BigInt(v.stub),
    ciphertext: v.ciphertext as Hex,
  };

  it("matches the vector Solidity also reproduces", () => {
    expect(encodeSwapData(BigInt(v.minCallGas), order).toLowerCase()).toBe(v.data.toLowerCase());
  });

  it("hashes to the same public input as Solidity", () => {
    const hash = extDataHash({
      recipient: getAddress(v.vault),
      caller: getAddress(v.vault),
      gasFee: BigInt(v.gasFee),
      maxFeePerGas: BigInt(v.maxFeePerGas),
      data: encodeSwapData(BigInt(v.minCallGas), order),
      ciphertext0: "0x01",
      ciphertext1: "0x02",
      ciphertext2: "0x03",
      ciphertext3: "0x04",
    });
    expect(hash).toBe(BigInt(v.extDataHash));
  });

  it("keeps the minimum call gas as the first word, which is all the vault reads for any operation", () => {
    const data = encodeSwapData(1_800_000n, order);
    expect(decodeAbiParameters([{ type: "uint256" }], data)).toEqual([1_800_000n]);
  });

  it("decodes what it encodes", () => {
    const { minCallGasLimit, order: back } = decodeSwapData(encodeSwapData(7n, order));
    expect(minCallGasLimit).toBe(7n);
    expect(back).toEqual(order);
  });

  // The fixtures of real proofs (circuits/scripts/gen-swap-fixture.sh) build their ext data on their own, without this code.
  for (const scenario of ["buy", "sell"]) {
    it(`reproduces the ext data hash a real proof of a ${scenario} bound`, () => {
      const f = json(`swap-${scenario}.json`);
      const blob = (byte: number) => toHex(new Uint8Array(306).fill(byte));
      const data = encodeSwapData(BigInt(f.minCallGas), {
        assetOut: f.assetOut,
        minOut: BigInt(f.minOut),
        deadline: Number(f.deadline),
        stub: BigInt(f.returningStub),
        ciphertext: blob(0xc4),
      });
      expect(data).toBe(f.data);
      const inputs = readFileSync(new URL(`swap-${scenario}.public_inputs`, fixtures));
      expect(inputs.length).toBe(14 * 32);
      const bound = BigInt(toHex(inputs.subarray(11 * 32, 12 * 32)));
      const hash = extDataHash({
        recipient: f.vault,
        caller: f.vault,
        gasFee: BigInt(f.gasFee),
        maxFeePerGas: BigInt(f.maxFeePerGas),
        data,
        ciphertext0: f.ciphertext0,
        ciphertext1: f.ciphertext1,
        ciphertext2: f.ciphertext2,
        ciphertext3: f.ciphertext3,
      });
      expect(hash).toBe(bound);
    });
  }

  it("names the events a wallet scans", () => {
    expect(SWAP_EVENTS).toEqual(["SwapRecorded", "SwapSettled", "SwapRefunded"]);
  });
});

describe("minOutFor", () => {
  it("takes the slippage off the quote, rounding down", () => {
    expect(minOutFor(1000n, 300)).toBe(970n);
    expect(minOutFor(1000n, 0)).toBe(1000n);
    expect(minOutFor(1001n, 100)).toBe(990n);
    expect(minOutFor(10n ** 27n, 500)).toBe(95n * 10n ** 25n);
  });

  it("never goes below 1: the vault refuses a minimum of 0", () => {
    expect(minOutFor(1n, 300)).toBe(1n);
    expect(minOutFor(0n, 300)).toBe(1n);
  });

  it("refuses a slippage that is no choice at all", () => {
    expect(() => minOutFor(1000n, 10_000)).toThrow(/Slippage/);
    expect(() => minOutFor(1000n, -1)).toThrow(/Slippage/);
    expect(() => minOutFor(1000n, 1.5)).toThrow(/Slippage/);
  });
});

describe("priceImpactBps", () => {
  it("compares the two prices without rounding either first", () => {
    // 1 in pays 100; 1,000 in at the same price would pay 100,000, and pays 95,000: 5%.
    expect(priceImpactBps(1000n, 95_000n, 1n, 100n)).toBe(500);
    expect(priceImpactBps(1000n, 100_000n, 1n, 100n)).toBe(0);
  });

  it("is never negative, and 0 when there is nothing to compare", () => {
    expect(priceImpactBps(1000n, 200_000n, 1n, 100n)).toBe(0);
    expect(priceImpactBps(0n, 0n, 1n, 100n)).toBe(0);
    expect(priceImpactBps(1000n, 1n, 0n, 0n)).toBe(0);
  });
});

describe("swapRefusalText", () => {
  it("has a sentence for every reason", () => {
    const all: SwapRefusal[] = [
      "no-router",
      "swaps-paused",
      "vault-paused",
      "above-max-swap",
      "token-not-listed",
      "venue-not-pinned",
      "venue-upgraded",
      "venue-unchecked",
      "not-one-native-side",
      "zero-amount",
      "would-graduate",
    ];
    for (const r of all) expect(swapRefusalText(r).length).toBeGreaterThan(10);
  });
});
