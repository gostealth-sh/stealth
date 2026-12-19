import { afterEach, describe, expect, it, vi } from "vitest";
import { depositFromJson, depositStatus, depositToJson, type Deposit } from "../src/deposit.js";

// A deposit and its status come from outside the app (the deposit service, a stored record): each field must be exactly
// what the SDK writes, and is refused rather than coerced (BigInt("0x10"), BigInt(" 1"), BigInt(true), an address
// with a wrong checksum, a state the SDK does not know).

const d: Deposit = {
  stub: 12345n,
  ciphertextHash: `0x${"ab".repeat(32)}`,
  amount: 10n ** 18n,
  fee: 3n * 10n ** 14n,
  refundAddress: "0x1111111111111111111111111111111111111111",
  deadline: 1_800_000_000n,
};
const json = () => depositToJson(d) as Record<string, unknown>;
const ADDRESS = "0xaF75a9481126163EF59582Ea09AC6457F84Bd58A";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("depositFromJson", () => {
  it("reads what depositToJson writes", () => {
    expect(depositFromJson(JSON.parse(JSON.stringify(depositToJson(d))))).toEqual(d);
  });

  it.each([
    ["a hex amount", { amount: "0x10" }],
    ["a padded amount", { amount: " 1" }],
    ["an amount as a number", { amount: 1 }],
    ["a negative fee", { fee: "-1" }],
    ["a boolean stub", { stub: true }],
    ["an empty stub", { stub: "" }],
    ["a deadline past uint64", { deadline: (1n << 64n).toString() }],
    ["a refund address with a wrong checksum", { refundAddress: "0xAf75a9481126163EF59582Ea09AC6457F84Bd58A" }],
    ["a refund address that is not one", { refundAddress: "0x1234" }],
    ["a ciphertext hash that is not 32 bytes", { ciphertextHash: "0xabcd" }],
    ["no ciphertext hash", { ciphertextHash: undefined }],
  ])("refuses %s", (_, change) => {
    expect(() => depositFromJson({ ...json(), ...change })).toThrow();
  });
});

describe("depositStatus", () => {
  const status = { address: ADDRESS, state: "waiting", balance: "0", due: "1000300000000000000", deadline: "1800000000" };
  const serve = (body: unknown) => vi.stubGlobal("fetch", async () => new Response(JSON.stringify(body)));

  it("reads the service's answer", async () => {
    serve({ ...status, state: "completed", transactionHash: `0x${"cd".repeat(32)}` });
    expect(await depositStatus("https://deposits.test", ADDRESS)).toEqual({
      address: ADDRESS,
      state: "completed",
      balance: 0n,
      due: 1_000_300_000_000_000_000n,
      deadline: 1_800_000_000n,
      transactionHash: `0x${"cd".repeat(32)}`,
    });
  });

  it.each([
    ["a state it does not know", { state: "done" }],
    ["a hex balance", { balance: "0x10" }],
    ["a due amount as a number", { due: 1 }],
    ["a transaction hash that is not 32 bytes", { transactionHash: "0x12" }],
    ["another deposit's address", { address: "0x1111111111111111111111111111111111111111" }],
  ])("refuses %s", async (_, change) => {
    serve({ ...status, ...change });
    await expect(depositStatus("https://deposits.test", ADDRESS)).rejects.toThrow();
  });
});
