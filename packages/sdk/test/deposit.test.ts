import { afterEach, describe, expect, it, vi } from "vitest";
import { keccak256, type Hex } from "viem";
import { depositAddress, depositProblem, depositSalt, depositFromJson, depositTerms, depositToJson, registerDeposit, type Deposit } from "../src/deposit.js";
import { FIELD } from "../src/field.js";

/**
 * Vectors computed with Foundry's cast, independently of this code (2026-11-30):
 *   cast abi-encode "f((uint256,bytes32,uint256,uint256,address,uint64))" "(12345,0xabab…ab,1e18,3e14,0x1111…1111,1800000000)"
 *   cast keccak <that>                                  → salt
 *   cast compute-address --salt <salt> --init-code-hash <BOX_CODE_HASH> 0x2222…2222 → address
 * BOX_CODE_HASH stands for DepositBox's init code hash (DepositFactory.boxCodeHash): a synthetic value,
 * cast keccak "stealth.test.DepositBox.initcode", since the address is CREATE2 of whatever hash the factory reports.
 */
const BOX_CODE_HASH = "0xd959e6949244f592c0115954e30299762d060c49be7db3d76dad4adbc9e388b5" as Hex;
const FACTORY = "0x2222222222222222222222222222222222222222";
const d: Deposit = {
  stub: 12345n,
  ciphertextHash: `0x${"ab".repeat(32)}`,
  amount: 10n ** 18n,
  fee: 3n * 10n ** 14n,
  refundAddress: "0x1111111111111111111111111111111111111111",
  deadline: 1_800_000_000n,
};

describe("a deposit address", () => {
  it("is the salt and CREATE2 address the contract computes", () => {
    expect(depositSalt(d)).toBe("0x0406ba55ae480e1a86942784cf93d1e181d98412e07037a58cda55b0e6967f67");
    expect(depositAddress(FACTORY, BOX_CODE_HASH, d)).toBe("0xaF75a9481126163EF59582Ea09AC6457F84Bd58A");
  });

  it("changes with every field", () => {
    const a = depositAddress(FACTORY, BOX_CODE_HASH, d);
    for (const change of [{ stub: 12346n }, { amount: d.amount + 1n }, { fee: d.fee + 1n }, { deadline: d.deadline + 1n }, { refundAddress: "0x1111111111111111111111111111111111111112" }, { ciphertextHash: `0x${"cd".repeat(32)}` }] as Partial<Deposit>[]) {
      expect(depositAddress(FACTORY, BOX_CODE_HASH, { ...d, ...change })).not.toBe(a);
    }
  });

  it("is refused for a deposit with no refund address, as by the factory", () => {
    expect(() => depositAddress(FACTORY, BOX_CODE_HASH, { ...d, refundAddress: "0x0000000000000000000000000000000000000000" })).toThrow(/refund address/);
  });

  it("goes through JSON unchanged", () => {
    expect(depositFromJson(JSON.parse(JSON.stringify(depositToJson(d))))).toEqual(d);
  });
});

describe("a deposit's checks", () => {
  const ciphertext = "0x0102030405" as Hex;
  const ok: Deposit = { ...d, ciphertextHash: keccak256(ciphertext) };
  const now = 1_799_990_000;
  const limits = { maxDeposit: 100n * 10n ** 18n, minFee: 2n * 10n ** 14n, maxDeadlineSeconds: 86_400 };

  it("accepts a well-formed deposit", () => {
    expect(depositProblem(ok, ciphertext, now, limits)).toBeUndefined();
  });

  it("refuses each kind of bad deposit", () => {
    expect(depositProblem(ok, "0x0102", now, limits)).toMatch(/hash/);
    expect(depositProblem(ok, `0x${"00".repeat(513)}`, now, limits)).toMatch(/too long/);
    expect(depositProblem({ ...ok, amount: 0n }, ciphertext, now, limits)).toMatch(/amount/);
    expect(depositProblem({ ...ok, amount: limits.maxDeposit + 1n }, ciphertext, now, limits)).toMatch(/amount/);
    expect(depositProblem({ ...ok, fee: 1n }, ciphertext, now, limits)).toMatch(/fee/);
    expect(depositProblem({ ...ok, refundAddress: "0x0000000000000000000000000000000000000000" }, ciphertext, now, limits)).toMatch(/no refund address/);
    expect(depositProblem({ ...ok, refundAddress: "0x00000000000000000000000000000000000000" as Hex }, ciphertext, now, limits)).toMatch(/not an address/);
    expect(depositProblem({ ...ok, deadline: BigInt(now) }, ciphertext, now, limits)).toMatch(/passed/);
    expect(depositProblem({ ...ok, deadline: BigInt(now + 86_401) }, ciphertext, now, limits)).toMatch(/far/);
    expect(depositProblem({ ...ok, stub: FIELD }, ciphertext, now, limits)).toMatch(/stub/);
  });
});

describe("the deposit service's terms", () => {
  afterEach(() => vi.unstubAllGlobals());
  const serve = (body: unknown) => vi.stubGlobal("fetch", async () => new Response(JSON.stringify(body)));
  const good = { factory: FACTORY, boxCodeHash: BOX_CODE_HASH, minFee: "300000000000000", maxDeposit: "1000000000000000000000", deadlineSeconds: 86_400, paused: false };

  it("are read as the service sends them", async () => {
    serve(good);
    await expect(depositTerms("https://deposits.test")).resolves.toEqual({
      factory: FACTORY,
      boxCodeHash: BOX_CODE_HASH,
      minFee: 3n * 10n ** 14n,
      maxDeposit: 10n ** 21n,
      deadlineSeconds: 86_400,
      paused: false,
    });
  });

  it("are read strictly: a malformed field is refused, not coerced", async () => {
    serve({ factory: "not an address", boxCodeHash: "0x12", minFee: "-1", maxDeposit: "1", deadlineSeconds: "soon", paused: false });
    await expect(depositTerms("https://deposits.test")).rejects.toThrow();
    for (const bad of [
      { factory: "not an address" },
      { boxCodeHash: "0x12" },
      { minFee: "-1" },
      { maxDeposit: 1 },
      { deadlineSeconds: "soon" },
      { deadlineSeconds: 0 },
      { paused: "false" },
    ]) {
      serve({ ...good, ...bad });
      await expect(depositTerms("https://deposits.test"), JSON.stringify(bad)).rejects.toThrow();
    }
  });
});

describe("registering a deposit", () => {
  afterEach(() => vi.unstubAllGlobals());
  const prepared = { deposit: d, ciphertext: "0x1234" as Hex, address: FACTORY as Hex, due: d.amount + d.fee };

  function record() {
    const bodies: Record<string, unknown>[] = [];
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      bodies.push(JSON.parse(init.body as string));
      return new Response("{}");
    });
    return bodies;
  }

  it("sends the Turnstile token as `turnstile`", async () => {
    const bodies = record();
    await registerDeposit("https://deposits.test", prepared, { turnstileToken: "token-1" });
    expect(bodies[0]).toEqual({ deposit: depositToJson(d), ciphertext: "0x1234", turnstile: "token-1" });
  });

  it("sends no `turnstile` field without a token", async () => {
    const bodies = record();
    await registerDeposit("https://deposits.test", prepared);
    expect(bodies[0]).not.toHaveProperty("turnstile");
  });
});
