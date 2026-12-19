import { beforeAll, describe, expect, it } from "vitest";
import { getAddress, keccak256, parseEther, type Address, type Hex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient } from "../src/client.js";
import { depositAddress, depositProblem, type Deposit, type DepositTerms } from "../src/deposit.js";
import { initHash } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";

// The vault refuses a shield below its minimum (`AmountBelowMinimum`): BNB's `minShield()`, a token's `minShield` in
// `tokenConfig`. The deposit factory and the perps bridge shield through the same calls. The SDK refuses such an amount
// before the wallet is asked anything.

const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const TOKEN = getAddress("0x0000000000000000000000000000000000007e57");
const FACTORY = getAddress("0x00000000000000000000000000000000000fac70");
const BOX_HASH = `0x${"5a".repeat(32)}` as Hex;
const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const BNB_MIN = parseEther("0.01");
const TOKEN_MIN = 5n * 10n ** 18n;

beforeAll(async () => {
  await initHash();
});

function setup() {
  const asked: string[] = [];
  const publicClient = {
    chain: { id: 56 },
    getGasPrice: async () => 1_000_000_000n,
    readContract: async ({ address, functionName, args }: { address: Address; functionName: string; args: unknown[] }) => {
      if (functionName === "minShield") return BNB_MIN;
      if (functionName === "tokenConfig") return [true, false, 10n ** 30n, 10n ** 30n, TOKEN_MIN];
      if (functionName === "entriesPaused") return false;
      if (functionName === "decimals") return 18;
      if (functionName === "allowance") return 10n ** 30n;
      if (functionName === "addressOf") return depositAddress(address, BOX_HASH, args[0] as Deposit);
      throw new Error(`unexpected read ${functionName}`);
    },
  } as unknown as PublicClient;
  const client = new PrivacyClient(
    publicClient,
    { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost", depositFactory: FACTORY, depositBoxCodeHash: BOX_HASH },
    {} as never,
    {} as never,
  );
  Object.assign(client, { keys: keysFromSeed(new Uint8Array(32).fill(3), walletKeyFromPublicKey(account.publicKey)) });
  const wallet = {
    account,
    writeContract: async ({ functionName }: { functionName: string }) => {
      asked.push(functionName);
      throw new Error("sent");
    },
  };
  return { client, wallet, asked };
}

const terms: DepositTerms = { factory: FACTORY, boxCodeHash: BOX_HASH, minFee: parseEther("0.001"), maxDeposit: parseEther("1000"), deadlineSeconds: 3600, paused: false };

describe("the vault's minimum shield", () => {
  it("reads BNB's from minShield() and a token's from tokenConfig", async () => {
    const { client } = setup();
    expect(await client.minShield()).toBe(BNB_MIN);
    expect(await client.minShield(TOKEN)).toBe(TOKEN_MIN);
  });

  it("refuses a BNB shield below it before the wallet is asked, and sends one at it", async () => {
    const { client, wallet, asked } = setup();
    await expect(client.shield(wallet as never, BNB_MIN - 1n)).rejects.toThrow(/at least 0\.01 BNB in one deposit/);
    expect(asked).toEqual([]);
    await expect(client.shield(wallet as never, BNB_MIN)).rejects.toThrow("sent");
    expect(asked).toEqual(["shield"]);
  });

  it("refuses a token shield below the token's before any approval, and sends one at it", async () => {
    const { client, wallet, asked } = setup();
    await expect(client.shield(wallet as never, TOKEN_MIN - 1n, undefined, TOKEN)).rejects.toThrow(/at least 5 of this token/);
    expect(asked).toEqual([]);
    await expect(client.shield(wallet as never, TOKEN_MIN, undefined, TOKEN)).rejects.toThrow("sent");
    expect(asked).toEqual(["shieldToken"]);
  });

  it("makes no deposit address below it: such a deposit could never complete", async () => {
    const { client } = setup();
    await expect(client.prepareDeposit(BNB_MIN - 1n, account.address, terms)).rejects.toThrow(/at least 0\.01 BNB/);
    await expect(client.prepareDeposit(BNB_MIN, account.address, terms)).resolves.toBeDefined();
  });

  it("depositProblem refuses an amount below the minimum it is given", () => {
    const ciphertext = "0x01" as Hex;
    const d: Deposit = { stub: 7n, ciphertextHash: keccak256(ciphertext), amount: BNB_MIN - 1n, fee: 0n, refundAddress: account.address, deadline: 2_000n };
    const limits = { maxDeposit: parseEther("1000"), minFee: 0n, maxDeadlineSeconds: 3600 };
    expect(depositProblem(d, ciphertext, 1_000, limits)).toBeUndefined();
    expect(depositProblem(d, ciphertext, 1_000, { ...limits, minShield: BNB_MIN })).toMatch(/minimum shield/);
    expect(depositProblem({ ...d, amount: BNB_MIN }, ciphertext, 1_000, { ...limits, minShield: BNB_MIN })).toBeUndefined();
  });
});
