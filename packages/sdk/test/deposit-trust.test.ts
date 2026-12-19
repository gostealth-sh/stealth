import { beforeAll, describe, expect, it } from "vitest";
import { getAddress, parseEther, parseGwei, type Address, type Hex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient, type Deployment } from "../src/client.js";
import { COMPLETE_GAS, DEPOSIT_FEE_CEILING_MULTIPLE, depositAddress, maxDepositFee, type Deposit, type DepositTerms } from "../src/deposit.js";
import { initHash } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";

// The deposit service (services/deposits) hands the client its terms: the factory, the box hash, the fee and the limits.
// The client builds the address from the factory and box hash its deployment pins, and caps the fee at the gas price
// it reads from its own RPC.

const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const REAL_FACTORY = getAddress("0x00000000000000000000000000000000000fac70");
const EVIL_FACTORY = getAddress("0x0000000000000000000000000000000000e0e0e0");
const BOX_HASH = `0x${"5a".repeat(32)}` as Hex;
const OTHER_BOX_HASH = `0x${"6b".repeat(32)}` as Hex;
const GAS_PRICE = parseGwei("1");

/** A client whose chain answers `addressOf` as a factory that agrees with the address the client computes. */
function client(pins: Partial<Deployment> = { depositFactory: REAL_FACTORY, depositBoxCodeHash: BOX_HASH }) {
  const publicClient = {
    chain: { id: 56 },
    getGasPrice: async () => GAS_PRICE,
    readContract: async ({ address, functionName, args }: { address: Address; functionName: string; args: [Deposit] }) => {
      if (functionName === "minShield") return 0n;
      if (functionName !== "addressOf") throw new Error(`unexpected read ${functionName}`);
      // A factory the service picked can return anything; a consistent one returns the CREATE2 address of its own.
      return depositAddress(address, BOX_HASH, args[0]);
    },
  } as unknown as PublicClient;
  const c = new PrivacyClient(publicClient, { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost", ...pins }, {} as never, {} as never);
  Object.assign(c, { keys: keysFromSeed(new Uint8Array(32).fill(3), walletKeyFromPublicKey(account.publicKey)) });
  return c;
}

const terms = (t: Partial<DepositTerms> = {}): DepositTerms => ({
  factory: REAL_FACTORY,
  boxCodeHash: BOX_HASH,
  minFee: parseEther("0.001"),
  maxDeposit: parseEther("1000"),
  deadlineSeconds: 3600,
  paused: false,
  ...t,
});

beforeAll(async () => {
  await initHash();
});

describe("the deposit service's terms", () => {
  it("are refused when they name a factory the deployment does not pin", async () => {
    const c = client();
    await expect(c.prepareDeposit(parseEther("1"), account.address, terms())).resolves.toBeDefined();
    await expect(c.prepareDeposit(parseEther("1"), account.address, terms({ factory: EVIL_FACTORY }))).rejects.toThrow(/another factory/);
  });

  it("are refused when they name another box code hash", async () => {
    await expect(client().prepareDeposit(parseEther("1"), account.address, terms({ boxCodeHash: OTHER_BOX_HASH }))).rejects.toThrow(/other deposit boxes/);
  });

  it("are refused by a deployment that pins no factory", async () => {
    await expect(client({}).prepareDeposit(parseEther("1"), account.address, terms())).rejects.toThrow(/pins no deposit factory/);
    await expect(client({ depositFactory: REAL_FACTORY }).prepareDeposit(parseEther("1"), account.address, terms())).rejects.toThrow(/pins no deposit factory/);
  });

  it("are refused with a fee out of proportion to the network's gas price", async () => {
    const c = client();
    await expect(c.prepareDeposit(parseEther("1"), account.address, terms({ minFee: parseEther("50") }))).rejects.toThrow(/fee/);
    const ceiling = maxDepositFee(GAS_PRICE);
    expect(ceiling).toBe(COMPLETE_GAS * GAS_PRICE * DEPOSIT_FEE_CEILING_MULTIPLE);
    await expect(c.prepareDeposit(parseEther("1"), account.address, terms({ minFee: ceiling }))).resolves.toBeDefined();
    await expect(c.prepareDeposit(parseEther("1"), account.address, terms({ minFee: ceiling + 1n }))).rejects.toThrow(/fee/);
  });

  it("give the address of the pinned factory and box hash", async () => {
    const prepared = await client().prepareDeposit(parseEther("1"), account.address, terms({ factory: REAL_FACTORY.toLowerCase() as Address }));
    expect(prepared.address).toBe(depositAddress(REAL_FACTORY, BOX_HASH, prepared.deposit));
  });
});
