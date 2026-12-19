import { beforeAll, describe, expect, it } from "vitest";
import { getAddress, type Hex, type PublicClient } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { PrivacyClient } from "../src/client.js";
import { FIELD } from "../src/field.js";
import { initHash } from "../src/hash.js";
import { exportPrivacyKeys, importPrivacyKeys, KEY_DERIVATION_VERSION, keyDerivationMessage, keysFromSeed, keysFromSignature, type PrivacyKeys } from "../src/keys.js";
import { privateAddressKeys } from "../src/private-address.js";

const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
const owner = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const message = keyDerivationMessage({ domain: "localhost", address: owner.address, chainId: 56, vault: VAULT });
let keys: PrivacyKeys;

beforeAll(async () => {
  await initHash();
  keys = await keysFromSignature(message, await owner.signMessage({ message }));
});

const hex32 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}` as Hex;

describe("exported privacy keys", () => {
  it("round-trip through JSON to the same keys", () => {
    const back = importPrivacyKeys(JSON.parse(JSON.stringify(exportPrivacyKeys(keys))));
    expect(back).toEqual(keys);
    // The private address keys come from sk: the same after a restore.
    expect(privateAddressKeys(back)).toEqual(privateAddressKeys(keys));
  });

  it("hold the root secret, the viewing key, the wallet's public key and the owner key, nothing else", () => {
    const e = exportPrivacyKeys(keys);
    expect(Object.keys(e).sort()).toEqual(["opk", "sk", "version", "viewPrivateKey", "walletKey"]);
    expect(e.version).toBe(KEY_DERIVATION_VERSION);
    expect(e.walletKey).toBe(owner.publicKey);
  });

  it("refuse anything malformed", () => {
    const good = exportPrivacyKeys(keys);
    const other = exportPrivacyKeys(keysFromSeed(new Uint8Array(32).fill(9), keys.walletKey));
    const offCurve = `0x04${"01".repeat(64)}` as Hex;
    const bad: unknown[] = [
      undefined,
      null,
      "keys",
      [good],
      {},
      { ...good, extra: 1 },
      { ...good, sk: undefined },
      { ...good, version: KEY_DERIVATION_VERSION + 1 },
      { ...good, version: String(KEY_DERIVATION_VERSION) },
      { ...good, sk: good.sk.toUpperCase().replace("0X", "0x") },
      { ...good, sk: good.sk.slice(0, -2) },
      { ...good, sk: 12 },
      { ...good, sk: hex32(0n) },
      { ...good, sk: hex32(FIELD) },
      { ...good, viewPrivateKey: hex32(0n) },
      { ...good, viewPrivateKey: `${good.viewPrivateKey}00` },
      { ...good, walletKey: offCurve },
      { ...good, walletKey: `0x02${good.walletKey.slice(4, 68)}` },
      { ...good, opk: hex32(0n) },
      { ...good, opk: hex32(FIELD + 1n) },
      // A root secret or an owner key from other keys of the same wallet: they do not rebuild each other.
      { ...good, sk: other.sk },
      { ...good, opk: other.opk },
    ];
    for (const b of bad) expect(() => importPrivacyKeys(b), JSON.stringify(b)).toThrow();
  });
});

describe("PrivacyClient.restoreKeys", () => {
  /** A client on a chain where `account`'s registered owner key is `registered`, and a wallet that must not be asked. */
  const setup = (registered: bigint, account = owner) => {
    const reads: string[] = [];
    const publicClient = {
      chain: { id: 56 },
      readContract: async ({ functionName, args }: { functionName: string; args: unknown[] }) => {
        reads.push(functionName);
        if (functionName !== "keysOf") throw new Error(`unexpected read ${functionName}`);
        return [getAddress(args[0] as string) === getAddress(owner.address) ? registered : 0n, hex32(1n)];
      },
    } as unknown as PublicClient;
    const client = new PrivacyClient(publicClient, { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    const signed: string[] = [];
    const wallet = {
      account,
      signMessage: async ({ message: m }: { message: string }) => {
        signed.push(m);
        throw new Error("no signature expected");
      },
    } as never;
    return { client, wallet, reads, signed };
  };

  it("activates with the registered keys and no signature", async () => {
    const { client, wallet, reads, signed } = setup(keys.opk);
    await client.restoreKeys(wallet, exportPrivacyKeys(keys));
    expect(client.keys).toEqual(keys);
    expect(client.exportKeys()).toEqual(exportPrivacyKeys(keys));
    expect(reads).toEqual(["keysOf"]);
    expect(signed).toEqual([]);
    // The payment links still need their own signature.
    expect(client.linksUnlocked).toBe(false);
  });

  it("refuses keys another key is registered for, or none is", async () => {
    for (const registered of [keys.opk + 1n, 0n]) {
      const { client, wallet } = setup(registered);
      await expect(client.restoreKeys(wallet, exportPrivacyKeys(keys))).rejects.toThrow(/not the ones this account registered/);
      expect(client.keys).toBeUndefined();
    }
  });

  it("refuses keys of another account", async () => {
    const { client, wallet } = setup(keys.opk, privateKeyToAccount(generatePrivateKey()));
    await expect(client.restoreKeys(wallet, exportPrivacyKeys(keys))).rejects.toThrow(/another account/);
    expect(client.keys).toBeUndefined();
  });

  it("refuses malformed keys before reading the chain", async () => {
    const { client, wallet, reads } = setup(keys.opk);
    await expect(client.restoreKeys(wallet, { ...exportPrivacyKeys(keys), viewPrivateKey: "0x00" })).rejects.toThrow(/Malformed/);
    expect(reads).toEqual([]);
  });

  it("exports nothing before activation", () => {
    expect(() => setup(keys.opk).client.exportKeys()).toThrow(/activate/);
  });
});
