import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeAbiParameters,
  http,
  keccak256,
  toFunctionSignature,
  zeroAddress,
  type Abi,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { FIELD } from "../src/field.js";
import {
  perpsBridgeAbi,
  perpsBoxAddress,
  perpsBoxOwner,
  perpsCloseCall,
  perpsInAddress,
  perpsInSalt,
  perpsLateCall,
  perpsOutAddress,
  perpsOutSalt,
  perpsOwnerHash,
  perpsOwnerHashFor,
  perpsOwnerSalt,
  boxTerm,
  PERPS_ABANDON_AFTER_SECONDS,
  PERPS_LATE_GRACE_SECONDS,
  PERPS_MAX_TERM_SECONDS,
  type PerpsIn,
  type PerpsOut,
} from "../src/perps.js";

/**
 * The box salts and addresses against PerpsBridge itself: the contract is built with forge (as it is deployed), its implementation deployed on a throwaway anvil chain, and its own `outSalt`, `inSalt`,
 * `outAddress`, `inAddress` and `boxCodeHash` are compared with the SDK's, for fixed and random boxes. Nothing of the
 * layout is copied here: a field moved or retyped in the contract fails this test. It runs where forge and anvil are
 * installed, and is skipped elsewhere.
 */
const CONTRACTS = fileURLToPath(new URL("../../../contracts/", import.meta.url));
const tools = (() => {
  try {
    for (const t of ["forge", "anvil"]) execFileSync(t, ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

/** Anvil's first development account: a key published with anvil, holding nothing anywhere else. */
const DEV_KEY: Hex = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const VAULT: Address = "0x00000000000000000000000000000000000000aa";
/** A token other than BNB: In boxes take any asset, Out boxes BNB only. */
const TOKEN: Address = "0xb47c4C8F73F009CC0C0d3f92B388d13E293F0B65";
const DEPOSITORY: Address = "0x4cD00E387622C35bDDB9b4c962C136462338BC31";
/** keccak256(abi.encode(uint256(keccak256("stealth.storage.PerpsBridge")) - 1)) & ~0xff, recomputed here, not read from the source. */
const BRIDGE_STORAGE = (BigInt(keccak256(encodeAbiParameters([{ type: "uint256" }], [BigInt(keccak256(new TextEncoder().encode("stealth.storage.PerpsBridge"))) - 1n]))) & ~0xffn);
/**
 * A vault that lists every token but Relay's depository (the bridge refuses a target the vault lists): it answers any
 * call with five words, the first 1 unless the first argument is the depository, so `tokenConfig` gives (true, false,
 * 0, 0, 0), a minimum shield of 0 for every token, and `minShield()` gives 1 wei of BNB.
 */
const LISTS_EVERYTHING: Hex = `0x73${DEPOSITORY.slice(2).toLowerCase()}600435141560005260a06000f3`;
/** The perps account that owns the fixed boxes: a public test key (anvil's fifth), never used for anything real. */
const OWNER_KEY: Hex = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a";
const OWNER: Address = privateKeyToAccount(OWNER_KEY).address;

type Artifact = { abi: Abi; bytecode: { object: Hex } };
const artifact = (file: string, name: string) => JSON.parse(readFileSync(`${CONTRACTS}out/${file}/${name}.json`, "utf8")) as Artifact;

describe.runIf(tools)("box salts and addresses, by the compiled PerpsBridge", () => {
  let anvil: ChildProcess | undefined;
  let client: PublicClient;
  let bridge: Address;
  let boxCodeHash: Hex;
  let abi: Abi;
  let boxInitCode: Hex;

  beforeAll(async () => {
    execFileSync("forge", ["build", "src/perps/PerpsBridge.sol"], { cwd: CONTRACTS, stdio: "ignore" });
    const bridgeArtifact = artifact("PerpsBridge.sol", "PerpsBridge");
    abi = bridgeArtifact.abi;
    boxInitCode = artifact("PerpsBox.sol", "PerpsBox").bytecode.object;

    const port = 20_000 + Math.floor(Math.random() * 30_000);
    anvil = spawn("anvil", ["--port", String(port), "--silent", "--chain-id", "31337"], { stdio: "ignore" });
    const chain = defineChain({ id: 31337, name: "anvil", nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [`http://127.0.0.1:${port}`] } } });
    client = createPublicClient({ chain, transport: http() }) as PublicClient;
    for (let i = 0; ; i++) {
      try {
        await client.getBlockNumber();
        break;
      } catch (e) {
        if (i > 100) throw e;
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    await client.request({ method: "anvil_setCode" as never, params: [VAULT, LISTS_EVERYTHING] as never });
    const wallet = createWalletClient({ account: privateKeyToAccount(DEV_KEY), chain, transport: http() });
    const hash = await wallet.deployContract({ abi, bytecode: bridgeArtifact.bytecode.object, args: [VAULT] });
    bridge = (await client.waitForTransactionReceipt({ hash })).contractAddress!;
    // The implementation has no initializer to run: Relay's depository is listed in its storage directly, at the slot
    // the ERC-7201 namespace gives `targets[depository]`.
    const slot = keccak256(encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [DEPOSITORY, BRIDGE_STORAGE]));
    await client.request({ method: "anvil_setStorageAt" as never, params: [bridge, slot, `0x${"1".padStart(64, "0")}`] as never });
    boxCodeHash = (await client.readContract({ address: bridge, abi: perpsBridgeAbi, functionName: "boxCodeHash" })) as Hex;
  }, 120_000);

  afterAll(() => {
    anvil?.kill();
  });

  const read = (functionName: string, args: unknown[]) => client.readContract({ address: bridge, abi, functionName, args } as never) as Promise<unknown>;

  const out = (over: Partial<PerpsOut> = {}): PerpsOut => ({
    asset: zeroAddress,
    amount: 5n * 10n ** 16n,
    fee: 10n ** 14n,
    target: DEPOSITORY,
    callHash: keccak256("0x1234"),
    deadline: 1n << 40n,
    refundStub: 12345n,
    refundCiphertextHash: keccak256("0x5678"),
    ownerHash: perpsOwnerHashFor(OWNER_KEY, over.refundStub ?? 12345n),
    ...over,
  });
  const inn = (over: Partial<PerpsIn> = {}): PerpsIn => ({
    asset: zeroAddress,
    minAmount: 5n * 10n ** 17n,
    fee: 10n ** 15n,
    deadline: 1_800_000_001n,
    stub: FIELD - 1n,
    ciphertextHash: keccak256("0x9abc"),
    ownerHash: perpsOwnerHashFor(OWNER_KEY, (over.stub ?? FIELD - 1n) % FIELD),
    ...over,
  });

  it("the box code hash is PerpsBox's init code, as built", async () => {
    expect(boxCodeHash).toBe(keccak256(boxInitCode));
  });

  it("outSalt, inSalt, outAddress and inAddress are the SDK's, for fixed and random boxes", async () => {
    let x = 0x51f15e5n;
    const rand = (bits: number) => {
      x = (x * 6364136223846793005n + 1442695040888963407n) % (1n << 128n);
      return (x * 0x9e3779b97f4a7c15n) % (1n << BigInt(bits));
    };
    const word = () => `0x${rand(128).toString(16).padStart(32, "0")}${rand(128).toString(16).padStart(32, "0")}` as Hex;
    const outs = [out()];
    const ins = [inn(), inn({ asset: TOKEN, minAmount: 9_000_000n, fee: 200_000n })];
    for (let i = 0; i < 12; i++) {
      const amount = rand(100) + 1n;
      outs.push(out({ amount, fee: rand(100), callHash: word(), deadline: (1n << 40n) + rand(20), refundStub: rand(250) % FIELD, refundCiphertextHash: word(), ownerHash: word() }));
      ins.push(inn({ asset: i % 2 ? TOKEN : zeroAddress, minAmount: amount, fee: rand(100), deadline: rand(64), stub: rand(250) % FIELD, ciphertextHash: word(), ownerHash: word() }));
    }
    // The salts take any deadline; an address is named only for a deadline ahead, at most MAX_TERM away.
    const now = (await client.getBlock()).timestamp;
    const term = (d: bigint) => now + 1n + (d % BigInt(PERPS_MAX_TERM_SECONDS));
    for (const o of outs) {
      expect(await read("outSalt", [o])).toBe(perpsOutSalt(o));
      const named = { ...o, deadline: term(o.deadline) };
      expect(await read("outAddress", [named])).toBe(perpsOutAddress(bridge, boxCodeHash, named));
    }
    for (const i of ins) {
      expect(await read("inSalt", [i])).toBe(perpsInSalt(i));
      const named = { ...i, deadline: term(i.deadline) };
      expect(await read("inAddress", [named])).toBe(perpsInAddress(bridge, boxCodeHash, named));
    }
    // An Out and an In of the same fields never share an address.
    expect(perpsBoxAddress(bridge, boxCodeHash, perpsOutSalt(outs[0]!))).not.toBe(perpsBoxAddress(bridge, boxCodeHash, perpsInSalt(ins[0]!)));
  });

  it("the contract refuses the boxes the SDK refuses: another asset than BNB out, a stub outside the field, a term past MAX_TERM", async () => {
    await expect(read("outAddress", [out({ asset: TOKEN })])).rejects.toThrow(/NotNative/);
    await expect(read("inAddress", [inn({ stub: FIELD })])).rejects.toThrow(/NotAFieldElement/);
    expect(() => perpsInAddress(bridge, boxCodeHash, inn({ stub: FIELD }))).toThrow(/field element/);
    const now = (await client.getBlock()).timestamp;
    const far = now + BigInt(PERPS_MAX_TERM_SECONDS) + 60n;
    await expect(read("outAddress", [out({ deadline: far })])).rejects.toThrow(/TooFar/);
    await expect(read("inAddress", [inn({ deadline: far })])).rejects.toThrow(/TooFar/);
    expect(() => boxTerm(PERPS_MAX_TERM_SECONDS + 60)).toThrow(/deadline/);
  });

  it("every function, event and error of the SDK's ABI is the contract's, and its constants are the SDK's", async () => {
    const sig = (i: Abi[number]) =>
      i.type === "error" ? `error ${i.name}(${i.inputs.map((x) => x.type).join(",")})` : i.type === "function" || i.type === "event" ? toFunctionSignature(i) : i.type;
    const built = new Set(abi.map(sig));
    for (const item of perpsBridgeAbi) expect(built.has(sig(item)), sig(item)).toBe(true);
    expect(await read("LATE_GRACE", [])).toBe(BigInt(PERPS_LATE_GRACE_SECONDS));
    expect(await read("ABANDON_AFTER", [])).toBe(BigInt(PERPS_ABANDON_AFTER_SECONDS));
    expect(await read("MAX_TERM", [])).toBe(BigInt(PERPS_MAX_TERM_SECONDS));
    // The encoders produce calls whose selectors the contract has.
    const box = { kind: "in" as const, inn: inn(), ciphertext: "0x01" as Hex };
    const outBox = { kind: "out" as const, out: out(), ciphertext: "0x01" as Hex };
    const selectors = new Set(abi.filter((i) => i.type === "function").map((i) => keccak256(new TextEncoder().encode(toFunctionSignature(i as never))).slice(0, 10)));
    for (const data of [
      perpsLateCall(box, { call: "shieldIn", asset: TOKEN, amount: 1n }),
      perpsLateCall(box, { call: "sweepIn", asset: TOKEN, amount: 1n }, perpsBoxOwner(OWNER_KEY, box)),
      perpsLateCall(outBox, { call: "shieldOut", asset: zeroAddress, amount: 1n }),
      perpsLateCall(outBox, { call: "sweepOut", asset: zeroAddress, amount: 1n }, perpsBoxOwner(OWNER_KEY, outBox)),
      perpsCloseCall(box, "complete"),
      perpsCloseCall(outBox, "refund"),
      perpsCloseCall(outBox, { send: "0x1234" }),
    ]) {
      expect(selectors.has(data.slice(0, 10))).toBe(true);
    }
  });

  it("names a box's owner as the bridge does: ownerHashOf is the SDK's hash, and a sweep's owner and salt pass its check", async () => {
    const box = inn();
    const owner = perpsBoxOwner(OWNER_KEY, { kind: "in", inn: box, ciphertext: "0x01" });
    expect(owner.owner).toBe(OWNER);
    expect(await read("ownerHashOf", [owner.owner, owner.ownerSalt])).toBe(perpsOwnerHash(owner.owner, owner.ownerSalt));
    expect(await read("ownerHashOf", [owner.owner, owner.ownerSalt])).toBe(box.ownerHash);
    // Another salt fails the owner check; the box's own passes it and stops at the next rule (a listed asset, BNB,
    // goes to the owner only by the owner's own call).
    await expect(read("sweepIn", [box, zeroAddress, owner.owner, perpsOwnerSalt(OWNER_KEY, 1n)])).rejects.toThrow(/WrongOwner/);
    await expect(read("sweepIn", [box, zeroAddress, owner.owner, owner.ownerSalt])).rejects.toThrow(/Listed/);
    // A box with no owner hash gets no address.
    await expect(read("inAddress", [{ ...box, ownerHash: `0x${"00".repeat(32)}`, deadline: (await client.getBlock()).timestamp + 60n }])).rejects.toThrow(/NoOwner/);
  });
});
