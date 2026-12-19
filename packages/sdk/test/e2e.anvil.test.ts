/**
 * End to end on a plain local anvil (no fork): the stealth vault as it will live, a fresh proxy over the current
 * implementation with the real verifier, configured as contracts/script/ConfigureVault.s.sol does (the token fee
 * recipient, a listed token, the swap limits and the gas fee's ceiling), with real proofs from the SDK and the test
 * acting as bundler through EntryPoint v0.8.
 *
 * Two users register; Alice shields BNB and sends some to Bob privately, and the receipt verifies. Then, through the
 * SDK: shield BNB, shield the token (approve, then shieldToken), a private token send with the gas paid from a BNB fee
 * note, token unshields (one paid at once with the gas from Bob's BNB note, one held by the threshold and released
 * after 24 hours, the 1% fee to the team), a private BNB send from several notes, a payment link created and claimed,
 * and a token unshield through the direct `transact` path. Every balance the scanner finds adds up to the vault's books.
 *
 * Needs anvil and forge on PATH (forge builds the contract artifacts the test deploys).
 * Run with: E2E=1 pnpm test
 */
import { execSync, spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  bytesToHex,
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  erc20Abi,
  getAddress,
  http,
  parseAbi,
  parseEther,
  parseGwei,
  type Abi,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
  type WalletClient,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import type { CompiledCircuit } from "@noir-lang/noir_js";

import { privateVaultAbi } from "../src/abi.js";
import { bscFork } from "../src/chains.js";
import { PrivacyClient } from "../src/client.js";
import { encryptNote } from "../src/encryption.js";
import { exitFeeOf } from "../src/fees.js";
import { initHash } from "../src/hash.js";
import { linkUrl, parseLinkFragment } from "../src/link.js";
import { newNote, nullifierOf } from "../src/note.js";
import { decodePaymentReceipt, encodePaymentReceipt, verifyPayment } from "../src/payment.js";
import { TransactProver } from "../src/prover.js";
import { scanNotes } from "../src/scanner.js";
import { directSubmitter } from "../src/submitters.js";
import { buildTransact, directExt, publicInputsOf, withSignature } from "../src/transaction.js";
import { DEFAULT_VERIFICATION_GAS, MAX_GAS_FEE, MAX_PRE_VERIFICATION_GAS, PLAIN_CALL_GAS, type GasParams } from "../src/userop.js";
import { at } from "./helpers.js";

const run = process.env.E2E === "1" ? describe : describe.skip;

// anvil's default accounts: public test keys, never used for anything real.
const DEPLOYER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ALICE_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const BOB_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const BUNDLER_KEY = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6";

const contractsDir = new URL("../../../contracts/", import.meta.url).pathname;
const circuit = JSON.parse(readFileSync(new URL("../src/circuits/transact.json", import.meta.url), "utf8")) as CompiledCircuit;
const VAULT_NAME = "stealth";
const DAY = 24 * 60 * 60;

const adminAbi = parseAbi([
  "function initialize(uint256 largeExitThreshold, uint256 nativeWindowCap, address feeCollector, address admin, address upgrader, address guardian, uint256 minShield)",
  "function listToken(address token, uint256 threshold, uint256 windowCap)",
  "function setTokenFeeRecipient(address recipient)",
  "function setSwapLimits(uint256 maxSwapIn, uint256 maxGasFee)",
]);
const mintAbi = parseAbi(["function mint(address to, uint256 amount)"]);

/**
 * A plain anvil has no Multicall3, which the SDK reads through: the listed tokens, and before every spend, the vault's
 * values with the chain's block and time. This runtime code answers Multicall3's `aggregate3`, `getBlockNumber` and
 * `getCurrentBlockTimestamp`, set at the canonical address. It is solc 0.8.39 (200 runs, no metadata) of:
 *
 *   contract Multicall3Lite {
 *       struct Call3 { address target; bool allowFailure; bytes callData; }
 *       struct Result { bool success; bytes returnData; }
 *       function aggregate3(Call3[] calldata calls) external payable returns (Result[] memory results) {
 *           results = new Result[](calls.length);
 *           for (uint256 i; i < calls.length; ++i) {
 *               (bool ok, bytes memory data) = calls[i].target.call(calls[i].callData);
 *               require(ok || calls[i].allowFailure, "Multicall3: call failed");
 *               results[i] = Result(ok, data);
 *           }
 *       }
 *       function getBlockNumber() external view returns (uint256) { return block.number; }
 *       function getCurrentBlockTimestamp() external view returns (uint256) { return block.timestamp; }
 *   }
 */
const MULTICALL3: Address = "0xcA11bde05977b3631167028862bE2a173976CA11";
const AGGREGATE3_CODE: Hex =
  "0x608060405260043610610033575f3560e01c80630f28c97d1461003757806342cbb15c1461005857806382ad56cb1461006a575b5f5ffd5b348015610042575f5ffd5b50425b6040519081526020015b60405180910390f35b348015610063575f5ffd5b5043610045565b61007d610078366004610288565b61008a565b60405161004f91906102f9565b60608167ffffffffffffffff8111156100a5576100a5610394565b6040519080825280602002602001820160405280156100ea57816020015b604080518082019091525f8152606060208201528152602001906001900390816100c35790505b5090505f5b82811015610281575f5f85858481811061010b5761010b6103a8565b905060200281019061011d91906103bc565b61012b9060208101906103da565b6001600160a01b0316868685818110610146576101466103a8565b905060200281019061015891906103bc565b610166906040810190610407565b604051610174929190610451565b5f604051808303815f865af19150503d805f81146101ad576040519150601f19603f3d011682016040523d82523d5f602084013e6101b2565b606091505b509150915081806101f357508585848181106101d0576101d06103a8565b90506020028101906101e291906103bc565b6101f3906040810190602001610460565b6102435760405162461bcd60e51b815260206004820152601760248201527f4d756c746963616c6c333a2063616c6c206661696c6564000000000000000000604482015260640160405180910390fd5b604051806040016040528083151581526020018281525084848151811061026c5761026c6103a8565b602090810291909101015250506001016100ef565b5092915050565b5f5f60208385031215610299575f5ffd5b823567ffffffffffffffff8111156102af575f5ffd5b8301601f810185136102bf575f5ffd5b803567ffffffffffffffff8111156102d5575f5ffd5b8560208260051b84010111156102e9575f5ffd5b6020919091019590945092505050565b5f602082016020835280845180835260408501915060408160051b8601019250602086015f5b8281101561038857603f198786030184528151805115158652602081015190506040602087015280518060408801528060208301606089015e5f606082890101526060601f19601f8301168801019650505060208201915060208401935060018101905061031f565b50929695505050505050565b634e487b7160e01b5f52604160045260245ffd5b634e487b7160e01b5f52603260045260245ffd5b5f8235605e198336030181126103d0575f5ffd5b9190910192915050565b5f602082840312156103ea575f5ffd5b81356001600160a01b0381168114610400575f5ffd5b9392505050565b5f5f8335601e1984360301811261041c575f5ffd5b83018035915067ffffffffffffffff821115610436575f5ffd5b60200191503681900382131561044a575f5ffd5b9250929050565b818382375f9101908152919050565b5f60208284031215610470575f5ffd5b81358015158114610400575f5ffd";

type Wallet = WalletClient<Transport, Chain, Account>;

interface Artifact {
  abi: Abi;
  bytecode: { object: Hex; linkReferences?: Record<string, Record<string, { start: number; length: number }[]>> };
}
const artifact = (path: string): Artifact => JSON.parse(readFileSync(`${contractsDir}out/${path}`, "utf8"));

run("stealth end to end on a local anvil: a fresh vault, BNB and a listed token", () => {
  const port = 8700 + Math.floor(Math.random() * 200);
  const rpc = `http://127.0.0.1:${port}`;
  const chain = bscFork(rpc);
  let anvil: ChildProcess;
  let client: PublicClient;
  let prover: TransactProver;
  const wallet = (key: Hex): Wallet => createWalletClient({ account: privateKeyToAccount(key), chain, transport: http(rpc) });
  const deployer = wallet(DEPLOYER_KEY);
  const aliceWallet = wallet(ALICE_KEY);
  const bobWallet = wallet(BOB_KEY);
  const bundler = wallet(BUNDLER_KEY);
  const alice = aliceWallet.account.address;
  const bob = bobWallet.account.address;
  const carol = privateKeyToAccount(generatePrivateKey()).address;
  const dave = privateKeyToAccount(generatePrivateKey()).address;
  const team = privateKeyToAccount(generatePrivateKey()).address;
  const collector = privateKeyToAccount(generatePrivateKey()).address;

  const d = {} as Record<"hasher" | "hasher4" | "verifier" | "entryPoint" | "vault" | "token", Address>;
  let gas: GasParams;
  let aliceClient: PrivacyClient;
  let bobClient: PrivacyClient;
  /** The nullifier of Bob's only BNB note, the one Alice sent him. */
  let bobNativeNote: bigint;
  const report: { step: string; gas?: bigint; validationGas?: bigint; seconds?: number }[] = [];

  const wait = async (hash: Hex) => {
    const r = await client.waitForTransactionReceipt({ hash });
    expect(r.status).toBe("success");
    return r;
  };
  const deploy = async (path: string, args: unknown[] = []): Promise<Address> => {
    const a = artifact(path);
    let bytecode = a.bytecode.object;
    // Libraries the bytecode links to (bb's verifier has two): deploy each, then write its address in place.
    for (const [file, libs] of Object.entries(a.bytecode.linkReferences ?? {})) {
      for (const [lib, refs] of Object.entries(libs)) {
        const at = await deploy(`${file.split("/").pop()}/${lib}.json`);
        for (const { start, length } of refs) {
          bytecode = `${bytecode.slice(0, 2 + start * 2)}${at.slice(2).toLowerCase()}${bytecode.slice(2 + (start + length) * 2)}` as Hex;
        }
      }
    }
    const hash = await deployer.deployContract({ abi: a.abi, bytecode, args });
    return (await wait(hash)).contractAddress!;
  };
  const write = async (w: Wallet, request: Record<string, unknown>) => wait(await w.writeContract(request as never));
  /** The gas the vault's validateUserOp used in a handleOps transaction, from anvil's call trace. */
  const validationGas = async (hash: Hex): Promise<bigint | undefined> => {
    type Frame = { to?: string; input?: string; gasUsed?: Hex; calls?: Frame[] };
    const trace = (await client.request({ method: "debug_traceTransaction" as never, params: [hash, { tracer: "callTracer" }] as never })) as Frame;
    const find = (f: Frame): Frame | undefined =>
      f.to?.toLowerCase() === d.vault.toLowerCase() && f.input?.startsWith("0x19822f7c") ? f : f.calls?.map(find).find(Boolean);
    const frame = find(trace);
    return frame?.gasUsed ? BigInt(frame.gasUsed) : undefined;
  };
  /** Runs a private action through the EntryPoint and records its gas and its time (estimate, sign, prove, submit). */
  const timed = async <T extends { transactionHash: Hex }>(step: string, action: () => Promise<T>): Promise<T> => {
    const start = Date.now();
    const result = await action();
    const seconds = (Date.now() - start) / 1000;
    const receipt = await client.getTransactionReceipt({ hash: result.transactionHash });
    report.push({ step, gas: receipt.gasUsed, validationGas: await validationGas(result.transactionHash), seconds });
    return result;
  };
  const newClient = () => {
    const c = new PrivacyClient(client, { vault: d.vault, entryPoint: d.entryPoint, deployBlock: 0n, appDomain: "localhost" }, circuit, directSubmitter(client, bundler, gas, d.entryPoint));
    // One prover for every client of the test, as subclients share theirs.
    (c as unknown as { prover: TransactProver }).prover = prover;
    return c;
  };
  const tokenBalance = (of: Address) => client.readContract({ address: d.token, abi: erc20Abi, functionName: "balanceOf", args: [of] });
  const spentOnChain = (nf: bigint) => client.readContract({ address: d.vault, abi: privateVaultAbi, functionName: "nullifierSpent", args: [nf] });

  beforeAll(async () => {
    execSync("forge build", { cwd: contractsDir, stdio: "ignore" });
    // BNB Chain's gas price, 0.05 gwei, as the base fee: the gas fee's ceiling (0.007 BNB) is sized for it.
    anvil = spawn("anvil", ["--port", String(port), "--silent", "--base-fee", "50000000"], { stdio: "ignore" });
    client = createPublicClient({ chain, transport: http(rpc) });
    for (let i = 0; i < 150; i++) {
      try {
        await client.getBlockNumber();
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    await client.request({ method: "anvil_setCode" as never, params: [MULTICALL3, AGGREGATE3_CODE] as never });
    await initHash();
    prover = await TransactProver.create(circuit, { aztecCdn: true });

    d.hasher = await deploy("Poseidon2Yul.sol/Poseidon2Yul_BN254.default.json");
    d.hasher4 = await deploy("Poseidon2Hash4.sol/Poseidon2Hash4.json");
    d.verifier = await deploy("TransactVerifier.sol/HonkVerifier.json");
    d.entryPoint = await deploy("EntryPoint.sol/EntryPoint.json");
    // Every private operation is priced with the SDK's default verification gas, at a price above anvil's base fee:
    // the vault refuses an operation whose gas fee is below its maximum cost, and the EntryPoint one that runs out. Its
    // preVerificationGas is the most the vault takes from an operation with a gas price (PreVerificationGasTooHigh).
    gas = {
      verificationGasLimit: DEFAULT_VERIFICATION_GAS,
      callGasLimit: PLAIN_CALL_GAS,
      preVerificationGas: MAX_PRE_VERIFICATION_GAS,
      maxFeePerGas: parseGwei("0.1"),
      maxPriorityFeePerGas: 0n,
    };
  }, 600_000);

  afterAll(async () => {
    if (report.length) {
      console.log(["", "step | gas used | validateUserOp gas | seconds", ...report.map((r) => `${r.step} | ${r.gas ?? "-"} | ${r.validationGas ?? "-"} | ${r.seconds?.toFixed(1) ?? "-"}`)].join("\n"));
    }
    await prover?.destroy();
    anvil?.kill();
  });

  it("deploys a fresh vault, configures it as ConfigureVault does and lists a token", async () => {
    const implementation = await deploy("PrivateVault.sol/PrivateVault.json", [VAULT_NAME, d.verifier, d.hasher, d.hasher4, d.entryPoint]);
    const me = deployer.account.address;
    // Exits above 10 BNB wait 24 hours; a shield takes at least 0.01 BNB, as script/Deploy.s.sol sets it.
    const init = encodeFunctionData({ abi: adminAbi, functionName: "initialize", args: [parseEther("10"), parseEther("50"), collector, me, me, me, parseEther("0.01")] });
    d.vault = await deploy("ERC1967Proxy.sol/ERC1967Proxy.default.json", [implementation, init]);
    // Until the gas fee's ceiling is set the vault refuses every operation that pays a gas fee.
    await write(deployer, { address: d.vault, abi: adminAbi, functionName: "setSwapLimits", args: [parseEther("100"), MAX_GAS_FEE] });
    await write(deployer, { address: d.vault, abi: adminAbi, functionName: "setTokenFeeRecipient", args: [team] });
    d.token = await deploy("MockTokens.sol/MockERC20.json");
    // Exits above 100 tokens wait 24 hours; 1,000 per window are paid at once.
    await write(deployer, { address: d.vault, abi: adminAbi, functionName: "listToken", args: [d.token, parseEther("100"), parseEther("1000")] });
    await write(deployer, { address: d.token, abi: mintAbi, functionName: "mint", args: [alice, parseEther("1000")] });

    aliceClient = newClient();
    bobClient = newClient();
    for (const [c, w] of [[aliceClient, aliceWallet], [bobClient, bobWallet]] as const) {
      await c.activate(w);
      await c.register(w);
      expect(await c.isRegistered(w.account.address)).toBe(true);
    }
    expect(await aliceClient.listedTokens()).toEqual([
      {
        address: getAddress(d.token),
        asset: BigInt(d.token),
        symbol: "MOCK",
        name: "Mock",
        decimals: 18,
        entriesPaused: false,
        largeExitThreshold: parseEther("100"),
        windowCap: parseEther("1000"),
        // A token is listed with no minimum shield.
        minShield: 0n,
      },
    ]);
    expect((await aliceClient.spendDomain()).name).toBe(VAULT_NAME);
    expect(await aliceClient.gasFeeCeiling()).toBe(MAX_GAS_FEE);
  }, 120_000);

  it("shields BNB and sends some privately; the receipt verifies", async () => {
    await aliceClient.shield(aliceWallet, parseEther("2"));
    await aliceClient.refresh(alice);
    const r = await timed("private BNB send (one note)", () => aliceClient.send(bob, parseEther("0.5")));
    expect(r).toMatchObject({ success: true, asset: 0n, sent: parseEther("0.5") });
    const a = await aliceClient.refresh(alice);
    expect(a.privateBalance).toBe(parseEther("1.5") - r.gasFee);
    expect(a.history.map((e) => [e.kind, e.asset])).toEqual([
      ["sent", 0n],
      ["shielded", 0n],
    ]);
    expect(a.history[0]).toMatchObject({ to: bob, paid: parseEther("0.5") });
    const receipt = a.history[0]!.receipt!;
    expect(await verifyPayment(client, d.vault, decodePaymentReceipt(encodePaymentReceipt(receipt, chain.id, d.vault)).receipt)).toMatchObject({
      valid: true,
      amount: parseEther("0.5"),
      asset: 0n,
    });
    const b = await bobClient.refresh(bob);
    expect(b.privateBalance).toBe(parseEther("0.5"));
    expect(b.history.map((e) => e.kind)).toEqual(["received"]);
    const bobNotes = (await scanNotes(client, d.vault, bobClient.keys!, 0n)).notes.filter((n) => n.asset === 0n && n.shares > 0n);
    expect(bobNotes).toHaveLength(1);
    bobNativeNote = nullifierOf(bobNotes[0]!);
  }, 300_000);

  it("shields BNB and the token", async () => {
    const before = (await aliceClient.refresh(alice)).privateBalance;
    const shieldNative = await aliceClient.shield(aliceWallet, parseEther("1"));
    report.push({ step: "shield BNB", gas: (await client.getTransactionReceipt({ hash: shieldNative })).gasUsed });
    const shieldToken = await aliceClient.shield(aliceWallet, parseEther("1000"), undefined, d.token);
    report.push({ step: "shieldToken (after its approve)", gas: (await client.getTransactionReceipt({ hash: shieldToken })).gasUsed });
    expect(await tokenBalance(d.vault)).toBe(parseEther("1000"));
    expect(await tokenBalance(alice)).toBe(0n);
    const a = await aliceClient.refresh(alice);
    expect(a.privateBalances).toEqual(new Map([[0n, before + parseEther("1")], [BigInt(d.token), parseEther("1000")]]));
    expect(a.history[0]).toMatchObject({ kind: "shielded", asset: BigInt(d.token), amount: parseEther("1000") });
    // A token cannot go to a private address, and an unlisted one is refused before any transaction.
    await expect(aliceClient.shield(aliceWallet, 1n, aliceClient.privateAddress(), d.token)).rejects.toThrow(/BNB only/);
    await expect(aliceClient.shield(aliceWallet, 1n, undefined, d.hasher)).rejects.toThrow(/does not list/);
  }, 120_000);

  it("sends the token privately, paying the gas from a BNB fee note", async () => {
    const before = (await aliceClient.refresh(alice)).privateBalance;
    const r = await timed("private token send (gas from a BNB fee note)", () => aliceClient.send(bob, parseEther("300"), d.token));
    expect(r.success).toBe(true);
    expect(r).toMatchObject({ asset: BigInt(d.token), sent: parseEther("300"), change: parseEther("700"), exit: 0n });
    expect(r.feeAmount).toBe(r.gasFee);
    const a = await aliceClient.refresh(alice);
    expect(a.privateBalances.get(BigInt(d.token))).toBe(parseEther("700"));
    expect(a.privateBalance).toBe(before - r.gasFee);
    const sent = at(a.history, 0);
    expect(sent).toMatchObject({ kind: "sent", asset: BigInt(d.token), amount: -parseEther("300"), gasFee: r.gasFee, to: bob });
    // The receipt names the token, survives its text form and verifies; the same opening claimed as BNB does not.
    expect(sent.receipt!.asset).toBe(BigInt(d.token));
    const text = encodePaymentReceipt(sent.receipt!, chain.id, d.vault);
    expect(await verifyPayment(client, d.vault, decodePaymentReceipt(text).receipt)).toMatchObject({ valid: true, amount: parseEther("300"), asset: BigInt(d.token) });
    expect((await verifyPayment(client, d.vault, { ...sent.receipt!, asset: undefined })).valid).toBe(false);
    const b = await bobClient.refresh(bob);
    expect(b.privateBalances.get(BigInt(d.token))).toBe(parseEther("300"));
    expect(b.history[0]).toMatchObject({ kind: "received", asset: BigInt(d.token), amount: parseEther("300") });
  }, 300_000);

  it("unshields the token at once below the threshold, the gas from Bob's BNB note", async () => {
    await bobClient.refresh(bob);
    const r = await timed("token unshield, paid at once", () => bobClient.unshield(parseEther("50"), carol, d.token));
    expect(r).toMatchObject({ success: true, exit: parseEther("50"), exitFee: parseEther("0.5"), net: parseEther("49.5"), held: false });
    expect(await tokenBalance(carol)).toBe(parseEther("49.5"));
    // Bob's only BNB note was the one Alice sent: the fee pair spent it.
    expect(await spentOnChain(bobNativeNote)).toBe(true);
    const b = await bobClient.refresh(bob);
    expect(b.privateBalance).toBe(parseEther("0.5") - r.gasFee);
    expect(b.privateBalances.get(BigInt(d.token))).toBe(parseEther("250"));
    expect(b.history[0]).toMatchObject({ kind: "unshielded", asset: BigInt(d.token), paid: parseEther("49.5"), exitFee: parseEther("0.5") });
    expect(at(b.history, 0).exit).toMatchObject({ asset: BigInt(d.token), state: "paid", recipient: carol });
  }, 300_000);

  it("sends BNB privately from several BNB notes, the gas from a BNB fee note as a token send", async () => {
    await aliceClient.refresh(alice);
    const r = await timed("private BNB send (gas from a BNB fee note)", () => aliceClient.send(bob, parseEther("0.2")));
    // Alice holds several BNB notes, so the send pays its gas from the fee pair: on-chain it looks like a token send.
    expect(r).toMatchObject({ success: true, asset: 0n, sent: parseEther("0.2"), exitAmount: 0n });
    expect(r.feeAmount).toBe(r.gasFee);
    const a = await aliceClient.refresh(alice);
    expect(a.history[0]).toMatchObject({ kind: "sent", asset: 0n, to: bob, paid: parseEther("0.2") });
    expect(await verifyPayment(client, d.vault, at(a.history, 0).receipt!)).toMatchObject({ valid: true, amount: parseEther("0.2") });
  }, 300_000);

  it("holds a token exit above the threshold for 24 hours, then pays it; the fee goes to the team in the token", async () => {
    await aliceClient.refresh(alice);
    expect(await aliceClient.exitQuote(parseEther("200"), d.token)).toMatchObject({ net: parseEther("198"), held: true, reason: "threshold" });
    const r = await timed("token unshield, held by the threshold", () => aliceClient.unshield(parseEther("200"), dave, d.token));
    expect(r).toMatchObject({ success: true, held: true, net: parseEther("198") });
    expect(await tokenBalance(dave)).toBe(0n);
    let a = await aliceClient.refresh(alice);
    expect(a.pendingExits).toEqual([expect.objectContaining({ id: r.exitId, asset: BigInt(d.token), amount: parseEther("198"), state: "held" })]);
    await expect(aliceClient.releaseExit(aliceWallet, r.exitId)).rejects.toThrow();

    await client.request({ method: "evm_increaseTime" as never, params: [DAY + 1] as never });
    await client.request({ method: "evm_mine" as never, params: [] as never });
    await aliceClient.releaseExit(aliceWallet, r.exitId);
    expect(await tokenBalance(dave)).toBe(parseEther("198"));
    a = await aliceClient.refresh(alice);
    expect(a.pendingExits).toEqual([]);
    expect(at(a.history, 0).exit!.state).toBe("paid");

    await write(deployer, { address: d.vault, abi: privateVaultAbi, functionName: "sweepTokenFees", args: [d.token] });
    expect(await tokenBalance(team)).toBe(parseEther("2.5")); // 1% of 50 and of 200
  }, 300_000);

  it("creates a payment link and claims it to a public address", async () => {
    await aliceClient.refresh(alice);
    const created = await timed("payment link created", () => aliceClient.createLink(parseEther("0.1")));
    const secret = parseLinkFragment(new URL(linkUrl("http://localhost", created.secret)).hash)!;
    expect(secret).toBe(created.secret);
    const a = await aliceClient.refresh(alice);
    expect(a.history[0]).toMatchObject({ kind: "link", asset: 0n, paid: parseEther("0.1") });

    const claimer = newClient();
    expect(await claimer.linkStatus(secret)).toMatchObject({ amount: parseEther("0.1"), funded: true, claimed: false });
    const before = await client.getBalance({ address: carol });
    const claimed = await timed("payment link claimed to an address", () => claimer.claimLink(secret, { address: carol }));
    expect(claimed.success).toBe(true);
    expect(claimed.net).toBe(exitFeeOf(parseEther("0.1") - claimed.gasFee).net);
    expect((await client.getBalance({ address: carol })) - before).toBe(claimed.net);
    expect(await claimer.linkStatus(secret)).toMatchObject({ amount: 0n, claimed: true });
  }, 300_000);

  it("unshields the token through the direct transact path, the fee pair empty", async () => {
    const keys = bobClient.keys!;
    const scan = await scanNotes(client, d.vault, keys, 0n);
    const token = BigInt(d.token);
    const notes = scan.notes.filter((n) => n.asset === token);
    expect(notes.map((n) => n.shares)).toEqual([parseEther("250")]);
    const change = newNote(keys.opk, parseEther("150"), token);
    const domain = await bobClient.spendDomain();
    const { tx, witness, typedData } = buildTransact({
      tree: scan.tree,
      asset: token,
      inputs: notes,
      outputs: [{ note: change, ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho: change.rho, r: change.r, shares: change.shares, asset: token })) }],
      exitAmount: parseEther("100"),
      ext: directExt(dave),
      walletKey: keys.walletKey,
      domain,
    });
    const start = Date.now();
    const proof = await prover.prove(withSignature(witness, await bobWallet.signTypedData(typedData)));
    // The vault no longer has a view of them: its verifier checks these very inputs when it spends below.
    expect(proof.publicInputs).toEqual(publicInputsOf(tx, domain));
    const receipt = await write(bobWallet, { address: d.vault, abi: privateVaultAbi, functionName: "transact", args: [tx, proof.proof] });
    report.push({ step: "token unshield, direct transact", gas: receipt.gasUsed, seconds: (Date.now() - start) / 1000 });
    expect(await tokenBalance(dave)).toBe(parseEther("198") + parseEther("99"));
    expect(await spentOnChain(nullifierOf(notes[0]!))).toBe(true);
    const b = await bobClient.refresh(bob);
    expect(b.privateBalances.get(token)).toBe(parseEther("150"));
    expect(b.history[0]).toMatchObject({ kind: "unshielded", asset: token, paid: parseEther("99") });
  }, 300_000);

  it("adds up: the notes the scanner finds are the vault's books, per asset", async () => {
    const a = await aliceClient.refresh(alice);
    const b = await bobClient.refresh(bob);
    const token = BigInt(d.token);
    const [backing, pending] = await Promise.all([
      client.readContract({ address: d.vault, abi: privateVaultAbi, functionName: "totalBacking" }),
      client.readContract({ address: d.vault, abi: privateVaultAbi, functionName: "pendingExitTotal" }),
    ]);
    // The link was emptied: every BNB note left is Alice's or Bob's.
    expect(a.privateBalance + b.privateBalance).toBe(backing);
    expect(pending).toBe(0n);
    const [tokenBacking, tokenPending, tokenFees] = await client.readContract({ address: d.vault, abi: privateVaultAbi, functionName: "tokenBook", args: [d.token] });
    expect(a.privateBalances.get(token)).toBe(parseEther("500"));
    expect(b.privateBalances.get(token)).toBe(parseEther("150"));
    expect(a.privateBalances.get(token)! + b.privateBalances.get(token)!).toBe(tokenBacking);
    expect(await tokenBalance(d.vault)).toBe(tokenBacking + tokenPending + tokenFees);
  }, 120_000);
});
