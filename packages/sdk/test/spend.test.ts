import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  ContractFunctionRevertedError,
  createWalletClient,
  decodeAbiParameters,
  encodeErrorResult,
  encodeAbiParameters,
  encodeEventTopics,
  getAddress,
  http,
  keccak256,
  pad,
  parseEther,
  toHex,
  zeroAddress,
  type Hex,
  type PublicClient,
} from "viem";
import { privateVaultAbi, venueAdapterAbi } from "../src/abi.js";
import { decodeSwapData, encodeSwapData, minOutFor, swapRefusalText } from "../src/swap.js";
import { exitFeeOf } from "../src/fees.js";
import { SWAP_CALL_GAS } from "../src/userop.js";
import { NOTE_CIPHERTEXT_LENGTH } from "../src/encryption.js";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient, selectNotes, type Submitter } from "../src/client.js";
import { initHash } from "../src/hash.js";
import { keysFromSeed } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { commitmentOf, newNote, nullifierOf, type OwnedNote } from "../src/note.js";
import { TRANSACTION_ABI, type Transaction } from "../src/transaction.js";
import { MAX_PRE_VERIFICATION_GAS, maxGasCost, type GasParams, type PackedUserOperation } from "../src/userop.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { at } from "./helpers.js";
import { addMulticall } from "./client-fakes.js";

const VAULT = "0x00000000000000000000000000000000000000aa";
const ADAPTER = "0x00000000000000000000000000000000000000ad";
const OTHER_ADAPTER = "0x00000000000000000000000000000000000000ae";
/** An upgradeable adapter (an ERC-1967 proxy, as the DEX's), in lower case: its checksummed form differs. */
const DEX_ADAPTER = "0x5fbdb2315678afecb367f032d93f642f64180aa3";
const DEX_IMPLEMENTATION = getAddress("0xe7f1725e7734ce288f8367e1bb143e90bb3f0512");
const OTHER_IMPLEMENTATION = getAddress("0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0");
const DAVE = getAddress("0x00000000000000000000000000000000000000dd");
const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const PRICE = { maxFeePerGas: 150_000_000n, maxPriorityFeePerGas: 1_000n };
const PVG = 245_678n;
const NULLIFIER_ALREADY_SPENT = keccak256(toHex("NullifierAlreadySpent()")).slice(0, 10);

beforeAll(async () => {
  await initHash();
});

const TOKEN = getAddress("0x0000000000000000000000000000000000007e57");
const NOW = 1_800_000_000n;
const ROUTER = getAddress("0x00000000000000000000000000000000000000fe");

/** The terminal as the fake vault reports it, for the tests of private swaps. Reset before each test. */
const swapDefaults = () => ({
  router: ROUTER as string,
  paused: false,
  vaultPaused: false,
  maxSwapIn: parseEther("100"),
  /** What the submitter proposes as preVerificationGas. */
  preVerificationGas: PVG,
  maxGasFee: parseEther("0.05"),
  rateBps: 10_000n,
  end: "settled" as "settled" | "refunded" | undefined,
  entriesPaused: false,
  /** The submitter reports the operation with no receipt logs (a submitter that has none). */
  noLogs: false,
  logsFrom: undefined as string | undefined,
  /** Receipts asked of the RPC: a swap's end must come from the submitter's receipt logs, never from these. */
  receiptsAsked: 0,
  blockTime: NOW,
  adapterRateBps: 10_000n,
  /** The adapters refuse a buy's quote as one reaching the curve's graduation (FlapAdapter's WouldGraduate). */
  graduates: false,
  quotedAt: [] as string[],
  /** The adapter the router trades a token through. */
  routerAdapter: ADAPTER as string,
  maxFeePerGas: undefined as bigint | undefined,
  /** Nullifiers the vault marks spent, whatever the scan says. */
  chainSpent: new Set<bigint>(),
  /** The chain's head: each getBlockNumber moves it on, as blocks keep coming while a quote is read. */
  head: 100n,
  /** Each adapter's ERC-1967 implementation slot, by lower-case address; an adapter missing here holds zero. */
  slots: { [DEX_ADAPTER]: pad(DEX_IMPLEMENTATION) } as Record<string, Hex | undefined>,
  slotFails: false,
  /** What was read and at which block (undefined: the latest). */
  readAt: [] as [string, bigint | undefined][],
});
let swapState = swapDefaults();
beforeEach(() => {
  swapState = swapDefaults();
});

/** The id of the last operation sent: its first nullifier. */
function lastId(sent: { op: PackedUserOperation }[]): bigint {
  const tx = decodeAbiParameters([TRANSACTION_ABI, { type: "bytes" }], sent.at(-1)!.op.signature)[0] as unknown as Transaction;
  return tx.nullifiers[0];
}

/** The event a swap's end leaves in the transaction's logs. */
function swapEndLog(end: "settled" | "refunded", _nonce: bigint, id: bigint) {
  const settled = end === "settled";
  return {
    address: VAULT,
    data: encodeAbiParameters([{ type: "uint256" }], [settled ? 777n : 888n]),
    topics: encodeEventTopics({
      abi: privateVaultAbi,
      eventName: settled ? "SwapSettled" : "SwapRefunded",
      args: { id, index: 12n, [settled ? "assetOut" : "assetIn"]: TOKEN } as never,
    }),
    blockNumber: 1n,
    logIndex: 0,
    transactionHash: `0x${"11".repeat(32)}`,
    transactionIndex: 0,
    blockHash: `0x${"22".repeat(32)}`,
    removed: false,
  };
}

/** The token's limits and window as the fake vault reports them. */
interface TokenState {
  threshold: bigint;
  windowCap: bigint;
  windowStart: bigint;
  windowOut: bigint;
}

/**
 * A client with notes of the given amounts (BNB, or the token), a fake chain, a prover that only records, and a
 * bundler that records.
 */
function setup(amount: bigint | { asset: bigint; shares: bigint }[], threshold = parseEther("1000"), token: TokenState = { threshold: 10n ** 30n, windowCap: 10n ** 30n, windowStart: 0n, windowOut: 0n }, deployment: { adapter?: `0x${string}`; adapters?: `0x${string}`[]; adapterImplementations?: Record<string, `0x${string}`> } = {}) {
  const publicClient = addMulticall({
    chain: { id: 56 },
    getBlock: async () => ({ timestamp: swapState.blockTime }),
    getBlockNumber: async () => swapState.head++,
    // Dave's registration, the only one: recipients' keys come from these events, never from keysOf.
    getLogs: async ({ events, fromBlock, toBlock }: { events: { name: string }[]; fromBlock: bigint; toBlock: bigint }) =>
      events.some((e) => e.name === "KeysRegistered") && fromBlock <= 1n && toBlock >= 1n
        ? [{ eventName: "KeysRegistered", args: { owner: DAVE, opk: 123n, viewKey: `0x${"22".repeat(32)}` }, blockNumber: 1n, logIndex: 0, transactionHash: `0x${"01".repeat(32)}` }]
        : [],
    getStorageAt: async ({ address, slot, blockNumber }: { address: string; slot: Hex; blockNumber?: bigint }) => {
      swapState.readAt.push([`slot ${address.toLowerCase()}`, blockNumber]);
      if (slot !== "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc") throw new Error(`unexpected slot ${slot}`);
      if (swapState.slotFails) throw new Error("HTTP request failed");
      return address.toLowerCase() in swapState.slots ? swapState.slots[address.toLowerCase()] : pad("0x00");
    },
    readContract: async ({ functionName, args, blockNumber }: { functionName: string; args?: unknown[]; blockNumber?: bigint }) => {
      swapState.readAt.push([functionName, blockNumber]);
      if (functionName === "eip712Domain") return ["0x0f", "stealth", "1", 56n, VAULT, `0x${"00".repeat(32)}`, []];
      if (functionName === "largeExitThreshold") return threshold;
      if (functionName === "nativeWindow") return [0n, 0n, 10n ** 30n];
      if (functionName === "tokenConfig") return [true, false, token.threshold, token.windowCap, 0n];
      if (functionName === "tokenBook") return [0n, 0n, 0n, token.windowStart, token.windowOut, 0n];
      if (functionName === "swapState") return [swapState.router, swapState.paused, swapState.maxSwapIn, 0n, swapState.maxGasFee];
      if (functionName === "paused") return swapState.vaultPaused;
      if (functionName === "entriesPaused") return swapState.entriesPaused;
      if (functionName === "adapterOf") return swapState.routerAdapter;
      // The scanned tree's root is the current one.
      if (functionName === "isKnownRoot") return true;
      if (functionName === "isFinalRoot") return false;
      if (functionName === "rootReplacedAt") return 0n;
      throw new Error(`unexpected read ${functionName}`);
    },
    // The router's quote: the pool pays `rate` of the input.
    simulateContract: async ({ address, args, blockNumber }: { address: string; args: [string, bigint, string] | [string, boolean, bigint]; blockNumber?: bigint }) => {
      swapState.readAt.push([`quote ${address.toLowerCase()}`, blockNumber]);
      if (!swapState.quotedAt.includes(address)) swapState.quotedAt.push(address);
      if (address === ADAPTER || address === OTHER_ADAPTER || address.toLowerCase() === DEX_ADAPTER) {
        if (swapState.graduates && args[1] === true)
          throw new ContractFunctionRevertedError({ abi: venueAdapterAbi, functionName: "quote", data: encodeErrorResult({ abi: venueAdapterAbi, errorName: "WouldGraduate", args: [1n, 1n] }) });
        return { result: ((args[2] as bigint) * swapState.adapterRateBps) / 10_000n };
      }
      return { result: ((args[1] as bigint) * swapState.rateBps) / 10_000n };
    },
    getTransactionReceipt: async () => {
      swapState.receiptsAsked++;
      throw new Error("the receipt of the user's own transaction must not be asked of the RPC");
    },
  }, { head: () => swapState.head++, time: () => swapState.blockTime }) as unknown as PublicClient;
  const estimated: GasParams[] = [];
  const sent: { op: PackedUserOperation; gas: GasParams }[] = [];
  const submitter: Submitter = {
    gasPrice: async () => ({ ...PRICE, ...(swapState.maxFeePerGas ? { maxFeePerGas: swapState.maxFeePerGas } : {}) }),
    estimate: async (op, provisional) => {
      estimated.push(provisional);
      // The vault refuses a nullifier it already marks spent, in validation: the bundler reports the revert.
      if (txOf(op).nullifiers.some((nf) => swapState.chainSpent.has(nf))) {
        throw new Error(`bundler eth_estimateUserOperationGas: UserOperation reverted during simulation with reason: ${NULLIFIER_ALREADY_SPENT}`);
      }
      return { verificationGasLimit: 5_000_000n, callGasLimit: provisional.callGasLimit, preVerificationGas: swapState.preVerificationGas };
    },
    send: async (op, gas) => {
      // The bundler simulates the operation before it takes it: the vault refuses a nullifier it marks spent.
      if (txOf(op).nullifiers.some((nf) => swapState.chainSpent.has(nf))) {
        throw new Error(`bundler eth_sendUserOperation: UserOperation reverted during simulation with reason: AA23 reverted ${NULLIFIER_ALREADY_SPENT}`);
      }
      sent.push({ op, gas });
      // The bundler's receipt carries the transaction's logs: a swap's end, by its id, when the swap ended.
      const logs = swapState.end ? [swapEndLog(swapState.end, BigInt(op.nonce >> 64n), lastId(sent))] : [];
      return {
        transactionHash: `0x${"11".repeat(32)}` as Hex,
        success: true,
        ...(!swapState.noLogs && { logs: (swapState.logsFrom ? logs.map((l) => ({ ...l, address: swapState.logsFrom as Hex })) : logs) as never }),
      };
    },
  };
  const client = new PrivacyClient(publicClient, { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost", ...deployment }, {} as never, submitter);
  const keys = keysFromSeed(new Uint8Array(32).fill(3), walletKeyFromPublicKey(account.publicKey));
  const tree = new MerkleTree();
  const notes: OwnedNote[] = (typeof amount === "bigint" ? [{ asset: 0n, shares: amount }] : amount).map(({ asset, shares }) => {
    const note: OwnedNote = { ...newNote(keys.opk, shares, asset), index: 0, tree: 0, nk: keys.nk };
    note.index = tree.insert(commitmentOf(note));
    tree.insert(0n);
    return note;
  });
  const native = notes.filter((n) => n.asset === 0n).reduce((a, n) => a + n.shares, 0n);
  const proved: Record<string, unknown>[] = [];
  Object.assign(client, {
    keys,
    wallet: createWalletClient({ account, transport: http("http://127.0.0.1:1") }),
    scan: { tree, trees: [tree], notes, balance: native, balances: new Map([[0n, native]]), history: [] },
    prover: { prove: async (w: Record<string, unknown>) => (proved.push(w), { proof: "0x1234" }) },
  });
  const txOf = (op: PackedUserOperation) => decodeAbiParameters([TRANSACTION_ABI, { type: "bytes" }], op.signature)[0] as unknown as Transaction;
  return { client, estimated, sent, proved, txOf, notes };
}

describe("a private swap", () => {
  const nativeAndToken = [
    { asset: 0n, shares: parseEther("10") },
    { asset: BigInt(TOKEN), shares: parseEther("1000") },
  ];
  const buy = { assetOut: TOKEN, amountIn: parseEther("1"), slippageBps: 300 };
  const sell = { assetIn: TOKEN, amountIn: parseEther("100"), slippageBps: 300 };

  it("quotes the fee on the input, what comes out and the price's move", async () => {
    const { client } = setup(parseEther("10"));
    swapState.rateBps = 20_000n;
    const q = await client.quoteSwap(0n, parseEther("1"), TOKEN);
    expect(q).toMatchObject({ assetIn: 0n, assetOut: BigInt(TOKEN), amountIn: parseEther("1"), fee: parseEther("0.01"), swapped: parseEther("0.99") });
    expect(q.out).toBe(parseEther("1.98"));
    expect(q.priceImpactBps).toBe(0);
    expect(q.gasFee).toBeGreaterThan(0n);
  });

  it("buys: the vault is the recipient, and the order follows the minimum call gas in ext.data", async () => {
    const { client, sent, proved, txOf } = setup(parseEther("10"));
    const r = await client.privateSwap(buy);
    expect(proved).toHaveLength(1);
    const { op, gas } = at(sent, 0);
    const tx = txOf(op);
    expect(gas.callGasLimit).toBe(SWAP_CALL_GAS);
    expect(tx.ext.recipient).toBe(getAddress(VAULT));
    expect(tx.ext.caller).toBe(getAddress(VAULT));
    expect(tx.exitAsset).toBe(zeroAddress);
    // With one note and none to spare, the gas comes from the main pair too.
    expect(tx.exitAmount).toBe(parseEther("1") + tx.ext.gasFee);
    expect(tx.feeAmount).toBe(0n);

    const { minCallGasLimit, order } = decodeSwapData(tx.ext.data);
    expect(minCallGasLimit).toBe(SWAP_CALL_GAS);
    expect(order.assetOut).toBe(TOKEN);
    // A par pool: 0.99 out of 1 after the fee, less 3%.
    expect(order.minOut).toBe((parseEther("0.99") * 97n) / 100n);
    expect(order.deadline).toBe(Number(NOW) + 600);
    expect((order.ciphertext.length - 2) / 2).toBe(NOTE_CIPHERTEXT_LENGTH);
    expect(tx.ext.data).toBe(encodeSwapData(SWAP_CALL_GAS, order));

    expect(r).toMatchObject({ state: "settled", noteAmount: 777n, noteAsset: BigInt(TOKEN), minOut: order.minOut, deadline: order.deadline, held: false });
    expect(r.exitId).toBe(tx.nullifiers[0]);
  });

  it("pays a buy's gas from a spare BNB note when there is one, as a private send does", async () => {
    const { client, sent, txOf } = setup([
      { asset: 0n, shares: parseEther("10") },
      { asset: 0n, shares: parseEther("0.5") },
    ]);
    await client.privateSwap(buy);
    const tx = txOf(at(sent, 0).op);
    expect(tx.exitAmount).toBe(parseEther("1"));
    expect(tx.feeAmount).toBe(tx.ext.gasFee);
  });

  it("sells: the token leaves the main pair, the gas a BNB note, and the order asks for BNB", async () => {
    const { client, sent, txOf } = setup(nativeAndToken);
    const r = await client.privateSwap(sell);
    const tx = txOf(at(sent, 0).op);
    expect(tx.exitAsset).toBe(TOKEN);
    expect(tx.exitAmount).toBe(parseEther("100"));
    expect(tx.feeAmount).toBe(tx.ext.gasFee);
    expect(tx.ext.recipient).toBe(getAddress(VAULT));
    const { order } = decodeSwapData(tx.ext.data);
    expect(order.assetOut).toBe(zeroAddress);
    expect(order.minOut).toBe((parseEther("99") * 97n) / 100n);
    expect(r.change).toBe(parseEther("900"));
  });

  it("reports a refund, whose note is the whole input", async () => {
    const { client } = setup(parseEther("10"));
    swapState.end = "refunded";
    const r = await client.privateSwap(buy);
    expect(r).toMatchObject({ state: "refunded", noteAmount: 888n });
  });

  it("reports a swap with no end in its transaction as pending, for a refund after its deadline", async () => {
    const { client } = setup(parseEther("10"));
    swapState.end = undefined;
    const r = await client.privateSwap(buy);
    expect(r.state).toBe("pending");
    expect(r.noteAmount).toBeUndefined();
  });

  it("takes the user's slippage and deadline", async () => {
    const { client, sent, txOf } = setup(parseEther("10"));
    await client.privateSwap({ ...buy, slippageBps: 100, deadlineSeconds: 60 });
    const { order } = decodeSwapData(txOf(at(sent, 0).op).ext.data);
    expect(order.minOut).toBe((parseEther("0.99") * 99n) / 100n);
    expect(order.deadline).toBe(Number(NOW) + 60);
  });

  // What the user saw is what binds: a re-quote at the click must not choose another minimum.
  it("binds the minimum it is given, and does not choose another from a later quote", async () => {
    const { client, sent, txOf } = setup(parseEther("10"));
    swapState.rateBps = 9_000n; // the pool moved a little since the screen's quote, but not past the minimum
    await client.privateSwap({ ...buy, minOut: parseEther("0.5") });
    expect(decodeSwapData(txOf(at(sent, 0).op).ext.data).order.minOut).toBe(parseEther("0.5"));
  });

  it("stops before anything is signed when the pool has already moved past the minimum shown", async () => {
    const { client, sent, proved } = setup(parseEther("10"));
    await expect(client.privateSwap({ ...buy, minOut: parseEther("2") })).rejects.toThrow(/price moved/i);
    expect(sent).toHaveLength(0);
    expect(proved).toHaveLength(0);
  });

  // The latest block the client read may be old (a lagging RPC): a deadline from it could already be past.
  it("counts the deadline from now, even when the latest block is old", async () => {
    const { client, sent, txOf } = setup(parseEther("10"));
    const wall = BigInt(Math.floor(Date.now() / 1000));
    swapState.blockTime = wall - 3_600n;
    await client.privateSwap(buy);
    expect(BigInt(decodeSwapData(txOf(at(sent, 0).op).ext.data).order.deadline)).toBeGreaterThanOrEqual(wall + 600n);
  });

  it("says when entries are closed, instead of spending gas on a certain refund", async () => {
    const { client, sent } = setup(parseEther("10"));
    swapState.entriesPaused = true;
    await expect(client.privateSwap(buy)).rejects.toThrow(/closed/i);
    expect(sent).toHaveLength(0);
  });

  // The receipt of the user's own transaction, asked of the RPC, told it which operation was the user's.
  it("reads how the swap ended from the submitter's receipt logs, and never asks the RPC for the receipt", async () => {
    const { client } = setup(parseEther("10"));
    const r = await client.privateSwap(buy);
    expect(r.state).toBe("settled");
    swapState.end = "refunded";
    expect((await setup(parseEther("10")).client.privateSwap(buy)).state).toBe("refunded");
    expect(swapState.receiptsAsked).toBe(0);
  });

  it("says it does not know yet when the submitter gives no receipt logs, and does not throw", async () => {
    const { client } = setup(parseEther("10"));
    swapState.noLogs = true;
    const r = await client.privateSwap(buy);
    expect(r.state).toBe("unknown");
    expect(r.transactionHash).toBeDefined();
    expect(swapState.receiptsAsked).toBe(0);
  });

  it("reads a swap's end only from the vault's own logs", async () => {
    const { client } = setup(parseEther("10"));
    swapState.logsFrom = getAddress("0x00000000000000000000000000000000000000ee");
    const r = await client.privateSwap(buy);
    expect(r.state).toBe("pending");
  });

  // A router upgraded to pay only the minimum could also quote low: then its own quote would set the minimum.
  it("reads the quote from the pinned adapter, not from the router", async () => {
    const { client, sent, txOf } = setup(parseEther("10"), undefined, undefined, { adapter: ADAPTER });
    swapState.adapterRateBps = 20_000n;
    await client.privateSwap(buy);
    const { fee, net } = exitFeeOf(buy.amountIn);
    expect(fee + net).toBe(buy.amountIn);
    expect(decodeSwapData(txOf(at(sent, 0).op).ext.data).order.minOut).toBe(minOutFor(net * 2n, 300));
    expect(swapState.quotedAt).toEqual([ADAPTER]);
  });

  it("reads the quote from the pinned adapter the router trades through, among several", async () => {
    const { client } = setup(parseEther("10"), undefined, undefined, { adapters: [ADAPTER, OTHER_ADAPTER] });
    swapState.routerAdapter = OTHER_ADAPTER;
    await client.privateSwap(buy);
    expect(swapState.quotedAt).toEqual([OTHER_ADAPTER]);
  });

  // FlapAdapter refuses to quote a buy on a launch's curve that would reach the graduation (the curve would fill it in
  // part): the quote and the swap say so in words, and nothing is signed.
  it("names a buy that would reach the curve's graduation, and signs nothing", async () => {
    const { client, sent, proved } = setup(nativeAndToken, undefined, undefined, { adapter: ADAPTER });
    swapState.graduates = true;
    await expect(client.quoteSwap(0n, parseEther("1"), TOKEN)).rejects.toThrow(swapRefusalText("would-graduate"));
    await expect(client.privateSwap(buy)).rejects.toThrow(swapRefusalText("would-graduate"));
    expect(sent).toHaveLength(0);
    expect(proved).toHaveLength(0);
    // A sale is quoted as before.
    await expect(client.quoteSwap(TOKEN, parseEther("100"), 0n)).resolves.toMatchObject({ assetOut: 0n });
  });

  it("refuses a swap the router would send through an adapter that is not pinned", async () => {
    const { client, sent, proved } = setup(parseEther("10"), undefined, undefined, { adapters: [ADAPTER] });
    swapState.routerAdapter = OTHER_ADAPTER;
    await expect(client.privateSwap(buy)).rejects.toThrow(/cannot quote this token's launchpad/i);
    expect(sent).toHaveLength(0);
    expect(proved).toHaveLength(0);
    expect(swapState.quotedAt).toEqual([]);
  });

  // An upgradeable adapter's owner can change its code under the same address: the app trusts only the code it pins.
  describe("through an upgradeable adapter", () => {
    const pinned: { adapters: `0x${string}`[]; adapterImplementations: Record<string, `0x${string}`> } = { adapters: [ADAPTER, DEX_ADAPTER], adapterImplementations: { [DEX_ADAPTER]: DEX_IMPLEMENTATION } };
    const refused = async (message: RegExp, deployment = pinned, order: typeof buy | typeof sell = buy) => {
      const { client, sent, proved } = setup(nativeAndToken, undefined, undefined, deployment);
      swapState.routerAdapter = getAddress(DEX_ADAPTER);
      await expect(client.privateSwap(order)).rejects.toThrow(message);
      expect(sent).toHaveLength(0);
      expect(proved).toHaveLength(0);
      // The adapter's code is read beside the quotes, at the same block: a quote read from code that is not the pinned one
      // is thrown away, and nothing is signed.
    };
    const upgraded = /runs code this app has not checked/;

    it("quotes while it runs the pinned implementation, reading everything at one block", async () => {
      const { client, sent } = setup(nativeAndToken, undefined, undefined, pinned);
      swapState.routerAdapter = getAddress(DEX_ADAPTER);
      await client.quoteSwap(0n, parseEther("1"), TOKEN);
      expect(swapState.quotedAt).toEqual([DEX_ADAPTER]);
      // The router, the adapter it trades through, that adapter's code and both quotes: one block, the head when asked.
      const reads = swapState.readAt.filter(([what]) => what !== "paused" && what !== "entriesPaused");
      expect(reads.map(([what]) => what)).toEqual(["swapState", "adapterOf", `slot ${DEX_ADAPTER}`, `quote ${DEX_ADAPTER}`, `quote ${DEX_ADAPTER}`]);
      expect(new Set(reads.map(([, at]) => at))).toEqual(new Set([100n]));
      await client.privateSwap(buy);
      expect(sent).toHaveLength(1);
    });

    // The router the last quote found rides in the swap's first eth_call: the adapter it trades through is read at that
    // block with the router itself, and the quotes and the adapter's code at that block next. Two rounds.
    it("reads the router, the adapter it trades through, its code and both quotes at one block, in two rounds", async () => {
      const { client, sent } = setup(nativeAndToken, undefined, undefined, pinned);
      swapState.routerAdapter = getAddress(DEX_ADAPTER);
      await client.quoteSwap(0n, parseEther("1"), TOKEN);
      swapState.readAt = [];
      const head = swapState.head;
      await client.privateSwap(buy);
      expect(sent).toHaveLength(1);
      const before = swapState.readAt.filter(([what]) => ["swapState", "adapterOf"].includes(what) || what.startsWith("slot") || what.startsWith("quote"));
      expect(before.map(([what]) => what)).toEqual(["swapState", "adapterOf", `slot ${DEX_ADAPTER}`, `quote ${DEX_ADAPTER}`, `quote ${DEX_ADAPTER}`]);
      expect(new Set(before.map(([, at]) => at))).toEqual(new Set([head]));
    });

    it("is refused, buying or selling, once its proxy points to another implementation", async () => {
      swapState.slots = { [DEX_ADAPTER]: pad(OTHER_IMPLEMENTATION) };
      await refused(upgraded);
      swapState.slots = { [DEX_ADAPTER]: pad(OTHER_IMPLEMENTATION) };
      await refused(upgraded, pinned, sell);
    });

    it("is refused when its slot holds nothing", async () => {
      swapState.slots = { [DEX_ADAPTER]: undefined };
      await refused(/could not check the code/);
    });

    it("is refused, not let through, when its implementation cannot be read", async () => {
      swapState.slotFails = true;
      await refused(/could not check the code/);
    });

    it("matches a checksummed key to a lower-case pin, and a lower-case key to a checksummed one", async () => {
      swapState.slots = { [DEX_ADAPTER]: pad(OTHER_IMPLEMENTATION) };
      await refused(upgraded, { adapters: [ADAPTER, DEX_ADAPTER], adapterImplementations: { [getAddress(DEX_ADAPTER)]: DEX_IMPLEMENTATION } });
      swapState.slots = { [DEX_ADAPTER]: pad(OTHER_IMPLEMENTATION) };
      await refused(upgraded, { adapters: [ADAPTER, getAddress(DEX_ADAPTER)], adapterImplementations: { [DEX_ADAPTER]: DEX_IMPLEMENTATION } });
    });

    it("compares the implementation in any case", async () => {
      const { client } = setup(nativeAndToken, undefined, undefined, { adapters: [DEX_ADAPTER], adapterImplementations: { [DEX_ADAPTER]: DEX_IMPLEMENTATION.toLowerCase() as `0x${string}` } });
      swapState.routerAdapter = DEX_ADAPTER;
      await client.quoteSwap(0n, parseEther("1"), TOKEN);
      expect(swapState.quotedAt).toEqual([DEX_ADAPTER]);
    });

    it("is refused when its pin is not an address, or two keys for it disagree", async () => {
      await refused(upgraded, { adapters: [DEX_ADAPTER], adapterImplementations: { [DEX_ADAPTER]: "0x1234" } });
      await refused(upgraded, {
        adapters: [DEX_ADAPTER],
        adapterImplementations: { [DEX_ADAPTER]: DEX_IMPLEMENTATION, [getAddress(DEX_ADAPTER)]: OTHER_IMPLEMENTATION },
      });
    });

    it("leaves an adapter without a pin as it was: no slot read, the same quote", async () => {
      const { client } = setup(nativeAndToken, undefined, undefined, pinned);
      swapState.slots = {};
      await client.quoteSwap(0n, parseEther("1"), TOKEN);
      expect(swapState.quotedAt).toEqual([ADAPTER]);
      expect(swapState.readAt.some(([what]) => what.startsWith("slot"))).toBe(false);
    });
  });

  it("refuses a gas fee above the vault's ceiling before anything is proved", async () => {
    const { client, sent, proved } = setup(parseEther("10"));
    swapState.maxFeePerGas = 100_000_000_000n;
    await expect(client.privateSwap(buy)).rejects.toThrow(/too expensive/i);
    expect(sent).toHaveLength(0);
    expect(proved).toHaveLength(0);
  });

  // A bug seen on 2026-11-25: a sale right after another operation picked the BNB note that operation had just spent,
  // since the events read lagged the chain, and the bundler refused it with NullifierAlreadySpent. The bundler's gas
  // estimate used to catch it, before anything was signed, as it carried the spend's real nullifiers; it no longer does
  // (it carries random ones, so that the bundler sees no note of a spend the user may abandon). The protection is now
  // the client's own: right before the wallet is asked, the spend's notes are checked against the latest read of the
  // events, and against the notes the client's own confirmed operations spent. The vault is never asked about a note.
  describe("when a note the spend picked is spent, and the events it was planned from do not show it", () => {
    /** Counts the wallet's signatures. */
    function counting(client: PrivacyClient) {
      const c = client as unknown as { wallet: { signTypedData: (a: never) => Promise<Hex> } };
      let signatures = 0;
      const sign = c.wallet.signTypedData.bind(c.wallet);
      c.wallet = { ...c.wallet, signTypedData: async (a: never) => (signatures++, sign(a)) };
      return () => signatures;
    }

    function lagging() {
      const notes = [...nativeAndToken, { asset: 0n, shares: parseEther("0.5") }];
      const s = setup(notes);
      const stale = s.notes.find((n) => n.asset === 0n && n.shares === parseEther("0.5"))!;
      swapState.chainSpent.add(nullifierOf(stale));
      const behindScan = (s.client as unknown as { scan: { notes: OwnedNote[] } }).scan;
      const showSpend = () => Object.assign(s.client, { scan: { ...behindScan, notes: behindScan.notes.filter((n) => n !== stale) } });
      let rescans = 0;
      // The events read again: they show the spend, or (`behind`, a node behind) still list the note.
      const rescanned = (behind: boolean) =>
        Object.assign(s.client, {
          rescan: async () => {
            rescans++;
            if (behind) Object.assign(s.client, { scan: behindScan });
            else showSpend();
          },
        });
      // A read of the events that lands while the spend is prepared (the app's `refresh`, say) and shows the spend.
      const readWhilePreparing = () => {
        const estimate = s.client.submitter.estimate;
        Object.assign(s.client.submitter, {
          estimate: async (...a: Parameters<typeof estimate>) => {
            showSpend();
            return estimate(...a);
          },
        });
      };
      return { ...s, stale, rescanned, readWhilePreparing, rescans: () => rescans, signatures: counting(s.client) };
    }

    it("does not ask the wallet to sign it once the latest read shows it spent: reads the events again and tries once more, without it", async () => {
      const { client, sent, txOf, stale, notes, rescanned, readWhilePreparing, rescans, signatures } = lagging();
      rescanned(false);
      readWhilePreparing();
      await client.privateSwap(sell);
      expect(rescans()).toBe(1);
      expect(signatures()).toBe(1);
      expect(sent).toHaveLength(1);
      const tx = txOf(at(sent, 0).op);
      expect(tx.nullifiers).not.toContain(nullifierOf(stale));
      expect(tx.nullifiers).toContain(nullifierOf(notes.find((n) => n.asset === 0n && n.shares === parseEther("10"))!));
    });

    it("tries only once more, and says why, when the events read again still list it", async () => {
      const { client, sent, rescanned, readWhilePreparing, rescans, signatures } = lagging();
      rescanned(true);
      readWhilePreparing();
      await expect(client.privateSwap(sell)).rejects.toThrow(/spent a moment ago/);
      expect(rescans()).toBe(1);
      expect(signatures()).toBe(0);
      expect(sent).toHaveLength(0);
    });

    it("signs once and builds nothing again when no read shows it: the bundler's refusal of the send ends it, and says why", async () => {
      const { client, sent, rescanned, rescans, signatures } = lagging();
      rescanned(true);
      await expect(client.privateSwap(sell)).rejects.toThrow(/spent already.*history/);
      // The one read after the refused send, to tell whether the operation landed.
      expect(rescans()).toBe(1);
      expect(signatures()).toBe(1);
      expect(sent).toHaveLength(0);
    });

    it("never asks the vault whether a note is spent", async () => {
      const { client, rescanned, readWhilePreparing } = lagging();
      rescanned(false);
      readWhilePreparing();
      await client.privateSwap(sell);
      expect(swapState.readAt.map(([what]) => what)).not.toContain("nullifierSpent");
    });

    it("never picks again, while the events still list them, the notes its own confirmed operation spent", async () => {
      const { client, sent } = setup([
        { asset: 0n, shares: parseEther("10") },
        { asset: 0n, shares: parseEther("10") },
      ]);
      const signatures = counting(client);
      await client.unshield(parseEther("5"), DAVE);
      // The scan is not read again: it still lists both notes, which the first exit spent. Nothing else to spend.
      await expect(client.unshield(parseEther("5"), DAVE)).rejects.toThrow();
      expect(signatures()).toBe(1);
      expect(sent).toHaveLength(1);
    });
  });

  it("uses a fresh note for each swap", async () => {
    // Notes enough for two swaps: the second never spends the notes the first one did.
    const { client, sent, txOf } = setup(Array.from({ length: 4 }, () => ({ asset: 0n, shares: parseEther("10") })));
    await client.privateSwap(buy);
    const first = decodeSwapData(txOf(at(sent, 0).op).ext.data).order;
    await client.privateSwap(buy);
    const second = decodeSwapData(txOf(at(sent, 1).op).ext.data).order;
    expect(second.stub).not.toBe(first.stub);
    expect(second.ciphertext).not.toBe(first.ciphertext);
  });

  describe("is refused before anything is signed", () => {
    const refused = async (message: RegExp, change: () => void, order: { assetIn?: `0x${string}`; assetOut?: `0x${string}`; amountIn: bigint; slippageBps: number } = buy, notes: bigint | typeof nativeAndToken = nativeAndToken, tokenState?: TokenState) => {
      const { client, sent, proved } = setup(notes, parseEther("1000"), tokenState);
      change();
      await expect(client.privateSwap(order)).rejects.toThrow(message);
      expect(sent).toHaveLength(0);
      expect(proved).toHaveLength(0);
    };

    it("while no router is named", () => refused(/not open/, () => (swapState.router = zeroAddress)));
    it("while swaps are paused", () => refused(/paused/, () => (swapState.paused = true)));
    it("while the vault is paused", () => refused(/paused/, () => (swapState.vaultPaused = true)));
    it("above the most BNB per swap", () => refused(/above the most/, () => (swapState.maxSwapIn = parseEther("0.5"))));
    it("token to token", () => refused(/from BNB to a token/, () => {}, { assetIn: TOKEN, assetOut: TOKEN, amountIn: 1n, slippageBps: 300 }));
    it("BNB to BNB", () => refused(/from BNB to a token/, () => {}, { amountIn: 1n, slippageBps: 300 }));
    it("a zero amount", () => refused(/Enter an amount/, () => {}, { assetOut: TOKEN, amountIn: 0n, slippageBps: 300 }));
    it("while the vault's gas fee ceiling is not set", () => refused(/closed right now/, () => (swapState.maxGasFee = 0n)));
    it("above the vault's gas fee ceiling", () => refused(/too expensive/, () => (swapState.maxGasFee = 1n)));
  });

  it("sells above a token's threshold and window: a sale has no limit of its own", async () => {
    const { client } = setup(nativeAndToken, parseEther("1000"), { threshold: parseEther("50"), windowCap: parseEther("60"), windowStart: NOW - 100n, windowOut: parseEther("59") });
    expect(await client.swapRefusal(TOKEN, parseEther("100"), 0n)).toBeUndefined();
  });

  it("reads the swap terms from the vault's five-value swapState: no window over time", async () => {
    const { client } = setup(parseEther("10"));
    expect(await client.swapTerms()).toEqual({ router: ROUTER, paused: false, maxSwapIn: parseEther("100"), pending: 0n, maxGasFee: parseEther("0.05") });
  });
});

describe("a private spend's gas", () => {
  it("refuses, before anything is signed, a submitter's preVerificationGas above the vault's MAX_PRE_VERIFICATION_GAS", async () => {
    const { client, sent, proved } = setup(parseEther("3"));
    swapState.preVerificationGas = MAX_PRE_VERIFICATION_GAS + 1n;
    await expect(client.unshield(parseEther("1"), DAVE)).rejects.toThrow(/above the 300000 the vault allows: nothing was signed/);
    expect(proved).toHaveLength(0);
    expect(sent).toHaveLength(0);
  });

  it("takes a preVerificationGas of exactly MAX_PRE_VERIFICATION_GAS", async () => {
    const { client, sent } = setup(parseEther("3"));
    swapState.preVerificationGas = MAX_PRE_VERIFICATION_GAS;
    await client.unshield(parseEther("1"), DAVE);
    expect(sent[0]!.op.preVerificationGas).toBe(MAX_PRE_VERIFICATION_GAS);
  });

  it("estimates with a placeholder at zero prices, then proves once with gasFee = the final op's maximum cost", async () => {
    const { client, estimated, sent, proved, txOf } = setup(parseEther("3"));
    const r = await client.unshield(parseEther("1"), DAVE);

    expect(estimated).toHaveLength(1);
    expect(estimated[0]!.maxFeePerGas).toBe(0n);
    expect(estimated[0]!.maxPriorityFeePerGas).toBe(0n);
    expect(proved).toHaveLength(1);
    expect(sent).toHaveLength(1);

    const { op, gas } = sent[0]!;
    expect(gas).toEqual({ verificationGasLimit: 5_000_000n, callGasLimit: 150_000n, preVerificationGas: PVG, ...PRICE });
    const tx = txOf(op);
    const cost = maxGasCost(gas);
    expect(tx.ext.gasFee).toBe(cost);
    // The same numbers the vault reads from the packed operation.
    const limits = BigInt(op.accountGasLimits);
    const fees = BigInt(op.gasFees);
    expect(((limits >> 128n) + (limits & ((1n << 128n) - 1n)) + op.preVerificationGas) * (fees & ((1n << 128n) - 1n))).toBe(cost);
    // The proof binds the price the operation carries: the vault refuses a higher one.
    expect(tx.ext.maxFeePerGas).toBe(fees & ((1n << 128n) - 1n));
    expect(tx.ext.maxFeePerGas).toBe(gas.maxFeePerGas);
    expect(decodeAbiParameters([{ type: "uint256" }], tx.ext.data)).toEqual([gas.callGasLimit]);
    expect(tx.ext.caller).toBe(getAddress(VAULT));
    expect(tx.ext.recipient).toBe(DAVE);

    expect(tx.exitAmount).toBe(cost + parseEther("1"));
    // A BNB operation pays its gas from the main pair: the fee pair is empty, three nullifiers and four notes.
    expect(tx.exitAsset).toBe(zeroAddress);
    expect(tx.feeAmount).toBe(0n);
    expect(tx.nullifiers).toHaveLength(3);
    expect(tx.commitments).toHaveLength(4);
    expect(new Set(tx.nullifiers).size).toBe(3);
    for (const c of [tx.ext.ciphertext0, tx.ext.ciphertext1, tx.ext.ciphertext2, tx.ext.ciphertext3]) expect((c.length - 2) / 2).toBe(NOTE_CIPHERTEXT_LENGTH);
    expect(r).toMatchObject({ gasFee: cost, exit: parseEther("1"), exitFee: parseEther("0.01"), net: parseEther("0.99"), held: false });
    expect(r.change).toBe(parseEther("2") - cost);
    expect(r.exitId).toBe(tx.nullifiers[0]);
  });

  it("a private send exits only the gas fee, to no one", async () => {
    const { client, sent, txOf } = setup(parseEther("3"));
    const r = await client.send(DAVE, parseEther("1"));
    const tx = txOf(at(sent, 0).op);
    expect(at(sent, 0).gas.callGasLimit).toBe(60_000n);
    expect(tx.exitAmount).toBe(tx.ext.gasFee);
    expect(tx.ext.gasFee).toBe(maxGasCost(at(sent, 0).gas));
    expect(tx.ext.recipient).toBe("0x0000000000000000000000000000000000000000");
    expect(tx.feeAmount).toBe(0n);
    expect(r).toMatchObject({ asset: 0n, sent: parseEther("1"), exit: 0n, exitFee: 0n });
  });

  it("'all' leaves nothing after the gas, and a large exit is reported as held", async () => {
    const { client, sent, txOf } = setup(parseEther("5"), parseEther("1"));
    const r = await client.unshield("all", DAVE);
    const tx = txOf(at(sent, 0).op);
    expect(tx.exitAmount).toBe(parseEther("5"));
    expect(r.change).toBe(0n);
    expect(r.held).toBe(true);
  });

  it("reports `held` from the vault's current threshold, not the one read at an earlier exit", async () => {
    // Notes enough for two exits: the second never spends the notes the first one did.
    const { client } = setup(Array.from({ length: 4 }, () => ({ asset: 0n, shares: parseEther("10") })));
    expect((await client.unshield(parseEther("5"), DAVE)).held).toBe(false);
    // The admin lowers the threshold: an exit of 5 BNB now waits 24 hours.
    const read = client.publicClient.readContract;
    Object.assign(client.publicClient, {
      readContract: (p: { functionName: string }) => (p.functionName === "largeExitThreshold" ? parseEther("1") : read(p as never)),
    });
    expect((await client.unshield(parseEther("5"), DAVE)).held).toBe(true);
  });

  it("reports `held` for a BNB exit below the threshold that would take the window above its cap", async () => {
    const { client } = setup(Array.from({ length: 4 }, () => ({ asset: 0n, shares: parseEther("10") })));
    const read = client.publicClient.readContract;
    const now = (await client.publicClient.getBlock()).timestamp;
    // 22 BNB of a 25 BNB cap already paid out in a window that started an hour ago: 4.95 BNB more waits.
    const window = (start: bigint) => (p: { functionName: string }) =>
      p.functionName === "nativeWindow" ? [start, parseEther("22"), parseEther("25")] : read(p as never);
    Object.assign(client.publicClient, { readContract: window(now - 3_600n) });
    expect((await client.unshield(parseEther("5"), DAVE)).held).toBe(true);
    // The same window a day later: the vault starts a new one, and the exit is paid at once.
    Object.assign(client.publicClient, { readContract: window(now - 90_000n) });
    expect((await client.unshield(parseEther("5"), DAVE)).held).toBe(false);
  });

  it("refuses before proving when the notes do not cover the amount and the gas", async () => {
    const { client, proved, sent } = setup(parseEther("1"));
    await expect(client.unshield(parseEther("1"), DAVE)).rejects.toThrow(/Not enough/);
    expect(proved).toHaveLength(0);
    expect(sent).toHaveLength(0);
  });
});

describe("a private BNB send that pays its gas like a token send", () => {
  const T = BigInt(TOKEN);

  it("pays the gas from the smallest spare BNB note, so it looks like a token send on-chain", async () => {
    const { client, sent, proved, txOf } = setup([
      { asset: 0n, shares: parseEther("2") },
      { asset: 0n, shares: parseEther("0.01") },
    ]);
    const r = await client.send(DAVE, parseEther("1"));
    const tx = txOf(at(sent, 0).op);
    const cost = maxGasCost(at(sent, 0).gas);
    expect(tx.exitAsset).toBe(zeroAddress);
    expect(tx.exitAmount).toBe(0n);
    expect(tx.feeAmount).toBe(cost);
    expect(tx.ext.recipient).toBe(zeroAddress);
    expect(r).toMatchObject({ asset: 0n, sent: parseEther("1"), change: parseEther("1"), gasFee: cost, feeAmount: cost, feeChange: parseEther("0.01") - cost });
    const w = proved[0] as Record<string, string[] | string>;
    expect(BigInt(w.asset as string)).toBe(0n);
    expect((w.in_shares as string[]).map(BigInt)).toEqual([parseEther("2"), 0n, parseEther("0.01")]);
    expect((w.out_shares as string[]).map(BigInt)).toEqual([parseEther("1"), parseEther("1"), parseEther("0.01") - cost, 0n]);
  });

  it("has the same public shape as a token send", async () => {
    const native = setup([
      { asset: 0n, shares: parseEther("2") },
      { asset: 0n, shares: parseEther("0.01") },
    ]);
    await native.client.send(DAVE, parseEther("1"));
    const token = setup([
      { asset: T, shares: 5_000n },
      { asset: 0n, shares: parseEther("0.01") },
    ]);
    await token.client.send(DAVE, 1_000n, TOKEN);
    const shape = (tx: Transaction) => ({
      exitAsset: tx.exitAsset,
      exitAmount: tx.exitAmount,
      feeIsGas: tx.feeAmount === tx.ext.gasFee,
      recipient: tx.ext.recipient,
      nullifiers: new Set(tx.nullifiers).size,
      ciphertexts: [tx.ext.ciphertext0, tx.ext.ciphertext1, tx.ext.ciphertext2, tx.ext.ciphertext3].map((c) => c.length),
    });
    expect(shape(native.txOf(at(native.sent, 0).op))).toEqual(shape(token.txOf(at(token.sent, 0).op)));
  });

  it("pays the gas from the main pair when no spare note covers it", async () => {
    const { client, sent, txOf } = setup([
      { asset: 0n, shares: parseEther("2") },
      { asset: 0n, shares: 1n },
    ]);
    await client.send(DAVE, parseEther("1"));
    const tx = txOf(at(sent, 0).op);
    expect(tx.exitAmount).toBe(tx.ext.gasFee);
    expect(tx.feeAmount).toBe(0n);
  });

  it("pays the gas from the main pair when setting a note aside would leave too little to send", async () => {
    const { client, sent, txOf } = setup([
      { asset: 0n, shares: parseEther("1") },
      { asset: 0n, shares: parseEther("1") },
    ]);
    await client.send(DAVE, parseEther("1.5"));
    const tx = txOf(at(sent, 0).op);
    expect(tx.exitAmount).toBe(tx.ext.gasFee);
    expect(tx.feeAmount).toBe(0n);
  });

  it("an unshield of BNB still pays its gas from the main pair", async () => {
    const { client, sent, txOf } = setup([
      { asset: 0n, shares: parseEther("2") },
      { asset: 0n, shares: parseEther("0.01") },
    ]);
    await client.unshield(parseEther("1"), DAVE);
    const tx = txOf(at(sent, 0).op);
    expect(tx.exitAmount).toBe(tx.ext.gasFee + parseEther("1"));
    expect(tx.feeAmount).toBe(0n);
  });
});

describe("merging BNB notes", () => {
  it("pays the gas from a spare BNB note and merges the two largest in full, like a token operation", async () => {
    const { client, sent, txOf, proved } = setup([
      { asset: 0n, shares: parseEther("2") },
      { asset: 0n, shares: parseEther("1") },
      { asset: 0n, shares: parseEther("0.01") },
    ]);
    const r = await client.mergeNotes();
    const tx = txOf(at(sent, 0).op);
    const cost = maxGasCost(at(sent, 0).gas);
    expect(tx.exitAmount).toBe(0n);
    expect(tx.feeAmount).toBe(cost);
    expect(r).toMatchObject({ sent: parseEther("3"), change: 0n, feeAmount: cost, feeChange: parseEther("0.01") - cost });
    const w = proved[0] as Record<string, string[] | string>;
    expect((w.in_shares as string[]).map(BigInt)).toEqual([parseEther("2"), parseEther("1"), parseEther("0.01")]);
  });

  it("has the public shape of a token send", async () => {
    const merge = setup([
      { asset: 0n, shares: parseEther("2") },
      { asset: 0n, shares: parseEther("1") },
      { asset: 0n, shares: parseEther("0.01") },
    ]);
    await merge.client.mergeNotes();
    const token = setup([
      { asset: BigInt(TOKEN), shares: 5_000n },
      { asset: 0n, shares: parseEther("0.01") },
    ]);
    await token.client.send(DAVE, 1_000n, TOKEN);
    const shape = (tx: Transaction) => ({ exitAmount: tx.exitAmount, feeIsGas: tx.feeAmount === tx.ext.gasFee, recipient: tx.ext.recipient });
    expect(shape(merge.txOf(at(merge.sent, 0).op))).toEqual(shape(token.txOf(at(token.sent, 0).op)));
  });

  it("pays the gas from the two notes when no third note covers it", async () => {
    const { client, sent, txOf } = setup([
      { asset: 0n, shares: parseEther("2") },
      { asset: 0n, shares: parseEther("1") },
    ]);
    const r = await client.mergeNotes();
    const tx = txOf(at(sent, 0).op);
    expect(tx.exitAmount).toBe(tx.ext.gasFee);
    expect(tx.feeAmount).toBe(0n);
    expect(r.sent).toBe(parseEther("3") - tx.ext.gasFee);
  });
});

describe("a private token spend", () => {
  const T = BigInt(TOKEN);

  it("sends the token from the main pair and pays the gas from the smallest BNB note that covers it", async () => {
    const { client, sent, proved, txOf, notes } = setup([
      { asset: T, shares: 5_000n },
      { asset: 0n, shares: parseEther("0.5") },
      { asset: 0n, shares: parseEther("0.01") },
      { asset: T, shares: 1_000n },
    ]);
    const r = await client.send(DAVE, 5_500n, TOKEN);
    const { op, gas } = at(sent, 0);
    const tx = txOf(op);
    const cost = maxGasCost(gas);
    expect(gas.callGasLimit).toBe(60_000n);
    // Nothing leaves the main pair, so the asset stays private; the fee pair pays exactly the gas.
    expect(tx.exitAsset).toBe(zeroAddress);
    expect(tx.exitAmount).toBe(0n);
    expect(tx.feeAmount).toBe(cost);
    expect(tx.ext.gasFee).toBe(cost);
    expect(tx.ext.recipient).toBe(zeroAddress);
    expect(r).toMatchObject({ asset: T, sent: 5_500n, change: 500n, exit: 0n, gasFee: cost, feeAmount: cost, feeChange: parseEther("0.01") - cost, held: false });

    const w = proved[0] as Record<string, string[] | string>;
    expect(BigInt(w.asset as string)).toBe(T);
    expect((w.in_shares as string[]).map(BigInt)).toEqual([5_000n, 1_000n, parseEther("0.01")]);
    expect((w.in_index as string[]).map(Number)).toEqual([at(notes, 0).index, at(notes, 3).index, at(notes, 2).index]);
    expect((w.out_shares as string[]).map(BigInt)).toEqual([5_500n, 500n, parseEther("0.01") - cost, 0n]);
    expect(BigInt(w.fee_shares as string)).toBe(cost);
    expect(BigInt(w.exit_asset as string)).toBe(0n);
  });

  it("unshields the token: its exit, its fee in the token, and a hold when the window's cap would be passed", async () => {
    const { client, sent, txOf } = setup(
      [
        { asset: T, shares: 10_000n },
        { asset: 0n, shares: parseEther("1") },
      ],
      parseEther("1000"),
      { threshold: 100_000n, windowCap: 5_000n, windowStart: NOW - 3_600n, windowOut: 2_000n },
    );
    const r = await client.unshield(4_000n, DAVE, TOKEN);
    const { op, gas } = at(sent, 0);
    const tx = txOf(op);
    expect(gas.callGasLimit).toBe(150_000n);
    expect(tx.exitAsset).toBe(TOKEN);
    expect(tx.exitAmount).toBe(4_000n);
    expect(tx.feeAmount).toBe(tx.ext.gasFee);
    expect(tx.ext.recipient).toBe(DAVE);
    // 2,000 already paid in this window plus 3,960 is above the cap of 5,000.
    expect(r).toMatchObject({ exit: 4_000n, exitFee: 40n, net: 3_960n, change: 6_000n, held: true });
  });

  it("is not held once the window has restarted", async () => {
    const { client } = setup(
      [
        { asset: T, shares: 10_000n },
        { asset: 0n, shares: parseEther("1") },
      ],
      parseEther("1000"),
      { threshold: 100_000n, windowCap: 5_000n, windowStart: NOW - 86_400n, windowOut: 5_000n },
    );
    expect((await client.unshield(4_000n, DAVE, TOKEN)).held).toBe(false);
    expect(await client.exitQuote(4_000n, TOKEN)).toEqual({ asset: T, fee: 40n, net: 3_960n, held: false });
    expect(await client.exitQuote(200_000n, TOKEN)).toMatchObject({ held: true, reason: "threshold" });
  });

  it("refuses before proving when no BNB note covers the gas", async () => {
    const { client, proved, sent } = setup([
      { asset: T, shares: 10_000n },
      { asset: 0n, shares: 1_000n },
    ]);
    await expect(client.send(DAVE, 1n, TOKEN)).rejects.toThrow(/pays its network gas .* BNB\) from one private BNB note/);
    expect(proved).toHaveLength(0);
    expect(sent).toHaveLength(0);
    const empty = setup([{ asset: T, shares: 10_000n }]);
    await expect(empty.client.unshield("all", DAVE, TOKEN)).rejects.toThrow(/you have no private BNB/);
  });

  it("names the cross-tree problem when the BNB that pays the gas and the token sit in different trees", () => {
    const keys = keysFromSeed(new Uint8Array(32).fill(3), walletKeyFromPublicKey(account.publicKey));
    const [t0, t1] = [new MerkleTree(), new MerkleTree()];
    const note = (tree: MerkleTree, t: number, shares: bigint, asset: bigint): OwnedNote => {
      const n: OwnedNote = { ...newNote(keys.opk, shares, asset), index: 0, tree: t, nk: keys.nk };
      n.index = tree.insert(commitmentOf(n));
      return n;
    };
    // Tree 0: BNB enough for the gas, no token. Tree 1: the token, no BNB.
    const scan = { tree: t1, trees: [t0, t1], notes: [note(t0, 0, parseEther("1"), 0n), note(t1, 1, 1_000n, T)] };
    expect(() => selectNotes(scan, T, parseEther("0.001"))).toThrow(/different trees/);
  });

  it("refuses more than the token notes hold", async () => {
    const { client } = setup([
      { asset: T, shares: 10_000n },
      { asset: 0n, shares: parseEther("1") },
    ]);
    await expect(client.send(DAVE, 10_001n, TOKEN)).rejects.toThrow(/this token/);
  });
});
