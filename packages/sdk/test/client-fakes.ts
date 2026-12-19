import {
  createWalletClient,
  decodeAbiParameters,
  encodeAbiParameters,
  encodeEventTopics,
  getAddress,
  http,
  isAddressEqual,
  parseEther,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { privateVaultAbi } from "../src/abi.js";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient, type Submitter } from "../src/client.js";
import { keysFromSeed, type PrivacyKeys } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { commitmentOf, newNote, type OwnedNote } from "../src/note.js";
import type { ScanResult } from "../src/scanner.js";
import { TRANSACTION_ABI, type Transaction } from "../src/transaction.js";
import type { GasParams, PackedUserOperation } from "../src/userop.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";

// A fake chain, bundler and prover for PrivacyClient tests: every call the client
// makes to its public client is recorded, in order, so a test can tell what the RPC learns and in which order.

export const VAULT = getAddress("0x00000000000000000000000000000000000000aa");
export const OWNER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as const;
export const account = privateKeyToAccount(OWNER_KEY);
export const PRICE = { maxFeePerGas: 150_000_000n, maxPriorityFeePerGas: 1_000n };
/** A registered recipient. */
export const BOB = getAddress("0x000000000000000000000000000000000000b0b0");
/** The hash of the transaction every operation the fake bundler takes lands in. */
export const SENT_TX_HASH = `0x${"11".repeat(32)}` as Hex;
/** The terminal's router, as the fake vault names it. */
export const ROUTER = getAddress("0x00000000000000000000000000000000000000fe");
/** A token the fake vault lists. */
export const TOKEN = getAddress("0x0000000000000000000000000000000000007e57");

export interface RecordedCall {
  method: string;
  functionName?: string;
  args?: readonly unknown[];
  blockNumber?: bigint;
  address?: string;
}

export interface FakeChainState {
  threshold: bigint;
  /** The vault's `nativeWindow()`: start, BNB paid out, cap (no cap to speak of when unset). */
  nativeWindow?: readonly [bigint, bigint, bigint];
  /** Nullifiers the vault marks spent: the bundler refuses an operation that spends one, as the vault does. */
  chainSpent: Set<bigint>;
  /** Addresses whose KeysRegistered event the chain holds, all with the keys `keys`. */
  registered: Address[];
  keys: readonly [bigint, Hex];
  /** What the vault answers about any root: isKnownRoot, and rootReplacedAt (0: the current root). */
  rootKnown: boolean;
  rootReplacedAt: bigint;
  /** Roots the bundler reports as UnknownRoot, as the vault does once their hour is over. */
  unknownRoots: Set<bigint>;
}

/** The fake chain's time, in Unix seconds. */
export const NOW = 1_800_000_000n;

type Call = { address: string; functionName: string; args?: readonly unknown[] };
type Reader = {
  readContract: (c: Call & { blockNumber?: bigint }) => Promise<unknown>;
  simulateContract?: (c: Call & { blockNumber?: bigint }) => Promise<{ result: unknown }>;
};

/**
 * viem's `multicall` over a fake client's own reads: each call goes through its `readContract` (or `simulateContract`
 * for a quote) at the multicall's block, the latest being `chain.head()`, and Multicall3's getters answer that block and
 * `chain.time()`. The client's methods are looked up at call time, so a test that replaces `readContract` changes the
 * multicall's answers too. Each read is recorded by the client's own fakes, as if made alone.
 */
export function addMulticall<T extends object>(client: T, chain: { head: () => bigint; time: () => bigint }): T {
  const c = client as unknown as Reader & { multicall?: unknown };
  c.multicall = async ({ contracts, blockNumber, allowFailure = true }: { contracts: Call[]; blockNumber?: bigint; allowFailure?: boolean }) => {
    const at = blockNumber ?? chain.head();
    const out = await Promise.all(
      contracts.map(async (call) => {
        try {
          const result =
            call.functionName === "getBlockNumber"
              ? at
              : call.functionName === "getCurrentBlockTimestamp"
                ? chain.time()
                : call.functionName === "quote"
                  ? (await c.simulateContract!({ ...call, blockNumber: at })).result
                  : await c.readContract({ ...call, blockNumber: at });
          return { status: "success" as const, result };
        } catch (error) {
          if (!allowFailure) throw error;
          return { status: "failure" as const, error };
        }
      }),
    );
    return allowFailure ? out : out.map((r) => r.result);
  };
  return client;
}

export function fakePublicClient(state: FakeChainState, calls: RecordedCall[]): PublicClient {
  return addMulticall({
    chain: { id: 56 },
    getBalance: async ({ address }: { address: string }) => {
      calls.push({ method: "getBalance", address });
      return 0n;
    },
    getBlock: async (p: { blockNumber?: bigint } = {}) => {
      calls.push({ method: "getBlock", blockNumber: p.blockNumber });
      return { timestamp: NOW };
    },
    getBlockNumber: async () => {
      calls.push({ method: "getBlockNumber" });
      return 100n;
    },
    getLogs: async ({ events, fromBlock, toBlock, args }: { events: { name: string }[]; fromBlock: bigint; toBlock: bigint; args?: unknown }) => {
      calls.push({ method: "getLogs", args: args === undefined ? undefined : [args], blockNumber: fromBlock });
      if (!events.some((e) => e.name === "KeysRegistered") || fromBlock > 1n || toBlock < 1n) return [];
      return state.registered.map((owner, i) => ({
        eventName: "KeysRegistered",
        args: { owner, opk: state.keys[0], viewKey: state.keys[1] },
        blockNumber: 1n,
        logIndex: i,
        transactionHash: `0x${"01".repeat(32)}`,
      }));
    },
    readContract: async ({ functionName, args, blockNumber }: { functionName: string; args?: unknown[]; blockNumber?: bigint }) => {
      calls.push({ method: "readContract", functionName, args, blockNumber });
      if (functionName === "eip712Domain") return ["0x0f", "stealth", "1", 56n, VAULT, `0x${"00".repeat(32)}`, []];
      if (functionName === "largeExitThreshold") return state.threshold;
      if (functionName === "nativeWindow") return state.nativeWindow ?? [0n, 0n, 10n ** 30n];
      if (functionName === "swapState") return [ROUTER, false, parseEther("100"), 0n, parseEther("0.05")];
      if (functionName === "isKnownRoot") return state.rootKnown;
      if (functionName === "isFinalRoot") return false;
      if (functionName === "rootReplacedAt") return state.rootReplacedAt;
      if (functionName === "paused" || functionName === "entriesPaused") return false;
      if (functionName === "tokenConfig") return [true, false, 10n ** 30n, 10n ** 30n, 0n];
      if (functionName === "tokenBook") return [0n, 0n, 0n, 0n, 0n, 0n];
      if (functionName === "adapterOf") return ROUTER;
      if (functionName === "keysOf") {
        const owner = String(args![0]).toLowerCase();
        return state.registered.some((r) => r.toLowerCase() === owner) ? state.keys : [0n, `0x${"00".repeat(32)}`];
      }
      // Multicall3's, in a refresh's one eth_call with the root check.
      if (functionName === "getEthBalance") return 0n;
      throw new Error(`unexpected read ${functionName}`);
    },
    // A par pool, quoted by the router (no adapter is pinned in these fakes).
    simulateContract: async ({ functionName, args, blockNumber }: { functionName: string; args: unknown[]; blockNumber?: bigint }) => {
      calls.push({ method: "simulateContract", functionName, args, blockNumber });
      return { result: args[1] as bigint };
    },
    getStorageAt: async ({ address, slot, blockNumber }: { address: string; slot: string; blockNumber?: bigint }) => {
      calls.push({ method: "getStorageAt", address, args: [slot], blockNumber });
      return `0x${"00".repeat(32)}`;
    },
    // Recorded, for the tests that check it is never asked: a receipt by hash names the user's own transaction.
    getTransactionReceipt: async ({ hash }: { hash: string }) => {
      calls.push({ method: "getTransactionReceipt", args: [hash] });
      throw new Error("not found");
    },
  }, { head: () => 100n, time: () => NOW }) as unknown as PublicClient;
}

/** A scan holding `notes` (all in one tree), as scanNotesFor would return it. */
export function scanOf(notes: OwnedNote[], tree: MerkleTree, history: unknown[] = []): ScanResult {
  const balances = new Map<bigint, bigint>([[0n, 0n]]);
  for (const n of notes) balances.set(n.asset, (balances.get(n.asset) ?? 0n) + n.shares);
  return { tree, trees: [tree], notes, balance: balances.get(0n)!, balances, history: history as never, lineage: [] };
}

/** BNB notes of the given amounts, owned by `keys`, inserted in `tree` with their pads. */
export function notesFor(keys: PrivacyKeys, tree: MerkleTree, amounts: bigint[]): OwnedNote[] {
  return amounts.map((shares) => {
    const note: OwnedNote = { ...newNote(keys.opk, shares, 0n), index: 0, tree: 0, nk: keys.nk };
    note.index = tree.insert(commitmentOf(note));
    tree.insert(0n);
    return note;
  });
}

export function ownerKeys(): PrivacyKeys {
  return keysFromSeed(new Uint8Array(32).fill(3), walletKeyFromPublicKey(account.publicKey));
}

/** An activated client on the fake chain, with a recording bundler and a prover that only records. */
export function fakeClient(state: Partial<FakeChainState> = {}) {
  const chain: FakeChainState = {
    threshold: parseEther("1000"),
    chainSpent: new Set(),
    registered: [BOB],
    keys: [123n, `0x${"22".repeat(32)}`],
    rootKnown: true,
    rootReplacedAt: 0n,
    unknownRoots: new Set(),
    ...state,
  };
  const calls: RecordedCall[] = [];
  const publicClient = fakePublicClient(chain, calls);
  const sent: { op: PackedUserOperation; gas: GasParams }[] = [];
  const submitter: Submitter = {
    gasPrice: async () => PRICE,
    estimate: async (op, provisional) => {
      // The vault refuses a nullifier it already marks spent, in validation: the bundler reports the revert.
      const [tx] = decodeAbiParameters([TRANSACTION_ABI, { type: "bytes" }], op.signature) as unknown as [Transaction];
      if (tx.nullifiers.some((nf) => chain.chainSpent.has(nf))) throw new Error("bundler eth_estimateUserOperationGas: reverted with NullifierAlreadySpent()");
      if (chain.unknownRoots.has(tx.root)) throw new Error("bundler eth_estimateUserOperationGas: reverted with UnknownRoot()");
      return { verificationGasLimit: 5_000_000n, callGasLimit: provisional.callGasLimit, preVerificationGas: 245_678n };
    },
    send: async (op, gas) => {
      // The bundler simulates the operation before it takes it: the vault refuses a nullifier it marks spent.
      const [tx] = decodeAbiParameters([TRANSACTION_ABI, { type: "bytes" }], op.signature) as unknown as [Transaction];
      if (tx.nullifiers.some((nf) => chain.chainSpent.has(nf))) throw new Error("bundler eth_sendUserOperation: reverted with NullifierAlreadySpent()");
      sent.push({ op, gas });
      calls.push({ method: "bundler.send" });
      // The bundler's receipt carries the logs: a swap settles at once, at par.
      const id = tx.nullifiers[0];
      const logs = isAddressEqual(tx.ext.recipient, VAULT)
        ? [
            {
              address: VAULT,
              topics: encodeEventTopics({ abi: privateVaultAbi, eventName: "SwapSettled", args: { id, index: 12n, assetOut: TOKEN } }) as Hex[],
              data: encodeAbiParameters([{ type: "uint256" }], [777n]),
            },
          ]
        : [];
      return { transactionHash: SENT_TX_HASH, success: true, logs };
    },
  };
  const client = new PrivacyClient(publicClient, { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, submitter);
  const keys = ownerKeys();
  Object.assign(client, {
    keys,
    wallet: createWalletClient({ account, transport: http("http://127.0.0.1:1") }),
    prover: { prove: async () => ({ proof: "0x1234" }) },
  });
  return { client, chain, calls, sent, keys };
}
