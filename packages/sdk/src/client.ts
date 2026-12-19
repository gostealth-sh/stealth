import {
  isAddressEqual,
  bytesToHex,
  parseAbi,
  keccak256,
  createWalletClient,
  formatEther,
  formatUnits,
  getAddress,
  hexToBytes,
  http,
  pad,
  parseEventLogs,
  recoverMessageAddress,
  toHex,
  zeroAddress,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
  type WalletClient,
} from "viem";
import { privateKeyToAccount, publicKeyToAddress } from "viem/accounts";
import type { CompiledCircuit } from "@noir-lang/noir_js";

import { erc20Abi, privateVaultAbi, terminalRouterAbi, venueAdapterAbi } from "./abi.js";
import { assetAddress, NATIVE_ASSET, toAsset, type AssetLike } from "./asset.js";
import { depositAddress, depositFactoryAbi, depositProblem, depositTermsProblem, type DepositTerms, type PreparedDeposit } from "./deposit.js";
import { blockTimeCache, blockTimeKey, fetchVaultLogs } from "./events.js";
import { IndexerStream, type StreamBlock } from "./stream.js";
import { encryptNote, NOTE_CIPHERTEXT_LENGTH, type SpendMemo } from "./encryption.js";
import { randomField } from "./field.js";
import { exitFeeOf, exitHoldReason, EXIT_FEE_BPS, grossForNet, InsufficientFunds, LARGE_EXIT_DELAY_SECONDS, spendAmounts, type SpendAmounts } from "./fees.js";
import { initHash } from "./hash.js";
import { rootTimeLeft } from "./merkle.js";
import type { ExitInfo, HistoryEntry } from "./history.js";
import { exportPrivacyKeys, importPrivacyKeys, keyDerivationMessage, keysFromSignature, type ExportedKeys, type PrivacyKeys } from "./keys.js";
import { exitTermsOf, readExitTerms, readRegisteredOpk, rememberRegisteredOpk, type ExitTerms, type NativeWindow, type TokenBook, type TokenConfig } from "./reads.js";
import { MULTICALL3_ADDRESS, multicall3Abi, need, type ReadResult } from "./multicall.js";
import { linkKeyMessage, linkSecret, linkSeedFromSignature, newLinkNonce } from "./link.js";
import { commitmentOf, newNote, nullifierOf, stubOf, type Note, type OwnedNote } from "./note.js";
import { NO_CRS_BASE_URL, PROVENANCE_SRS_SIZE, TransactProver, type Prover } from "./prover.js";
import type { PrivacyWorker, WorkerStore, WorkerVault } from "./worker.js";
import { buildBlocklist, provenanceWitness } from "./provenance.js";
import { fetchRegistry, type ProvenanceProof } from "./provenance-proof.js";
import { fetchServedConfig, type ServedConfig } from "./served-config.js";
import { explainContractError, revertedError, SpendOutcomeUnknown } from "./errors.js";
import type { ScanResult } from "./scanner.js";
import { openVaultSync, type VaultSync } from "./vault-sync.js";
import { frozen } from "./vault-state.js";
import { defaultStore, IndexedDbStore, type KeyValueStore, type ScanOwner } from "./storage.js";
import { KeyDirectory } from "./key-directory.js";
import { privateAddressId, privateAddressKeys, privateAddressOf, type PrivateAddress } from "./private-address.js";
import {
  DEFAULT_SWAP_DEADLINE_SECONDS,
  encodeSwapData,
  minOutFor,
  priceImpactBps,
  swapRefusalText,
  type SwapOrder,
  type SwapRefusal,
} from "./swap.js";
import { TX_RECEIPT_POLL_MS } from "./submitters.js";
import { buildTransact, estimateTransaction, requireSpendSigner, withSignature, type FeePair, type OutputNote, type SpendDomain, type Transaction } from "./transaction.js";
import {
  accountExt,
  buildUserOp,
  DEFAULT_PRE_VERIFICATION_GAS,
  MAX_PRE_VERIFICATION_GAS,
  DEFAULT_VERIFICATION_GAS,
  EXIT_CALL_GAS,
  gasFeeError,
  gasFeeFor,
  PLAIN_CALL_GAS,
  SWAP_CALL_GAS,
  PROOF_BYTES,
  type GasParams,
  type PackedUserOperation,
} from "./userop.js";

export interface Deployment {
  /** The PrivateVault: the private BNB pool, its notes and keys, and the ERC-4337 account of private actions. */
  vault: Address;
  entryPoint: Address;
  /** First block to scan for notes. */
  deployBlock: bigint;
  /** Domain of the app, named in the key-derivation message. Fixed per deployment: changing it changes keys. */
  appDomain: string;
  /**
   * The adapters that quote swaps (one per venue), pinned here because the router can be upgraded. A
   * swap is quoted by the pinned adapter the router would trade it through; with none pinned, the router quotes.
   */
  adapters?: Address[];
  /** One pinned adapter: the form before there were several. `adapters` wins when both are set. */
  adapter?: Address;
  /**
   * For a pinned adapter that can be upgraded (an ERC-1967 proxy), the implementation it must run, by the adapter's
   * address in any case. Its owner can change the code under the same address, and a quote sets the swap's minimum: such
   * an adapter quotes only while its proxy points here, so an upgrade needs an app release that pins the new code. A
   * pinned adapter with no entry here (one that is not a proxy) quotes as before.
   */
  adapterImplementations?: Record<Address, Address>;
  /**
   * The DepositFactory this app trusts and its boxes' init code hash (DepositFactory.boxCodeHash), from the deployment
   * record. A deposit address is built from these, never from what the deposit service names; with either unset,
   * `prepareDeposit` refuses.
   */
  depositFactory?: Address;
  depositBoxCodeHash?: Hex;
}

/** Where an ERC-1967 proxy keeps its implementation's address: keccak256("eip1967.proxy.implementation") - 1. */
export const IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" as const;

export type GasPrice = Pick<GasParams, "maxFeePerGas" | "maxPriorityFeePerGas">;
export type GasLimits = Pick<GasParams, "verificationGasLimit" | "callGasLimit" | "preVerificationGas">;

/** How a UserOperation reaches the chain: a bundler, or anything able to call EntryPoint.handleOps. */
export interface Submitter {
  /** The gas price to pay. The operation's gas fee is its maximum cost at this price. */
  gasPrice(): Promise<GasPrice>;
  /**
   * Gas limits for this operation, given a provisional one that carries a placeholder proof and zero gas prices, so
   * that it needs no prefund: the vault reports a placeholder proof as a failed signature, and estimation works
   * without proving or asking the wallet to sign.
   */
  estimate(op: PackedUserOperation, provisional: GasParams): Promise<GasLimits>;
  /**
   * Sends the final operation and resolves with the transaction hash once included, and the logs of its receipt when
   * the submitter has them (a bundler's `eth_getUserOperationReceipt` carries them): how a swap ended is read from those,
   * never by asking the RPC for the receipt of the user's own transaction.
   */
  send(op: PackedUserOperation, gas: GasParams): Promise<SentOperation>;
}

/** An operation included on-chain, as a submitter reports it. */
export interface SentOperation {
  transactionHash: Hex;
  success: boolean;
  /** The receipt's logs, as the submitter got them; missing when it has none. */
  logs?: ReceiptLog[];
}

/** A log as a receipt carries it: what a swap's end is parsed from. */
export interface ReceiptLog {
  address: Address;
  topics: Hex[];
  data: Hex;
}

export interface Balances {
  /** Wei of BNB in unspent private notes. */
  privateBalance: bigint;
  /**
   * The private balance per asset, in its base units: 0n is BNB (always there), any other key a token's address as a
   * bigint (see asset.ts and `listedTokens` for its symbol and decimals).
   */
  privateBalances: Map<bigint, bigint>;
  /** The address's public BNB. */
  publicBalance: bigint;
  /** Unspent notes of every asset. */
  notes: OwnedNote[];
  /** What happened to our notes, newest first. Each entry names its asset. */
  history: HistoryItem[];
  /** BNB payments waiting at the user's private address, to be collected into the balance (see private-address.ts). */
  inbox: { amount: bigint; notes: OwnedNote[] };
  /** The user's exits not paid yet: held for 24 hours, due, or stopped by the guardian until `stoppedUntil` (7 days at most). */
  pendingExits: ExitInfo[];
}

export interface HistoryItem extends HistoryEntry {
  /**
   * Block time in milliseconds, when the events gave it: the indexer's, or an RPC that returns `blockTimestamp` with
   * its logs. Missing otherwise: no block is read for it.
   */
  at?: number;
}

/**
 * What a private action did: amounts in the action's asset (`asset`), the gas in wei of BNB (see SpendAmounts).
 */
export interface SpendResult extends SpendAmounts {
  transactionHash: Hex;
  success: boolean;
  /** The exit's id (the transaction's first nullifier), for `releaseExit` and the exit's state. */
  exitId: bigint;
  /**
   * Whether the exit waits 24 hours before it can be paid: it pays out more than the asset's large-exit threshold or
   * it would take the asset's exits of the current window above its cap.
   */
  held: boolean;
}

/** The vault's swap settings and its BNB books for swaps. */
export interface SwapTerms {
  /** The terminal's router; the zero address while swaps are not open. */
  router: Address;
  paused: boolean;
  /** The most BNB into one swap. Swaps have no cap over time (the vault's window on buys was removed on 2026-12-01). */
  maxSwapIn: bigint;
  /** BNB recorded in swaps and not settled or refunded. */
  pending: bigint;
  /** The most BNB an operation may carry as its gas fee: the admin sets it (0: not set, every operation is refused). */
  maxGasFee: bigint;
}

/** What a private swap of `amountIn` would do now. */
export interface SwapQuote {
  assetIn: bigint;
  assetOut: bigint;
  amountIn: bigint;
  /** The 1% exit fee on the input, in `assetIn`. A refund pays none. */
  fee: bigint;
  /** What reaches the pool: `amountIn` less `fee`. */
  swapped: bigint;
  /**
   * What the note would hold, in `assetOut`: the venue's price and fees (a token's own tax included, when the venue's
   * quote counts it) already in it. It holds for this block: what arrives may differ slightly, and the order's slippage is
   * what bounds it.
   */
  out: bigint;
  /** A preview of the operation's gas, in wei of BNB: its maximum cost at the bundler's price. */
  gasFee: bigint;
  /** How far this price falls from the pool's for a very small swap, in basis points. */
  priceImpactBps: number;
}

export interface PrivateSwapParams {
  /** BNB (the default) to buy a token, or a token to sell for BNB. */
  assetIn?: AssetLike;
  /** What leaves the notes for the swap, before the exit fee, in `assetIn` base units. */
  amountIn: bigint;
  assetOut?: AssetLike;
  /**
   * The least to receive, in `assetOut` base units, as the user saw it. It binds as given. If the pool has already moved
   * below it, nothing is signed.
   */
  minOut?: bigint;
  /** Without `minOut`: the slippage accepted, in basis points, on a quote read now. */
  slippageBps?: number;
  /** How long the order stays valid. */
  deadlineSeconds?: number;
}

/** How a private swap ended. */
export interface SwapResult extends SpendResult {
  /**
   * `pending`: its execution ran out of gas; after `deadline`, anyone can refund it (`refundSwap`). `unknown`: it landed, and
   * the node has not shown its receipt yet: the next scan tells.
   */
  state: "settled" | "refunded" | "pending" | "unknown";
  /** What the new note holds, and of which asset: the output, or the whole input back. Undefined while pending. */
  noteAmount?: bigint;
  noteAsset?: bigint;
  quote: SwapQuote;
  minOut: bigint;
  /** Unix seconds. */
  deadline: number;
}

/** What an exit of some amount would do now. */
export interface ExitQuote {
  asset: bigint;
  /** The exit fee and what the recipient receives, in the asset's base units. */
  fee: bigint;
  net: bigint;
  /** Whether it would wait 24 hours, and why: above the threshold, or above the asset's window cap. */
  held: boolean;
  reason?: "threshold" | "window";
}

/** A token the vault lists, with what a wallet needs to show it. */
export interface ListedToken {
  address: Address;
  /** The token's address as a bigint: the asset of its notes. */
  asset: bigint;
  symbol: string;
  name: string;
  decimals: number;
  /** Whether new deposits of it are closed (its notes stay spendable). */
  entriesPaused: boolean;
  largeExitThreshold: bigint;
  windowCap: bigint;
  /** The least `shield` takes of it, in its base units (0 until the vault's admin sets it). */
  minShield: bigint;
}

/**
 * Everything a private spend reads from the chain before the wallet is asked, in one eth_call (`preSpend`): the block and
 * the chain's time; the scanned root's validity; the spend domain; the swap settings (their `maxGasFee` is the gas fee's
 * ceiling); the BNB large-exit threshold and exit window; the vault's pauses; and, for a token, its config and book.
 */
interface PreSpendReads {
  block: bigint;
  /** The chain's time at `block`, Unix seconds. */
  now: number;
  /** Seconds left to prove against the scanned tree's root (see `rootTimeLeft`); undefined with no scan. */
  rootLeft?: number;
  domain: SpendDomain;
  swap: SwapTerms;
  threshold: bigint;
  /** BNB's exit window: start, paid out, cap. */
  nativeWindow: NativeWindow;
  paused: boolean;
  entriesPaused: boolean;
  token?: { address: Address; config: TokenConfig; book: TokenBook };
  /** The adapter a guessed router trades the token through, at `block` (see `routerHint`). */
  adapterOf?: { router: Address; adapter: Address };
}

/** Why a swap of this shape is refused before anything is read: not one BNB side, or nothing to swap. */
function swapShapeRefusal(a: bigint, b: bigint, amountIn: bigint): SwapRefusal | undefined {
  if ((a === NATIVE_ASSET) === (b === NATIVE_ASSET)) return "not-one-native-side";
  if (amountIn <= 0n) return "zero-amount";
  return undefined;
}

/** Why the vault would refuse a swap of `amountIn` of `assetIn`, from reads already made; the token's config is the non-BNB side's. */
function swapRefusalOf(
  r: { swap: SwapTerms; paused: boolean; entriesPaused: boolean; tokenConfig: TokenConfig },
  assetIn: bigint,
  amountIn: bigint,
): SwapRefusal | undefined {
  if (r.paused) return "vault-paused";
  if (r.swap.paused) return "swaps-paused";
  if (r.swap.router === zeroAddress) return "no-router";
  // The output enters the notes, as a shield does: with entries closed the swap could only refund.
  if (r.entriesPaused) return "entries-closed";
  const [listed, tokenEntriesPaused] = r.tokenConfig;
  if (assetIn === NATIVE_ASSET) {
    if (tokenEntriesPaused) return "entries-closed";
    if (amountIn > r.swap.maxSwapIn) return "above-max-swap";
    return undefined;
  }
  // A sale has no limit of its own (decided on 2026-11-08): the token's threshold and window cap its exits only.
  if (!listed) return "token-not-listed";
  return undefined;
}

/** How long `minShield` reads are kept: one read serves the screen and the action that follows it. */
const MIN_SHIELD_TTL_MS = 15_000;

type Wallet = WalletClient<Transport, Chain, Account>;

/** Steps of a private action, for progress indicators. */
export type PrivateStep = "scanning" | "estimating" | "signing" | "proving" | "submitting" | "waiting";

/**
 * Only for a preview when the submitter cannot price: BNB Chain's base fee is 0 and its gas sells at about 0.05 gwei
 * (read on 2026-12-15), all of it priority fee; twice that keeps a margin.
 */
const FALLBACK_PRICE: GasPrice = { maxFeePerGas: 100_000_000n, maxPriorityFeePerGas: 100_000_000n };

/**
 * One history from the user's notes and their private address's: payments the address received show as `inbox`
 * (with how they were paid), its spends are the collections, and the note each collection brought into the balance
 * shows as `collected` rather than as a private transfer from someone. Newest first.
 */
function mergeInbox(own: HistoryEntry[], inbox: HistoryEntry[]): HistoryEntry[] {
  const collections = new Set(inbox.filter((e) => e.amount < 0n).map((e) => e.txHash));
  const received = inbox
    .filter((e) => e.amount > 0n)
    .map((e) => ({ ...e, kind: "inbox" as const, via: e.kind as "shielded" | "received", to: undefined }));
  const mine = own.map((e) => (e.kind === "received" && collections.has(e.txHash) ? { ...e, kind: "collected" as const } : e));
  return [...mine, ...received].sort((a, b) => (a.block === b.block ? b.logIndex - a.logIndex : a.block < b.block ? 1 : -1));
}

const bySharesDesc = (a: OwnedNote, b: OwnedNote) => (b.shares > a.shares ? 1 : b.shares < a.shares ? -1 : 0);

/** The notes a spend of `asset` uses, all from one tree (one proof has one root). */
export interface SelectedNotes {
  tree: ScanResult["tree"];
  /** Up to two notes of the asset: the two largest of the tree where they add up to the most. */
  inputs: OwnedNote[];
  available: bigint;
  /** For a token: the BNB note that pays the gas fee, the smallest of that tree that covers it. */
  fee?: OwnedNote;
}

/**
 * Coin selection. A BNB spend takes the two largest BNB notes of the tree where they add up to the most, and pays its
 * gas from them. A token spend takes the two largest notes of the token the same way, among the trees that also hold a
 * BNB note covering `gasFee`, which pays the gas (its change goes back to the owner); while any tree holds the token,
 * trees without it are skipped. Throws a clear error when no BNB note can pay a token spend's gas, or when the BNB
 * that can and the token sit in different trees.
 */
export function selectNotes(scan: Pick<ScanResult, "tree" | "trees" | "notes">, asset: bigint, gasFee: bigint): SelectedNotes {
  let best: SelectedNotes | undefined;
  let bestTotal = -1n;
  const holdingAsset = new Set(scan.notes.filter((n) => n.asset === asset && n.shares > 0n).map((n) => n.tree ?? 0));
  scan.trees.forEach((tree, t) => {
    const here = scan.notes.filter((n) => (n.tree ?? 0) === t);
    const inputs = here.filter((n) => n.asset === asset).sort(bySharesDesc).slice(0, 2);
    const total = inputs.reduce((a, n) => a + n.shares, 0n);
    let fee: OwnedNote | undefined;
    if (asset !== NATIVE_ASSET) {
      // A tree with BNB but none of the token would win with nothing to spend and hide the cross-tree error below.
      if (holdingAsset.size > 0 && !holdingAsset.has(t)) return;
      fee = here
        .filter((n) => n.asset === NATIVE_ASSET && n.shares >= gasFee)
        .sort(bySharesDesc)
        .at(-1);
      if (!fee) return;
    }
    if (total > bestTotal) {
      best = { tree, inputs, available: total, fee };
      bestTotal = total;
    }
  });
  if (best) return best;
  // Only a token spend gets here: no tree holds a BNB note that covers the gas.
  const largest = scan.notes.filter((n) => n.asset === NATIVE_ASSET).sort(bySharesDesc)[0];
  throw new Error(
    largest && largest.shares >= gasFee
      ? "Your BNB notes and your notes of this token are in different trees: move some BNB privately to yourself first."
      : `A private token operation pays its network gas (${formatEther(gasFee)} BNB) from one private BNB note, and ${
          largest ? `your largest holds ${formatEther(largest.shares)} BNB` : "you have no private BNB"
        }. Shield some BNB first.`,
  );
}

/**
 * Coin selection for a private BNB send that pays its gas the way a token operation does: from a separate BNB note in
 * the fee pair, so that on-chain (`exitAmount` 0, `feeAmount` the gas fee, a real fee-pair ciphertext) it cannot be
 * told from a private token send. The fee note is the smallest BNB note of a tree that covers `gasFee`; the main pair
 * takes the two largest of the others, which must hold `needed`. Among the trees where that works, the one whose main
 * pair holds the most. Undefined when no tree has a spare note: the send then pays its gas from the main pair.
 */
export function selectNativeWithFeeNote(
  scan: Pick<ScanResult, "tree" | "trees" | "notes">,
  gasFee: bigint,
  needed: bigint,
): SelectedNotes | undefined {
  let best: SelectedNotes | undefined;
  scan.trees.forEach((tree, t) => {
    const here = scan.notes.filter((n) => (n.tree ?? 0) === t && n.asset === NATIVE_ASSET && n.shares > 0n).sort(bySharesDesc);
    // Smallest first: the fee note should be the least useful note to the main pair.
    for (const fee of [...here].reverse()) {
      if (fee.shares < gasFee) continue;
      const inputs = here.filter((n) => n !== fee).slice(0, 2);
      const available = inputs.reduce((a, n) => a + n.shares, 0n);
      if (inputs.length === 0 || available < needed) continue;
      if (!best || available > best.available) best = { tree, inputs, available, fee };
      break;
    }
  });
  return best;
}

/**
 * Decides a private spend once its gas fee is known: `available` is what the main pair holds, and `gasFromFee` whether a
 * separate BNB note pays the gas (then it is not taken from `available`).
 */
type SpendPlanner = (gasFee: bigint, available: bigint, gasFromFee: boolean) => Promise<SpendPlan>;

/** What a private spend does, decided once its gas fee is known. */
interface SpendPlan {
  /** A note for someone else (or for the user's own other keys). */
  recipientNote?: { note: Note; viewKey: Uint8Array };
  /** Wei leaving to `recipient` before the exit fee, or everything left after the note and the gas fee. */
  exit?: bigint | "all";
  /** Public recipient of the exit. */
  recipient?: Address;
  /** Whom this spend pays, recorded in the sender's own change note (see SpendMemo). */
  to: Address;
  /** The memo to record instead of the one `to` implies, or null for none. */
  memo?: SpendMemo | null;
  /** A private swap: the exit goes to the vault itself, and this order rides in `ext.data`. */
  swap?: SwapOrder;
  /** Who owns the change note, if not the spender: the claimer of a payment link takes everything. BNB only. */
  changeOwner?: { opk: bigint; viewKey: Uint8Array };
  /**
   * A merge of the main pair into one note of the spender's: for BNB, planned again with `gasFromFee` when a spare BNB
   * note pays the gas.
   */
  merge?: boolean;
}

/** How far one try of a private spend went: whether the wallet was asked to sign, whether the operation was sent. */
interface SpendProgress {
  signing: boolean;
  sent: boolean;
  /** The wallet's notes the sent operation spends. */
  spends: OwnedNote[];
}

/** How often `follow` checks the balances against the chain, whatever the blocks held. */
export const FOLLOW_CHECK_MS = 30_000;
/** How often `follow` asks the indexer for what is new while its stream is down. */
export const FOLLOW_POLL_MS = 2_000;

/** What a view of the vault answers (see vault-sync.ts), in this thread or in the worker. */
type Outcome = { results: ScanResult[]; publicBalance?: bigint; through: bigint; verified: boolean };

/** How long a spend refused with `NullifierAlreadySpent` waits before it reads the events again. */
const SPENT_RETRY_DELAY_MS = 2_000;

/**
 * The least time a spend wants left on the root it proves against, in seconds: the vault knows a replaced root for
 * ROOT_VALIDITY_SECONDS (an hour), and signing, proving and inclusion must fit in what is left. With less, the notes
 * are read again first, which gives the root of the latest block.
 */
export const ROOT_MARGIN_SECONDS = 15 * 60;

/** Whether `e` (or an error it wraps) names the vault error `name`, by its name or its selector. */
function isVaultError(e: unknown, name: string): boolean {
  const selector = keccak256(toHex(`${name}()`)).slice(2, 10);
  for (let x = e, depth = 0; x !== undefined && x !== null && depth < 8; x = (x as { cause?: unknown }).cause, depth++) {
    const o = x as { message?: unknown; details?: unknown; shortMessage?: unknown; data?: unknown };
    const parts = typeof x === "string" ? [x] : [o.message, o.details, o.shortMessage, typeof o.data === "string" ? o.data : undefined];
    const text = parts.filter((t): t is string => typeof t === "string").join(" ");
    if (new RegExp(`\\b${name}\\b`).test(text) || text.toLowerCase().includes(selector)) return true;
  }
  return false;
}

/** Whether `e` (or an error it wraps) is the vault refusing a nullifier already spent. */
export function isNullifierAlreadySpent(e: unknown): boolean {
  return isVaultError(e, "NullifierAlreadySpent");
}

/** Whether `e` (or an error it wraps) is the vault refusing a root it no longer knows (replaced over an hour ago). */
export function isUnknownRoot(e: unknown): boolean {
  return isVaultError(e, "UnknownRoot");
}

/** A note the spend picked is spent in the latest read of the vault's events: found before the wallet is asked. */
class StaleNotes extends Error {
  constructor() {
    super("A note this would spend was spent a moment ago.");
    this.name = "StaleNotes";
  }
}

/**
 * A refusal that reading the events again can cure: a note spent a moment ago (the latest read shows it, or the
 * bundler's simulation refused it), or a root the vault no longer knows.
 */
const isStaleScan = (e: unknown) => e instanceof StaleNotes || isNullifierAlreadySpent(e) || isUnknownRoot(e);

/**
 * Everything a wallet needs for private BNB and listed tokens: activation, balances per asset, shielding, private
 * sends, unshielding, and (BNB only) payment links and private addresses. A private token operation pays its gas in
 * BNB, from a BNB note spent in the same proof. Public actions (register, shield) are sent by the user's wallet: they reveal nothing new. Private
 * actions (send, unshield) go through ERC-4337 so the user's address never signs a transaction for them; each pays
 * its own gas in BNB out of the notes it spends.
 */
export class PrivacyClient {
  keys?: PrivacyKeys;
  /** The wallet that activated privacy: it signs every private spend. */
  private wallet?: Wallet;
  /** The seed of this wallet's payment links, once it signed `linkKeyMessage` in this session (see link.ts). */
  private linkSeed?: Hex;
  private domain?: SpendDomain;
  private tokens?: ListedToken[];
  /** The router the last quote found in the vault: a guess for the next one's reads (see `routerHint`). */
  private routerSeen?: Address;
  /** The least shield of each asset as last read (see `minShield`). */
  private minShields = new Map<bigint, { value: Promise<bigint>; at: number }>();
  /** The indexer's last `/v2/config`, for what it may be taken from: never a spend's terms (see `ServedConfig`). */
  private served?: ServedConfig;
  /** Called as a private action moves through its steps. */
  onStep?: (step: PrivateStep) => void;
  /** Indexer serving vault events (services/indexer); unset reads the chain only. Its data is checked on-chain. */
  indexerUrl?: string;
  /**
   * Where the prover loads the CRS from (see `serveCrsFrom`). Required to prove: unset, a private action or a
   * provenance proof is refused before anything is signed, rather than loading it from Aztec's CDN, which would see
   * the user's IP.
   */
  crsBaseUrl?: string;
  private scan?: ScanResult;
  /** Nullifiers of the notes this client's own operations spent, once confirmed: never picked again. */
  private spentBySelf = new Set<bigint>();
  /** The end of the last spend queued on this client (see `exclusive`). */
  private spendQueue: Promise<unknown> = Promise.resolve();
  /** The notes paid to the user's private address, found by the same scan. */
  private inboxScan?: ScanResult;
  /** Every address's registered keys (see `keyDirectory`). */
  private directory?: KeyDirectory;
  /**
   * Where scans are kept between sessions (see storage.ts): an `IndexedDbStore` in a browser. In memory for the life of
   * the process by default.
   */
  store: KeyValueStore = defaultStore;
  /** The last scan's cache, and the keys it is for. */
  /** The view of the vault this thread keeps when no worker does (see vault-sync.ts), and the keys it is for. */
  private view?: { keys: PrivacyKeys | undefined; sync: VaultSync };
  /** The public balance the last check read: shown with a pushed block's balances, which read nothing. */
  private publicSeen?: bigint;
  /** How many `follow` loops keep this client's view current. */
  private following = 0;
  private prover?: Prover;
  /** The prover being created, while it is. */
  private proverLoading?: Promise<Prover>;
  /** The provenance circuit's prover, from the first proof that asked for it on (see `getProvenanceProver`). */
  private provenanceLoading?: Promise<Prover>;
  /**
   * For a sub-client (see `subClient`), the client whose provers it uses: one Barretenberg instance per circuit, made,
   * kept and destroyed by that client.
   */
  private proverOwner?: PrivacyClient;
  private workerSet?: PrivacyWorker;
  /** The worker the transact prover and the provenance prover were made in, when they were. */
  private proverWorker?: PrivacyWorker;
  private provenanceWorker?: PrivacyWorker;

  /**
   * A Web Worker that scans and proves for this client (see worker.ts): the page stays responsive meanwhile. Unset,
   * both run on this thread; one that stopped (see `PrivacyWorker.stopped`) is dropped, and they run here again.
   */
  get worker(): PrivacyWorker | undefined {
    if (this.workerSet?.stopped) this.workerSet = undefined;
    return this.workerSet;
  }

  set worker(w: PrivacyWorker | undefined) {
    this.workerSet = w;
  }

  constructor(
    readonly publicClient: PublicClient,
    readonly deployment: Deployment,
    readonly circuit: CompiledCircuit,
    readonly submitter: Submitter,
  ) {}

  // ------------------------------------------------------------------
  // Keys
  // ------------------------------------------------------------------

  /**
   * Derives the privacy keys from a wallet signature. The keys only come back next time if the wallet signs
   * deterministically, otherwise notes received with them would be lost. So:
   * - already registered: one signature, and the derived key must equal the registered one;
   * - first time: two signatures that must match, before anything is registered.
   * `onSecondSignature` lets the UI explain the second prompt.
   */
  async activate(wallet: Wallet, onSecondSignature?: () => void): Promise<PrivacyKeys> {
    await initHash();
    const message = keyDerivationMessage({
      domain: this.deployment.appDomain,
      address: wallet.account.address,
      chainId: this.publicClient.chain!.id,
      vault: this.deployment.vault,
    });
    const keys = await keysFromSignature(message, await wallet.signMessage({ message }));
    const signer = publicKeyToAddress(toHex(new Uint8Array([4, ...keys.walletKey.x, ...keys.walletKey.y])));
    if (signer.toLowerCase() !== wallet.account.address.toLowerCase()) {
      throw new Error("The signature does not come from the connected account (a smart-contract wallet cannot sign spends).");
    }
    const registeredOpk = await this.registeredOpk(wallet.account.address);

    if (registeredOpk !== 0n) {
      if (registeredOpk !== keys.opk) {
        throw new Error(
          "This signature does not match the privacy key registered for this address. The wallet may not sign deterministically, or the key was registered from another wallet.",
        );
      }
    } else {
      onSecondSignature?.();
      const again = await keysFromSignature(message, await wallet.signMessage({ message }));
      if (again.opk !== keys.opk) {
        throw new Error("This wallet does not sign deterministically: your keys could not be recovered later. Use another wallet.");
      }
    }
    this.keys = keys;
    this.wallet = wallet;
    return keys;
  }

  /**
   * The privacy keys in a form that can be kept and read back with `restoreKeys` (see `ExportedKeys`): they show the
   * wallet's notes and history, and cannot spend them. After `activate`.
   */
  exportKeys(): ExportedKeys {
    return exportPrivacyKeys(this.requireKeys());
  }

  /**
   * Activates with keys kept from an earlier `activate` (`exportKeys`), with no signature: they are refused unless they
   * are well formed (`importPrivacyKeys`), belong to `wallet` (their wallet key is its account's), and are the keys that
   * account registered in the vault (`keysOf(account).opk`, read now). Keys never registered are refused too: there is
   * nothing to check them against, and `activate` checks them with a second signature instead. Spending still needs a
   * `Spend` signature by `wallet` for every transaction; payment links and the perps key still need their own signatures.
   */
  async restoreKeys(wallet: Wallet, exported: unknown): Promise<PrivacyKeys> {
    await initHash();
    const keys = importPrivacyKeys(exported);
    const signer = publicKeyToAddress(toHex(new Uint8Array([4, ...keys.walletKey.x, ...keys.walletKey.y])));
    if (signer.toLowerCase() !== wallet.account.address.toLowerCase()) throw new Error("These keys belong to another account.");
    const registeredOpk = await this.registeredOpk(wallet.account.address);
    if (registeredOpk === 0n || registeredOpk !== keys.opk) throw new Error("These keys are not the ones this account registered.");
    this.keys = keys;
    this.wallet = wallet;
    return keys;
  }

  /**
   * Whether `owner` has registered privacy keys, so it can receive private notes (whoever registered them). Read from
   * every address's registrations in bulk (see `KeyDirectory`): the RPC is not asked about `owner`.
   */
  async canReceive(owner: Address): Promise<boolean> {
    return (await this.keyDirectory().lookup(owner, this.indexerUrl)) !== undefined;
  }

  /** The registered keys of every address, shared with this client's sub-clients. */
  private keyDirectory(): KeyDirectory {
    this.directory ??= new KeyDirectory(this.publicClient, this.deployment.vault, this.deployment.deployBlock);
    return this.directory;
  }

  /** Whether `owner`'s registered key is the one this client derived: the check after `activate`, for one's own address. */
  async isRegistered(owner: Address): Promise<boolean> {
    const opk = await this.registeredOpk(owner);
    return this.keys !== undefined && opk === this.keys.opk;
  }

  /**
   * The opk `owner` registered in the vault (`keysOf(owner)`), 0n for none: `readRegisteredOpk`, kept a minute for this
   * client's public client, so that the connect screen, `activate` (or `restoreKeys`) and `isRegistered` make one read of
   * the user's own address between them, not three. The read is the user's own address, which the RPC already sees with
   * the public balance.
   */
  async registeredOpk(owner: Address): Promise<bigint> {
    return readRegisteredOpk(this.publicClient, this.deployment.vault, owner);
  }


  async register(wallet: Wallet): Promise<Hex> {
    const keys = this.requireKeys();
    const hash = await this.sendAndWait(wallet, {
      address: this.deployment.vault,
      abi: privateVaultAbi,
      functionName: "register",
      args: [keys.opk, bytesToHex(keys.viewPublicKey)],
    });
    rememberRegisteredOpk(this.publicClient, this.deployment.vault, wallet.account.address, keys.opk);
    return hash;
  }

  // ------------------------------------------------------------------
  // Balances
  // ------------------------------------------------------------------

  /**
   * Reads what is new of the vault and finds the user's notes, and those of their private address. With `balanceOf`,
   * that address's public balance is read in the same eth_call as the root check, and returned.
   */
  private async rescan(balanceOf?: Address): Promise<bigint | undefined> {
    const o = await this.viewSync({ balanceOf, now: Math.floor(Date.now() / 1000) });
    this.take(o);
    return o.publicBalance;
  }

  /** The results of a view's answer, for the user's keys and their private address's. */
  private take(o: Outcome) {
    // In this thread the view's trees go on changing: the scan keeps them as they are now.
    [this.scan, this.inboxScan] = this.worker ? o.results : frozen(o.results);
    if (o.publicBalance !== undefined) this.publicSeen = o.publicBalance;
  }

  /** The key sets a scan tries, the user's and their private address's, and where their cache is kept. */
  private scanOwner(keys: PrivacyKeys): ScanOwner {
    return { chainId: this.publicClient.chain?.id ?? 0, vault: this.deployment.vault, keys: [keys, privateAddressKeys(keys)] };
  }

  /** What the worker needs to find this client's view of the vault: with no keys, the events alone. */
  private workerVault(keys: PrivacyKeys[]): Omit<WorkerVault, "rpcUrl"> {
    const store: WorkerStore = this.store instanceof IndexedDbStore ? { kind: "indexeddb", dbName: this.store.dbName, storeName: this.store.storeName } : { kind: "memory" };
    return { chainId: this.publicClient.chain?.id ?? 0, vault: this.deployment.vault, fromBlock: this.deployment.deployBlock, indexerUrl: this.indexerUrl, keys, store };
  }

  /** This thread's view of the vault for the user's keys (or the events alone, before activation). */
  private localView(): VaultSync {
    if (!this.view || this.view.keys !== this.keys) {
      const owner = this.keys ? this.scanOwner(this.keys) : { chainId: this.publicClient.chain?.id ?? 0, vault: this.deployment.vault, keys: [] };
      this.view = {
        keys: this.keys,
        sync: openVaultSync({ client: this.publicClient, vault: this.deployment.vault, fromBlock: this.deployment.deployBlock, indexerUrl: this.indexerUrl, owner, store: this.store }),
      };
    }
    return this.view.sync;
  }

  /** The key sets of this client's view: its own and its private address's, or none before activation. */
  private viewKeys(): PrivacyKeys[] {
    return this.keys ? this.scanOwner(this.keys).keys : [];
  }

  private viewSync(o: { balanceOf?: Address; verify?: boolean; now?: number }): Promise<Outcome> {
    return this.worker ? this.worker.sync(this.workerVault(this.viewKeys()), o) : this.localView().sync(o);
  }

  private viewPush(b: StreamBlock, now: number): Promise<Outcome | "gap"> {
    return this.worker ? this.worker.push(this.workerVault(this.viewKeys()), b, now) : this.localView().push(b, now);
  }

  /**
   * The balances as the last session kept them in `store` (see storage.ts), with no request at all: what a wallet shows
   * at once after a reload, before `refresh` reads what is new. Undefined when nothing is kept. After `activate`.
   */
  async restore(): Promise<Omit<Balances, "publicBalance"> | undefined> {
    this.requireKeys();
    const now = Math.floor(Date.now() / 1000);
    const restored = this.worker ? await this.worker.restore(this.workerVault(this.viewKeys()), now) : await this.localView().restore(now);
    if (!restored) return undefined;
    // Nothing is hashed for a restored balance: a spend reads the notes again before it is signed.
    const scans = this.worker ? restored : frozen(restored, false);
    [this.scan, this.inboxScan] = scans;
    const history = this.withTimes(mergeInbox(this.scan!.history, this.inboxScan!.history));
    return {
      privateBalance: this.scan!.balance,
      privateBalances: this.scan!.balances,
      notes: this.scan!.notes,
      history,
      inbox: { amount: this.inboxScan!.balance, notes: this.inboxScan!.notes },
      pendingExits: history.flatMap((e) => (e.exit && e.exit.state !== "paid" ? [e.exit] : [])),
    };
  }

  async refresh(owner: Address): Promise<Balances> {
    this.requireKeys();
    this.onStep?.("scanning");
    // The public balance rides in the scan's one eth_call, with the root check.
    const publicBalance = (await this.rescan(owner)) ?? (await this.publicClient.getBalance({ address: owner }));
    return this.balances(publicBalance);
  }

  /** The balances of the last scan, with `publicBalance`. */
  private balances(publicBalance: bigint): Balances {
    if (!this.scan || !this.inboxScan) throw new Error("scan failed");
    const history = this.withTimes(mergeInbox(this.scan.history, this.inboxScan.history));
    return {
      privateBalance: this.scan.balance,
      privateBalances: this.scan.balances,
      publicBalance,
      notes: this.scan.notes,
      history,
      inbox: { amount: this.inboxScan.balance, notes: this.inboxScan.notes },
      pendingExits: history.flatMap((e) => (e.exit && e.exit.state !== "paid" ? [e.exit] : [])),
    };
  }

  /**
   * Keeps the balances current until the returned function is called, calling `onUpdate` with each new state
   * (docs/bnb/indexing-plan.md, 4). With an indexer:
   * - its stream (GET /v2/stream) pushes each new block, applied here at once with no request at all: the block's notes,
   *   spends and history show as soon as the indexer reads the block;
   * - every `checkMs` (30 s), whatever happened, a `refresh`: the events after the confirmed range read again, the root
   *   they give checked on-chain with the owner's public balance in one eth_call, and the chain read instead if the
   *   indexer's events do not give a root the vault knows. What a pushed block shows is checked at the latest then, and
   *   before anything is signed (the spend's own check);
   * - while the stream is down, the indexer is asked every `pollMs` (2 s) for what is new, with no RPC request.
   * Without an indexer, a `refresh` every `checkMs`. Nothing here is asked because of what a block held: when and what
   * this asks never depends on whether the wallet's own notes appeared. `onError` is told of a refresh that failed; the
   * next one tries again.
   */
  follow(p: { owner: Address; onUpdate: (b: Balances) => void; onError?: (e: unknown) => void; checkMs?: number; pollMs?: number }): () => void {
    this.requireKeys();
    let stopped = false;
    const keys = this.keys;
    if (this.indexerUrl) this.following++;
    const run = (f: () => Promise<Balances | undefined>) =>
      f().then(
        (b) => {
          if (b && !stopped && this.keys === keys) p.onUpdate(b);
        },
        (e) => {
          if (!stopped) p.onError?.(e);
        },
      );
    const check = () => run(() => this.refresh(p.owner));
    void check();
    const timers = [setInterval(() => void check(), p.checkMs ?? FOLLOW_CHECK_MS)];
    let unlisten: (() => void) | undefined;
    if (this.indexerUrl) {
      const stream = IndexerStream.of(this.indexerUrl);
      unlisten = stream.listen({
        block: (b) => void run(() => this.applyPushed(b)),
        reorg: (fromBlock) => void run(() => this.dropFrom(fromBlock)),
      });
      timers.push(setInterval(() => !stream.connected && void run(() => this.syncServed()), p.pollMs ?? FOLLOW_POLL_MS));
    }
    return () => {
      if (stopped) return;
      stopped = true;
      if (this.indexerUrl) this.following--;
      for (const t of timers) clearInterval(t);
      unlisten?.();
    };
  }

  /**
   * A block the indexer pushed, applied with no request on top of the unconfirmed blocks held. A block that does not
   * follow on from what is held (one missed, or nothing synced yet) makes it ask the indexer for what is new instead.
   */
  private async applyPushed(b: StreamBlock): Promise<Balances | undefined> {
    if (!this.scan) return undefined;
    const o = await this.viewPush(b, Math.floor(Date.now() / 1000));
    if (o === "gap") return this.syncServed();
    this.take(o);
    return this.balances(this.publicSeen ?? 0n);
  }

  /** Blocks from `fromBlock` on changed: the indexer is asked for them again (its next pushed block replaces them too). */
  private async dropFrom(_fromBlock: bigint): Promise<Balances | undefined> {
    return this.syncServed();
  }

  /** What is new from the indexer alone, unchecked (as a pushed block): one request, none to the RPC. */
  private async syncServed(): Promise<Balances | undefined> {
    if (!this.indexerUrl || !this.scan) return undefined;
    this.take(await this.viewSync({ verify: false, now: Math.floor(Date.now() / 1000) }));
    return this.balances(this.publicSeen ?? 0n);
  }

  // ------------------------------------------------------------------
  // Fees
  // ------------------------------------------------------------------

  /** The exit fee on `amount` leaving to a public address, and what the recipient receives (the same 1% for every asset). */
  exitFeeOf(amount: bigint): { fee: bigint; net: bigint } {
    return exitFeeOf(amount);
  }

  /** The vault's exit fee, large-exit threshold, delay and window cap for `asset` (BNB by default) (`readExitTerms`). */
  async exitTerms(asset?: AssetLike): Promise<ExitTerms> {
    return readExitTerms(this.publicClient, this.deployment.vault, asset);
  }




  /**
   * What an exit of `amount` (before the exit fee; for BNB, after the gas fee) would do now: the fee, what the
   * recipient receives, and whether it would wait 24 hours, as the vault decides it.
   */
  async exitQuote(amount: bigint, asset?: AssetLike): Promise<ExitQuote> {
    return this.exitQuoteOf(amount, await this.exitTerms(asset));
  }

  private exitQuoteOf(amount: bigint, terms: ExitTerms): ExitQuote {
    const { fee, net } = exitFeeOf(amount);
    const reason = exitHoldReason(terms, net);
    return { asset: terms.asset, fee, net, held: reason !== undefined, ...(reason && { reason }) };
  }

  // ------------------------------------------------------------------
  // Private swaps
  // ------------------------------------------------------------------

  /** The vault's swap settings: `swapState()`, read at `blockNumber` when given. */
  async swapTerms(blockNumber?: bigint): Promise<SwapTerms> {
    const [router, paused, maxSwapIn, pending, maxGasFee] = await this.publicClient.readContract({
      address: this.deployment.vault,
      abi: privateVaultAbi,
      functionName: "swapState",
      blockNumber,
    });
    return { router, paused, maxSwapIn, pending, maxGasFee };
  }

  /** The most BNB an operation may carry as its gas fee, as the vault sets it now. */
  async gasFeeCeiling(): Promise<bigint> {
    return (await this.swapTerms()).maxGasFee;
  }

  /**
   * Why the vault would refuse this swap now, or nothing. A swap above a limit is refused, never held. One eth_call:
   * the swap settings, the vault's pauses and the token's config.
   */
  async swapRefusal(assetIn: AssetLike, amountIn: bigint, assetOut: AssetLike): Promise<SwapRefusal | undefined> {
    const [a, b] = [toAsset(assetIn), toAsset(assetOut)];
    const early = swapShapeRefusal(a, b, amountIn);
    if (early) return early;
    const vault = this.deployment.vault;
    const token = assetAddress(a === NATIVE_ASSET ? b : a);
    const r = await this.readAll([
      { address: vault, abi: privateVaultAbi, functionName: "swapState" },
      { address: vault, abi: privateVaultAbi, functionName: "paused" },
      { address: vault, abi: privateVaultAbi, functionName: "entriesPaused" },
      { address: vault, abi: privateVaultAbi, functionName: "tokenConfig", args: [token] },
    ]);
    const [router, swapsPaused, maxSwapIn, pending, maxGasFee] = need<readonly [Address, boolean, bigint, bigint, bigint]>(r[0]);
    return swapRefusalOf(
      { swap: { router, paused: swapsPaused, maxSwapIn, pending, maxGasFee }, paused: need<boolean>(r[1]), entriesPaused: need<boolean>(r[2]), tokenConfig: need<TokenConfig>(r[3]) },
      a,
      amountIn,
    );
  }

  /** The adapters this app pins (see `Deployment.adapters`). */
  private pinnedAdapters(): Address[] {
    return this.deployment.adapters ?? (this.deployment.adapter ? [this.deployment.adapter] : []);
  }

  /**
   * The router a swap is likely to go through: the one the last quote read, else the indexer's config. Only a guess that
   * lets `adapterOf` ride in the same eth_call as the router itself: it is used only when the vault, at the same block,
   * names the same router.
   */
  private routerHint(): Address | undefined {
    return this.routerSeen ?? this.served?.swapState.router;
  }

  /**
   * Refuses a pinned adapter whose implementation is pinned and that runs another one at `blockNumber`. Every doubt
   * refuses: a pin that is not an address, two keys for the adapter (one checksummed) that disagree, a slot that cannot be
   * read. An adapter with no pin is not read.
   */
  private async checkImplementation(adapter: Address, blockNumber: bigint): Promise<void> {
    const pins = Object.entries(this.deployment.adapterImplementations ?? {})
      .filter(([key]) => key.toLowerCase() === adapter.toLowerCase())
      .map(([, implementation]) => String(implementation).toLowerCase());
    if (pins.length === 0) return;
    const expected = pins[0]!;
    if (!/^0x[0-9a-f]{40}$/.test(expected) || pins.some((p) => p !== expected)) throw new Error(swapRefusalText("venue-upgraded"));
    let slot: Hex | undefined;
    try {
      slot = await this.publicClient.getStorageAt({ address: adapter, slot: IMPLEMENTATION_SLOT, blockNumber });
    } catch {
      throw new Error(swapRefusalText("venue-unchecked"));
    }
    if (!slot || !/^0x[0-9a-fA-F]{64}$/.test(slot)) throw new Error(swapRefusalText("venue-unchecked"));
    // The whole word: an address fills its low 20 bytes, and the 12 above it are zero.
    if (slot.toLowerCase() !== pad(expected as Hex).toLowerCase()) throw new Error(swapRefusalText("venue-upgraded"));
  }

  /**
   * What a private swap of `amountIn` would do now, read from the pool with an `eth_call`: the fee on the input, what comes
   * out, the gas, and the price's move. It asks the pinned adapter the router would trade through, when the deployment
   * pins any: the router is upgradeable and pays as little as the order's minimum allows, so it must not be what sets that
   * minimum. A token the router would send through an adapter that is not pinned is not quoted.
   *
   * Two rounds: one eth_call for the block, the router and the adapter it trades through (when the router is the one
   * expected, see `routerHint`); then, at that block, both quotes in one eth_call beside the adapter's code. Every read is
   * at that one block: an upgrade landing between two of them could otherwise pass the check and still quote.
   */
  async quoteSwap(assetIn: AssetLike, amountIn: bigint, assetOut: AssetLike): Promise<SwapQuote> {
    const isBuy = toAsset(assetIn) === NATIVE_ASSET;
    const token = assetAddress(isBuy ? assetOut : assetIn);
    const hint = this.pinnedAdapters().length > 0 ? this.routerHint() : undefined;
    const r = await this.readAll([
      { address: MULTICALL3_ADDRESS, abi: multicall3Abi, functionName: "getBlockNumber" },
      { address: this.deployment.vault, abi: privateVaultAbi, functionName: "swapState" },
      ...(hint ? [{ address: hint, abi: terminalRouterAbi, functionName: "adapterOf", args: [token] }] : []),
    ]);
    const [router] = need<readonly [Address]>(r[1]);
    const routed = hint && isAddressEqual(hint, router) && r[2]?.status === "success" ? (r[2].result as Address) : undefined;
    return this.quoteAt({ block: need<bigint>(r[0]), router, routed }, assetIn, amountIn, assetOut);
  }

  /**
   * The quote at `head.block`, whose router the vault named at that block, and `routed`, the adapter that router trades
   * `token` through at that block when it was read in the same eth_call (read here otherwise).
   */
  private async quoteAt(head: { block: bigint; router: Address; routed?: Address }, assetIn: AssetLike, amountIn: bigint, assetOut: AssetLike): Promise<SwapQuote> {
    const { block: blockNumber, router } = head;
    if (router === zeroAddress) throw new Error(swapRefusalText("no-router"));
    this.routerSeen = router;
    const [a, b] = [assetAddress(assetIn), assetAddress(assetOut)];
    const { fee, net: swapped } = exitFeeOf(amountIn);
    const isBuy = a === zeroAddress;
    const token = isBuy ? b : a;
    const pinned = this.pinnedAdapters();
    let adapter: Address | undefined;
    if (pinned.length > 0) {
      const trades =
        head.routed ?? need<Address>((await this.readAll([{ address: router, abi: terminalRouterAbi, functionName: "adapterOf", args: [token] }], blockNumber))[0]);
      adapter = pinned.find((x) => x.toLowerCase() === trades.toLowerCase());
      if (!adapter) throw new Error(swapRefusalText("venue-not-pinned"));
    }
    const quote = (amount: bigint) =>
      adapter
        ? { address: adapter, abi: venueAdapterAbi, functionName: "quote", args: [token, isBuy, amount] }
        : { address: router, abi: terminalRouterAbi, functionName: "quote", args: [a, amount, b] };
    // The price of a very small swap, for the price's move: a ten-thousandth, or as little as the pool still prices.
    const refIn = swapped / 10_000n > 0n ? swapped / 10_000n : swapped;
    // The adapter's code beside the quotes, at the same block. The quotes count only if its code is the pinned one.
    const [code, quotes, price] = await Promise.allSettled([
      adapter ? this.checkImplementation(adapter, blockNumber) : Promise.resolve(),
      this.readAll([quote(swapped), quote(refIn)], blockNumber),
      this.submitter.gasPrice().catch(() => FALLBACK_PRICE),
    ]);
    if (code.status === "rejected") throw code.reason;
    if (quotes.status === "rejected") throw quotes.reason;
    // A buy on a launch's curve that would reach its graduation: the adapter refuses to quote it, and says why.
    if (adapter && isBuy && quotes.value[0]?.status === "failure" && revertedError(quotes.value[0].error)?.name === "WouldGraduate")
      throw new Error(swapRefusalText("would-graduate"));
    const [out, refOut] = [need<bigint>(quotes.value[0]), need<bigint>(quotes.value[1])];
    const gasPrice = price.status === "fulfilled" ? price.value : FALLBACK_PRICE;
    return {
      assetIn: toAsset(assetIn),
      assetOut: toAsset(assetOut),
      amountIn,
      fee,
      swapped,
      out,
      gasFee: gasFeeFor({ verificationGasLimit: DEFAULT_VERIFICATION_GAS, callGasLimit: SWAP_CALL_GAS, preVerificationGas: DEFAULT_PRE_VERIFICATION_GAS, ...gasPrice }),
      priceImpactBps: priceImpactBps(swapped, out, refIn, refOut),
    };
  }

  /**
   * Swaps out of the private balance: an unshield and a shield in one atomic operation, with the vault as the recipient and
   * the order bound to the proof. The input is what leaves the notes before the 1% exit fee; a BNB input pays its gas from
   * a spare BNB note when there is one, as a private send does, and a token's from a BNB note always. If the swap fails
   * for any reason, the whole input comes back as a note, with no fee, in the same operation.
   *
   * Two rounds before the wallet is asked: one eth_call for everything the spend and the swap check (the root's validity,
   * the chain's time and block, the domain, the swap settings and the gas ceiling, the pauses, the token's config, the
   * adapter the router trades through), then the quotes at that block (see `quoteSwap`).
   * @throws When the vault would refuse it (see `swapRefusal`), before anything is signed.
   */
  privateSwap(params: PrivateSwapParams): Promise<SwapResult> {
    return this.exclusive(() => this.privateSwapNow(params));
  }

  private async privateSwapNow(params: PrivateSwapParams): Promise<SwapResult> {
    const keys = this.requireKeys();
    const { amountIn } = params;
    const [assetIn, assetOut] = [toAsset(params.assetIn), toAsset(params.assetOut)];
    const early = swapShapeRefusal(assetIn, assetOut, amountIn);
    if (early) throw new Error(swapRefusalText(early));
    if (params.minOut === undefined && params.slippageBps === undefined) throw new Error("A swap needs a minimum or a slippage.");
    const token = assetAddress(assetIn === NATIVE_ASSET ? assetOut : assetIn);
    const hint = this.pinnedAdapters().length > 0 ? this.routerHint() : undefined;
    const reads = await this.preSpend({ token, ...(hint && { adapterOf: { router: hint, token } }) });
    const refusal = swapRefusalOf({ ...reads, tokenConfig: reads.token!.config }, assetIn, amountIn);
    if (refusal) throw new Error(swapRefusalText(refusal));
    const routed = reads.adapterOf && isAddressEqual(reads.adapterOf.router, reads.swap.router) ? reads.adapterOf.adapter : undefined;
    const quote = await this.quoteAt({ block: reads.block, router: reads.swap.router, routed }, assetIn, amountIn, assetOut);
    const minOut = params.minOut ?? minOutFor(quote.out, params.slippageBps!);
    if (quote.out < minOut) throw new Error("The price moved past your minimum. Check the new quote and try again.");
    // The chain's time and the device's may differ by a little: count from whichever is later.
    const now = Math.max(reads.now, Math.floor(Date.now() / 1000));
    const deadline = now + (params.deadlineSeconds ?? DEFAULT_SWAP_DEADLINE_SECONDS);

    // The note that comes back, output or refund: the same stub serves either, since only one is ever inserted, and its
    // nullifier binds its leaf. Amount 0 and asset out here: the events give the real ones.
    const returning = newNote(keys.opk, 0n, assetOut);
    const order: SwapOrder = {
      assetOut: assetAddress(assetOut),
      minOut,
      deadline,
      stub: stubOf(returning),
      ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho: returning.rho, r: returning.r, shares: 0n, asset: assetOut })),
    };

    const sent: { logs?: ReceiptLog[] } = {};
    const result = await this.privateSpend(
      assetIn,
      async () => ({
        exit: amountIn,
        recipient: this.deployment.vault,
        to: this.deployment.vault,
        memo: null,
        swap: order,
      }),
      sent,
      reads,
    );
    return { ...result, ...this.swapEnd(sent.logs, result.exitId), quote, minOut, deadline, held: false };
  }

  /**
   * How a swap ended, from the logs of its receipt as the submitter got them (the bundler's), since the operation
   * succeeds whether it settled or refunded. Never from `eth_getTransactionReceipt` on the RPC: asking for the receipt of
   * this transaction would tell the RPC which operation is the user's. With no logs, `unknown`: the next scan tells.
   */
  private swapEnd(receiptLogs: ReceiptLog[] | undefined, id: bigint): Pick<SwapResult, "state" | "noteAmount" | "noteAsset"> {
    if (!receiptLogs) return { state: "unknown" };
    // Only the vault's: the router and whatever a launch's token calls can emit an event of the same shape.
    const logs = receiptLogs.filter((l) => isAddressEqual(l.address, this.deployment.vault));
    const ends = parseEventLogs({ abi: privateVaultAbi, eventName: ["SwapSettled", "SwapRefunded"], logs: logs as never, strict: true }).filter((l) => l.args.id === id);
    const end = ends[0];
    if (!end) return { state: "pending" };
    return end.eventName === "SwapSettled"
      ? { state: "settled", noteAmount: end.args.out, noteAsset: BigInt(end.args.assetOut) }
      : { state: "refunded", noteAmount: end.args.amountIn, noteAsset: BigInt(end.args.assetIn) };
  }

  /**
   * Gives back, as a note, a swap whose execution never ended, once its deadline has passed. Anyone can do this, and the
   * note still belongs only to its owner, so prefer to let the keeper do it: this sends a public transaction from the
   * connected wallet, which links that wallet to the swap.
   */
  async refundSwap(wallet: Wallet, id: bigint): Promise<Hex> {
    return this.sendAndWait(wallet, { address: this.deployment.vault, abi: privateVaultAbi, functionName: "refundSwap", args: [id], chain: this.publicClient.chain });
  }

  /**
   * The tokens the vault lists, each checked on-chain, with its symbol, name and decimals read from the token and its
   * current limits, in one multicall. Which tokens: the indexer's `/v2/config` when it serves it (one small request, the
   * same for everyone), else the vault's TokenListed events (through the indexer when set, only that kind). A token the
   * indexer names that the vault does not list is left out; one it omits does not show by name (its notes still do).
   * Cached for the session; `fresh` reads them again.
   */
  async listedTokens(fresh = false): Promise<ListedToken[]> {
    if (this.tokens && !fresh) return this.tokens;
    const addresses = await this.listedAddresses();
    const details = await this.tokenDetails(addresses);
    const tokens = addresses.map((address, i): ListedToken | undefined => {
      const { config, symbol, name, decimals } = details[i]!;
      const [listed, entriesPaused, largeExitThreshold, windowCap, minShield] = config;
      // An event the chain does not back (an indexer's mistake), or a token whose amounts could not be shown.
      if (!listed || decimals === undefined) return undefined;
      return {
        address,
        asset: BigInt(address),
        symbol: symbol ?? `${address.slice(0, 6)}…${address.slice(-4)}`,
        name: name ?? "",
        decimals,
        entriesPaused,
        largeExitThreshold,
        windowCap,
        minShield,
      };
    });
    this.tokens = tokens.filter((t): t is ListedToken => t !== undefined);
    return this.tokens;
  }

  /** The addresses of the tokens the vault may list, to be checked on-chain (see `listedTokens`). */
  private async listedAddresses(): Promise<Address[]> {
    const served = this.indexerUrl ? await fetchServedConfig(this.indexerUrl) : undefined;
    // A config for another vault is not this deployment's: the events are read instead.
    if (served && isAddressEqual(served.vault, this.deployment.vault)) {
      this.served = served;
      return [...new Set(served.tokens.map((t) => t.address))];
    }
    const { logs } = await fetchVaultLogs(this.publicClient, this.deployment.vault, this.deployment.deployBlock, this.indexerUrl, ["TokenListed"]);
    return [...new Set(logs.map((l) => getAddress(l.args.token as string)))];
  }

  /**
   * Each token's vault config, symbol, name and decimals, in one Multicall3 call: the public RPC limits requests per
   * address, and four reads per token at once were refused as soon as a few tokens were listed. A token whose symbol,
   * name or decimals cannot be read gets `undefined` for it; the vault's config must read.
   */
  private async tokenDetails(addresses: Address[]): Promise<{ config: TokenConfig; symbol?: string; name?: string; decimals?: number }[]> {
    if (!addresses.length) return [];
    const vault = this.deployment.vault;
    const contracts = addresses.flatMap((address) => [
      { address: vault, abi: privateVaultAbi, functionName: "tokenConfig", args: [address] },
      { address, abi: erc20Abi, functionName: "symbol" },
      { address, abi: erc20Abi, functionName: "name" },
      { address, abi: erc20Abi, functionName: "decimals" },
    ]);
    let results: { status: "success" | "failure"; result?: unknown; error?: Error }[] | undefined;
    for (const wait of [0, 1_000, 3_000]) {
      if (wait) await new Promise((resolve) => setTimeout(resolve, wait));
      try {
        results = (await this.publicClient.multicall({ contracts: contracts as never, allowFailure: true, multicallAddress: MULTICALL3_ADDRESS })) as never;
        break;
      } catch (e) {
        // The whole call refused (a rate limit, a node failing): tried again a little later.
        if (wait === 3_000) throw e;
      }
    }
    return addresses.map((_, i) => {
      const [config, symbol, name, decimals] = results!.slice(i * 4, i * 4 + 4);
      if (config!.status !== "success") throw config!.error ?? new Error("The vault's token config could not be read.");
      const ok = <T>(r: { status: string; result?: unknown } | undefined) => (r?.status === "success" ? (r.result as T) : undefined);
      return { config: config!.result as TokenConfig, symbol: ok<string>(symbol), name: ok<string>(name), decimals: ok<number>(decimals) };
    });
  }

  /**
   * About what a private action pays for gas now, in wei: the maximum cost of an operation with the usual limits at
   * the bundler's price. The action itself prices its operation exactly before proving.
   */
  async estimateGasFee(exit = false): Promise<bigint> {
    const price = await this.submitter.gasPrice().catch(() => FALLBACK_PRICE);
    return gasFeeFor({
      verificationGasLimit: DEFAULT_VERIFICATION_GAS,
      callGasLimit: exit ? EXIT_CALL_GAS : PLAIN_CALL_GAS,
      preVerificationGas: DEFAULT_PRE_VERIFICATION_GAS,
      ...price,
    });
  }

  /** The same for a private swap, before any quote. */
  async estimateSwapGasFee(): Promise<bigint> {
    const price = await this.submitter.gasPrice().catch(() => FALLBACK_PRICE);
    return gasFeeFor({ verificationGasLimit: DEFAULT_VERIFICATION_GAS, callGasLimit: SWAP_CALL_GAS, preVerificationGas: DEFAULT_PRE_VERIFICATION_GAS, ...price });
  }

  /**
   * Fetches now, for a form that just opened (or whose amount changed), what a private action of this kind asks the
   * bundler before the wallet is prompted: the gas price (a bundler submitter keeps it 15 s) and the gas estimate of an
   * operation of this shape (kept 60 s). The action then finds both and goes to the wallet after one read of the chain.
   * The estimate carries nothing of the user's: random nullifiers, commitments, ciphertexts, recipient and order,
   * placeholder amounts, a random proof, and the scanned root, which every synced wallet shares (the vault refuses an
   * unknown root before the proof). With no scan yet, only the price. Never throws: the action fetches what is missing.
   */
  async prepareSpend(kind: "send" | "unshield" | "swap" = "send"): Promise<void> {
    try {
      const price = await this.submitter.gasPrice();
      const scan = this.scan;
      if (!scan) return;
      const callGasLimit = kind === "swap" ? SWAP_CALL_GAS : kind === "unshield" ? EXIT_CALL_GAS : PLAIN_CALL_GAS;
      const gas: GasParams = { verificationGasLimit: DEFAULT_VERIFICATION_GAS, callGasLimit, preVerificationGas: DEFAULT_PRE_VERIFICATION_GAS, ...price };
      const gasFee = gasFeeFor(gas);
      const vault = this.deployment.vault;
      const bytes = (n: number) => bytesToHex(crypto.getRandomValues(new Uint8Array(n)));
      const recipient = kind === "swap" ? vault : kind === "unshield" ? (bytes(20) as Address) : zeroAddress;
      const ext = accountExt(vault, gasFee, gas, recipient);
      const data =
        kind === "swap"
          ? encodeSwapData(callGasLimit, { assetOut: bytes(20) as Address, minOut: 1n, deadline: Math.floor(Date.now() / 1000) + DEFAULT_SWAP_DEADLINE_SECONDS, stub: randomField(), ciphertext: bytes(NOTE_CIPHERTEXT_LENGTH) })
          : ext.data;
      const tx: Transaction = {
        root: scan.tree.root(),
        nullifiers: [randomField(), randomField(), randomField()],
        commitments: [randomField(), randomField(), randomField(), randomField()],
        exitAsset: zeroAddress,
        // The gas fee, and for an exit or a swap as much again: amounts the vault's checks take, the same for everyone.
        exitAmount: kind === "send" ? gasFee : gasFee * 2n,
        feeAmount: 0n,
        ext: { ...ext, data, ciphertext0: bytes(NOTE_CIPHERTEXT_LENGTH), ciphertext1: bytes(NOTE_CIPHERTEXT_LENGTH), ciphertext2: bytes(NOTE_CIPHERTEXT_LENGTH), ciphertext3: bytes(NOTE_CIPHERTEXT_LENGTH) },
      };
      await this.submitter.estimate(buildUserOp(vault, tx, bytes(PROOF_BYTES), gas), { ...gas, maxFeePerGas: 0n, maxPriorityFeePerGas: 0n });
    } catch {
      // A bundler that cannot be reached now: the action asks again.
    }
  }

  // ------------------------------------------------------------------
  // Private address (see private-address.ts)
  // ------------------------------------------------------------------

  /** The user's private address: what their payment link carries. After `activate`. */
  privateAddress(): PrivateAddress {
    return privateAddressOf(privateAddressKeys(this.requireKeys()));
  }

  /**
   * Moves what waits at the private address into the user's balance: one private transaction, signed by the wallet,
   * that spends up to two of its notes (the largest) and pays its gas. Call again while some remain.
   */
  collectPrivateAddress(): Promise<SpendResult> {
    return this.exclusive(() => this.collectPrivateAddressNow());
  }

  private async collectPrivateAddressNow(): Promise<SpendResult> {
    const keys = this.requireKeys();
    const inbox = this.inboxScan;
    if (!inbox || inbox.balance === 0n) throw new Error("Nothing is waiting at your private address.");
    const client = this.subClient(privateAddressKeys(keys), this.wallet);
    client.scan = inbox;
    const me = { opk: keys.opk, viewKey: keys.viewPublicKey };
    try {
      return await client.privateSpend(NATIVE_ASSET, async (gasFee, available) => {
        if (available <= gasFee) throw new Error("What waits at your private address is less than the gas to collect it.");
        return {
          recipientNote: { note: newNote(keys.opk, available - gasFee), viewKey: keys.viewPublicKey },
          to: zeroAddress,
          memo: null,
          changeOwner: me,
        };
      });
    } finally {
      await client.releaseView();
    }
  }

  /** Pays `amount` wei privately to someone's private address, from this client's notes. Only they can find the note. */
  payPrivateAddress(to: PrivateAddress, amount: bigint): Promise<SpendResult> {
    return this.exclusive(() => this.payPrivateAddressNow(to, amount));
  }

  private async payPrivateAddressNow(to: PrivateAddress, amount: bigint): Promise<SpendResult> {
    const id = privateAddressId(to);
    return this.privateSpend(NATIVE_ASSET, async () => {
      const note = newNote(to.opk, amount);
      return {
        recipientNote: { note, viewKey: to.viewKey },
        to: id,
        memo: { kind: "paid", to: id, rho: note.rho, r: note.r, shares: amount },
      };
    });
  }

  /**
   * Brings the two largest notes of `asset` (BNB by default) of one tree into one note of the wallet's own: a spend takes
   * two notes at most, so a payer whose balance is spread over many notes merges them before it can pay a larger amount.
   * The gas comes from a third BNB note when one covers it, as for a token, so a BNB merge looks like any token
   * operation; for BNB with no such note, out of the two notes.
   */
  mergeNotes(asset?: AssetLike): Promise<SpendResult> {
    return this.exclusive(() => this.mergeNotesNow(asset));
  }

  private async mergeNotesNow(asset?: AssetLike): Promise<SpendResult> {
    const a = toAsset(asset);
    const self = this.selfAddress();
    return this.privateSpend(a, async (gasFee, available, gasFromFee) => {
      const amount = a === NATIVE_ASSET && !gasFromFee ? available - gasFee : available;
      if (amount <= 0n) throw new InsufficientFunds("Nothing to merge after the gas.");
      return {
        recipientNote: { note: newNote(self.opk, amount, a), viewKey: self.viewKey },
        to: zeroAddress,
        memo: null,
        merge: true,
      };
    });
  }

  // ------------------------------------------------------------------
  // Public actions, sent by the user's wallet
  // ------------------------------------------------------------------

  /**
   * Moves `amount` of the wallet's BNB (wei), or of a listed token (`asset`, in its base units), into a private note:
   * the user's own, or, with `owner`, one for that private address (BNB only; it needs no activation). No fee. For a
   * token, the wallet first approves the vault for `amount` if its allowance is lower: two transactions. Returns the
   * shield's transaction hash.
   */
  async shield(wallet: Wallet, amount: bigint, owner?: PrivateAddress, asset?: AssetLike): Promise<Hex> {
    if (amount <= 0n) throw new Error("Enter an amount to shield.");
    const a = toAsset(asset);
    if (a !== NATIVE_ASSET && owner) throw new Error("A private address takes BNB only.");
    const vault = this.deployment.vault;
    // The vault refuses less than its minimum shield (`AmountBelowMinimum`): refused here before anything is signed.
    const belowMinimum = (least: string) => new Error(`The vault takes at least ${least} in one deposit: shield at least that. Nothing was sent.`);
    if (a === NATIVE_ASSET) {
      const least = await this.minShield();
      if (amount < least) throw belowMinimum(`${formatEther(least)} BNB`);
    }
    // Paying someone's private address needs no activation, so nothing may have loaded the hash yet.
    await initHash();
    const { opk, viewKey } = owner ?? this.selfAddress();
    const note = newNote(opk, amount, a);
    const ciphertext = bytesToHex(encryptNote(viewKey, { rho: note.rho, r: note.r, shares: amount, asset: a }));
    if (a === NATIVE_ASSET) {
      return this.sendAndWait(wallet, {
        address: vault,
        abi: privateVaultAbi,
        functionName: "shield",
        args: [stubOf(note), ciphertext],
        value: amount,
      });
    }
    const token = assetAddress(a);
    const [[listed, entriesPaused, , , least], allPaused] = await Promise.all([
      this.publicClient.readContract({ address: vault, abi: privateVaultAbi, functionName: "tokenConfig", args: [token] }),
      // The vault's global entries pause closes every token too.
      this.publicClient.readContract({ address: vault, abi: privateVaultAbi, functionName: "entriesPaused" }),
    ]);
    if (!listed) throw new Error("The vault does not list this token.");
    if (entriesPaused || allPaused) throw new Error("Deposits of this token are paused.");
    if (amount < least) {
      const decimals = await this.publicClient.readContract({ address: token, abi: erc20Abi, functionName: "decimals" }).catch(() => undefined);
      throw belowMinimum(decimals === undefined ? `${least} base units of this token` : `${formatUnits(least, decimals)} of this token`);
    }
    const allowance = await this.publicClient.readContract({ address: token, abi: erc20Abi, functionName: "allowance", args: [wallet.account.address, vault] });
    if (allowance < amount) {
      await this.sendAndWait(wallet, { address: token, abi: erc20Abi, functionName: "approve", args: [vault, amount] });
    }
    return this.sendAndWait(wallet, {
      address: vault,
      abi: privateVaultAbi,
      functionName: "shieldToken",
      args: [token, amount, stubOf(note), ciphertext],
    });
  }

  /**
   * The least the vault takes in one shield of `asset` (BNB by default), in its base units: `minShield()` for BNB, the
   * token's `minShield` in `tokenConfig` (0 until the admin sets it). A shield, a deposit address or a perps box below
   * it is refused before anything is signed (see `PerpsTerms.minShield`).
   */
  async minShield(asset?: AssetLike): Promise<bigint> {
    const a = toAsset(asset);
    // Kept MIN_SHIELD_TTL_MS: a form's check and the shield it starts read it once. A minimum raised in between only
    // makes the vault refuse the shield (AmountBelowMinimum); nothing is taken.
    const kept = this.minShields.get(a);
    if (kept && Date.now() - kept.at < MIN_SHIELD_TTL_MS) return kept.value;
    const vault = this.deployment.vault;
    const value = (async () => {
      if (a === NATIVE_ASSET) return this.publicClient.readContract({ address: vault, abi: privateVaultAbi, functionName: "minShield" });
      const [listed, , , , least] = await this.publicClient.readContract({ address: vault, abi: privateVaultAbi, functionName: "tokenConfig", args: [assetAddress(a)] });
      if (!listed) throw new Error("The vault does not list this token.");
      return least;
    })();
    const entry = { value, at: Date.now() };
    this.minShields.set(a, entry);
    // A failed read is not kept.
    value.catch(() => {
      if (this.minShields.get(a) === entry) this.minShields.delete(a);
    });
    return value;
  }

  /**
   * A private deposit address for `amount` wei of BNB (docs/bnb/deposit-addresses.md): a note of the user's own,
   * and the address whose funds can only become it, or go back to `refundAddress` after the deadline. What must reach
   * the address is `amount + terms.minFee`. Terms naming another factory or box code hash than the deployment pins, or a
   * fee above `maxDepositFee` at the gas price this client's RPC gives, are refused (see `depositTermsProblem`). The
   * address is computed from the pinned factory and box hash, and checked against the factory's own `addressOf`, before
   * anyone pays. Register it with the deposit service (`registerDeposit`) and keep it: completing or refunding needs it.
   */
  async prepareDeposit(amount: bigint, refundAddress: Address, terms: DepositTerms, now = Math.floor(Date.now() / 1000)): Promise<PreparedDeposit> {
    if (terms.paused) throw new Error("Deposits are paused right now.");
    const pinned = { factory: this.deployment.depositFactory, boxCodeHash: this.deployment.depositBoxCodeHash };
    const untrusted = depositTermsProblem(terms, pinned, pinned.factory ? await this.publicClient.getGasPrice() : 0n);
    if (untrusted) throw new Error(`No deposit address was made: ${untrusted}.`);
    // A deposit below the vault's minimum shield could never complete: it would wait for its deadline and go back.
    const least = await this.minShield();
    if (amount < least) throw new Error(`No deposit address was made: the vault takes at least ${formatEther(least)} BNB in one deposit.`);
    const factory = pinned.factory!;
    await initHash();
    const { opk, viewKey } = this.selfAddress();
    const note = newNote(opk, amount);
    const ciphertext = bytesToHex(encryptNote(viewKey, { rho: note.rho, r: note.r, shares: amount, asset: NATIVE_ASSET }));
    const deposit = {
      stub: stubOf(note),
      ciphertextHash: keccak256(ciphertext),
      amount,
      fee: terms.minFee,
      refundAddress: getAddress(refundAddress),
      deadline: BigInt(now + terms.deadlineSeconds),
    };
    const problem = depositProblem(deposit, ciphertext, now, { maxDeposit: terms.maxDeposit, minFee: terms.minFee, maxDeadlineSeconds: terms.deadlineSeconds, minShield: least });
    if (problem) throw new Error(`This deposit cannot be made: ${problem}.`);
    const address = depositAddress(factory, pinned.boxCodeHash!, deposit);
    const onChain = await this.publicClient.readContract({ address: factory, abi: depositFactoryAbi, functionName: "addressOf", args: [deposit] });
    if (!isAddressEqual(onChain, address)) throw new Error("The deposit address does not match the factory's: not shown.");
    return { deposit, ciphertext, address, due: amount + deposit.fee };
  }

  /**
   * A note to receive into later, whose amount and asset are not known yet: its ciphertext carries amount 0 and asset 0,
   * and the vault's shield event that inserts it gives both, as for a swap's returning note. A perps box's refund,
   * withdrawal and late arrivals are shielded this way (docs/bnb/perps-service.md): one box's stub may
   * receive several notes, in several assets, all with this one ciphertext, and each is spendable once, since the
   * nullifier binds the note's leaf.
   */
  receivingNote(): { stub: bigint; ciphertext: Hex } {
    const keys = this.requireKeys();
    const note = newNote(keys.opk, 0n, NATIVE_ASSET);
    return { stub: stubOf(note), ciphertext: bytesToHex(encryptNote(keys.viewPublicKey, { rho: note.rho, r: note.r, shares: 0n, asset: NATIVE_ASSET })) };
  }

  /**
   * Pays a perps Out box from the private balance: an exit of native BNB to `box` (the unshield path, which takes any
   * recipient), large enough that `due` (the box's amount and keeper fee) arrives after the vault's exit fee; the gas
   * comes on top, as for any BNB exit. Out boxes send BNB only: `asset`, when given, must be BNB. Refused before anything
   * is signed when the vault would hold the exit for 24 hours, above its large-exit threshold or BNB's window cap: the box's Relay call would
   * expire first.
   */
  payPerpsBox(box: Address, due: bigint, asset?: AssetLike): Promise<SpendResult> {
    return this.exclusive(() => this.payPerpsBoxNow(box, due, asset));
  }

  private async payPerpsBoxNow(box: Address, due: bigint, asset?: AssetLike): Promise<SpendResult> {
    if (toAsset(asset) !== NATIVE_ASSET) throw new Error("Perps transfers are funded in BNB only.");
    const gross = grossForNet(due);
    const quote = await this.exitQuote(gross, asset);
    if (quote.held) throw new Error("This amount would wait 24 hours to leave the vault: fund the perps account with less at a time.");
    return this.unshieldNow(gross, box, asset);
  }

  /** Pays an exit that waited its 24 hours, or one its execution step could not pay. Anyone may call it. */
  async releaseExit(wallet: Wallet, exitId: bigint): Promise<Hex> {
    return this.sendAndWait(wallet, { address: this.deployment.vault, abi: privateVaultAbi, functionName: "releaseExit", args: [exitId] });
  }

  // ------------------------------------------------------------------
  // Private actions, through ERC-4337
  // ------------------------------------------------------------------

  /**
   * Moves `amount` (or everything) of `asset` (BNB by default) out of the private balance to `to` as public funds. The
   * exit fee (1%) comes out of `amount`, in the asset. The gas fee is BNB: for BNB it comes on top of `amount` (with
   * "all", out of the balance first); for a token it comes from a private BNB note. An exit paying out more than the
   * asset's large-exit threshold, or above its window cap, waits 24 hours (see `exitQuote`).
   */
  unshield(amount: bigint | "all", to: Address, asset?: AssetLike): Promise<SpendResult> {
    return this.exclusive(() => this.unshieldNow(amount, to, asset));
  }

  private async unshieldNow(amount: bigint | "all", to: Address, asset?: AssetLike): Promise<SpendResult> {
    if (to === zeroAddress) throw new Error("Enter the address to receive the funds.");
    return this.privateSpend(toAsset(asset), async () => ({ exit: amount, recipient: to, to, memo: { kind: "unshielded", to } }));
  }

  /**
   * Proves that the exit `exitId`, one of the user's unshields, was funded only from shields whose origin is outside
   * `blocklist`, the addresses the verifier gave (docs/bnb/provenance.md). Nothing is sent anywhere and no gas is
   * spent: the proof comes back for the user to hand over, and reveals nothing but that.
   * Throws a ProvenanceError when it cannot be proven: an origin in the list, funds received from another wallet, a
   * spend with an input the wallet cannot open, a history longer than the circuit holds, or a list that would leave
   * too few origins possible.
   */
  async proveProvenance(exitId: bigint, blocklist: readonly Address[], opts: { minAllowedOrigins?: number } = {}): Promise<ProvenanceProof> {
    const keys = this.requireKeys();
    if (!this.provenanceLoading && !this.crsBaseUrl) throw new Error(NO_CRS_BASE_URL);
    this.onStep?.("scanning");
    await this.rescan();
    const { registry } = await fetchRegistry({
      client: this.publicClient,
      vault: this.deployment.vault,
      deployBlock: this.deployment.deployBlock,
      indexerUrl: this.indexerUrl,
    });
    const exitNullifiers = registry.spends.get(exitId);
    if (!exitNullifiers) throw new Error("This exit is not in the vault's history yet.");
    const list = buildBlocklist(blocklist);
    const witness = provenanceWitness({
      registry,
      blocklist: list,
      exitNullifiers,
      owned: [...this.scan!.lineage, ...this.inboxScan!.lineage],
      walletKey: keys.walletKey,
      minAllowedOrigins: opts.minAllowedOrigins,
    });
    this.onStep?.("proving");
    const { proof, publicInputs } = await (await this.getProvenanceProver()).prove(witness);
    const expected = [registry.tree.root(), list.root, ...exitNullifiers];
    if (publicInputs.length !== 5 || publicInputs.some((x, i) => x !== expected[i])) throw new Error("the provenance proof has unexpected public inputs");
    return {
      chainId: (await this.spendDomain()).chainId,
      vault: this.deployment.vault,
      block: registry.block,
      exitId,
      registryRoot: registry.tree.root(),
      blocklistRoot: list.root,
      exitNullifiers,
      proof,
    };
  }

  /**
   * Sends `amount` of `asset` (BNB by default) to a registered address as a private note only they can find and
   * spend. No fee but gas, in BNB (from a BNB note for a token). The recipient's keys come from the vault's
   * registrations read in bulk (see `KeyDirectory`).
   */
  send(recipient: Address, amount: bigint, asset?: AssetLike): Promise<SpendResult> {
    return this.exclusive(() => this.sendNow(recipient, amount, asset));
  }

  private async sendNow(recipient: Address, amount: bigint, asset?: AssetLike): Promise<SpendResult> {
    const a = toAsset(asset);
    // From every address's registrations, read in bulk: a keysOf(recipient) read here would name the recipient to the
    // RPC moments before the operation.
    const keys = await this.keyDirectory().lookup(recipient, this.indexerUrl);
    if (!keys) throw new Error("The recipient has not activated privacy yet.");
    return this.privateSpend(a, async () => ({ recipientNote: { note: newNote(keys.opk, amount, a), viewKey: hexToBytes(keys.viewKey) }, to: recipient }));
  }

  // ------------------------------------------------------------------
  // Payment links (see link.ts)
  // ------------------------------------------------------------------

  /** Whether this session can open its payment links without asking the wallet again. */
  get linksUnlocked(): boolean {
    return this.linkSeed !== undefined;
  }

  /**
   * Asks the wallet to sign `linkKeyMessage`, once per session: its signature is what opens the user's payment links,
   * so the activation signature alone does not. Same wallet, same seed, as for the privacy keys. As in `activate`, a
   * signature that does not recover to the activated account is refused rather than kept as the seed.
   */
  async unlockLinks(): Promise<void> {
    if (this.linkSeed) return;
    const wallet = this.wallet;
    if (!wallet || !this.keys) throw new Error("Turn on privacy first.");
    const message = linkKeyMessage({
      domain: this.deployment.appDomain,
      address: wallet.account.address,
      chainId: this.publicClient.chain!.id,
      vault: this.deployment.vault,
    });
    const signature = await wallet.signMessage({ message });
    if (!isAddressEqual(await recoverMessageAddress({ message, signature }), wallet.account.address)) {
      throw new Error("The signature does not come from the connected account (a smart-contract wallet cannot open links).");
    }
    this.linkSeed = linkSeedFromSignature(signature);
  }

  /**
   * The key of a payment link from the user's history, after `unlockLinks`. It is checked against the link's address
   * recorded with it, so a seed from another wallet, or one that does not sign deterministically, is refused.
   */
  revealLink(nonce: Hex, address: Address): Hex {
    if (!this.linkSeed) throw new Error("Unlock your payment links first.");
    const secret = linkSecret(this.linkSeed, nonce);
    if (privateKeyToAccount(secret).address.toLowerCase() !== address.toLowerCase()) {
      throw new Error("This wallet does not open this link: it was made with another wallet, or the wallet signed differently.");
    }
    return secret;
  }

  /**
   * Pays `amount` wei into a new payment link and returns its key. The sender's change note records only the nonce
   * the key is derived from (see link.ts), so the wallet signs `linkKeyMessage` first, once per session. The link must
   * hold more than the gas its claim will pay: at least twice the current estimate.
   */
  createLink(amount: bigint): Promise<SpendResult & { secret: Hex }> {
    return this.exclusive(() => this.createLinkNow(amount));
  }

  private async createLinkNow(amount: bigint): Promise<SpendResult & { secret: Hex }> {
    if (amount <= (await this.estimateGasFee(true)) * 2n) throw new Error("A link must hold more than twice the gas its claim pays.");
    await this.unlockLinks();
    const nonce = newLinkNonce();
    const secret = linkSecret(this.linkSeed!, nonce);
    const { account, keys: linkKeys } = await this.linkKeys(secret);
    const result = await this.privateSpend(NATIVE_ASSET, async () => ({
      recipientNote: { note: newNote(linkKeys.opk, amount), viewKey: linkKeys.viewPublicKey },
      to: account.address,
      memo: { kind: "link", to: account.address, nonce, shares: amount },
    }));
    return { ...result, secret };
  }

  /** What a link holds now (wei): `funded` once it was paid, `claimed` once it was paid and then emptied. */
  async linkStatus(secret: Hex): Promise<{ amount: bigint; funded: boolean; claimed: boolean }> {
    // From the events this client holds, with the link's keys: no scan of its own, and its address is never asked about.
    // A client that follows the indexer holds them up to date and asks nothing; one that does not first reads what is new
    // as any refresh does (the same request for every wallet: no key, no link).
    const { keys } = await this.linkKeys(secret);
    const view = this.worker ? undefined : this.localView();
    if (this.following === 0) {
      const o = await (this.worker ? this.worker.sync(this.workerVault(this.viewKeys()), { now: Math.floor(Date.now() / 1000) }) : view!.sync({ now: Math.floor(Date.now() / 1000) }));
      if (this.keys) this.take(o);
    }
    const [found] = this.worker ? await this.worker.everPaid(this.workerVault(this.viewKeys()), [keys]) : await view!.everPaid([keys]);
    const paid = found!.filter((f) => f.note.shares > 0n);
    const amount = paid.filter((f) => !f.spent).reduce((a, f) => a + f.note.shares, 0n);
    const funded = paid.length > 0;
    return { amount, funded, claimed: funded && amount === 0n };
  }

  /**
   * Spends everything a link holds, less the gas: into this client's own notes (`private`, after `activate`), or to
   * `address` as public BNB (an exit, which pays the exit fee). A private claim leaves nothing the link's key can
   * read, so whoever made the link sees that it was claimed and when, never by whom.
   */
  claimLink(secret: Hex, to: { private: true } | { address: Address }): Promise<SpendResult> {
    return this.exclusive(() => this.claimLinkNow(secret, to));
  }

  private async claimLinkNow(secret: Hex, to: { private: true } | { address: Address }): Promise<SpendResult> {
    const link = await this.linkClient(secret);
    try {
      await link.rescan();
      if (!link.scan || link.scan.balance === 0n) throw new Error("This link is empty: it was already claimed, or never paid.");
      if ("address" in to) return await link.unshieldNow("all", to.address);
      const me = this.requireKeys();
      const mine = { opk: me.opk, viewKey: me.viewPublicKey };
      return await link.privateSpend(NATIVE_ASSET, async (gasFee, available) => {
        if (available <= gasFee) throw new Error("This link holds less than the gas to claim it.");
        return {
          recipientNote: { note: newNote(me.opk, available - gasFee), viewKey: me.viewPublicKey },
          to: zeroAddress,
          memo: null,
          changeOwner: mine,
        };
      });
    } finally {
      await link.releaseView();
    }
  }

  /** The privacy keys a link's secret derives, exactly as a wallet holding that key would derive them. */
  private async linkKeys(secret: Hex) {
    await initHash();
    const account = privateKeyToAccount(secret);
    const message = keyDerivationMessage({
      domain: this.deployment.appDomain,
      address: account.address,
      chainId: this.publicClient.chain!.id,
      vault: this.deployment.vault,
    });
    return { account, keys: await keysFromSignature(message, await account.signMessage({ message })) };
  }

  /** A client acting as the link's key: it signs spends locally, and shares this client's prover and settings. */
  private async linkClient(secret: Hex): Promise<PrivacyClient> {
    const { account, keys } = await this.linkKeys(secret);
    return this.subClient(keys, createWalletClient({ account, chain: this.publicClient.chain!, transport: http() }));
  }

  /** A client for other keys (a payment link's, the private address's), sharing this one's prover and settings. */
  private subClient(keys: PrivacyKeys, wallet: Wallet | undefined): PrivacyClient {
    const c = new PrivacyClient(this.publicClient, this.deployment, this.circuit, this.submitter);
    c.keys = keys;
    c.wallet = wallet;
    c.indexerUrl = this.indexerUrl;
    c.crsBaseUrl = this.crsBaseUrl;
    c.onStep = this.onStep;
    c.proverOwner = this.proverOwner ?? this;
    c.domain = this.domain;
    c.tokens = this.tokens;
    c.served = this.served;
    c.directory = this.keyDirectory();
    c.store = this.store;
    c.worker = this.worker;
    return c;
  }

  /**
   * Drops the view a sub-client's scans kept in the worker, once it is done: a payment link's or a private address's
   * events and trees would otherwise stay there for the life of the worker. A failure to release changes nothing.
   */
  private async releaseView(): Promise<void> {
    try {
      await this.worker?.release(this.workerVault(this.viewKeys()));
    } catch {
      // The worker keeps the view until it pushes it out (see WORKER_MAX_VIEWS).
    }
  }

  /** The user's own registered keys, as a payer would address them. */
  private selfAddress(): PrivateAddress {
    const keys = this.requireKeys();
    return { opk: keys.opk, viewKey: keys.viewPublicKey };
  }

  /**
   * One private transaction through ERC-4337. Its gas fee is the operation's maximum cost, which the vault requires
   * and deposits into the EntryPoint, so it is fixed before proving: estimate with a placeholder (a random proof, which
   * the vault reports as a failed signature, and random nullifiers, commitments, ciphertexts and recipient, so that the
   * bundler learns nothing of a spend the user may still abandon; see `estimateTransaction`), set the gas limits and the
   * bundler's price, check the notes against the latest read of the events, then sign and prove once.
   * The main pair spends notes of `asset`; for a token, the fee pair spends a BNB note for the gas fee and returns its
   * change to the spender. A private BNB send does the same when the wallet has a BNB note to spare (see
   * `selectNativeWithFeeNote`); otherwise, and for BNB exits, the fee pair stays empty.
   */
  private async privateSpend(asset: bigint, plan: SpendPlanner, out?: { logs?: ReceiptLog[] }, pre?: PreSpendReads): Promise<SpendResult> {
    this.requireKeys();
    if (!this.scan) throw new Error("call refresh() first");
    if (!(this.proverOwner ?? this).prover && !this.crsBaseUrl) throw new Error(NO_CRS_BASE_URL);
    // Everything the spend reads from the chain before the wallet is asked, in one eth_call (a swap made it already).
    const reads = pre ?? (await this.preSpend({ token: asset === NATIVE_ASSET ? undefined : assetAddress(asset) }));
    // The proof names the root of the scanned tree, a root at a block boundary, which the vault takes for an hour after
    // it is replaced. A scan restored from the store, or kept since long ago, is read again before anything is signed.
    if ((reads.rootLeft ?? 0) < ROOT_MARGIN_SECONDS) {
      this.onStep?.("scanning");
      await this.rescan();
    }
    // Only a try whose wallet was not asked to sign yet is tried again. Once the wallet signed, the spend is never built
    // again nor signed again; once its operation went to the submitter, a failure is checked against the vault's events
    // (`spendFailure`): a second spend built after a send that did land would pay twice.
    const first: SpendProgress = { signing: false, sent: false, spends: [] };
    try {
      return await this.spendOnce(asset, plan, first, reads, out);
    } catch (e) {
      if (first.signing || !isStaleScan(e)) throw await this.spendFailure(e, first);
    }
    // Before anything was signed, a note it picked was spent a moment ago, and the events read so far do not show it yet
    // (an indexer, or a node behind the bundler's), or the root went out of the vault's hour meanwhile. The events again,
    // in bulk, and one more try: the vault is never asked about the notes.
    this.onStep?.("scanning");
    await new Promise((resolve) => setTimeout(resolve, SPENT_RETRY_DELAY_MS));
    await this.rescan();
    const second: SpendProgress = { signing: false, sent: false, spends: [] };
    try {
      return await this.spendOnce(asset, plan, second, reads, out);
    } catch (e) {
      if (!second.signing && (e instanceof StaleNotes || isNullifierAlreadySpent(e))) {
        throw new Error("A note this would spend was spent a moment ago, and the vault's events do not show it yet: try again in a minute.");
      }
      throw await this.spendFailure(e, second);
    }
  }

  /**
   * The error a failed try of a spend ends with. Before its operation went to the submitter: the vault's refusal in
   * plain words. After: the operation may have landed (a bundler that included it and then failed to answer, a fallback
   * that refused the same operation because its notes are spent now), so the vault's events are read again, in bulk as
   * any scan reads them, and never by asking the vault about these nullifiers, which would tell the RPC whose they are.
   * Every note it spends shown spent: `SpendOutcomeUnknown`, which an app shows as pending. Otherwise the error itself.
   */
  private async spendFailure(e: unknown, progress: SpendProgress): Promise<unknown> {
    if (!progress.sent) return explainContractError(e, "vault");
    // A refusal that says a nullifier is spent: the events may lag the bundler's node by a block or two.
    const spentRefusal = isNullifierAlreadySpent(e) || /\bAA25\b|invalid account nonce/i.test(String((e as { message?: unknown })?.message ?? e));
    try {
      this.onStep?.("scanning");
      if (spentRefusal) await new Promise((resolve) => setTimeout(resolve, SPENT_RETRY_DELAY_MS));
      await this.rescan();
    } catch (read) {
      return new SpendOutcomeUnknown(
        "This operation was sent, and whether it went through cannot be read right now. It shows in your history if it did.",
        { cause: { sent: e, read } },
      );
    }
    const unspent = new Set(this.scan!.notes.map(nullifierOf));
    if (progress.spends.every((n) => !unspent.has(nullifierOf(n)))) return new SpendOutcomeUnknown(undefined, { cause: e });
    if (spentRefusal) {
      return new Error(
        "The network refused this operation because a note it spends is spent already, and the vault's events do not show it yet. Check your history in a minute before you try again.",
        { cause: e },
      );
    }
    return explainContractError(e, "vault");
  }

  /** One try of `privateSpend`, with the notes of the current scan. `progress` tells how far it went. */
  /** `out`, when given, receives the logs of the operation's receipt as the submitter reported them. */
  private async spendOnce(asset: bigint, plan: SpendPlanner, progress: SpendProgress, reads: PreSpendReads, out?: { logs?: ReceiptLog[] }): Promise<SpendResult> {
    const keys = this.requireKeys();
    // The notes its own confirmed operations spent are left out, even while the events read so far still list them.
    const scan = { ...this.scan!, notes: this.scan!.notes.filter((n) => !this.spentBySelf.has(nullifierOf(n))) };
    const wallet = this.wallet;
    if (!wallet) throw new Error("activate() first");
    // The domain, the gas fee's ceiling and the exit terms come from the one read before the spend (`preSpend`).
    const prover = await this.getProver();
    const { domain } = reads;
    const ceiling = reads.swap.maxGasFee;
    const native = asset === NATIVE_ASSET;
    const self = { opk: keys.opk, viewKey: keys.viewPublicKey };

    const build = async (gas: GasParams, prove: boolean) => {
      const gasFee = gasFeeFor(gas);
      const refused = gasFeeError(gasFee, gas, ceiling);
      if (refused) throw new Error(refused);
      let { tree, inputs, available, fee } = selectNotes(scan, asset, gasFee);
      let p = await plan(gasFee, available, false);
      if (!native && p.changeOwner) throw new Error("Only BNB can change hands this way.");
      // A private BNB send of a fixed amount, or a merge, pays its gas from a separate BNB note when the wallet has
      // one to spare, as a token send does, so that it does not show its asset. Not for exits (their asset is public
      // anyway), nor for collecting a link or a private address, which spend notes of other keys.
      // A swap's input is public anyway; it does so to keep the main pair's exit equal to the input.
      let gasFromFee = false;
      const spare = p.swap
        ? (p.exit as bigint)
        : p.merge
          ? 0n
          : p.exit === undefined && !p.changeOwner && p.recipientNote
            ? p.recipientNote.note.shares
            : undefined;
      if (native && spare !== undefined) {
        const alt = selectNativeWithFeeNote(scan, gasFee, spare);
        // A merge with a fee note still merges two notes: with only one beside the fee note it keeps the plain shape.
        if (alt && (!p.merge || alt.inputs.length === 2)) {
          ({ tree, inputs, available, fee } = alt);
          gasFromFee = true;
          // What the merge holds depends on the notes and on where the gas comes from.
          if (p.merge) p = await plan(gasFee, available, true);
        }
      }
      let amounts: SpendAmounts;
      try {
        amounts = spendAmounts({ available, gasFee, sent: p.recipientNote?.note.shares, exit: p.exit, asset, feeAvailable: fee?.shares, gasFromFee });
      } catch (e) {
        const held = scan.notes.filter((n) => n.asset === asset);
        const balance = held.reduce((a, n) => a + n.shares, 0n);
        if (held.length > 2 && available < balance) throw new InsufficientFunds("Not enough in your two largest notes: merge your notes first.");
        throw e;
      }
      if (amounts.exit > 0n && (!p.recipient || p.recipient === zeroAddress)) throw new Error("An exit needs a recipient.");
      if (amounts.exit === 0n && amounts.sent === 0n && p.exit !== undefined) throw new Error("Nothing left to send after the gas.");

      const outputs: OutputNote[] = [];
      if (p.recipientNote) {
        const n = p.recipientNote.note;
        outputs.push({ note: n, ciphertext: bytesToHex(encryptNote(p.recipientNote.viewKey, { rho: n.rho, r: n.r, shares: n.shares, asset: n.asset })) });
      }
      // The change note is always there, even at zero, to carry the memo of what this spend did: only the sender can
      // read it, and it sits right after the recipient's note (see the scanner).
      const memo: SpendMemo | undefined =
        p.memo === null
          ? undefined
          : (p.memo ??
            (p.recipientNote
              ? { kind: "sent", to: p.to, rho: p.recipientNote.note.rho, r: p.recipientNote.note.r, shares: p.recipientNote.note.shares }
              : { kind: "unshielded", to: p.to }));
      const owner = p.changeOwner ?? self;
      const n = newNote(owner.opk, amounts.change, asset);
      outputs.push({ note: n, ciphertext: bytesToHex(encryptNote(owner.viewKey, { rho: n.rho, r: n.r, shares: n.shares, asset, memo })) });

      let feePair: FeePair | undefined;
      if (fee) {
        const c = newNote(self.opk, amounts.feeChange);
        feePair = {
          input: fee,
          change: { note: c, ciphertext: bytesToHex(encryptNote(self.viewKey, { rho: c.rho, r: c.r, shares: c.shares })) },
          amount: amounts.feeAmount,
        };
      }

      const { tx, witness, typedData } = buildTransact({
        tree,
        asset,
        inputs,
        outputs,
        exitAmount: amounts.exitAmount,
        fee: feePair,
        ext: {
          ...accountExt(this.deployment.vault, gasFee, gas, amounts.exit > 0n ? p.recipient! : zeroAddress),
          // The minimum call gas stays the first word; the order follows it.
          ...(p.swap ? { data: encodeSwapData(gas.callGasLimit, p.swap) } : {}),
        },
        walletKey: keys.walletKey,
        domain,
      });
      // The wallet's notes it spends (not the zero-value dummies).
      const spends = [...inputs, ...(fee ? [fee] : [])].filter((n) => n.shares !== 0n);
      let proof: Hex;
      if (prove) {
        // Never a signature for notes the latest read of the events shows spent: the estimate no longer carries them,
        // so no bundler's simulation would catch a note spent since this spend was planned.
        this.requireUnspent(spends);
        this.onStep?.("signing");
        // From here on this try is never repeated: the wallet may sign.
        progress.signing = true;
        const signature = await wallet.signTypedData(typedData);
        // The wallet that signed must be the one that turned on privacy: checked here, not by a failed proof.
        await requireSpendSigner(typedData, signature, keys.walletKey);
        this.onStep?.("proving");
        proof = (await prover.prove(withSignature(witness, signature))).proof;
      } else {
        proof = bytesToHex(crypto.getRandomValues(new Uint8Array(PROOF_BYTES)));
      }
      return {
        // The estimate, sent before the wallet is asked, carries none of the spend's notes nor its recipient.
        op: buildUserOp(this.deployment.vault, prove ? tx : estimateTransaction(tx, this.deployment.vault), proof, gas),
        amounts,
        exitId: tx.nullifiers[0],
        callGas: p.swap ? SWAP_CALL_GAS : amounts.exit > 0n ? EXIT_CALL_GAS : PLAIN_CALL_GAS,
        isSwap: p.swap !== undefined,
        spends,
      };
    };

    this.onStep?.("estimating");
    const price = await this.submitter.gasPrice();
    let gas: GasParams = {
      verificationGasLimit: DEFAULT_VERIFICATION_GAS,
      callGasLimit: PLAIN_CALL_GAS,
      preVerificationGas: DEFAULT_PRE_VERIFICATION_GAS,
      ...price,
    };
    // A first build tells whether the spend exits (the execution gas of an exit is higher).
    gas.callGasLimit = (await build(gas, false)).callGas;
    // Estimated with zero prices: the placeholder pays no prefund, and its gas fee cannot fall below the cost.
    const limits = await this.submitter.estimate((await build(gas, false)).op, { ...gas, maxFeePerGas: 0n, maxPriorityFeePerGas: 0n });
    // Whatever the submitter proposes, the vault refuses a preVerificationGas above its cap: nothing is signed for it.
    if (limits.preVerificationGas > MAX_PRE_VERIFICATION_GAS) {
      throw new Error(
        `The bundler asks ${limits.preVerificationGas} preVerificationGas for this operation, above the ${MAX_PRE_VERIFICATION_GAS} the vault allows: nothing was signed. Try again, or with another bundler.`,
      );
    }
    gas = { ...gas, ...limits, callGasLimit: limits.callGasLimit > gas.callGasLimit ? limits.callGasLimit : gas.callGasLimit };
    const final = await build(gas, true);
    if (final.callGas > gas.callGasLimit) throw new Error("The spend changed while it was prepared: try again.");
    // Whether the exit will wait, from the terms read before the wallet was asked, as the vault decides it.
    const held =
      final.amounts.net === 0n || final.isSwap
        ? false
        : native
          ? this.exitQuoteOf(final.amounts.exit, exitTermsOf(asset, { threshold: reads.threshold, window: reads.nativeWindow }, undefined, reads.now)).held
          : reads.token
            ? this.exitQuoteOf(final.amounts.exit, exitTermsOf(asset, undefined, reads.token, reads.now)).held
            : (await this.exitQuote(final.amounts.exit, asset)).held;
    this.onStep?.("submitting");
    progress.sent = true;
    progress.spends = final.spends;
    const sending = this.submitter.send(final.op, gas);
    this.onStep?.("waiting");
    const result = await sending;
    // Its notes are spent now, whether or not the events read next show it yet.
    if (result.success) for (const n of final.spends) this.spentBySelf.add(nullifierOf(n));
    if (out) out.logs = result.logs;
    return { transactionHash: result.transactionHash, success: result.success, ...final.amounts, exitId: final.exitId, held };
  }

  /**
   * Refuses, before the wallet is asked, a spend of a note that the latest read of the vault's events shows spent (a
   * read made while this spend was prepared, by `refresh` for instance), or that an operation of this client spent.
   * The spend is then planned again from the events read again (see `privateSpend`).
   */
  private requireUnspent(spends: OwnedNote[]): void {
    const unspent = new Set(this.scan!.notes.map(nullifierOf));
    const spent = spends.filter((n) => {
      const nf = nullifierOf(n);
      return !unspent.has(nf) || this.spentBySelf.has(nf);
    });
    if (spent.length > 0) throw new StaleNotes();
  }

  // ------------------------------------------------------------------
  // Helpers
  // ------------------------------------------------------------------

  /**
   * The entries' times, from those the events carried (see `blockTimeCache`). None is read from the chain: reading
   * exactly the blocks of the wallet's history would tell the RPC which transactions are the wallet's.
   */
  private withTimes(entries: HistoryEntry[]): HistoryItem[] {
    const vault = this.deployment.vault;
    return entries.map((e) => ({ ...e, at: blockTimeCache.get(blockTimeKey(vault, e.block)) }));
  }

  /**
   * The EIP-712 domain spends are signed under, as the RPC reads it from the vault (`eip712Domain()`). Its contract must
   * be the deployment's vault and its chain the client's own: a domain the RPC answered otherwise is refused, before
   * anything is signed, and not kept. (The vault computes the digest under its own domain, so a signature under another
   * one could not spend here; the wallet would still have been shown, and signed, the RPC's domain.)
   */
  async spendDomain(): Promise<SpendDomain> {
    this.domain ??= this.checkedDomain(await this.publicClient.readContract({ address: this.deployment.vault, abi: privateVaultAbi, functionName: "eip712Domain" }));
    return this.domain;
  }

  /** Every read of `calls` in one eth_call through Multicall3, at `blockNumber` (the latest when unset). */
  private async readAll(calls: readonly { address: Address; abi: unknown; functionName: string; args?: readonly unknown[] }[], blockNumber?: bigint): Promise<ReadResult[]> {
    return (await this.publicClient.multicall({
      contracts: calls as never,
      allowFailure: true,
      multicallAddress: MULTICALL3_ADDRESS,
      ...(blockNumber !== undefined && { blockNumber }),
    })) as ReadResult[];
  }

  /**
   * The reads a private spend makes before the wallet is asked, in one eth_call (see `PreSpendReads`). Every one is a
   * global value that every wallet synced to the same block asks for alike: the scanned root, the vault's settings, a
   * listed token's terms; `adapterOf`, the adapter a guessed router trades `token` through. The domain is read until one
   * is kept, and kept only once it names this deployment's vault and the client's chain.
   */
  private async preSpend(p: { token?: Address; adapterOf?: { router: Address; token: Address } } = {}): Promise<PreSpendReads> {
    const vault = this.deployment.vault;
    const v = (functionName: string, args?: readonly unknown[]) => ({ address: vault, abi: privateVaultAbi, functionName, ...(args && { args }) });
    const root = this.scan?.tree.root();
    const calls: { address: Address; abi: unknown; functionName: string; args?: readonly unknown[] }[] = [
      { address: MULTICALL3_ADDRESS, abi: multicall3Abi, functionName: "getBlockNumber" },
      { address: MULTICALL3_ADDRESS, abi: multicall3Abi, functionName: "getCurrentBlockTimestamp" },
      v("swapState"),
      v("largeExitThreshold"),
      v("paused"),
      v("entriesPaused"),
      v("nativeWindow"),
    ];
    const at = (call: (typeof calls)[number]) => calls.push(call) - 1;
    const domainAt = this.domain ? undefined : at(v("eip712Domain"));
    const rootAt = root === undefined ? undefined : ([at(v("isKnownRoot", [root])), at(v("isFinalRoot", [root])), at(v("rootReplacedAt", [root]))] as const);
    const tokenAt = p.token ? ([at(v("tokenConfig", [p.token])), at(v("tokenBook", [p.token]))] as const) : undefined;
    const adapterAt = p.adapterOf ? at({ address: p.adapterOf.router, abi: terminalRouterAbi, functionName: "adapterOf", args: [p.adapterOf.token] }) : undefined;
    const r = await this.readAll(calls);
    const now = Number(need<bigint>(r[1]));
    const [router, swapsPaused, maxSwapIn, pending, maxGasFee] = need<readonly [Address, boolean, bigint, bigint, bigint]>(r[2]);
    if (domainAt !== undefined) this.domain = this.checkedDomain(need(r[domainAt]));
    return {
      block: need<bigint>(r[0]),
      now,
      ...(rootAt && {
        rootLeft: rootTimeLeft({ known: need<boolean>(r[rootAt[0]]), final: need<boolean>(r[rootAt[1]]), replacedAt: need<bigint>(r[rootAt[2]]), now }),
      }),
      domain: this.domain!,
      swap: { router, paused: swapsPaused, maxSwapIn, pending, maxGasFee },
      threshold: need<bigint>(r[3]),
      paused: need<boolean>(r[4]),
      entriesPaused: need<boolean>(r[5]),
      nativeWindow: need<NativeWindow>(r[6]),
      ...(tokenAt && { token: { address: p.token!, config: need<TokenConfig>(r[tokenAt[0]]), book: need<TokenBook>(r[tokenAt[1]]) } }),
      // A guessed router that is not one, or not the vault's: read again at the block, by the quote.
      ...(adapterAt !== undefined && r[adapterAt]!.status === "success" && { adapterOf: { router: p.adapterOf!.router, adapter: r[adapterAt]!.result as Address } }),
    };
  }

  /**
   * The spend domain the RPC answered for `eip712Domain()`, refused unless its contract is the deployment's vault and its
   * chain the client's own (see `spendDomain`).
   */
  private checkedDomain(raw: unknown): SpendDomain {
    const [, name, version, chainId, verifyingContract] = raw as readonly [Hex, string, string, bigint, Address];
    if (!isAddressEqual(verifyingContract, this.deployment.vault)) {
      throw new Error("The network's answer names another contract than the vault to sign this spend for. Nothing was signed: check your network connection, then try again.");
    }
    const chain = this.publicClient.chain?.id;
    if (chain === undefined || BigInt(chain) !== chainId) {
      throw new Error("The network's answer names another chain than this one to sign this spend for. Nothing was signed: check your network connection, then try again.");
    }
    return { name, version, chainId: Number(chainId), verifyingContract };
  }

  private requireKeys(): PrivacyKeys {
    if (!this.keys) throw new Error("activate() first");
    return this.keys;
  }

  /**
   * Runs `f` once every spend queued before it on this client has ended, whether it succeeded or failed. Two spends at
   * once would pick the same notes: the second would be signed, refused for a spent nullifier, and then, its notes shown
   * spent by the first, read as an operation that may have landed. Each public spending method holds the queue for its
   * whole run, its reads and note selection included; none calls another one, so the queue is never waited on from
   * inside itself.
   */
  private exclusive<T>(f: () => Promise<T>): Promise<T> {
    const run = this.spendQueue.then(() => f());
    this.spendQueue = run.catch(() => undefined);
    return run;
  }

  private async getProver(): Promise<Prover> {
    // A prover made in a worker that stopped can prove nothing: made again.
    if (this.prover && this.proverWorker?.stopped) this.prover = this.proverWorker = undefined;
    if (this.prover) return this.prover;
    // A sub-client proves with its owner's prover, made once there, even while it is still being made.
    if (this.proverOwner) return this.proverOwner.getProver();
    // One creation at a time: a proof asked for while `warmProver` creates the prover waits for that one.
    this.proverLoading ??= (async () => {
      const worker = this.worker;
      const prover = worker ? await worker.prover(this.circuit, { crsBaseUrl: this.crsBaseUrl }) : await TransactProver.create(this.circuit, { crsBaseUrl: this.crsBaseUrl });
      this.proverWorker = worker;
      return prover;
    })().finally(() => {
      this.proverLoading = undefined;
    });
    this.prover = await this.proverLoading;
    return this.prover;
  }

  /**
   * Creates the prover now rather than at the first proof, so that a page's first private action starts proving at once
   * (measured on a fork: 0.2 s saved on a page whose proving data is cached, 0.7 s on a first visit, besides the
   * download of that data). Needs `crsBaseUrl`, as proving does. A proof asked for meanwhile waits for this prover.
   */
  /**
   * The provenance circuit's prover, made once: proofs asked for at once, and sub-clients, share it. A creation that
   * failed is not kept: the next proof tries again.
   */
  private getProvenanceProver(): Promise<Prover> {
    if (this.proverOwner) return this.proverOwner.getProvenanceProver();
    if (this.provenanceWorker?.stopped) this.provenanceLoading = this.provenanceWorker = undefined;
    if (!this.provenanceLoading) {
      const worker = this.worker;
      this.provenanceWorker = worker;
      const loading = (async () => {
        const { provenanceCircuit } = await import("./provenance-circuit.js");
        const opts = { crsBaseUrl: this.crsBaseUrl, srsSize: PROVENANCE_SRS_SIZE };
        return worker ? worker.prover(provenanceCircuit, opts) : TransactProver.create(provenanceCircuit, opts);
      })();
      this.provenanceLoading = loading;
      loading.catch(() => {
        if (this.provenanceLoading === loading) this.provenanceLoading = undefined;
      });
    }
    return this.provenanceLoading;
  }

  async warmProver(): Promise<void> {
    if (!(this.proverOwner ?? this).prover && !this.crsBaseUrl) throw new Error(NO_CRS_BASE_URL);
    await this.getProver();
  }

  /** Sends a transaction from `wallet`; a refusal by the vault comes back in plain words (see errors.ts). */
  private async sendAndWait(wallet: Wallet, request: Record<string, unknown>): Promise<Hex> {
    let hash: Hex;
    try {
      hash = await wallet.writeContract(request as never);
    } catch (e) {
      throw request.address === this.deployment.vault ? explainContractError(e, "vault") : e;
    }
    const receipt = await this.publicClient.waitForTransactionReceipt({ hash, pollingInterval: TX_RECEIPT_POLL_MS });
    if (receipt.status !== "success") throw new Error(`transaction ${hash} reverted`);
    return hash;
  }

  async destroy(): Promise<void> {
    // A prover still being created (warmProver) is destroyed once it exists.
    if (this.proverLoading) await this.proverLoading.catch(() => undefined);
    // A prover in a worker that stopped went with it.
    if (!this.proverWorker?.stopped) await this.prover?.destroy();
    const provenance = this.provenanceLoading;
    this.provenanceLoading = undefined;
    if (!this.provenanceWorker?.stopped) await (await provenance?.catch(() => undefined))?.destroy();
  }
}
