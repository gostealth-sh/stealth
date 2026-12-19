import { encodeAbiParameters, getContractAddress, isAddress, isAddressEqual, keccak256, parseAbi, zeroAddress, type Address, type Hex } from "viem";
import { FIELD } from "./field.js";
import { fetchSignal } from "./net.js";
import { strictAddress, strictBytes32, strictUint } from "./strict.js";

/**
 * Private deposit addresses (docs/bnb/deposit-addresses.md): an address made for one note, to which a bridge or
 * anyone sends plain BNB, and whose funds can only become that note in the vault (DepositFactory.complete) or go back
 * to the refund address after the deadline. This module is the part with no keys: addresses, checks and the deposit
 * service's API. `PrivacyClient.prepareDeposit` builds the note.
 */

/** One deposit, as DepositFactory.Deposit. */
export interface Deposit {
  stub: bigint;
  ciphertextHash: Hex;
  /** Exactly what the note holds, in wei. */
  amount: bigint;
  /** To whoever completes it, in wei, on top of `amount`. */
  fee: bigint;
  /** Where funds go back: never zero, which the factory refuses (DepositFactory.NoRefundAddress). */
  refundAddress: Address;
  /** Unix seconds after which an unshielded deposit may be refunded. */
  deadline: bigint;
}

/** A deposit ready to pay: the address, what must arrive there, and what completes it. */
export interface PreparedDeposit {
  deposit: Deposit;
  ciphertext: Hex;
  address: Address;
  /** `amount + fee`: what must reach the address. */
  due: bigint;
}

export const depositFactoryAbi = parseAbi([
  "struct Deposit { uint256 stub; bytes32 ciphertextHash; uint256 amount; uint256 fee; address refundAddress; uint64 deadline; }",
  "function addressOf(Deposit d) view returns (address)",
  "function saltOf(Deposit d) pure returns (bytes32)",
  "function boxCodeHash() view returns (bytes32)",
  "function maxDeposit() view returns (uint256)",
  "function shielded(bytes32 salt) view returns (bool)",
  "function paused() view returns (bool)",
  "function complete(Deposit d, bytes ciphertext) returns (address)",
  "function refund(Deposit d) returns (address, uint256)",
  "function sweepToken(Deposit d, address token) returns (uint256 amount)",
  "function vault() view returns (address)",
  "event Completed(address indexed box, bytes32 indexed salt, uint256 amount, uint256 fee, uint256 surplus)",
  "event Refunded(address indexed box, bytes32 indexed salt, address indexed to, uint256 amount)",
  "event TokenSwept(address indexed box, bytes32 indexed salt, address indexed token, address to, uint256 amount)",
  "event MaxDepositSet(uint256 maxDeposit)",
  "error ZeroAddress()",
  "error WrongCiphertext()",
  "error AmountOutOfRange()",
  "error AlreadyShielded()",
  "error NotEnough(uint256 received, uint256 due)",
  "error NotYet(uint64 deadline)",
  "error NothingToRefund()",
  "error NotABox()",
  "error TransferFailed(address to)",
  "error NoRefundAddress()",
  "error EnforcedPause()",
]);

const depositTuple = [
  {
    type: "tuple",
    components: [
      { name: "stub", type: "uint256" },
      { name: "ciphertextHash", type: "bytes32" },
      { name: "amount", type: "uint256" },
      { name: "fee", type: "uint256" },
      { name: "refundAddress", type: "address" },
      { name: "deadline", type: "uint64" },
    ],
  },
] as const;

/** DepositFactory.saltOf: keccak256(abi.encode(d)). */
export function depositSalt(d: Deposit): Hex {
  return keccak256(encodeAbiParameters(depositTuple, [d]));
}

/**
 * Where `d`'s funds go: CREATE2 from the factory, the salt and the box's init code hash (DepositFactory.boxCodeHash).
 * Refused, as by DepositFactory.addressOf, for a deposit with no refund address: nothing sent there could go back.
 */
export function depositAddress(factory: Address, boxCodeHash: Hex, d: Deposit): Address {
  if (isNoRefundAddress(d.refundAddress)) throw new Error("A deposit needs a refund address: the factory refuses one with none.");
  return getContractAddress({ opcode: "CREATE2", from: factory, salt: depositSalt(d), bytecodeHash: boxCodeHash });
}

/** The gas a completion (DepositFactory.complete) is priced at: the deposit service's own COMPLETE_GAS. */
export const COMPLETE_GAS = 1_300_000n;

/**
 * The most a deposit's fee may be, as a multiple of `COMPLETE_GAS` at the gas price the client reads from its own RPC.
 * The service asks 1.5 times; three leaves room for the price to move between the two reads, and no more.
 */
export const DEPOSIT_FEE_CEILING_MULTIPLE = 3n;

/** The highest fee a client accepts for a deposit at `gasPrice` (wei per gas). */
export function maxDepositFee(gasPrice: bigint): bigint {
  return COMPLETE_GAS * gasPrice * DEPOSIT_FEE_CEILING_MULTIPLE;
}

/**
 * Why a client must not use the deposit service's `terms`, or nothing: a factory or box code hash other than the ones
 * its deployment pins (an address built from them would not be the user's deposit address), or a fee above
 * `maxDepositFee` at `gasPrice`, the price the client read itself. A deployment that pins neither cannot take deposits.
 */
export function depositTermsProblem(terms: DepositTerms, pinned: { factory?: Address; boxCodeHash?: Hex }, gasPrice: bigint): string | undefined {
  if (!pinned.factory || !pinned.boxCodeHash) return "this app pins no deposit factory";
  if (terms.factory.toLowerCase() !== pinned.factory.toLowerCase()) return "the deposit service names another factory than this app's";
  if (terms.boxCodeHash.toLowerCase() !== pinned.boxCodeHash.toLowerCase()) return "the deposit service names other deposit boxes than this app's";
  if (terms.minFee > maxDepositFee(gasPrice)) return "the deposit service asks a fee far above the network's gas price";
  return undefined;
}

/** The longest a note's ciphertext may be in a deposit: the SDK's are 306 bytes (`NOTE_CIPHERTEXT_LENGTH`). */
export const MAX_DEPOSIT_CIPHERTEXT_BYTES = 512;

/**
 * Why a deposit cannot be accepted as it is, or nothing. `now` in Unix seconds. With `minShield` (the vault's
 * `minShield()`), an amount below it is refused: the vault would refuse its note, so it could never complete.
 */
export function depositProblem(
  d: Deposit,
  ciphertext: Hex,
  now: number,
  limits: { maxDeposit: bigint; minFee: bigint; maxDeadlineSeconds: number; minShield?: bigint },
): string | undefined {
  if (!/^0x([0-9a-fA-F]{2})*$/.test(ciphertext) || ciphertext.length < 4) return "ciphertext is not hex bytes";
  if ((ciphertext.length - 2) / 2 > MAX_DEPOSIT_CIPHERTEXT_BYTES) return "ciphertext too long";
  if (keccak256(ciphertext).toLowerCase() !== d.ciphertextHash.toLowerCase()) return "ciphertext does not match its hash";
  if (d.amount <= 0n || d.amount > limits.maxDeposit) return "amount out of range";
  if (limits.minShield !== undefined && d.amount < limits.minShield) return "amount below the vault's minimum shield";
  if (d.fee < limits.minFee) return "fee below the current minimum";
  if (!isAddress(d.refundAddress)) return "refund address is not an address";
  if (isNoRefundAddress(d.refundAddress)) return "no refund address";
  if (d.deadline <= BigInt(now)) return "deadline has passed";
  if (d.deadline > BigInt(now + limits.maxDeadlineSeconds)) return "deadline too far";
  // The vault refuses a stub outside the field.
  if (d.stub <= 0n || d.stub >= FIELD) return "stub out of range";
  return undefined;
}

/** A refund address of zero: the factory refuses such a deposit (DepositFactory.NoRefundAddress). */
function isNoRefundAddress(a: Address): boolean {
  return isAddress(a, { strict: false }) && isAddressEqual(a, zeroAddress);
}

// ---------------------------------------------------------------------------------------------------------------------
// The deposit service's API (services/deposits)
// ---------------------------------------------------------------------------------------------------------------------

/** What the service accepts now. */
export interface DepositTerms {
  factory: Address;
  boxCodeHash: Hex;
  /** The smallest fee it completes for, in wei, from the current gas price. */
  minFee: bigint;
  maxDeposit: bigint;
  /** How long after now the deadline it sets is. */
  deadlineSeconds: number;
  paused: boolean;
}

export type DepositState = "waiting" | "completed" | "refunded" | "expired";

export interface DepositStatus {
  address: Address;
  state: DepositState;
  /** What waits at the address now, in wei. */
  balance: bigint;
  due: bigint;
  deadline: bigint;
  /** The completion's or refund's transaction. */
  transactionHash?: Hex;
}

const DEPOSIT_STATES: readonly DepositState[] = ["waiting", "completed", "refunded", "expired"];

/** Deposits as JSON: amounts as decimal strings. */
export function depositToJson(d: Deposit) {
  return { ...d, stub: d.stub.toString(), amount: d.amount.toString(), fee: d.fee.toString(), deadline: d.deadline.toString() };
}

/**
 * A deposit as `depositToJson` writes it, read strictly (see strict.ts): it comes from outside (a request to the
 * deposit service, a stored record), and a field that is not exactly what is written there is refused, not coerced.
 */
export function depositFromJson(j: Record<string, unknown>): Deposit {
  return {
    stub: strictUint(j.stub),
    ciphertextHash: strictBytes32(j.ciphertextHash),
    amount: strictUint(j.amount),
    fee: strictUint(j.fee),
    refundAddress: strictAddress(j.refundAddress),
    // The factory's Deposit.deadline is a uint64.
    deadline: strictUint(j.deadline, 64),
  };
}

async function api<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { ...init, signal: fetchSignal("request", init?.signal) });
  const body = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) throw new Error(`deposit service: ${body.error ?? `HTTP ${res.status}`}`);
  return body;
}

/**
 * The service's current terms, read strictly: a field that is not exactly what the service sends (an address, 32
 * bytes, decimal strings for the amounts, a positive whole number of seconds, a boolean) is refused, not coerced.
 */
export async function depositTerms(serviceUrl: string): Promise<DepositTerms> {
  const j = await api<Record<string, unknown>>(`${serviceUrl}/terms`);
  const { deadlineSeconds, paused } = j;
  if (typeof deadlineSeconds !== "number" || !Number.isSafeInteger(deadlineSeconds) || deadlineSeconds <= 0) {
    throw new Error(`deposit service: not a number of seconds: ${JSON.stringify(deadlineSeconds)}`);
  }
  if (typeof paused !== "boolean") throw new Error(`deposit service: not a boolean: ${JSON.stringify(paused)}`);
  return {
    factory: strictAddress(j.factory),
    boxCodeHash: strictBytes32(j.boxCodeHash),
    minFee: strictUint(j.minFee),
    maxDeposit: strictUint(j.maxDeposit),
    deadlineSeconds,
    paused,
  };
}

/**
 * Hands the service what it needs to complete the deposit (it learns the address, the amounts and the refund address).
 * `turnstileToken` is a Cloudflare Turnstile token from the page, sent as `turnstile`: a service configured for
 * Turnstile refuses a deposit without a valid one.
 */
export async function registerDeposit(serviceUrl: string, p: PreparedDeposit, opts: { turnstileToken?: string } = {}): Promise<void> {
  await api(`${serviceUrl}/deposits`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      deposit: depositToJson(p.deposit),
      ciphertext: p.ciphertext,
      ...(opts.turnstileToken !== undefined && { turnstile: opts.turnstileToken }),
    }),
  });
}

/** What the service reports of the deposit at `address`, read strictly, and refused if it is about another address. */
export async function depositStatus(serviceUrl: string, address: Address): Promise<DepositStatus> {
  const j = await api<Record<string, unknown>>(`${serviceUrl}/deposits/${address}`);
  const reported = strictAddress(j.address);
  if (!isAddressEqual(reported, address)) throw new Error("deposit service: the status of another deposit");
  if (!DEPOSIT_STATES.includes(j.state as DepositState)) throw new Error(`deposit service: not a deposit state: ${JSON.stringify(j.state)}`);
  return {
    address: reported,
    state: j.state as DepositState,
    balance: strictUint(j.balance),
    due: strictUint(j.due),
    deadline: strictUint(j.deadline, 64),
    ...(j.transactionHash !== undefined && { transactionHash: strictBytes32(j.transactionHash) }),
  };
}
