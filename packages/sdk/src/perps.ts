import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  bytesToHex,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  formatEther,
  getAddress,
  getContractAddress,
  hashStruct,
  isAddress,
  keccak256,
  parseAbi,
  recoverMessageAddress,
  toBytes,
  zeroAddress,
  type Address,
  type Hex,
  type LocalAccount,
} from "viem";
import { generatePrivateKey, privateKeyToAccount, privateKeyToAddress } from "viem/accounts";
import { BSC_CHAIN_ID } from "./chains.js";
import { exitFeeOf, exitHoldReason, grossForNet, MAX_AMOUNT } from "./fees.js";
import { FIELD } from "./field.js";
import { strictAddress, strictBytes32, strictUint } from "./strict.js";
import { HlExchange, hlAgents, NONCE_FUTURE_MS, NONCE_PAST_MS, type HlOptions } from "./hyperliquid/api.js";
import { USER_ACTIONS } from "./hyperliquid/signing.js";
import { canonicalSignature, sameSignature, withV27 } from "./signature.js";
import { fetchSignal } from "./net.js";
import {
  approveAsterBuilder,
  AsterClient,
  asterDecimal,
  AsterError,
  registerAsterAgent,
  setAsterPrivacy,
  type AsterAsset,
  type AsterOptions,
  type AsterPrivacy,
} from "./aster.js";

export { canonicalSignature, sameSignature };

/**
 * Perps (docs/bnb/perps-service.md, docs/bnb/aster-perps.md): the perps key, the PerpsBridge boxes between the vault
 * and the exchange, Relay's routes through them to Hyperliquid (every field of a Relay answer checked before anything is
 * built from it), and Aster's plans: a `depositFor` on Aster's vault, and withdrawals through the perps address. Nothing here holds privacy keys: `PrivacyClient.receivingNote` makes the notes a box returns to, and
 * `PrivacyClient.payPerpsBox` pays an Out box.
 */

// ---------------------------------------------------------------------------------------------------------------------
// The perps key
// ---------------------------------------------------------------------------------------------------------------------

/**
 * What the wallet signs to open its perps key, in Sign-In with Ethereum form as the privacy keys' message, so wallets
 * warn when another site asks for it. It names the site and the wallet, and is never a message the app signs for
 * anything else. Every field is fixed: the same wallet always signs the same text and reopens the same account.
 */
export function perpsKeyMessage(p: { domain: string; address: Address }): string {
  const scheme = /^(localhost|127\.0\.0\.1)(:|$)/.test(p.domain) ? "http" : "https";
  return [
    `${p.domain} wants you to sign in with your Ethereum account:`,
    getAddress(p.address),
    "",
    `Open your stealth perps key: the key of your perps account on Aster. Whoever has this signature controls that account. Sign it only on ${p.domain}.`,
    "",
    `URI: ${scheme}://${p.domain}`,
    "Version: 1",
    `Chain ID: ${BSC_CHAIN_ID}`,
    "Nonce: stealthperpskey2",
    "Issued At: 2026-01-01T00:00:00.000Z",
  ].join("\n");
}

/**
 * The perps key from the wallet's signature of `perpsKeyMessage`: HKDF-SHA256 over the signature's canonical form, the
 * first output that is a valid secp256k1 key. The same signature gives the same key however the wallet writes it.
 * `openPerpsKey` checks the signature before it gets here.
 */
export function perpsKeyFromSignature(signature: Hex): Hex {
  const ikm = canonicalSignature(signature);
  for (let n = 0; n < 256; n++) {
    const k = hkdf(sha256, ikm, utf8ToBytes("stealth/perps-key/v1"), utf8ToBytes(`hyperliquid/${n}`), 32);
    if (secp256k1.utils.isValidSecretKey(k)) return bytesToHex(k);
  }
  throw new Error("No perps key could be derived from this signature.");
}

export function perpsAddressOf(key: Hex): Address {
  return privateKeyToAddress(key);
}

/** An open perps key. `privateKey` is its export: it imports into Hyperliquid's app or any EVM wallet. */
export interface PerpsKey {
  privateKey: Hex;
  address: Address;
}

/**
 * Opens the perps key of `wallet`: it signs `perpsKeyMessage`, the signature must come from `wallet`, and the key is
 * derived from it. The first time (`firstTime`), the wallet signs twice and both must be the same signature: a wallet
 * that signs differently each time could never reopen its account. When the app remembers the account's address
 * (`expected`), a key for another address is refused.
 */
export async function openPerpsKey(p: {
  domain: string;
  wallet: Address;
  sign: (message: string) => Promise<Hex>;
  firstTime: boolean;
  expected?: Address;
  onSecondSignature?: () => void;
}): Promise<PerpsKey> {
  const message = perpsKeyMessage({ domain: p.domain, address: p.wallet });
  const first = await p.sign(message);
  const signer = await recoverMessageAddress({ message, signature: bytesToHex(withV27(canonicalSignature(first))) });
  if (signer.toLowerCase() !== p.wallet.toLowerCase()) throw new Error("The signature does not come from the connected wallet.");
  if (p.firstTime) {
    p.onSecondSignature?.();
    if (!sameSignature(first, await p.sign(message))) {
      throw new Error("This wallet signs differently each time: its perps account could not be opened again. Use another wallet.");
    }
  }
  const privateKey = perpsKeyFromSignature(first);
  const address = perpsAddressOf(privateKey);
  if (p.expected && address.toLowerCase() !== p.expected.toLowerCase()) {
    throw new Error("This signature opens another perps account than the one this wallet used before. Nothing was changed.");
  }
  return { privateKey, address };
}

/** The account that signs on Hyperliquid with a perps key. */
export function perpsAccount(key: PerpsKey): LocalAccount {
  return privateKeyToAccount(key.privateKey);
}

// ---------------------------------------------------------------------------------------------------------------------
// The agent wallet: it trades, the perps key does not
// ---------------------------------------------------------------------------------------------------------------------

/** The name the app's agent wallet is approved under: approving another under it replaces the one before. */
export const PERPS_AGENT_NAME = "stealth";

/**
 * An agent wallet of a perps account: a key of its own, approved by the perps key, that signs the account's trades and
 * can move none of its funds. The app keeps it on the device; a lost one is replaced by approving a new one.
 */
export interface PerpsAgent {
  privateKey: Hex;
  address: Address;
}

/** A new agent wallet, from a random key. It trades only once the perps key approves it (`ensurePerpsAgent`). */
export function newPerpsAgent(): PerpsAgent {
  const privateKey = generatePrivateKey();
  return { privateKey, address: privateKeyToAddress(privateKey) };
}

/** The perps key's exchange: it withdraws, sends and approves, and refuses to trade. */
export function perpsMasterExchange(key: PerpsKey, opts: HlOptions & { mainnet?: boolean } = {}): HlExchange {
  return new HlExchange(perpsAccount(key), { ...opts, role: "master" });
}

/** An agent wallet's exchange: it trades for the account, and refuses to move funds or approve. */
export function perpsAgentExchange(agent: PerpsAgent, opts: HlOptions & { mainnet?: boolean } = {}): HlExchange {
  return new HlExchange(privateKeyToAccount(agent.privateKey), { ...opts, role: "agent" });
}

/**
 * The agent wallet that trades for `master`'s account: `agent` when Hyperliquid lists it as approved under `name` and
 * still valid for `minValidMs`, otherwise a new one, approved with the perps key (which then replaces any agent of that
 * name). Returns the agent to keep, and whether it is new.
 */
export async function ensurePerpsAgent(p: {
  master: HlExchange;
  agent?: PerpsAgent;
  name?: string;
  /** How long the agent must stay valid from now. */
  minValidMs?: number;
  opts?: HlOptions;
}): Promise<{ agent: PerpsAgent; approved: boolean }> {
  if (p.master.role === "agent") throw new Error("An agent is approved by the perps key, not by another agent.");
  const name = p.name ?? PERPS_AGENT_NAME;
  if (p.agent) {
    if (privateKeyToAddress(p.agent.privateKey).toLowerCase() !== p.agent.address.toLowerCase()) throw new Error("This agent's key and address do not match.");
    const agents = await hlAgents(p.master.account.address, p.opts);
    const until = Date.now() + (p.minValidMs ?? 60 * 60 * 1000);
    if (agents.some((a) => a.name === name && a.address.toLowerCase() === p.agent!.address.toLowerCase() && a.validUntil > until)) {
      return { agent: p.agent, approved: false };
    }
  }
  const agent = newPerpsAgent();
  await p.master.approveAgent(agent.address, name);
  return { agent, approved: true };
}


// ---------------------------------------------------------------------------------------------------------------------
// PerpsBridge boxes
// ---------------------------------------------------------------------------------------------------------------------

/** PerpsBridge.Out: funding a perps account through one exact Relay call. */
export interface PerpsOut {
  /** The zero address: an Out box sends native BNB and nothing else (PerpsBridge refuses any other, NotNative). */
  asset: Address;
  /** What the call may spend: the box calls its target with this as the value. */
  amount: bigint;
  /** To whoever sends it, in `asset`. */
  fee: bigint;
  /** A listed Relay contract. */
  target: Address;
  /** keccak256 of the call's calldata. */
  callHash: Hex;
  /** After it, only a refund. */
  deadline: bigint;
  /** The note a refund, what the call did not spend, and anything else of a listed asset arriving, become. */
  refundStub: bigint;
  /** keccak256 of that note's ciphertext, which names amount 0 and asset 0: the vault's events give both. */
  refundCiphertextHash: Hex;
  /**
   * The owner, the perps address, as `perpsOwnerHash(owner, ownerSalt)`: it receives only assets the vault does not
   * list (and a listed one by its own call, 30 days on), through a sweep that reveals it (`perpsBoxOwner`).
   */
  ownerHash: Hex;
}

/** PerpsBridge.In: what arrives becomes one note. */
export interface PerpsIn {
  /** The asset expected: the zero address for BNB, or a token the vault lists. */
  asset: Address;
  /** It completes once this much plus the fee arrived, or, after the deadline, on whatever arrived above the fee. */
  minAmount: bigint;
  fee: bigint;
  deadline: bigint;
  /** The note it becomes. */
  stub: bigint;
  /** keccak256 of that note's ciphertext, which names amount 0 and asset 0: the vault's events give both. */
  ciphertextHash: Hex;
  /** The owner, as for an Out box: `perpsOwnerHash(owner, ownerSalt)`. */
  ownerHash: Hex;
}

/**
 * The salt layout the contract must match: keccak256(abi.encode(TAG, struct)), with these tags and these fields in this
 * order. Out and In carry different tags, so they can never share an address.
 */
export const PERPS_OUT_TAG: Hex = keccak256(toBytes("stealth.perps.out"));
export const PERPS_IN_TAG: Hex = keccak256(toBytes("stealth.perps.in"));

export const PERPS_OUT_COMPONENTS = [
  { name: "asset", type: "address" },
  { name: "amount", type: "uint256" },
  { name: "fee", type: "uint256" },
  { name: "target", type: "address" },
  { name: "callHash", type: "bytes32" },
  { name: "deadline", type: "uint64" },
  { name: "refundStub", type: "uint256" },
  { name: "refundCiphertextHash", type: "bytes32" },
  { name: "ownerHash", type: "bytes32" },
] as const;

export const PERPS_IN_COMPONENTS = [
  { name: "asset", type: "address" },
  { name: "minAmount", type: "uint256" },
  { name: "fee", type: "uint256" },
  { name: "deadline", type: "uint64" },
  { name: "stub", type: "uint256" },
  { name: "ciphertextHash", type: "bytes32" },
  { name: "ownerHash", type: "bytes32" },
] as const;

/** PerpsBridge.outSalt. */
export function perpsOutSalt(o: PerpsOut): Hex {
  return keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "tuple", components: PERPS_OUT_COMPONENTS }], [PERPS_OUT_TAG, o]));
}

/** PerpsBridge.inSalt. */
export function perpsInSalt(i: PerpsIn): Hex {
  return keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "tuple", components: PERPS_IN_COMPONENTS }], [PERPS_IN_TAG, i]));
}

/** A box's address: CREATE2 from the bridge (its proxy), the salt and the box's init code hash (`boxCodeHash()`). */
export function perpsBoxAddress(bridge: Address, boxCodeHash: Hex, salt: Hex): Address {
  return getContractAddress({ opcode: "CREATE2", from: bridge, salt, bytecodeHash: boxCodeHash });
}

/** An Out box's address. Refused for a refund stub the vault would never take (not a field element). */
export function perpsOutAddress(bridge: Address, boxCodeHash: Hex, o: PerpsOut): Address {
  if (o.refundStub >= FIELD) throw new Error("A box's note must be a field element.");
  return perpsBoxAddress(bridge, boxCodeHash, perpsOutSalt(o));
}

export function perpsInAddress(bridge: Address, boxCodeHash: Hex, i: PerpsIn): Address {
  if (i.stub >= FIELD) throw new Error("A box's note must be a field element.");
  return perpsBoxAddress(bridge, boxCodeHash, perpsInSalt(i));
}

/** PerpsBridge as the app and the perps service call and watch it (contracts/src/perps/PerpsBridge.sol). */
export const perpsBridgeAbi = parseAbi([
  "struct Out { address asset; uint256 amount; uint256 fee; address target; bytes32 callHash; uint64 deadline; uint256 refundStub; bytes32 refundCiphertextHash; bytes32 ownerHash; }",
  "struct In { address asset; uint256 minAmount; uint256 fee; uint64 deadline; uint256 stub; bytes32 ciphertextHash; bytes32 ownerHash; }",
  "function outSalt(Out o) pure returns (bytes32)",
  "function inSalt(In i) pure returns (bytes32)",
  "function outAddress(Out o) view returns (address)",
  "function inAddress(In i) view returns (address)",
  "function send(Out o, bytes data, bytes refundCiphertext) returns (uint256 spent)",
  "function refund(Out o, bytes refundCiphertext) returns (uint256 back)",
  "function complete(In i, bytes ciphertext) returns (uint256 amount)",
  "function shieldOut(Out o, address asset, bytes refundCiphertext) returns (uint256 amount)",
  "function shieldIn(In i, address asset, bytes ciphertext) returns (uint256 amount)",
  "function sweepOut(Out o, address asset, address owner, bytes32 ownerSalt) returns (uint256 amount)",
  "function sweepIn(In i, address asset, address owner, bytes32 ownerSalt) returns (uint256 amount)",
  "function ownerHashOf(address owner, bytes32 ownerSalt) pure returns (bytes32)",
  "function targets(address target) view returns (bool)",
  "function closed(bytes32 salt) view returns (bool)",
  "function paused() view returns (bool)",
  "function boxCodeHash() view returns (bytes32)",
  "function vault() view returns (address)",
  "function LATE_GRACE() view returns (uint256)",
  "function ABANDON_AFTER() view returns (uint256)",
  "function MAX_TERM() view returns (uint256)",
  "event Sent(address indexed box, bytes32 indexed salt, address indexed target, uint256 spent, uint256 fee, uint256 back)",
  "event Refunded(address indexed box, bytes32 indexed salt, uint256 fee, uint256 back)",
  "event Completed(address indexed box, bytes32 indexed salt, uint256 amount, uint256 fee)",
  "event LateShielded(address indexed box, bytes32 indexed salt, address indexed asset, uint256 amount)",
  "event Swept(address indexed box, address indexed asset, address indexed to, uint256 amount)",
  "event Rescued(address indexed asset, address indexed to, uint256 amount)",
  "event TargetSet(address indexed target, bool listed)",
  "error ZeroAddress()",
  "error BadTarget(address target)",
  "error TargetNotListed(address target)",
  "error AssetNotListed(address asset)",
  "error NotNative(address asset)",
  "error NotAFieldElement()",
  "error BadAmount()",
  "error WrongCall()",
  "error WrongCiphertext()",
  "error Expired(uint64 deadline)",
  "error TooFar(uint64 deadline)",
  "error NotYet(uint64 deadline)",
  "error Closed()",
  "error NotClosed()",
  "error Listed(address asset)",
  "error NotOwner()",
  "error WrongOwner()",
  "error NoOwner()",
  "error NotEnough(uint256 received, uint256 due)",
  "error NothingThere()",
  "error CallFailed(bytes reason)",
  "error BadSpend(uint256 before, uint256 afterCall, uint256 amount)",
  "error NothingSpent()",
  "error TransferFailed(address to)",
  "error EnforcedPause()",
]);

/** PerpsBridge.LATE_GRACE: past a box's deadline plus this, it may close on whatever arrived. */
export const PERPS_LATE_GRACE_SECONDS = 3 * 24 * 60 * 60;
/**
 * PerpsBridge.ABANDON_AFTER: past a box's deadline plus this, its owner may take a listed asset the vault refuses, or
 * less of it than the vault's minimum shield.
 */
export const PERPS_ABANDON_AFTER_SECONDS = 30 * 24 * 60 * 60;
/** PerpsBridge.MAX_TERM: a box's deadline is at most this far ahead, or the bridge makes no address for it. */
export const PERPS_MAX_TERM_SECONDS = 30 * 24 * 60 * 60;

/** A registered box: its struct and the ciphertext its notes are shielded with. */
export type PerpsBox = { kind: "out"; out: PerpsOut; ciphertext: Hex } | { kind: "in"; inn: PerpsIn; ciphertext: Hex };

/**
 * What sits at a box's address now, per asset, whether the vault lists each asset (BNB always) and, when known, the
 * vault's minimum shield of it (`minShield()` for BNB, a token's `minShield` in `tokenConfig`).
 */
export interface PerpsBoxHoldings {
  /** Whether the bridge closed the box (sent, refunded or completed): `closed(salt)`. */
  closed: boolean;
  /** Unix seconds. */
  now: number;
  balances: { asset: Address; amount: bigint; listed: boolean; minShield?: bigint }[];
}

/**
 * One call that turns a late or other-asset arrival into something: a note for the box's own stub (`shieldOut`,
 * `shieldIn`, anyone, no fee), or the owner's (`sweepOut`, `sweepIn`) for an asset the vault does not list (whoever knows
 * the owner and its salt: the wallet, never the keeper), or, ABANDON_AFTER past the deadline, for a listed one while the
 * vault refuses its note right now or the box holds less of it than the vault's minimum shield (the owner only,
 * `ownerOnly`; it reverts otherwise).
 */
export interface PerpsLateStep {
  call: "shieldOut" | "shieldIn" | "sweepOut" | "sweepIn";
  asset: Address;
  amount: bigint;
  ownerOnly?: boolean;
}

/** The box's salt, as the bridge computes it. */
export function perpsBoxSalt(b: PerpsBox): Hex {
  return b.kind === "out" ? perpsOutSalt(b.out) : perpsInSalt(b.inn);
}

// ---------------------------------------------------------------------------------------------------------------------
// A box's owner, named only by a salted hash
// ---------------------------------------------------------------------------------------------------------------------

/** The HKDF salt of a box's owner salt: it separates this derivation from every other use of the account's key. */
export const PERPS_OWNER_SALT_DOMAIN = "stealth/perps-owner-salt/v1";

/**
 * A box's `ownerSalt` (docs/bnb/perps-service.md, "The box's owner"): 32 bytes from the key of the perps account
 * that owns the box and the box's stub (`stub` for an In box, `refundStub` for an Out box), so that no two boxes share
 * an owner hash and the wallet can always derive it again from the key alone, with nothing stored:
 *
 *   ownerSalt = HKDF-SHA256(ikm = the account's 32-byte private key, salt = "stealth/perps-owner-salt/v1",
 *                           info = the stub as 32 bytes, big-endian, length = 32)
 *
 * `accountKey` is the key of the account the box pays or is paid from: v1's single perps key, or, with v2's ghost
 * accounts (docs/bnb/perps-v2.md, 4.1), account `i`'s own key. Never an agent wallet's key, which the app may
 * replace. The salt is revealed only by a sweep, and reveals nothing of the key.
 */
export function perpsOwnerSalt(accountKey: Hex, stub: bigint): Hex {
  if (!/^0x[0-9a-fA-F]{64}$/.test(accountKey)) throw new Error("A perps account's key is 32 bytes.");
  if (stub < 0n || stub >= FIELD) throw new Error("A box's note must be a field element.");
  return bytesToHex(hkdf(sha256, toBytes(accountKey), utf8ToBytes(PERPS_OWNER_SALT_DOMAIN), toBytes(stub, { size: 32 }), 32));
}

/** PerpsBridge.ownerHashOf: keccak256(abi.encode(owner, ownerSalt)), what a box names as its owner. */
export function perpsOwnerHash(owner: Address, ownerSalt: Hex): Hex {
  return keccak256(encodeAbiParameters([{ type: "address" }, { type: "bytes32" }], [owner, ownerSalt]));
}

/** The `ownerHash` of the account whose key is `accountKey`, for a box on `stub`. */
export function perpsOwnerHashFor(accountKey: Hex, stub: bigint): Hex {
  return perpsOwnerHash(perpsAddressOf(accountKey), perpsOwnerSalt(accountKey, stub));
}

/** What a sweep reveals of a box's owner: the perps address and the box's salt. */
export interface PerpsBoxOwner {
  owner: Address;
  ownerSalt: Hex;
}

/** The stub a box's owner salt derives from: an In box's `stub`, an Out box's `refundStub`. */
export function perpsBoxStub(b: PerpsBox): bigint {
  return b.kind === "out" ? b.out.refundStub : b.inn.stub;
}

export function perpsBoxOwnerHash(b: PerpsBox): Hex {
  return b.kind === "out" ? b.out.ownerHash : b.inn.ownerHash;
}

/**
 * The owner and salt a sweep of `b` names, from the key of the perps account that owns it. Refused when they do not hash
 * to the box's `ownerHash`: the box belongs to another account (or was made with another key).
 */
export function perpsBoxOwner(accountKey: Hex, b: PerpsBox): PerpsBoxOwner {
  const owner = perpsAddressOf(accountKey);
  const ownerSalt = perpsOwnerSalt(accountKey, perpsBoxStub(b));
  if (perpsOwnerHash(owner, ownerSalt).toLowerCase() !== perpsBoxOwnerHash(b).toLowerCase()) {
    throw new Error("This transfer belongs to another perps account.");
  }
  return { owner, ownerSalt };
}

/** The asset a box closes on: its fee and its minimum are in it. */
export function perpsBoxAsset(b: PerpsBox): Address {
  return b.kind === "out" ? b.out.asset : b.inn.asset;
}

export function perpsBoxDeadline(b: PerpsBox): bigint {
  return b.kind === "out" ? b.out.deadline : b.inn.deadline;
}

/** Less than the vault's minimum shield, when it is known: the vault would refuse the note. */
function belowMinShield(amount: bigint, minShield: bigint | undefined): boolean {
  return minShield !== undefined && amount < minShield;
}

/**
 * The late arrivals of a box and the call each takes, by PerpsBridge's rules (contracts/src/perps/PerpsBridge.sol):
 * - the box's own asset waits for the box's closing (`send`, `refund`, `complete`); once closed, more of it is late. At
 *   an open In box, LATE_GRACE past the deadline, its own asset at or below the fee can never complete it: it becomes the
 *   note in full (`shieldIn`), and the box stays open for a completion on more;
 * - any other asset the vault lists (BNB always) becomes a note for the box's stub at any time, with no fee: a Relay
 *   refund in another asset, a stray exit;
 * - an asset the vault does not list goes to the owner, the perps address, the box's own asset included, by a sweep that
 *   names the owner and its salt (`perpsBoxOwner`): only the wallet knows them.
 * When the vault refuses a listed asset (its entries paused, for every asset or for that token, or less of it than its
 * minimum shield), the shield reverts and the funds wait; ABANDON_AFTER past the deadline, `sweep` (owner only) is
 * listed too, for every listed asset the box holds, closed or not and its own asset included: the bridge takes it while
 * the vault refuses the note, and reverts otherwise. A balance below its `minShield`, when given, gets no shield, which
 * would revert: only that sweep, which the bridge then grants the owner. A closing (`send`, `refund`, `complete`) whose rest
 * is below the minimum leaves that rest in the box, closed: it waits there for more, or for this sweep.
 */
export function perpsLateArrivals(b: PerpsBox, h: PerpsBoxHoldings): PerpsLateStep[] {
  const own = perpsBoxAsset(b);
  const now = BigInt(h.now);
  const graced = now > perpsBoxDeadline(b) + BigInt(PERPS_LATE_GRACE_SECONDS);
  const abandoned = now > perpsBoxDeadline(b) + BigInt(PERPS_ABANDON_AFTER_SECONDS);
  const [shield, sweep] = b.kind === "out" ? (["shieldOut", "sweepOut"] as const) : (["shieldIn", "sweepIn"] as const);
  const steps: PerpsLateStep[] = [];
  for (const { asset, amount, listed, minShield } of h.balances) {
    if (amount <= 0n) continue;
    if (!listed) {
      steps.push({ call: sweep, asset: getAddress(asset), amount });
      continue;
    }
    const waiting = same(asset, own) && !h.closed;
    const shields = !waiting || (b.kind === "in" && graced && amount <= b.inn.fee);
    if (shields && !belowMinShield(amount, minShield)) steps.push({ call: shield, asset: getAddress(asset), amount });
    if (abandoned) steps.push({ call: sweep, asset: getAddress(asset), amount, ownerOnly: true });
  }
  return steps;
}

/**
 * The calldata of a late step, to send to the bridge. A sweep names the box's owner and its salt, which must hash to the
 * box's `ownerHash`: pass `perpsBoxOwner(accountKey, box)`.
 */
export function perpsLateCall(b: PerpsBox, step: PerpsLateStep, owner?: PerpsBoxOwner): Hex {
  const sweeping = step.call === "sweepOut" || step.call === "sweepIn";
  if (sweeping && !owner) throw new Error("A sweep names the box's owner and its salt: open the perps account's key first.");
  if (sweeping && perpsOwnerHash(owner!.owner, owner!.ownerSalt).toLowerCase() !== perpsBoxOwnerHash(b).toLowerCase()) {
    throw new Error("This transfer belongs to another perps account.");
  }
  if (step.call === "shieldOut" || step.call === "sweepOut") {
    if (b.kind !== "out") throw new Error("An In box takes shieldIn and sweepIn.");
    return step.call === "shieldOut"
      ? encodeFunctionData({ abi: perpsBridgeAbi, functionName: "shieldOut", args: [b.out, step.asset, b.ciphertext] })
      : encodeFunctionData({ abi: perpsBridgeAbi, functionName: "sweepOut", args: [b.out, step.asset, owner!.owner, owner!.ownerSalt] });
  }
  if (b.kind !== "in") throw new Error("An Out box takes shieldOut and sweepOut.");
  return step.call === "shieldIn"
    ? encodeFunctionData({ abi: perpsBridgeAbi, functionName: "shieldIn", args: [b.inn, step.asset, b.ciphertext] })
    : encodeFunctionData({ abi: perpsBridgeAbi, functionName: "sweepIn", args: [b.inn, step.asset, owner!.owner, owner!.ownerSalt] });
}

/**
 * The calldata of a box's closing: `send` (with the Relay call's data) or `refund` for an Out box, `complete` for an In
 * box. Each pays the box's fee to its caller and closes the box; what it would shield below the vault's minimum shield
 * stays in the box with no note, for a later shield on more or the owner's sweep ABANDON_AFTER the deadline.
 */
export function perpsCloseCall(b: PerpsBox, how: { send: Hex } | "refund" | "complete"): Hex {
  if (b.kind === "in") {
    if (how !== "complete") throw new Error("An In box closes by complete.");
    return encodeFunctionData({ abi: perpsBridgeAbi, functionName: "complete", args: [b.inn, b.ciphertext] });
  }
  if (how === "refund") return encodeFunctionData({ abi: perpsBridgeAbi, functionName: "refund", args: [b.out, b.ciphertext] });
  if (how === "complete") throw new Error("An Out box closes by send or refund.");
  return encodeFunctionData({ abi: perpsBridgeAbi, functionName: "send", args: [b.out, how.send, b.ciphertext] });
}

/** Box structs as JSON for the perps service: amounts as decimal strings. */
export function perpsOutToJson(o: PerpsOut) {
  return { ...o, amount: o.amount.toString(), fee: o.fee.toString(), deadline: o.deadline.toString(), refundStub: o.refundStub.toString() };
}

export function perpsInToJson(i: PerpsIn) {
  return { ...i, minAmount: i.minAmount.toString(), fee: i.fee.toString(), deadline: i.deadline.toString(), stub: i.stub.toString() };
}

// The strict parsers live in strict.ts, shared with deposit.ts; strictUint stays part of this module's API.
export { strictUint };

export function perpsOutFromJson(j: Record<string, unknown>): PerpsOut {
  return {
    asset: strictAddress(j.asset),
    amount: strictUint(j.amount),
    fee: strictUint(j.fee),
    target: strictAddress(j.target),
    callHash: strictBytes32(j.callHash),
    deadline: strictUint(j.deadline, 64),
    refundStub: strictUint(j.refundStub),
    refundCiphertextHash: strictBytes32(j.refundCiphertextHash),
    ownerHash: strictBytes32(j.ownerHash),
  };
}

export function perpsInFromJson(j: Record<string, unknown>): PerpsIn {
  return {
    asset: strictAddress(j.asset),
    minAmount: strictUint(j.minAmount),
    fee: strictUint(j.fee),
    deadline: strictUint(j.deadline, 64),
    stub: strictUint(j.stub),
    ciphertextHash: strictBytes32(j.ciphertextHash),
    ownerHash: strictBytes32(j.ownerHash),
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// Relay: what the routes may name
// ---------------------------------------------------------------------------------------------------------------------

export const RELAY_API = "https://api.relay.link";
/** Relay's id for Hyperliquid (HyperCore). */
export const HYPERLIQUID_CHAIN_ID = 1337;
/**
 * Relay's depository on BNB Chain (Relay's /chains and a live quote, read on 2026-12-15): the bridge's one target. A
 * funding route deposits native BNB there (`depositNative`).
 */
export const RELAY_DEPOSITORY: Address = "0x4cD00E387622C35bDDB9b4c962C136462338BC31";
/** Relay's router on BNB Chain, which runs arbitrary calls: never a box's target, and any route through it is refused. */
export const RELAY_ROUTER: Address = "0x0729E2a4716d9f7dD17858d5d504426D228697f7";
/** Relay's name for BNB Chain in its orders (protocol v2). */
export const RELAY_BSC_CHAIN = "bnb";
/** Relay's depository on Hyperliquid (Relay's /chains, protocol v2): where a withdrawal's sendAsset must go. */
export const RELAY_HL_DEPOSITORY: Address = "0x66cf0aAce1b4e562593bEc10Ec7868fBA9932224";
/** Relay's currency for USDC in a Hyperliquid perps account: 16 zero bytes, counted in 8 decimals. */
export const HL_PERPS_USDC = "0x00000000000000000000000000000000";
export const HL_PERPS_USDC_DECIMALS = 8;
/** USDC as Hyperliquid's sendAsset names it: its token id in Hyperliquid's spotMeta. */
export const HL_USDC_TOKEN = "USDC:0x6d1e7cde53ba9467b783cb7c530ce054";
/** The perps account's USDC, as the app counts it: amounts on the Hyperliquid account only (no USDC moves on BNB Chain). */
export const PERPS_USDC_DECIMALS = 6;
/** Native BNB's decimals, as Relay names its currency on BNB Chain. */
const BNB_DECIMALS = 18;
/** The furthest Relay's order may keep funds before it refunds: past this, a route is refused. */
export const MAX_RELAY_ORDER_SECONDS = 30 * 24 * 60 * 60;
/**
 * How far under what is paid a route's guaranteed minimum may be, in basis points, measured by the app itself and never
 * by the quote: BNB at Hyperliquid's own BNB mid, both ways. Relay's live answers of 2026-12-15 sit about 2.3% under
 * (0.05 BNB funded) and 2.5% under (20 USDC withdrawn as BNB); its fixed fees weigh more on the smallest transfers. A
 * route under it is refused, whatever it says it will deliver.
 */
export const MAX_RELAY_SLIPPAGE_BPS = 500n;

/** `v` less MAX_RELAY_SLIPPAGE_BPS, rounded up: the least a route may guarantee for `v`. */
function slippageFloor(v: bigint): bigint {
  const n = v * (10_000n - MAX_RELAY_SLIPPAGE_BPS);
  return (n + 9_999n) / 10_000n;
}

/** The one call an Out box makes: Relay's depository's deposit of native BNB, the call's value, credited to `id`. */
export const relayDepositoryAbi = parseAbi(["function depositNative(address depositor, bytes32 id) payable"]);
const relayAbi = relayDepositoryAbi;

const NATIVE: Address = zeroAddress;
const same = (a: unknown, b: string) => typeof a === "string" && a.toLowerCase() === b.toLowerCase();
const isNative = (a: Address) => a.toLowerCase() === NATIVE;

/** Refuses a Relay answer: `what` says which part is not what the app knows. */
export class RelayQuoteError extends Error {
  constructor(what: string) {
    super(`Relay's route is not one the app can take (${what}). Nothing was sent.`);
    this.name = "RelayQuoteError";
  }
}

function need(ok: unknown, what: string): asserts ok {
  if (!ok) throw new RelayQuoteError(what);
}

/** Runs a check of a Relay answer: whatever a malformed answer makes fail is a refusal of it too. */
function failClosed<T>(check: () => T): T {
  try {
    return check();
  } catch (e) {
    if (e instanceof RelayQuoteError) throw e;
    throw new RelayQuoteError("a malformed answer");
  }
}

/** A Relay amount: a decimal string. */
function amountOf(v: unknown, what: string): bigint {
  try {
    return strictUint(v);
  } catch {
    throw new RelayQuoteError(`${what} is not an amount`);
  }
}

/** `v` in units of `from` decimals, as units of `to` decimals, rounded down. */
function rescale(v: bigint, from: number, to: number): bigint {
  return from >= to ? v / 10n ** BigInt(from - to) : v * 10n ** BigInt(to - from);
}

type Currency = { chainId?: unknown; address?: unknown; decimals?: unknown };
type Amount = { currency?: Currency; amount?: unknown; minimumAmount?: unknown };

/** A Relay currency amount, every field checked: chain, asset, decimals; returns the amount and its minimum. */
function currencyAmount(a: Amount | undefined, what: string, chainId: number, address: string, decimals: number): { amount: bigint; minimum: bigint } {
  need(a && a.currency, `${what} is missing`);
  need(a.currency.chainId === chainId, `${what} is on another chain`);
  need(same(a.currency.address, address), `${what} is another asset`);
  need(a.currency.decimals === decimals, `${what} has other decimals`);
  const amount = amountOf(a.amount, what);
  const minimum = a.minimumAmount === undefined ? amount : amountOf(a.minimumAmount, `${what}'s minimum`);
  need(minimum <= amount, `${what}'s minimum is above it`);
  return { amount, minimum };
}

/** Relay's fees in dollars, for display: gas, relayer and app. */
function feesUsd(q: Record<string, unknown>): number {
  const fees = (q.fees ?? {}) as Record<string, { amountUsd?: unknown }>;
  let total = 0;
  for (const k of ["gas", "relayer", "app"]) {
    const v = fees[k]?.amountUsd;
    if (v === undefined) continue;
    need(typeof v === "string" && /^-?\d+(\.\d+)?$/.test(v), `the ${k} fee is not a number`);
    total += Number(v);
  }
  return total;
}

type OrderData = {
  version?: unknown;
  solverChainId?: unknown;
  solver?: unknown;
  inputs?: {
    payment?: { chainId?: unknown; currency?: unknown; amount?: unknown; weight?: unknown };
    refunds?: { chainId?: unknown; recipient?: unknown; currency?: unknown; minimumAmount?: unknown; deadline?: unknown; extraData?: unknown }[];
  }[];
  output?: { chainId?: unknown; payments?: { recipient?: unknown; currency?: unknown; minimumAmount?: unknown; expectedAmount?: unknown }[]; calls?: unknown[]; deadline?: unknown; extraData?: unknown };
  fees?: unknown;
};
type Protocol = { orderId?: unknown; orderData?: OrderData; paymentDetails?: { chainId?: unknown; depository?: unknown; currency?: unknown; amount?: unknown } };

/**
 * Relay's order as its id hashes it: the id is the EIP-712 struct hash of the order, with no domain. Copied from
 * @relay-protocol/settlement-sdk 0.0.163 (dist/order/index.js: ORDER_EIP712_TYPES, normalizeOrder, getOrderId), read on
 * 2026-11-27, and pinned here: the package is not a dependency. Every live answer recorded that day carries exactly
 * this id (test/perps-relay.test.ts). Relay's docs ("Input Validation") ask the id to be recomputed from the order, never
 * taken as sent: a deposit or an authorization credits whichever order its id names.
 */
export const RELAY_ORDER_TYPES = {
  Order: [
    { name: "version", type: "string" },
    { name: "solverChainId", type: "string" },
    { name: "solver", type: "address" },
    { name: "salt", type: "uint256" },
    { name: "inputs", type: "Input[]" },
    { name: "output", type: "Output" },
    { name: "fees", type: "Fee[]" },
  ],
  Input: [
    { name: "payment", type: "InputPayment" },
    { name: "refunds", type: "InputRefund[]" },
  ],
  InputPayment: [
    { name: "chainId", type: "string" },
    { name: "currency", type: "bytes" },
    { name: "amount", type: "uint256" },
    { name: "weight", type: "uint256" },
  ],
  InputRefund: [
    { name: "chainId", type: "string" },
    { name: "recipient", type: "bytes" },
    { name: "currency", type: "bytes" },
    { name: "minimumAmount", type: "uint256" },
    { name: "deadline", type: "uint32" },
    { name: "extraData", type: "bytes" },
  ],
  Output: [
    { name: "chainId", type: "string" },
    { name: "payments", type: "OutputPayment[]" },
    { name: "deadline", type: "uint32" },
    { name: "calls", type: "bytes[]" },
    { name: "extraData", type: "bytes" },
  ],
  OutputPayment: [
    { name: "recipient", type: "bytes" },
    { name: "currency", type: "bytes" },
    { name: "minimumAmount", type: "uint256" },
    { name: "expectedAmount", type: "uint256" },
  ],
  Fee: [
    { name: "recipientChainId", type: "string" },
    { name: "recipient", type: "bytes" },
    { name: "currencyChainId", type: "string" },
    { name: "currency", type: "bytes" },
    { name: "amount", type: "uint256" },
  ],
} as const;

/**
 * The VM of each chain an order of ours may name, fixed here rather than read from Relay's chain list: the VM decides
 * how an address becomes bytes in the id. Any other chain is refused.
 */
const RELAY_CHAIN_VMS = new Map<string, "ethereum-vm" | "hyperliquid-vm">([
  [RELAY_BSC_CHAIN, "ethereum-vm"],
  ["hyperliquid", "hyperliquid-vm"],
]);

/** Bytes as an order writes them: 0x and whole bytes. */
function orderBytes(v: unknown, what: string): Hex {
  need(typeof v === "string" && /^0x([0-9a-fA-F]{2})*$/.test(v), what);
  return v.toLowerCase() as Hex;
}

/**
 * An address or currency of an order on `chainId`, as its VM's bytes (settlement-sdk's encodeAddress): exactly 20 bytes
 * on ethereum-vm, 1 to 20 on hyperliquid-vm (its perps USDC is 16 zero bytes).
 */
function orderAddress(v: unknown, chainId: unknown, what: string): Hex {
  const vm = typeof chainId === "string" ? RELAY_CHAIN_VMS.get(chainId) : undefined;
  need(vm, `${what} is on a chain the app does not know`);
  const b = orderBytes(v, what);
  const n = (b.length - 2) / 2;
  need(vm === "ethereum-vm" ? n === 20 : n >= 1 && n <= 20, what);
  return b;
}

/** An order's uint32 deadline. */
function orderDeadline(v: unknown): number {
  need(typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v < 2 ** 32, "the order's deadline");
  return v;
}

/** The order's salt: a uint256, as 0x hex or a decimal string. */
function orderSalt(v: unknown): bigint {
  if (typeof v === "string" && /^0x[0-9a-fA-F]{1,64}$/.test(v)) return BigInt(v);
  return amountOf(v, "the order's salt");
}

const orderArray = <T>(v: unknown, what: string): T[] => {
  need(Array.isArray(v), what);
  return v as T[];
};

/**
 * Relay's id of an order (protocol v2's orderData): recomputed from every field, each read strictly. A field the id
 * could not be computed from is a refusal of the answer.
 */
export function relayOrderId(order: unknown): Hex {
  need(order && typeof order === "object", "no order");
  const o = order as Record<string, any>;
  need(typeof o.version === "string" && typeof o.solverChainId === "string", "the order's version");
  need(typeof o.solver === "string" && isAddress(o.solver, { strict: false }), "the order's solver");
  const data = {
    version: o.version,
    solverChainId: o.solverChainId,
    solver: o.solver.toLowerCase() as Address,
    salt: orderSalt(o.salt),
    inputs: orderArray<Record<string, any>>(o.inputs, "the order's inputs").map((i) => {
      need(i && typeof i === "object" && i.payment && typeof i.payment === "object", "the order's input");
      const pay = i.payment;
      return {
        payment: {
          chainId: String(pay.chainId),
          currency: orderAddress(pay.currency, pay.chainId, "the order's payment"),
          amount: amountOf(pay.amount, "the order's payment"),
          weight: amountOf(pay.weight, "the order's weight"),
        },
        refunds: orderArray<Record<string, any>>(i.refunds, "the order's refunds").map((r) => {
          need(r && typeof r === "object", "a refund");
          return {
            chainId: String(r.chainId),
            recipient: orderAddress(r.recipient, r.chainId, "a refund's recipient"),
            currency: orderAddress(r.currency, r.chainId, "a refund's currency"),
            minimumAmount: amountOf(r.minimumAmount, "a refund's minimum"),
            deadline: orderDeadline(r.deadline),
            extraData: orderBytes(r.extraData, "a refund's extra data"),
          };
        }),
      };
    }),
    output: (() => {
      const out = o.output;
      need(out && typeof out === "object", "the order's output");
      return {
        chainId: String(out.chainId),
        payments: orderArray<Record<string, any>>(out.payments, "the order's payments").map((p) => {
          need(p && typeof p === "object", "the order's payment");
          return {
            recipient: orderAddress(p.recipient, out.chainId, "the order's recipient"),
            currency: orderAddress(p.currency, out.chainId, "the order's currency"),
            minimumAmount: amountOf(p.minimumAmount, "the order's minimum"),
            expectedAmount: amountOf(p.expectedAmount, "the order's expected amount"),
          };
        }),
        deadline: orderDeadline(out.deadline),
        calls: orderArray<unknown>(out.calls, "the order's calls").map((c) => orderBytes(c, "a call on arrival")),
        extraData: orderBytes(out.extraData, "the order's extra data"),
      };
    })(),
    fees: orderArray<Record<string, any>>(o.fees, "the order's fees").map((f) => {
      need(f && typeof f === "object", "a fee");
      return {
        recipientChainId: String(f.recipientChainId),
        recipient: orderAddress(f.recipient, f.recipientChainId, "a fee's recipient"),
        currencyChainId: String(f.currencyChainId),
        currency: orderAddress(f.currency, f.currencyChainId, "a fee's currency"),
        amount: amountOf(f.amount, "a fee"),
      };
    }),
  };
  return hashStruct({ types: RELAY_ORDER_TYPES, primaryType: "Order", data });
}

/**
 * Relay's order version, and the solver (its chain and address) every live order names: the answers recorded on
 * 2026-11-27 and 2026-12-15 all carry these. Another is refused; should Relay change them, the app follows in an update.
 */
export const RELAY_ORDER_VERSION = "v1";
export const RELAY_SOLVER_CHAIN = "base";
export const RELAY_SOLVER: Address = "0xf70da97812CB96acDF810712Aa562db8dfA3dbEF";

/**
 * The extra data of an order's entries on each chain, as Relay's live orders write it: on BNB Chain (ethereum-vm), the
 * fill contract abi-encoded (settlement-sdk's encodeOrderExtraData), Relay's router; on Hyperliquid, none.
 */
const RELAY_EXTRA_DATA = new Map<string, Hex>([
  [RELAY_BSC_CHAIN, encodeAbiParameters([{ type: "address" }], [RELAY_ROUTER]).toLowerCase() as Hex],
  ["hyperliquid", "0x"],
]);

/**
 * Relay's order (protocol v2), checked: version and solver Relay's; one input of exactly `paid`, weight 1, paid to
 * `depository`; refunds only to `refunds` (by chain: recipient and currency, a minimum no more than that chain's `max`);
 * one output payment of `outCurrency` to `recipient` on `outChain`, at the minimum and the expected amount the quote
 * shows; no fee, no call on arrival, each chain's known extra data; and a deadline no sooner than `notBefore` and no
 * later than 30 days. Its id must be the one recomputed from it. The id does not cover what the transaction itself moves (Relay's "Input Validation"): the
 * payment details must name exactly `paid`, and each caller checks its own transaction against the request. Returns the
 * order id (the deposit's id) and its deadline.
 */
function checkOrder(
  protocol: Protocol | undefined,
  p: {
    paidOn: string;
    depository: Address;
    paid: { currency: string; amount: bigint };
    /** By chain: who a refund there goes to, in what, and the most its minimum may promise, in that currency's units. */
    refunds: Record<string, { recipient: Address; currency: string; max: bigint }>;
    outChain: string;
    recipient: Address;
    outCurrency: string;
    minOut: bigint;
    expectedOut: bigint;
    notBefore: number;
    now: number;
  },
): { orderId: Hex; deadline: number } {
  need(protocol && protocol.orderData && protocol.paymentDetails, "no order");
  const orderId = protocol.orderId;
  need(typeof orderId === "string" && /^0x[0-9a-fA-F]{64}$/.test(orderId), "the order id");
  const pay = protocol.paymentDetails;
  need(pay.chainId === p.paidOn && same(pay.depository, p.depository), "the depository");
  need(same(pay.currency, p.paid.currency), "the deposit's currency");
  need(amountOf(pay.amount, "the deposit") === p.paid.amount, "the deposit's amount");
  const d = protocol.orderData;
  need(d.version === RELAY_ORDER_VERSION, "the order's version");
  need(d.solverChainId === RELAY_SOLVER_CHAIN && same(d.solver, RELAY_SOLVER), "the order's solver");
  need(Array.isArray(d.fees) && d.fees.length === 0, "the order pays fees");
  need(d.inputs?.length === 1 && d.inputs[0]!.payment, "the order's input");
  const input = d.inputs[0]!;
  need(input.payment!.chainId === p.paidOn && same(input.payment!.currency, p.paid.currency), "the order's payment");
  need(amountOf(input.payment!.amount, "the order's payment") === p.paid.amount, "the order's payment is not what is paid");
  need(amountOf(input.payment!.weight, "the order's weight") === 1n, "the order's weight");
  const deadlines: unknown[] = [];
  const refunded = new Set<string>();
  for (const r of input.refunds ?? []) {
    const want = typeof r.chainId === "string" && Object.hasOwn(p.refunds, r.chainId) ? p.refunds[r.chainId] : undefined;
    need(want && same(r.recipient, want.recipient), "a refund goes elsewhere");
    // One refund per chain, each in the currency asked: a second entry could name an asset the box cannot shield.
    need(!refunded.has(r.chainId as string), "two refunds on one chain");
    refunded.add(r.chainId as string);
    need(same(r.currency, want.currency), "a refund's currency");
    need(amountOf(r.minimumAmount, "a refund's minimum") <= want.max, "a refund's minimum is more than what is paid");
    need(r.extraData === RELAY_EXTRA_DATA.get(r.chainId as string), "a refund's extra data");
    deadlines.push(r.deadline);
  }
  const out = d.output;
  need(out && out.chainId === p.outChain && out.payments?.length === 1, "the order's output");
  const payment = out.payments[0]!;
  need(same(payment.recipient, p.recipient) && same(payment.currency, p.outCurrency), "the order pays someone else");
  need(amountOf(payment.minimumAmount, "the order's minimum") === p.minOut, "the order's minimum");
  need(amountOf(payment.expectedAmount, "the order's expected amount") === p.expectedOut, "the order's expected amount");
  need(Array.isArray(out.calls) && out.calls.length === 0, "the order makes calls on arrival");
  need(out.extraData === RELAY_EXTRA_DATA.get(p.outChain), "the order's extra data");
  deadlines.push(out.deadline);
  for (const t of deadlines) {
    need(typeof t === "number" && Number.isSafeInteger(t), "the order's deadline");
    need(t >= p.notBefore, "the order ends before the box can use it");
    need(t <= p.now + MAX_RELAY_ORDER_SECONDS, "the order holds funds too long");
  }
  // Last, once every field is known to be what the app asked: the id is this order's, or the funds go to another.
  need(relayOrderId(d) === orderId.toLowerCase(), "the order id is not its order's");
  return { orderId: orderId.toLowerCase() as Hex, deadline: Math.min(...(deadlines as number[])) };
}

async function relayPost(f: typeof fetch | undefined, path: string, body: unknown): Promise<Record<string, unknown>> {
  const res = await (f ?? fetch)(`${RELAY_API}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: fetchSignal() });
  const j = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (!res.ok || !j || typeof j !== "object") throw new Error(`Relay: ${(j?.message as string) ?? `HTTP ${res.status}`}`);
  return j;
}

/**
 * Where the app's Relay quotes come from. Relay retires its keyless POST /quote on 2027-02-23 (rate-limited from
 * 2027-01-09); POST /quote/v3 needs an API key, which only the perps service holds. With `quoteService`, a quote is asked
 * of the service (`POST <quoteService>/v1/relay/quote`), which asks Relay with its key and checks the answer; the app
 * checks it again here either way. Without it, Relay's keyless POST /quote is asked directly.
 */
export interface RelayQuoteOptions {
  fetch?: typeof fetch;
  /** The perps service's base URL. */
  quoteService?: string;
}

/** What the perps service takes to quote: the request a check needs, the amounts as decimal strings. */
export type RelayQuoteKind = "fund" | "withdraw";

/** The body of Relay's quote request for funding (POST /quote and /quote/v3 take the same): native BNB on BNB Chain in. */
export function fundingQuoteBody(p: Pick<RelayFundingRequest, "amount" | "perpsAddress" | "refundBox">): Record<string, unknown> {
  return {
    user: p.refundBox,
    recipient: p.perpsAddress,
    refundTo: p.refundBox,
    originChainId: BSC_CHAIN_ID,
    destinationChainId: HYPERLIQUID_CHAIN_ID,
    originCurrency: NATIVE,
    destinationCurrency: HL_PERPS_USDC,
    amount: p.amount.toString(),
    tradeType: "EXACT_INPUT",
  };
}

/** The body of Relay's quote request for a withdrawal: perps USDC in, native BNB on BNB Chain out. */
export function withdrawQuoteBody(p: Pick<RelayWithdrawRequest, "amount" | "perpsAddress" | "inBox">): Record<string, unknown> {
  return {
    user: p.perpsAddress,
    recipient: p.inBox,
    originChainId: HYPERLIQUID_CHAIN_ID,
    destinationChainId: BSC_CHAIN_ID,
    originCurrency: HL_PERPS_USDC,
    destinationCurrency: NATIVE,
    amount: (p.amount * 10n ** BigInt(HL_PERPS_USDC_DECIMALS - PERPS_USDC_DECIMALS)).toString(),
    tradeType: "EXACT_INPUT",
  };
}

/** A quote request as the perps service takes it: every field the checks need, amounts as decimal strings. */
export function relayQuoteRequestToJson(kind: "fund", p: RelayFundingRequest): Record<string, unknown>;
export function relayQuoteRequestToJson(kind: "withdraw", p: RelayWithdrawRequest): Record<string, unknown>;
export function relayQuoteRequestToJson(kind: RelayQuoteKind, p: RelayFundingRequest | RelayWithdrawRequest): Record<string, unknown> {
  const base = { amount: p.amount.toString(), perpsAddress: p.perpsAddress, boxDeadline: p.boxDeadline };
  return kind === "fund" ? { ...base, refundBox: (p as RelayFundingRequest).refundBox } : { ...base, inBox: (p as RelayWithdrawRequest).inBox };
}

/** The service's side of `relayQuoteRequestToJson`, strict; `now` is the service's own clock, never the client's. */
export function relayQuoteRequestFromJson(kind: "fund", j: Record<string, unknown>, now: number): RelayFundingRequest;
export function relayQuoteRequestFromJson(kind: "withdraw", j: Record<string, unknown>, now: number): RelayWithdrawRequest;
export function relayQuoteRequestFromJson(kind: RelayQuoteKind, j: Record<string, unknown>, now: number): RelayFundingRequest | RelayWithdrawRequest {
  const deadline = j.boxDeadline;
  if (typeof deadline !== "number" || !Number.isSafeInteger(deadline) || deadline <= 0) throw new Error("boxDeadline is not a time");
  const base = { amount: strictUint(j.amount), perpsAddress: strictAddress(j.perpsAddress), boxDeadline: deadline, now };
  return kind === "fund" ? { ...base, refundBox: strictAddress(j.refundBox) } : { ...base, inBox: strictAddress(j.inBox) };
}

/**
 * A POST /quote/v3 answer in POST /quote's shape, which the checks read: v3's flat steps get their one item back
 * (`items: [{ status, data, check }]`), and its fees (`execution`, `app`, and `originGas`) are named as /quote's
 * (`relayer`, `app`, `gas`), for display only. Nothing is believed for being moved: every field is checked after.
 */
export function relayAnswerFromV3(q: Record<string, unknown>): Record<string, unknown> {
  const steps = Array.isArray(q.steps)
    ? q.steps.map((s: unknown) => {
        if (!s || typeof s !== "object" || Array.isArray(s) || "items" in s) return s;
        const { data, status, check, ...rest } = s as Record<string, unknown>;
        return { ...rest, items: [{ status, data, check }] };
      })
    : q.steps;
  const f = q.fees && typeof q.fees === "object" ? (q.fees as Record<string, unknown>) : {};
  const fees = "execution" in f || "originGas" in q ? { gas: q.originGas, relayer: f.execution, app: f.app } : q.fees;
  return { ...q, steps, fees };
}

async function serviceQuote(o: RelayQuoteOptions, kind: RelayQuoteKind, request: Record<string, unknown>): Promise<Record<string, unknown>> {
  const res = await (o.fetch ?? fetch)(`${o.quoteService!.replace(/\/+$/, "")}/v1/relay/quote`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ kind, request }),
    signal: fetchSignal(),
  });
  const j = (await res.json().catch(() => null)) as { quote?: unknown; error?: unknown } | null;
  if (!res.ok || !j || !j.quote || typeof j.quote !== "object") {
    throw new Error(`Relay's route could not be asked: ${typeof j?.error === "string" ? j.error.slice(0, 200) : `HTTP ${res.status}`}. Nothing was sent.`);
  }
  return j.quote as Record<string, unknown>;
}

// ---------------------------------------------------------------------------------------------------------------------
// Relay: funding (Out)
// ---------------------------------------------------------------------------------------------------------------------

/** The one transaction an Out box makes: Relay's last step. */
export interface RelayCall {
  to: Address;
  value: bigint;
  data: Hex;
}

export interface RelayFundingRequest {
  /** What the box's call spends, in wei of native BNB: the call's value. */
  amount: bigint;
  perpsAddress: Address;
  /** Relay's user and refund address: the refund In box, so that a refund becomes a note. */
  refundBox: Address;
  /** The Out box's deadline: Relay's order must outlive it. Unix seconds. */
  boxDeadline: number;
  now: number;
}

export interface RelayFundingQuote {
  requestId: Hex;
  orderId: Hex;
  call: RelayCall;
  /** USDC (6 decimals) the perps account should receive, and at least. */
  out: bigint;
  minOut: bigint;
  /** What a refund would be, in wei of BNB (Relay refunds a funding on BNB Chain in native BNB), at least. */
  refundMin: bigint;
  /** When Relay's order ends, Unix seconds. */
  orderDeadline: number;
  feesUsd: number;
  seconds: number;
}

/**
 * Checks Relay's answer for funding a perps account through an Out box with native BNB, every field:
 * - steps: exactly one transaction, Relay's deposit;
 * - the call: the depository's `depositNative(refundBox, orderId)` on BNB Chain, its value exactly the amount. Relay's
 *   router, which runs arbitrary calls, is never taken;
 * - details: sender the refund box, recipient the perps account, input this amount of native BNB (18 decimals), output
 *   perps USDC in 8 decimals, refund on BNB Chain in native BNB;
 * - the order: paid to the depository in BNB, refunds only to the refund box (BNB Chain, BNB) and the perps account
 *   (Hyperliquid, perps USDC), one payment to the perps account at the quote's minimum, no call on arrival, a deadline
 *   after the box's.
 * What the route guarantees is measured against Hyperliquid's BNB price by the caller (`fundingFloor`, which
 * planFunding and the perps service apply): this check has no price of its own.
 */
export function checkFundingQuote(q: Record<string, unknown>, p: RelayFundingRequest): RelayFundingQuote {
  return failClosed(() => fundingQuoteOf(q, p));
}

function fundingQuoteOf(q: Record<string, unknown>, p: RelayFundingRequest): RelayFundingQuote {
  need(p.amount > 0n && p.amount < MAX_AMOUNT, "the amount");
  const requestId = q.requestId;
  need(typeof requestId === "string" && /^0x[0-9a-fA-F]{64}$/.test(requestId), "the request id");
  const steps = q.steps as { id?: unknown; kind?: unknown; items?: { data?: Record<string, unknown> }[] }[] | undefined;
  // One deposit and nothing before it: native BNB needs no approval, and a contract makes no other step.
  need(Array.isArray(steps) && steps.length === 1 && steps[0] && steps[0].kind === "transaction" && Array.isArray(steps[0].items) && steps[0].items.length === 1 && steps[0].items[0], "its steps");
  const last = steps[0]!;
  need(last.id === "deposit", "its last step");
  const d = last.items![0]!.data ?? {};
  need(d.chainId === undefined || d.chainId === BSC_CHAIN_ID, "the call's chain");
  need(typeof d.to === "string" && isAddress(d.to, { strict: false }), "the call's target");
  need(typeof d.data === "string" && /^0x([0-9a-fA-F]{2})+$/.test(d.data), "the call's data");
  const call: RelayCall = { to: getAddress(d.to), value: amountOf(d.value ?? "0", "the call's value"), data: (d.data as string).toLowerCase() as Hex };

  // The details Relay shows.
  const det = (q.details ?? {}) as { sender?: unknown; recipient?: unknown; currencyIn?: Amount; currencyOut?: Amount; refundCurrency?: Amount; timeEstimate?: unknown };
  need(same(det.sender, p.refundBox), "the sender");
  need(same(det.recipient, p.perpsAddress), "the recipient");
  const into = currencyAmount(det.currencyIn, "the input", BSC_CHAIN_ID, NATIVE, BNB_DECIMALS);
  need(into.amount === p.amount, "the input's amount");
  const out = currencyAmount(det.currencyOut, "the output", HYPERLIQUID_CHAIN_ID, HL_PERPS_USDC, HL_PERPS_USDC_DECIMALS);
  const refund = currencyAmount(det.refundCurrency, "the refund", BSC_CHAIN_ID, NATIVE, BNB_DECIMALS);
  // A refund returns what was paid, at most: a larger minimum would size the refund box past anything that can arrive.
  need(refund.minimum <= p.amount, "the refund's minimum is more than what is paid");

  // The order the deposit pays for.
  const order = checkOrder((q.protocol as { v2?: Protocol } | undefined)?.v2, {
    paidOn: RELAY_BSC_CHAIN,
    depository: RELAY_DEPOSITORY,
    paid: { currency: NATIVE, amount: p.amount },
    refunds: {
      [RELAY_BSC_CHAIN]: { recipient: p.refundBox, currency: NATIVE, max: p.amount },
      hyperliquid: { recipient: p.perpsAddress, currency: HL_PERPS_USDC, max: out.amount },
    },
    outChain: "hyperliquid",
    recipient: p.perpsAddress,
    outCurrency: HL_PERPS_USDC,
    minOut: out.minimum,
    expectedOut: out.amount,
    notBefore: p.boxDeadline,
    now: p.now,
  });

  // The call itself: the depository's deposit of exactly the amount, nothing else.
  need(same(call.to, RELAY_DEPOSITORY) && call.value === p.amount, "the deposit's target or value");
  need(
    call.data === encodeFunctionData({ abi: relayAbi, functionName: "depositNative", args: [p.refundBox, order.orderId] }),
    "the deposit does not credit the refund box and this order",
  );
  return {
    requestId: requestId.toLowerCase() as Hex,
    orderId: order.orderId,
    call,
    out: rescale(out.amount, HL_PERPS_USDC_DECIMALS, PERPS_USDC_DECIMALS),
    minOut: rescale(out.minimum, HL_PERPS_USDC_DECIMALS, PERPS_USDC_DECIMALS),
    refundMin: refund.minimum,
    orderDeadline: order.deadline,
    feesUsd: feesUsd(q),
    seconds: typeof det.timeEstimate === "number" && det.timeEstimate >= 0 ? det.timeEstimate : 0,
  };
}

/** Relay's quote for funding, checked (`checkFundingQuote`). */
export async function relayFundingQuote(p: RelayFundingRequest & RelayQuoteOptions): Promise<RelayFundingQuote> {
  const q = p.quoteService ? await serviceQuote(p, "fund", relayQuoteRequestToJson("fund", p)) : await relayPost(p.fetch, "/quote", fundingQuoteBody(p));
  return checkFundingQuote(q, p);
}

// ---------------------------------------------------------------------------------------------------------------------
// Relay: withdrawing (In)
// ---------------------------------------------------------------------------------------------------------------------

/** Relay's authorization of a withdrawal: its EIP-712 domain and type, exactly. */
export const RELAY_AUTH_DOMAIN = { name: "RelayNonceMapping", version: "2", chainId: 1, verifyingContract: zeroAddress } as const;
export const RELAY_AUTH_TYPES = {
  NonceMapping: [
    { name: "chainId", type: "string" },
    { name: "wallet", type: "address" },
    { name: "depositor", type: "address" },
    { name: "id", type: "bytes32" },
    { name: "nonce", type: "uint256" },
  ],
} as const;

/** The NonceMapping a withdrawal needs, built from checked fields: never Relay's typed data as sent. */
export interface RelayAuthorization {
  wallet: Address;
  depositor: Address;
  id: Hex;
  nonce: number;
}

/** The sendAsset of a withdrawal, built from checked fields. */
export interface RelaySendAsset {
  destination: Address;
  sourceDex: string;
  destinationDex: string;
  token: string;
  amount: string;
  fromSubAccount: string;
  nonce: number;
}

export interface RelayWithdrawRequest {
  /** USDC out of the perps account, 6 decimals. Relay delivers it as native BNB. */
  amount: bigint;
  perpsAddress: Address;
  /** Where Relay delivers on BNB Chain: the In box (or the burner, for the builder fee). */
  inBox: Address;
  /** The In box's deadline: Relay's order must outlive it. Unix seconds. */
  boxDeadline: number;
  now: number;
}

export interface RelayWithdrawQuote {
  requestId: Hex;
  orderId: Hex;
  authorize: RelayAuthorization;
  send: RelaySendAsset;
  /** Wei of BNB that should reach the In box, and at least. */
  out: bigint;
  minOut: bigint;
  orderDeadline: number;
  feesUsd: number;
}

/** USDC with 6 decimals as Hyperliquid writes it: 10000000n → "10.000000". */
export function usdcString(units: bigint): string {
  if (units < 0n) throw new Error("negative amount");
  return `${units / 1_000_000n}.${(units % 1_000_000n).toString().padStart(6, "0")}`;
}

const keysAre = (o: unknown, keys: string[]) => !!o && typeof o === "object" && Object.keys(o).sort().join() === [...keys].sort().join();

/**
 * Whether `d` is the EIP-712 domain `expected`, field by field: the same fields and no other, each strictly equal (the
 * chain id a number as in `expected`), the contract compared as an address. The order of the keys does not matter.
 */
function sameDomain(d: unknown, expected: { name: string; version: string; chainId: number; verifyingContract: Address }): boolean {
  if (!keysAre(d, Object.keys(expected))) return false;
  const x = d as Record<string, unknown>;
  return x.name === expected.name && x.version === expected.version && x.chainId === expected.chainId && same(x.verifyingContract, expected.verifyingContract);
}

/**
 * Whether `t` holds exactly the EIP-712 types `expected`: the same type names, and for each the same fields in the same
 * order (the order is part of the type's hash), each with exactly a name and a type.
 */
function sameTypes(t: unknown, expected: Record<string, readonly { name: string; type: string }[]>): boolean {
  if (!keysAre(t, Object.keys(expected))) return false;
  return Object.entries(expected).every(([type, fields]) => {
    const got = (t as Record<string, unknown>)[type];
    return (
      Array.isArray(got) &&
      got.length === fields.length &&
      fields.every((f, i) => keysAre(got[i], ["name", "type"]) && (got[i] as { name: unknown }).name === f.name && (got[i] as { type: unknown }).type === f.type)
    );
  });
}

/**
 * Checks Relay's answer for withdrawing USDC from the perps account to native BNB at an In box, every field:
 * - two steps: Relay's NonceMapping authorization (its domain, type and fields exactly, for this wallet as wallet and
 *   depositor, for this order, its nonce the sendAsset's), then one sendAsset;
 * - the sendAsset: exactly this USDC (6 decimals) of Hyperliquid's USDC token, to Relay's Hyperliquid depository, from
 *   the perps balance, no sub-account, on mainnet, its nonce inside Hyperliquid's window, with Hyperliquid's own types;
 * - details: sender the perps account, recipient the In box, input perps USDC in 8 decimals, output native BNB on BNB
 *   Chain (18 decimals);
 * - the order: paid at Relay's Hyperliquid depository, refunds only to the perps account (Hyperliquid, perps USDC) and
 *   the In box (BNB Chain, native BNB: the box's own asset, so a refund completes it as a delivery would), one payment of
 *   BNB to the In box at the quote's minimum, no call on arrival, a deadline after the box's.
 * What the route guarantees is measured against Hyperliquid's BNB price by the caller (`withdrawFloor`).
 * The app then signs a NonceMapping and a sendAsset it builds itself from these fields.
 */
export function checkWithdrawQuote(q: Record<string, unknown>, p: RelayWithdrawRequest): RelayWithdrawQuote {
  return failClosed(() => withdrawQuoteOf(q, p));
}

function withdrawQuoteOf(q: Record<string, unknown>, p: RelayWithdrawRequest): RelayWithdrawQuote {
  need(p.amount > 0n && p.amount < MAX_AMOUNT, "the amount");
  const requestId = q.requestId;
  need(typeof requestId === "string" && /^0x[0-9a-fA-F]{64}$/.test(requestId), "the request id");
  const steps = q.steps as { id?: unknown; kind?: unknown; items?: { data?: Record<string, unknown> }[] }[] | undefined;
  need(
    Array.isArray(steps) && steps.length === 2 && steps[0]!.kind === "signature" && steps[1]!.kind === "transaction" && steps[0]!.items?.length === 1 && steps[1]!.items?.length === 1,
    "its steps",
  );

  // The authorization.
  const sd = (steps[0]!.items![0]!.data ?? {}) as { sign?: Record<string, unknown>; post?: { endpoint?: unknown; method?: unknown } };
  const sign = sd.sign ?? {};
  need(sd.post?.endpoint === "/authorize" && sd.post?.method === "POST", "the authorization's endpoint");
  need(sign.signatureKind === "eip712" && sign.primaryType === "NonceMapping", "the authorization's kind");
  need(sameDomain(sign.domain, RELAY_AUTH_DOMAIN), "the authorization's domain");
  need(sameTypes(sign.types, RELAY_AUTH_TYPES), "the authorization's type");
  const v = sign.value as Record<string, unknown>;
  need(keysAre(v, ["chainId", "wallet", "depositor", "id", "nonce"]), "the authorization's fields");
  need(v.chainId === "hyperliquid" && same(v.wallet, p.perpsAddress) && same(v.depositor, p.perpsAddress), "the authorization is for another wallet");
  const nonce = v.nonce;
  need(typeof nonce === "number" && Number.isSafeInteger(nonce) && nonce > p.now * 1000 - NONCE_PAST_MS && nonce < p.now * 1000 + NONCE_FUTURE_MS, "the nonce");

  // The sendAsset.
  const td = (steps[1]!.items![0]!.data ?? {}) as { action?: { type?: unknown; parameters?: Record<string, unknown> }; nonce?: unknown; eip712Types?: unknown; eip712PrimaryType?: unknown };
  need(td.action?.type === "sendAsset" && td.nonce === nonce, "the transfer");
  need(td.eip712PrimaryType === USER_ACTIONS.sendAsset.primaryType && sameTypes(td.eip712Types, { [USER_ACTIONS.sendAsset.primaryType]: USER_ACTIONS.sendAsset.fields }), "the transfer's type");
  const amount = usdcString(p.amount);
  const send: RelaySendAsset = { destination: RELAY_HL_DEPOSITORY, sourceDex: "", destinationDex: "", token: HL_USDC_TOKEN, amount, fromSubAccount: "", nonce };
  const params = td.action.parameters ?? {};
  need(keysAre(params, ["hyperliquidChain", ...Object.keys(send)]), "the transfer's fields");
  need(params.hyperliquidChain === "Mainnet", "the transfer's chain");
  need(same(params.destination, RELAY_HL_DEPOSITORY), "the transfer goes elsewhere than Relay's depository");
  need(params.token === HL_USDC_TOKEN, "the transfer's token");
  need(params.amount === amount, "the transfer does not send the amount asked");
  need(params.sourceDex === "" && params.destinationDex === "" && params.fromSubAccount === "", "the transfer's source");
  need(params.nonce === nonce, "the transfer's nonce");

  // The details.
  const det = (q.details ?? {}) as { sender?: unknown; recipient?: unknown; currencyIn?: Amount; currencyOut?: Amount };
  need(same(det.sender, p.perpsAddress), "the sender");
  need(same(det.recipient, p.inBox), "the recipient");
  const relayAmount = p.amount * 10n ** BigInt(HL_PERPS_USDC_DECIMALS - PERPS_USDC_DECIMALS);
  const into = currencyAmount(det.currencyIn, "the input", HYPERLIQUID_CHAIN_ID, HL_PERPS_USDC, HL_PERPS_USDC_DECIMALS);
  need(into.amount === relayAmount, "the input's amount");
  // BNB's floor needs Hyperliquid's price (`withdrawFloor`, which planWithdrawal and the perps service apply).
  const out = currencyAmount(det.currencyOut, "the output", BSC_CHAIN_ID, NATIVE, BNB_DECIMALS);

  // The order the transfer pays for.
  const order = checkOrder((q.protocol as { v2?: Protocol } | undefined)?.v2, {
    paidOn: "hyperliquid",
    depository: RELAY_HL_DEPOSITORY,
    paid: { currency: HL_PERPS_USDC, amount: relayAmount },
    refunds: {
      hyperliquid: { recipient: p.perpsAddress, currency: HL_PERPS_USDC, max: relayAmount },
      // Relay refunds a withdrawal on BNB Chain in native BNB, the asset it delivers (its live answer of 2026-12-15).
      [RELAY_BSC_CHAIN]: { recipient: p.inBox, currency: NATIVE, max: out.amount },
    },
    outChain: RELAY_BSC_CHAIN,
    recipient: p.inBox,
    outCurrency: NATIVE,
    minOut: out.minimum,
    expectedOut: out.amount,
    notBefore: p.boxDeadline,
    now: p.now,
  });
  need(same(v.id, order.orderId), "the authorization is for another order");
  return {
    requestId: requestId.toLowerCase() as Hex,
    orderId: order.orderId,
    authorize: { wallet: getAddress(p.perpsAddress), depositor: getAddress(p.perpsAddress), id: order.orderId, nonce },
    send,
    out: out.amount,
    minOut: out.minimum,
    orderDeadline: order.deadline,
    feesUsd: feesUsd(q),
  };
}

/** Relay's quote for a withdrawal, checked (`checkWithdrawQuote`). */
export async function relayWithdrawQuote(p: RelayWithdrawRequest & RelayQuoteOptions): Promise<RelayWithdrawQuote> {
  const q = p.quoteService ? await serviceQuote(p, "withdraw", relayQuoteRequestToJson("withdraw", p)) : await relayPost(p.fetch, "/quote", withdrawQuoteBody(p));
  return checkWithdrawQuote(q, p);
}

/** Signs a withdrawal's NonceMapping with the perps key: Relay's known type, from the checked fields only. */
export async function signRelayAuthorization(account: LocalAccount, a: RelayAuthorization): Promise<Hex> {
  if (!same(a.wallet, account.address) || !same(a.depositor, account.address)) throw new Error("This authorization is for another account.");
  return account.signTypedData({
    domain: RELAY_AUTH_DOMAIN,
    types: RELAY_AUTH_TYPES,
    primaryType: "NonceMapping",
    message: { chainId: "hyperliquid", wallet: a.wallet, depositor: a.depositor, id: a.id, nonce: BigInt(a.nonce) },
  });
}

/**
 * Withdraws through Relay: the perps key signs the NonceMapping, which is posted to Relay with a body built from the
 * same fields, then signs and posts the sendAsset to Hyperliquid. Neither is ever sent twice: if Hyperliquid's answer is
 * lost, the USDC may have left.
 */
export async function withdrawThroughRelay(exchange: HlExchange, q: RelayWithdrawQuote, f?: typeof fetch): Promise<void> {
  const signature = await signRelayAuthorization(exchange.account, q.authorize);
  const body = {
    type: "nonce-mapping",
    walletChainId: HYPERLIQUID_CHAIN_ID,
    wallet: q.authorize.wallet,
    nonce: q.authorize.nonce,
    id: q.authorize.id,
    depositor: q.authorize.depositor,
    signatureChainId: RELAY_AUTH_DOMAIN.chainId,
  };
  // A timeout here leaves the authorization unknown to us, and nothing has left the perps account: the transfer is below.
  const res = await (f ?? fetch)(`${RELAY_API}/authorize?signature=${signature}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: fetchSignal() });
  if (!res.ok) {
    const j = (await res.json().catch(() => ({}))) as { message?: string };
    throw new Error(`Relay refused the withdrawal${j.message ? `: ${j.message}` : ` (${res.status})`}. Nothing left your perps account.`);
  }
  await exchange.sendAsset(q.send);
}

/** Where a request stands at Relay. */
export async function relayStatus(requestId: Hex, f?: typeof fetch): Promise<{ status: string; txHashes?: Hex[] }> {
  if (!/^0x[0-9a-fA-F]{64}$/.test(requestId)) throw new Error("not a request id");
  const res = await (f ?? fetch)(`${RELAY_API}/intents/status/v3?requestId=${requestId}`, { signal: fetchSignal() });
  if (!res.ok) throw new Error(`Relay: HTTP ${res.status}`);
  return (await res.json()) as { status: string; txHashes?: Hex[] };
}

// ---------------------------------------------------------------------------------------------------------------------
// Plans
// ---------------------------------------------------------------------------------------------------------------------

/**
 * The most a box may pay its keeper, whatever the service asks, in wei of BNB: a box's calls cost about 1.4M gas, about
 * 0.00007 BNB at BNB Chain's 0.05 gwei, well under it. Decided on 2026-12-15 from Elysium's 0.02 HYPE at about 7 HYPE per
 * BNB (BNB $431.36, HYPE $61.29). A service asking more (misconfigured, or not ours) is refused before anything is paid.
 * `usdt`, for an Aster withdrawal's In box of USDT (18 decimals on BNB Chain): 2 USDT, that same cap at about 670 USD a
 * BNB, decided with the Aster build (2026-12-17).
 */
export const MAX_KEEPER_FEE = { native: 3_000_000_000_000_000n, usdt: 2_000_000_000_000_000_000n } as const;

/**
 * The bridge, and what the perps service asks, as the app reads them. Boxes carry native BNB, except an Aster
 * withdrawal's In box of USDT, whose keeper fee and minimum are in USDT (`usdt`, when the service takes them).
 */
export interface PerpsTerms {
  bridge: Address;
  boxCodeHash: Hex;
  /** The keeper's fee per box, in wei of BNB. */
  keeperFee: { native: bigint; usdt?: bigint };
  /**
   * The vault's minimum shield of BNB (`minShield()`, `PrivacyClient.minShield`). The bridge refuses a box whose amount
   * (Out) or minimum (In) is below it.
   */
  minShield: { native: bigint; usdt?: bigint };
  outDeadlineSeconds: number;
  inDeadlineSeconds: number;
}

/**
 * A box's term as the perps service asks it (`outDeadlineSeconds`, `inDeadlineSeconds`): a whole number of seconds, more
 * than none and no more than PerpsBridge.MAX_TERM. A box with a far deadline whose target is delisted would hold its
 * funds until then.
 */
export function boxTerm(seconds: number): number {
  if (!Number.isSafeInteger(seconds) || seconds <= 0 || seconds > PERPS_MAX_TERM_SECONDS) throw new Error("The perps service asks a transfer deadline this app does not allow: nothing was sent.");
  return seconds;
}

/** Refuses any asset but native BNB: perps boxes carry nothing else. */
function nativeOnly(asset: Address | undefined): Address {
  if (asset !== undefined && !isNative(asset)) throw new Error("Perps transfers carry BNB only.");
  return NATIVE;
}

/** The vault's minimum shield for a box (BNB): an amount (Out) or minimum (In) below it, the bridge refuses. */
export function boxMinShield(t: PerpsTerms, asset?: Address): bigint {
  nativeOnly(asset);
  return t.minShield.native;
}

/** The keeper's fee for a box (BNB): refused above the cap. */
export function keeperFee(t: PerpsTerms, asset?: Address): bigint {
  nativeOnly(asset);
  const fee = t.keeperFee.native;
  if (fee < 0n || fee > MAX_KEEPER_FEE.native) throw new Error("The perps service asks a keeper fee above what this app allows: nothing was sent.");
  return fee;
}

/**
 * A note to receive into, made by `PrivacyClient.receivingNote`: its ciphertext names amount 0 and asset 0, and the
 * vault's shield event gives both. So one ciphertext serves every shield onto its stub, whatever arrives: the bridge
 * shields a box's late arrivals and refunds in other assets with the box's own ciphertext, and each of those notes is
 * spendable once (the nullifier binds the leaf).
 */
export type NoteMaker = () => { stub: bigint; ciphertext: Hex };

/** The vault's exit terms of BNB, from `PrivacyClient.exitTerms`. */
export interface PerpsExitTerms {
  largeExitThreshold: bigint;
  window?: { cap: bigint; used: bigint };
}

export interface FundingPlan {
  /** Native BNB (the zero address), always. */
  asset: Address;
  /** What Relay's call spends, in wei of BNB. */
  spend: bigint;
  out: PerpsOut;
  outAddress: Address;
  /** The Relay call's calldata, which `send` must be given. */
  data: Hex;
  refundCiphertext: Hex;
  /** The box Relay refunds into: it becomes a note too. */
  refundBox: PerpsIn;
  refundBoxAddress: Address;
  refundBoxCiphertext: Hex;
  quote: RelayFundingQuote;
  /** For display: the Out box's keeper fee and the refund box's, both in BNB. */
  keeperFee: bigint;
  refundKeeperFee: bigint;
  /** What must reach the Out box (`spend` and the keeper fee), and what leaves the notes for it (the vault's exit fee on top; the gas apart). */
  due: bigint;
  gross: bigint;
  exitFee: bigint;
}

/** USDC base units (6 decimals) `bnb` wei is worth at `bnbInUsdc` (USDC base units per BNB), rounded down. */
function bnbToUsdc(bnb: bigint, bnbInUsdc: bigint): bigint {
  return (bnb * bnbInUsdc) / 10n ** BigInt(BNB_DECIMALS);
}

/**
 * The least a funding of `bnb` wei may be guaranteed to deliver to the perps account, in USDC base units (6 decimals),
 * measured independently of Relay: BNB at `bnbInUsdc` (USDC base units one BNB is worth: Hyperliquid's BNB mid,
 * `bnbMidInUsdc`), less MAX_RELAY_SLIPPAGE_BPS.
 */
export function fundingFloor(p: { bnb: bigint; bnbInUsdc?: bigint }): bigint {
  if (p.bnbInUsdc === undefined || p.bnbInUsdc <= 0n) throw new Error("BNB's price on Hyperliquid is needed to check a funding in BNB.");
  return slippageFloor(bnbToUsdc(p.bnb, p.bnbInUsdc));
}

/**
 * Plans funding the perps account with `spend` wei of native BNB: Relay takes it at its depository on BNB Chain and
 * delivers USDC to the perps account. The refund In box holds BNB, Relay's refund asset, with a minimum of half the
 * refund Relay names and never more than half of `spend`, so dust cannot close it early and a refund always can; Relay's
 * route is quoted with the perps account as user, then again with that box as user and refund address, and checked; each
 * quote's guaranteed minimum must reach `fundingFloor` at `bnbInUsdc`; the Out box makes exactly that call. Refused when
 * the exit would wait 24 hours (past the box's deadline). Nothing is paid or registered.
 */
export async function planFunding(
  p: {
    terms: PerpsTerms;
    exit: PerpsExitTerms;
    /** Optional, and refused unless it is native BNB (the zero address). */
    asset?: Address;
    spend: bigint;
    /**
     * The perps account funded: its address, and its key, which each box's owner salt derives from (`perpsOwnerSalt`).
     * v1's perps key, or a v2 ghost account's own key.
     */
    perpsKey: PerpsKey;
    note: NoteMaker;
    /** Unix seconds. */
    now: number;
    /** USDC base units one BNB is worth at Hyperliquid's mid (`bnbMidInUsdc`): what the route is measured against. */
    bnbInUsdc: bigint;
  } & RelayQuoteOptions,
): Promise<FundingPlan> {
  const { terms: t } = p;
  const perpsAddress = accountAddress(p.perpsKey);
  if (p.asset !== undefined && !isNative(p.asset)) throw new Error("The perps account is funded in BNB only.");
  const asset = nativeOnly(p.asset);
  const fee = keeperFee(t);
  // The bridge names no box whose note the vault would refuse: the spend, and the refund box's minimum, reach it.
  const least = boxMinShield(t);
  if (p.spend < least) {
    throw new Error(`The vault takes at least ${formatEther(least)} BNB at a time: fund the perps account with at least that. Nothing was sent.`);
  }
  const floor = fundingFloor({ bnb: p.spend, bnbInUsdc: p.bnbInUsdc });
  const due = p.spend + fee;
  const gross = grossForNet(due);
  if (exitHoldReason(p.exit, exitFeeOf(gross).net)) {
    throw new Error("This amount would wait 24 hours to leave the vault, past the transfer's deadline: fund the perps account with less at a time.");
  }
  const boxDeadline = p.now + boxTerm(t.outDeadlineSeconds);
  const refundDeadline = p.now + boxTerm(t.inDeadlineSeconds);
  const request = { amount: p.spend, perpsAddress, boxDeadline, now: p.now, fetch: p.fetch, quoteService: p.quoteService };
  const priced = (q: RelayFundingQuote) => {
    if (q.minOut < floor) throw new RelayQuoteError("the guaranteed minimum is too far under Hyperliquid's price");
    return q;
  };
  // A first quote with the perps account as user: what a refund would be, for the refund box's minimum.
  const first = priced(await relayFundingQuote({ ...request, refundBox: perpsAddress }));
  const refundNote = p.note();
  const refundBox: PerpsIn = {
    asset,
    minAmount: maxOf(refundBoxMinimum(first.refundMin, p.spend), least),
    fee: keeperFee(t),
    deadline: BigInt(refundDeadline),
    stub: refundNote.stub,
    ciphertextHash: keccak256(refundNote.ciphertext),
    ownerHash: perpsOwnerHashFor(p.perpsKey.privateKey, refundNote.stub),
  };
  const refundBoxAddress = perpsInAddress(t.bridge, t.boxCodeHash, refundBox);
  const quote = priced(await relayFundingQuote({ ...request, refundBox: refundBoxAddress }));
  const backNote = p.note();
  const out: PerpsOut = {
    asset,
    amount: p.spend,
    fee,
    target: quote.call.to,
    callHash: keccak256(quote.call.data),
    deadline: BigInt(boxDeadline),
    refundStub: backNote.stub,
    refundCiphertextHash: keccak256(backNote.ciphertext),
    ownerHash: perpsOwnerHashFor(p.perpsKey.privateKey, backNote.stub),
  };
  return {
    asset,
    spend: p.spend,
    out,
    outAddress: perpsOutAddress(t.bridge, t.boxCodeHash, out),
    data: quote.call.data,
    refundCiphertext: backNote.ciphertext,
    refundBox,
    refundBoxAddress,
    refundBoxCiphertext: refundNote.ciphertext,
    quote,
    keeperFee: fee,
    refundKeeperFee: refundBox.fee,
    due,
    gross,
    exitFee: exitFeeOf(gross).fee,
  };
}

/**
 * The least a withdrawal of `usdc` (6 decimals) may be guaranteed to deliver, in wei of BNB, measured independently of
 * Relay: BNB at `bnbInUsdc` (USDC base units one BNB is worth: Hyperliquid's BNB mid, `bnbMidInUsdc`, as the perps
 * service measures it), less MAX_RELAY_SLIPPAGE_BPS. `asset`, when given, must be native BNB.
 */
export function withdrawFloor(p: { asset?: Address; usdc: bigint; bnbInUsdc?: bigint }): bigint {
  nativeOnly(p.asset);
  if (p.bnbInUsdc === undefined || p.bnbInUsdc <= 0n) throw new Error("BNB's price on Hyperliquid is needed to check a withdrawal to BNB.");
  return slippageFloor((p.usdc * 10n ** BigInt(BNB_DECIMALS)) / p.bnbInUsdc);
}

const maxOf = (a: bigint, b: bigint) => (a > b ? a : b);

/** A perps account's address, checked against its key: a box's owner salt must derive from the owner's own key. */
function accountAddress(k: PerpsKey): Address {
  if (!same(perpsAddressOf(k.privateKey), k.address)) throw new Error("This perps key does not open this perps account: nothing was sent.");
  return getAddress(k.address);
}

/** The refund box's minimum: half the refund Relay names or half of what was paid, the lesser, and at least 1. */
export function refundBoxMinimum(refundMin: bigint, paid: bigint): bigint {
  const half = (refundMin < paid ? refundMin : paid) / 2n;
  return half > 0n ? half : 1n;
}

export interface WithdrawPlan {
  /** Native BNB (the zero address), always. */
  asset: Address;
  /** USDC out of the perps account, 6 decimals. */
  usdc: bigint;
  box: PerpsIn;
  boxAddress: Address;
  ciphertext: Hex;
  quote: RelayWithdrawQuote;
  /** For display: the In box's keeper fee, in BNB. */
  keeperFee: bigint;
}

/**
 * Plans withdrawing `usdc` from the perps account into a note of native BNB. A first quote, delivering to the perps
 * address, prices it; the In box's minimum (with its fee) is 90% of that quote's minimum, so dust cannot close it before
 * Relay delivers; the route is quoted again to the box itself, checked, and must still reach that minimum. Each quote's
 * guaranteed minimum must reach `withdrawFloor`, measured at `bnbInUsdc` (Hyperliquid's BNB mid, `bnbMidInUsdc`).
 */
export async function planWithdrawal(p: {
  terms: PerpsTerms;
  /** Optional, and refused unless it is native BNB (the zero address). */
  asset?: Address;
  usdc: bigint;
  /** The perps account withdrawn from: its address, and its key, which the box's owner salt derives from. */
  perpsKey: PerpsKey;
  note: NoteMaker;
  now: number;
  /** USDC base units one BNB is worth at Hyperliquid's mid. */
  bnbInUsdc: bigint;
} & RelayQuoteOptions): Promise<WithdrawPlan> {
  const { terms: t } = p;
  const perpsAddress = accountAddress(p.perpsKey);
  const asset = nativeOnly(p.asset);
  const fee = keeperFee(t);
  const least = withdrawFloor({ usdc: p.usdc, bnbInUsdc: p.bnbInUsdc });
  const boxDeadline = p.now + boxTerm(t.inDeadlineSeconds);
  const request = { amount: p.usdc, perpsAddress, boxDeadline, now: p.now, fetch: p.fetch, quoteService: p.quoteService };
  const priced = (q: RelayWithdrawQuote) => {
    if (q.minOut < least) throw new RelayQuoteError("the guaranteed minimum is too far under Hyperliquid's price");
    return q;
  };
  const first = priced(await relayWithdrawQuote({ ...request, inBox: perpsAddress }));
  const floor = (first.minOut * 90n) / 100n;
  if (floor <= fee) throw new Error("This withdrawal is too small to cover its costs.");
  // The In box's minimum must make a note the vault takes: the bridge refuses a box below the minimum shield.
  if (floor - fee < boxMinShield(t)) {
    throw new Error("This withdrawal is too small: what arrives would be below the least the vault takes at a time. Nothing was sent.");
  }
  const n = p.note();
  const box: PerpsIn = {
    asset,
    minAmount: floor - fee,
    fee,
    deadline: BigInt(boxDeadline),
    stub: n.stub,
    ciphertextHash: keccak256(n.ciphertext),
    ownerHash: perpsOwnerHashFor(p.perpsKey.privateKey, n.stub),
  };
  const boxAddress = perpsInAddress(t.bridge, t.boxCodeHash, box);
  const quote = priced(await relayWithdrawQuote({ ...request, inBox: boxAddress }));
  if (quote.minOut < floor) throw new Error("Relay's price moved: try again.");
  return { asset, usdc: p.usdc, box, boxAddress, ciphertext: n.ciphertext, quote, keeperFee: fee };
}

// ---------------------------------------------------------------------------------------------------------------------
// Aster (docs/bnb/aster-perps.md): funding by `depositFor` on Aster's vault, withdrawing through the perps address
// ---------------------------------------------------------------------------------------------------------------------

/** Aster's perps vault on BNB Chain (X1): an Aster Out box's one target. */
export const ASTER_VAULT: Address = "0x128463A60784c4D3f46c23Af3f65Ed859Ba87974";
/** What Aster's vault names native BNB as (X3): `depositFor`'s currency, with `msg.value == amount`. */
export const ASTER_NATIVE: Address = "0xfdAE1bA7C826aBDc4c99903c8056f82a1A04a615";
/** `depositFor`'s broker for the futures account (T1). */
export const ASTER_BROKER_FUTURES = 1n;
/** USDT on BNB Chain (18 decimals, no fee on transfer): what a USDT withdrawal lands as. */
export const BSC_USDT: Address = "0x55d398326f99059fF775485246999027B3197955";
/** The token each asset is on BNB Chain: the zero address for BNB. */
export const ASTER_ASSET_TOKENS: Record<AsterAsset, Address> = { BNB: zeroAddress, USDT: BSC_USDT };

/** Aster's vault's implementation behind its proxy, as the contracts' deploy script pins it (X1). */
export const ASTER_VAULT_IMPLEMENTATION: Address = "0x9a183b1E8939d7a7bd49C47ab0AD540f8aa07360";
/** EIP-1967's implementation slot, where a proxy keeps its implementation's address. */
export const EIP1967_IMPLEMENTATION_SLOT: Hex = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

/**
 * What an Aster funding calls: Aster's vault, its name for native BNB, and the futures broker. The app and the perps
 * service take them from the bridge's record (`deployments/56.perps.json`: asterVault, asterNative, asterBroker); these
 * constants are the values read from Aster's sources and chain 56 on 2026-12-17.
 */
export interface AsterTarget {
  vault: Address;
  native: Address;
  broker: bigint;
}
export const ASTER_TARGET: AsterTarget = { vault: ASTER_VAULT, native: ASTER_NATIVE, broker: ASTER_BROKER_FUTURES };

export const asterVaultAbi = parseAbi(["function depositFor(address currency, address forAddress, uint256 amount, uint256 broker) payable"]);

/** The one call an Aster Out box makes: `depositFor(NATIVE, perpsAddress, amount, broker)` on Aster's vault, `amount` as value. */
export function asterDepositData(perpsAddress: Address, amount: bigint, target: AsterTarget = ASTER_TARGET): Hex {
  return encodeFunctionData({ abi: asterVaultAbi, functionName: "depositFor", args: [getAddress(target.native), getAddress(perpsAddress), amount, target.broker] });
}

/**
 * Why an Out box is not an Aster funding, or nothing: native BNB, Aster's vault as the target, and calldata (matching the
 * box's call hash) that is exactly `depositFor(NATIVE, account, amount, broker)` for the box's own amount and a non-zero
 * account, re-encoded byte for byte. What the perps service checks at registration and again before it sends. Neither
 * it nor the bridge can tell that `account` is the box owner's perps address: the app builds it from the perps key.
 */
export function asterDepositProblem(o: Pick<PerpsOut, "asset" | "amount" | "target" | "callHash">, data: unknown, target: AsterTarget = ASTER_TARGET): string | undefined {
  if (!isNative(o.asset)) return "an Out box sends BNB only";
  if (!same(o.target, target.vault)) return "an Out box calls Aster's vault only";
  if (typeof data !== "string" || !/^0x([0-9a-fA-F]{2})+$/.test(data)) return "calldata is not hex bytes";
  if (keccak256(data as Hex) !== o.callHash.toLowerCase()) return "calldata does not match its hash";
  let args: readonly unknown[];
  try {
    const d = decodeFunctionData({ abi: asterVaultAbi, data: data as Hex });
    args = d.args;
  } catch {
    return "calldata is not Aster's depositFor";
  }
  const [currency, forAddress, amount, broker] = args as [Address, Address, bigint, bigint];
  if (!same(currency, target.native)) return "the deposit is not of native BNB";
  if (same(forAddress, zeroAddress)) return "the deposit credits no account";
  if (amount !== o.amount) return "the deposit is not the box's amount";
  if (broker !== target.broker) return "the deposit does not go to the futures account";
  if (asterDepositData(forAddress, amount, target) !== data.toLowerCase()) return "calldata is not exactly Aster's depositFor";
  return undefined;
}

/** The keeper fee of an Aster box of `asset`, in that asset: refused above the cap, or when the service names none. */
export function asterBoxFee(t: PerpsTerms, asset: AsterAsset): bigint {
  if (asset === "BNB") return keeperFee(t);
  const fee = t.keeperFee.usdt;
  if (fee === undefined) throw new Error("The perps service takes no USDT transfers right now: withdraw BNB, or try again later. Nothing was sent.");
  if (fee < 0n || fee > MAX_KEEPER_FEE.usdt) throw new Error("The perps service asks a keeper fee above what this app allows: nothing was sent.");
  return fee;
}

/** The vault's minimum shield of `asset` (0 when it gives none for USDT: the bridge checks the vault's own). */
export function asterBoxMinShield(t: PerpsTerms, asset: AsterAsset): bigint {
  return asset === "BNB" ? t.minShield.native : (t.minShield.usdt ?? 0n);
}

export interface AsterFundingPlan {
  /** Native BNB (the zero address), always. */
  asset: Address;
  /** What `depositFor` deposits, in wei of BNB: the box's amount and the call's value. */
  spend: bigint;
  out: PerpsOut;
  outAddress: Address;
  /** `depositFor`'s calldata, which `send` must be given. */
  data: Hex;
  refundCiphertext: Hex;
  /** For display: the Out box's keeper fee, in BNB. */
  keeperFee: bigint;
  /** What must reach the Out box (`spend` and the keeper fee), and what leaves the notes for it (the vault's exit fee on top; the gas apart). */
  due: bigint;
  gross: bigint;
  exitFee: bigint;
}

/**
 * Plans funding the perps account with `spend` wei of BNB on Aster: one Out box whose call is Aster's
 * `depositFor(NATIVE, perpsAddress, spend, broker)`, made by the bridge's `send` with `spend` as its value. No Relay, no refund
 * box: what the call does not take, and a refund past the deadline, come back by the Out box's own refund note. Refused
 * below the vault's minimum shield, and when the exit would wait 24 hours (past the box's deadline). Nothing is paid or
 * registered.
 */
export function planAsterFunding(p: {
  terms: PerpsTerms;
  exit: PerpsExitTerms;
  spend: bigint;
  perpsKey: PerpsKey;
  note: NoteMaker;
  now: number;
  /** Aster's vault, NATIVE and broker, from the bridge's record (ASTER_TARGET by default). */
  aster?: AsterTarget;
}): AsterFundingPlan {
  const target = p.aster ?? ASTER_TARGET;
  const { terms: t } = p;
  const perpsAddress = accountAddress(p.perpsKey);
  const fee = keeperFee(t);
  const least = boxMinShield(t);
  if (p.spend <= 0n || p.spend >= MAX_AMOUNT) throw new Error("Enter an amount to fund.");
  if (p.spend < least) throw new Error(`The vault takes at least ${formatEther(least)} BNB at a time: fund the perps account with at least that. Nothing was sent.`);
  const due = p.spend + fee;
  const gross = grossForNet(due);
  if (exitHoldReason(p.exit, exitFeeOf(gross).net)) {
    throw new Error("This amount would wait 24 hours to leave the vault, past the transfer's deadline: fund the perps account with less at a time.");
  }
  const data = asterDepositData(perpsAddress, p.spend, target);
  const back = p.note();
  const out: PerpsOut = {
    asset: NATIVE,
    amount: p.spend,
    fee,
    target: getAddress(target.vault),
    callHash: keccak256(data),
    deadline: BigInt(p.now + boxTerm(t.outDeadlineSeconds)),
    refundStub: back.stub,
    refundCiphertextHash: keccak256(back.ciphertext),
    ownerHash: perpsOwnerHashFor(p.perpsKey.privateKey, back.stub),
  };
  return { asset: NATIVE, spend: p.spend, out, outAddress: perpsOutAddress(t.bridge, t.boxCodeHash, out), data, refundCiphertext: back.ciphertext, keeperFee: fee, due, gross, exitFee: exitFeeOf(gross).fee };
}

/** A BNB transfer's gas. */
export const BNB_TRANSFER_GAS = 21_000n;
/** The gas a USDT transfer is sent with: BNB Chain's USDT takes about 35,000 to 55,000. */
export const TOKEN_TRANSFER_GAS = 80_000n;
/** The transfer to the box pays at most this many times the gas price read when it was planned, and never less than 1 gwei. */
export const TRANSFER_GAS_PRICE_MARGIN = 3n;
export const MIN_TRANSFER_GAS_PRICE = 1_000_000_000n;
/** BNB withdrawn for a transfer's gas is rounded up to this (8 decimals). */
const GAS_WITHDRAW_STEP = 10n ** 10n;

/** What Aster withdraws for one asset: the amount asked, Aster's fee, and what reaches the perps address. */
export interface AsterLeg {
  amount: bigint;
  fee: bigint;
  arrives: bigint;
}

export interface AsterWithdrawPlan {
  asset: AsterAsset;
  /** The asset on BNB Chain: the zero address for BNB. */
  token: Address;
  perpsAddress: Address;
  /** The withdrawal itself, in 18 decimals. */
  main: AsterLeg;
  /** For USDT, when the perps address lacks the BNB its transfer needs: BNB withdrawn alongside, first. */
  gas?: AsterLeg;
  /** The most the transfer to the box pays per gas. */
  maxGasPrice: bigint;
  /** The perps address's balances before: an arrival is measured from them. */
  before: { token: bigint; native: bigint };
  box: PerpsIn;
  boxAddress: Address;
  ciphertext: Hex;
  /** For display: the In box's keeper fee, in the asset. */
  keeperFee: bigint;
  /** Unix seconds. */
  createdAt: number;
}

/**
 * Plans withdrawing `amount` of `asset` (BNB or USDT, 18 decimals) from the Aster account into a private note:
 * Aster pays the perps address `amount` less its fee (`asterWithdrawFee`, Aster refuses any other receiver), and the
 * perps key sends that to an In box of the asset, which the keeper completes into a note.
 * - BNB: the transfer's gas comes out of what arrived; the box's minimum is what arrives less that gas at
 *   `maxGasPrice` and less its keeper fee.
 * - USDT: all of it goes to the box; its gas is BNB at the perps address. When the address holds less than the gas at
 *   `maxGasPrice`, BNB for it is withdrawn from Aster first (`gas`), which needs the account to hold that much BNB on
 *   Aster (`asterBnb`, its BNB `maxWithdrawAmount`); otherwise a clear error says what is needed.
 * Nothing is signed or registered: the app registers the In box, then runs the steps (`runAsterWithdrawal`).
 */
export function planAsterWithdrawal(p: {
  terms: PerpsTerms;
  asset: AsterAsset;
  amount: bigint;
  /** Aster's withdrawal fees, 18 decimals: of the asset, and of BNB (needed for a USDT withdrawal that takes BNB for gas). */
  fees: { asset: bigint; bnb?: bigint };
  perpsKey: PerpsKey;
  note: NoteMaker;
  now: number;
  /** BNB Chain's gas price now, in wei. */
  gasPrice: bigint;
  /** The perps address's balances on BNB Chain now: of the asset's token, and of BNB. */
  balances: { token: bigint; native: bigint };
  /** The BNB the Aster account can withdraw (its `maxWithdrawAmount`, 18 decimals), when known. */
  asterBnb?: bigint;
}): AsterWithdrawPlan {
  const { terms: t, asset } = p;
  if (asset !== "BNB" && asset !== "USDT") throw new Error("The perps account withdraws BNB or USDT.");
  const perpsAddress = accountAddress(p.perpsKey);
  const token = ASTER_ASSET_TOKENS[asset];
  const fee = asterBoxFee(t, asset);
  if (p.amount <= 0n || p.amount >= MAX_AMOUNT) throw new Error("Enter an amount to withdraw.");
  if (p.fees.asset < 0n || p.fees.asset >= p.amount) throw new Error("This withdrawal is too small to cover Aster's fee. Nothing was sent.");
  const main: AsterLeg = { amount: p.amount, fee: p.fees.asset, arrives: p.amount - p.fees.asset };
  const scaled = p.gasPrice * TRANSFER_GAS_PRICE_MARGIN;
  const maxGasPrice = scaled > MIN_TRANSFER_GAS_PRICE ? scaled : MIN_TRANSFER_GAS_PRICE;
  let sent: bigint;
  let gas: AsterLeg | undefined;
  if (asset === "BNB") {
    sent = main.arrives - BNB_TRANSFER_GAS * maxGasPrice;
  } else {
    sent = main.arrives;
    const need = TOKEN_TRANSFER_GAS * maxGasPrice;
    if (p.balances.native < need) {
      if (p.fees.bnb === undefined) throw new Error("Aster's fee to withdraw BNB is needed for this withdrawal's gas. Nothing was sent.");
      const short = need - p.balances.native + p.fees.bnb;
      const amount = ((short + GAS_WITHDRAW_STEP - 1n) / GAS_WITHDRAW_STEP) * GAS_WITHDRAW_STEP;
      if (p.asterBnb !== undefined && p.asterBnb < amount) {
        throw new Error(
          `Sending USDT on to your private balance takes about ${formatEther(amount)} BNB for its gas, and your perps account holds less than that in BNB. Add BNB to your perps account first, or withdraw BNB. Nothing was sent.`,
        );
      }
      gas = { amount, fee: p.fees.bnb, arrives: amount - p.fees.bnb };
    }
  }
  if (sent <= fee) throw new Error("This withdrawal is too small to cover its costs. Nothing was sent.");
  if (sent - fee < asterBoxMinShield(t, asset)) {
    throw new Error("This withdrawal is too small: what arrives would be below the least the vault takes at a time. Nothing was sent.");
  }
  const n = p.note();
  const box: PerpsIn = {
    asset: token,
    minAmount: sent - fee,
    fee,
    deadline: BigInt(p.now + boxTerm(t.inDeadlineSeconds)),
    stub: n.stub,
    ciphertextHash: keccak256(n.ciphertext),
    ownerHash: perpsOwnerHashFor(p.perpsKey.privateKey, n.stub),
  };
  return {
    asset,
    token,
    perpsAddress,
    main,
    ...(gas && { gas }),
    maxGasPrice,
    before: { token: asset === "BNB" ? p.balances.native : p.balances.token, native: p.balances.native },
    box,
    boxAddress: perpsInAddress(t.bridge, t.boxCodeHash, box),
    ciphertext: n.ciphertext,
    keeperFee: fee,
    createdAt: p.now,
  };
}

/** A withdrawal sent to Aster: when, and Aster's id once it answered. Without an id, its answer was lost: never sent again. */
export interface AsterWithdrawSent {
  at: number;
  id?: string;
}

/** How far a withdrawal went, kept on the device so a reload resumes it. Nothing here is secret. */
export interface AsterWithdrawProgress {
  gas?: AsterWithdrawSent;
  main?: AsterWithdrawSent;
  /**
   * The In box the transfer goes to, when it is not the plan's: sealed again with a later deadline (and registered) at
   * the send step because the plan's box was near or past its deadline (asterInBoxOf).
   */
  box?: { deadline: number; address: Address };
  /** The perps key's transfer to the box, signed and written down before it is sent. */
  transfer?: { hash: Hex; raw: Hex; nonce: number };
  /** The transfer is mined: the keeper completes the box into a note. */
  done?: boolean;
}

/** The steps of a withdrawal, in order: what the app shows. */
export type AsterWithdrawStep = "withdraw-gas" | "withdraw" | "arrive" | "send" | "done";
export const ASTER_WITHDRAW_STEPS: readonly AsterWithdrawStep[] = ["withdraw-gas", "withdraw", "arrive", "send", "done"];

/** Whether what Aster pays reached the perps address, measured from its balances before. */
export function asterArrived(plan: AsterWithdrawPlan, seen: { token: bigint; native: bigint }): boolean {
  const own = plan.asset === "BNB" ? seen.native : seen.token;
  if (own < plan.before.token + plan.main.arrives) return false;
  return !plan.gas || seen.native >= plan.before.native + plan.gas.arrives;
}

/**
 * The next step of a withdrawal: done; a transfer written down (sent, or to send again); BNB for gas to withdraw; the
 * withdrawal to send; what Aster pays still to arrive (`seen`, the perps address's balances now, when read); or the
 * transfer to the box to make.
 */
export function asterWithdrawStep(plan: AsterWithdrawPlan, progress: AsterWithdrawProgress, seen?: { token: bigint; native: bigint }): AsterWithdrawStep {
  if (progress.done) return "done";
  if (progress.transfer) return "send";
  if (plan.gas && !progress.gas) return "withdraw-gas";
  if (!progress.main) return "withdraw";
  if (!seen || !asterArrived(plan, seen)) return "arrive";
  return "send";
}

/** A transaction the perps key signs: to the box (BNB) or to USDT's contract (its transfer to the box). */
export interface PerpsTransfer {
  to: Address;
  value: bigint;
  data?: Hex;
  gas: bigint;
  gasPrice: bigint;
}

/**
 * A box is sealed again at the send step when its deadline is this near: the transfer then always goes to a box the
 * service watches (an empty box is archived LATE_GRACE past its deadline, and archiving blanks what closing it needs).
 */
export const ASTER_RESEAL_MARGIN_SECONDS = 3_600;

/** The In box a withdrawal sends to now: the one sealed at the send step, or the plan's. */
export function asterInBoxOf(plan: AsterWithdrawPlan, progress: AsterWithdrawProgress): { box: PerpsIn; address: Address } {
  return progress.box ? { box: { ...plan.box, deadline: BigInt(progress.box.deadline) }, address: progress.box.address } : { box: plan.box, address: plan.boxAddress };
}

/**
 * The perps key's transfer of what arrived to the In box at `to` (the plan's by default), at `gasPrice`: BNB, what
 * arrived less this transfer's gas; USDT, all that arrived, its gas from the address's BNB. Refused above the plan's
 * `maxGasPrice` (the box's minimum counts on it) and when the address lacks the BNB for the gas.
 */
export function asterTransfer(plan: AsterWithdrawPlan, seen: { token: bigint; native: bigint }, gasPrice: bigint, to: Address = plan.boxAddress): PerpsTransfer {
  if (gasPrice > plan.maxGasPrice) throw new Error("Gas on BNB Chain is unusually expensive right now: the transfer waits. Try again in a few minutes.");
  if (!asterArrived(plan, seen)) throw new Error("What Aster pays has not reached the perps address yet.");
  if (plan.asset === "BNB") {
    const value = plan.main.arrives - BNB_TRANSFER_GAS * gasPrice;
    if (value < plan.box.minAmount + plan.box.fee) throw new Error("What arrived does not cover the transfer: nothing was sent.");
    return { to, value, gas: BNB_TRANSFER_GAS, gasPrice };
  }
  if (seen.native < TOKEN_TRANSFER_GAS * gasPrice) throw new Error(`The perps address needs ${formatEther(TOKEN_TRANSFER_GAS * gasPrice)} BNB to send the USDT on: add BNB to your perps account and withdraw it, then resume.`);
  return {
    to: plan.token,
    value: 0n,
    data: encodeFunctionData({ abi: erc20TransferAbi, functionName: "transfer", args: [to, plan.main.arrives] }),
    gas: TOKEN_TRANSFER_GAS,
    gasPrice,
  };
}

const erc20TransferAbi = parseAbi(["function transfer(address to, uint256 amount) returns (bool)"]);

/** BNB Chain as a withdrawal needs it, for the perps address: reads, and the perps key's signature of one transfer. */
export interface PerpsChain {
  /** `owner`'s balance of `token` (the zero address for BNB). */
  balance(owner: Address, token: Address): Promise<bigint>;
  gasPrice(): Promise<bigint>;
  /** Signs `tx` with the perps key at its next nonce. Nothing is sent. */
  sign(tx: PerpsTransfer): Promise<{ hash: Hex; raw: Hex; nonce: number }>;
  /** Sends a signed transaction; one the node knows already is no error. */
  broadcast(raw: Hex): Promise<void>;
  /** A transaction's end, or undefined while it is not mined; a failed read throws, never undefined. */
  receipt(hash: Hex): Promise<"success" | "reverted" | undefined>;
  /** The perps address's next nonce on the latest block: every nonce below it is taken by a mined transaction. */
  minedNonce(): Promise<number>;
}

/** The withdrawal is still on its way: its progress is kept, and running the steps again picks it up. */
export class AsterWithdrawPending extends Error {
  constructor(readonly step: AsterWithdrawStep) {
    super(
      step === "arrive"
        ? "Aster has not paid the perps address yet: the withdrawal keeps going, and this page picks it up again."
        : "The transfer to your private balance is not mined yet: it keeps going, and this page picks it up again.",
    );
    this.name = "AsterWithdrawPending";
  }
}

/**
 * Aster's codes whose outcome is unknown (its API docs: -1000 UNKNOWN, -1006 UNEXPECTED_RESP "Execution status unknown",
 * -1007 TIMEOUT "Send status unknown; execution status unknown"): the request may have been carried out.
 */
export const ASTER_UNKNOWN_OUTCOME: ReadonlySet<number> = new Set([-1000, -1006, -1007]);

/**
 * Whether a refusal of Aster's is certain (nothing was taken), rather than a lost, failed or unknown answer: one of its
 * error codes, or an HTTP 4xx, but never a code whose outcome is unknown, a timeout (408) or a server error (5xx).
 */
export function refusedForSure(e: unknown): boolean {
  if (!(e instanceof AsterError) || ASTER_UNKNOWN_OUTCOME.has(e.code) || e.status === 408 || e.status >= 500) return false;
  return e.code < 0 || (e.status >= 400 && e.status < 500);
}

/**
 * Runs a withdrawal's steps from wherever `progress` left them, saving progress before and after each: BNB for gas
 * (USDT only, when needed), the withdrawal (each sent once, never again when its answer is lost), what Aster pays
 * arriving at the perps address (read every `pollMs`, up to `timeoutMs`), and the transfer to the box (signed, written
 * down, then sent; sent again unchanged until mined, or decided afresh if its nonce went elsewhere). Throws
 * AsterWithdrawPending while something is still on its way; the next run picks it up.
 */
export async function runAsterWithdrawal(p: {
  plan: AsterWithdrawPlan;
  progress?: AsterWithdrawProgress;
  /** The perps key's withdrawal (`asterWithdraw`), amounts as decimal strings. */
  withdraw: (asset: AsterAsset, amount: string, fee: string) => Promise<{ withdrawId: string }>;
  chain: PerpsChain;
  save: (progress: AsterWithdrawProgress) => void | Promise<void>;
  /**
   * Seals the In box again when the plan's is within ASTER_RESEAL_MARGIN_SECONDS of its deadline at the send step:
   * the bridge (its address and box code hash) and how to register the new box with the service. Without it, a box that
   * near its deadline is refused and nothing is sent.
   */
  reseal?: { bridge: Address; boxCodeHash: Hex; register: (box: PerpsIn, ciphertext: Hex, address: Address) => Promise<void> };
  onStep?: (step: AsterWithdrawStep) => void;
  pollMs?: number;
  timeoutMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}): Promise<AsterWithdrawProgress> {
  const { plan, chain } = p;
  const progress: AsterWithdrawProgress = { ...p.progress };
  const now = p.now ?? Date.now;
  const sleep = p.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const until = now() + (p.timeoutMs ?? 10 * 60_000);
  const pollMs = p.pollMs ?? 4_000;
  const save = async () => p.save(structuredClone(progress));
  const seen = async () => {
    const [token, native] = await Promise.all([plan.asset === "BNB" ? Promise.resolve(0n) : chain.balance(plan.perpsAddress, plan.token), chain.balance(plan.perpsAddress, zeroAddress)]);
    return { token, native };
  };
  const send = async (which: "gas" | "main", asset: AsterAsset, leg: AsterLeg) => {
    progress[which] = { at: Math.floor(now() / 1000) };
    await save();
    try {
      const r = await p.withdraw(asset, asterDecimal(leg.amount), asterDecimal(leg.fee));
      progress[which] = { ...progress[which]!, id: r.withdrawId };
    } catch (e) {
      // Refused for sure: nothing left the account, and it may be asked again. Otherwise it may have been taken.
      if (refusedForSure(e)) delete progress[which];
      await save();
      throw e;
    }
    await save();
  };

  for (;;) {
    const step = asterWithdrawStep(plan, progress, progress.main && !progress.transfer ? await seen() : undefined);
    p.onStep?.(step);
    if (step === "done") return progress;
    if (step === "withdraw-gas") await send("gas", "BNB", plan.gas!);
    else if (step === "withdraw") await send("main", plan.asset, plan.main);
    else if (step === "arrive") {
      if (now() >= until) throw new AsterWithdrawPending("arrive");
      await sleep(pollMs);
    } else if (progress.transfer) {
      const t = progress.transfer;
      // The mined nonce first, then the receipt: a transfer mined between the two reads is then seen as mined, never
      // taken for one whose nonce went elsewhere.
      const mined = await chain.minedNonce();
      const end = await chain.receipt(t.hash);
      if (end === "success") {
        progress.done = true;
        await save();
      } else if (end === "reverted" || mined > t.nonce) {
        // It never moved the funds: decided again from the address's balances.
        delete progress.transfer;
        await save();
      } else {
        await chain.broadcast(t.raw);
        if (now() >= until) throw new AsterWithdrawPending("send");
        await sleep(pollMs);
      }
    } else {
      const seenNow = await seen();
      const gasPrice = await chain.gasPrice();
      // Never into a box near or past its deadline: one sealed again, registered, with a deadline a term from now.
      let to = asterInBoxOf(plan, progress);
      const nowS = Math.floor(now() / 1000);
      if (Number(to.box.deadline) < nowS + ASTER_RESEAL_MARGIN_SECONDS) {
        if (!p.reseal) throw new Error("The withdrawal's box is past its deadline: nothing was sent.");
        const deadline = nowS + Number(plan.box.deadline) - plan.createdAt;
        const box: PerpsIn = { ...plan.box, deadline: BigInt(deadline) };
        const address = perpsInAddress(p.reseal.bridge, p.reseal.boxCodeHash, box);
        await p.reseal.register(box, plan.ciphertext, address);
        progress.box = { deadline, address };
        await save();
        to = { box, address };
      }
      const tx = asterTransfer(plan, seenNow, gasPrice, to.address);
      progress.transfer = await chain.sign(tx);
      await save();
      await chain.broadcast(progress.transfer.raw);
    }
  }
}

/** A withdrawal plan as JSON, to keep on the device: amounts as decimal strings. */
export function asterWithdrawPlanToJson(plan: AsterWithdrawPlan): Record<string, unknown> {
  const leg = (l: AsterLeg) => ({ amount: l.amount.toString(), fee: l.fee.toString(), arrives: l.arrives.toString() });
  return {
    asset: plan.asset,
    token: plan.token,
    perpsAddress: plan.perpsAddress,
    main: leg(plan.main),
    ...(plan.gas && { gas: leg(plan.gas) }),
    maxGasPrice: plan.maxGasPrice.toString(),
    before: { token: plan.before.token.toString(), native: plan.before.native.toString() },
    box: perpsInToJson(plan.box),
    boxAddress: plan.boxAddress,
    ciphertext: plan.ciphertext,
    keeperFee: plan.keeperFee.toString(),
    createdAt: plan.createdAt,
  };
}

/** The device's copy of a plan, read strictly; refused when its box's address is not the one its struct gives. */
export function asterWithdrawPlanFromJson(j: Record<string, unknown>, bridge: { bridge: Address; boxCodeHash: Hex }): AsterWithdrawPlan {
  const leg = (v: unknown): AsterLeg => {
    const o = (v ?? {}) as Record<string, unknown>;
    const l = { amount: strictUint(o.amount), fee: strictUint(o.fee), arrives: strictUint(o.arrives) };
    if (l.amount - l.fee !== l.arrives) throw new Error("not a withdrawal's amounts");
    return l;
  };
  const asset = j.asset;
  if (asset !== "BNB" && asset !== "USDT") throw new Error("not a withdrawal's asset");
  const before = (j.before ?? {}) as Record<string, unknown>;
  const box = perpsInFromJson((j.box ?? {}) as Record<string, unknown>);
  const ciphertext = j.ciphertext;
  if (typeof ciphertext !== "string" || !/^0x([0-9a-fA-F]{2})+$/.test(ciphertext) || keccak256(ciphertext as Hex) !== box.ciphertextHash) throw new Error("not the box's ciphertext");
  const boxAddress = perpsInAddress(bridge.bridge, bridge.boxCodeHash, box);
  if (!same(j.boxAddress, boxAddress)) throw new Error("not the box's address");
  if (!same(box.asset, ASTER_ASSET_TOKENS[asset]) || !same(j.token, ASTER_ASSET_TOKENS[asset])) throw new Error("not the asset's token");
  const createdAt = j.createdAt;
  if (typeof createdAt !== "number" || !Number.isSafeInteger(createdAt)) throw new Error("not a time");
  return {
    asset,
    token: ASTER_ASSET_TOKENS[asset],
    perpsAddress: strictAddress(j.perpsAddress),
    main: leg(j.main),
    ...(j.gas !== undefined && { gas: leg(j.gas) }),
    maxGasPrice: strictUint(j.maxGasPrice),
    before: { token: strictUint(before.token), native: strictUint(before.native) },
    box,
    boxAddress,
    ciphertext: ciphertext as Hex,
    keeperFee: strictUint(j.keeperFee),
    createdAt,
  };
}

/**
 * A PerpsChain from a viem public client and the perps key's account: legacy transactions on BNB Chain at the gas price
 * asked, signed locally and sent raw.
 */
export function viemPerpsChain(client: {
  getBalance(a: { address: Address }): Promise<bigint>;
  readContract(a: { address: Address; abi: typeof erc20BalanceAbi; functionName: "balanceOf"; args: [Address] }): Promise<bigint>;
  getGasPrice(): Promise<bigint>;
  getTransactionCount(a: { address: Address; blockTag: "latest" | "pending" }): Promise<number>;
  sendRawTransaction(a: { serializedTransaction: Hex }): Promise<Hex>;
  getTransactionReceipt(a: { hash: Hex }): Promise<{ status: "success" | "reverted" }>;
}, account: LocalAccount, chainId: number = BSC_CHAIN_ID): PerpsChain {
  return {
    balance: (owner, token) => (same(token, zeroAddress) ? client.getBalance({ address: owner }) : client.readContract({ address: token, abi: erc20BalanceAbi, functionName: "balanceOf", args: [owner] })),
    gasPrice: () => client.getGasPrice(),
    async sign(tx) {
      const nonce = await client.getTransactionCount({ address: account.address, blockTag: "pending" });
      const raw = await account.signTransaction({ type: "legacy", chainId, nonce, to: tx.to, value: tx.value, data: tx.data, gas: tx.gas, gasPrice: tx.gasPrice });
      return { hash: keccak256(raw), raw, nonce };
    },
    async broadcast(raw) {
      try {
        await client.sendRawTransaction({ serializedTransaction: raw });
      } catch (e) {
        if (!/already known|known transaction|already imported|already in (the )?(mem)?pool|nonce too low/i.test(e instanceof Error ? `${e.message} ${(e as { details?: unknown }).details ?? ""}` : String(e))) throw e;
      }
    },
    async receipt(hash) {
      try {
        return (await client.getTransactionReceipt({ hash })).status;
      } catch (e) {
        // Only "no such receipt" means not mined; any other failure is not an answer, and is thrown.
        if (receiptNotFound(e)) return undefined;
        throw e;
      }
    },
    minedNonce: () => client.getTransactionCount({ address: account.address, blockTag: "latest" }),
  };
}

const erc20BalanceAbi = parseAbi(["function balanceOf(address owner) view returns (uint256)"]);

/** Whether a receipt read failed because the node has no receipt for the hash (viem's TransactionReceiptNotFoundError). */
export function receiptNotFound(e: unknown): boolean {
  return e instanceof Error && (e.name === "TransactionReceiptNotFoundError" || /receipt with hash .* could not be found/i.test(e.message));
}

/**
 * The perps account's agent on Aster, derived from the perps key (HKDF-SHA256 over it, as the perps key from its
 * signature): the same on every device and every visit, so it is registered once and never stored. It trades only;
 * whoever has the perps key has it too, and more.
 */
export function asterAgentKey(key: PerpsKey): PerpsAgent {
  if (perpsAddressOf(key.privateKey).toLowerCase() !== key.address.toLowerCase()) throw new Error("This perps key's key and address do not match.");
  for (let n = 0; n < 256; n++) {
    const k = hkdf(sha256, toBytes(key.privateKey), utf8ToBytes("stealth/aster-agent/v1"), utf8ToBytes(`aster/${n}`), 32);
    if (secp256k1.utils.isValidSecretKey(k)) {
      const privateKey = bytesToHex(k);
      return { privateKey, address: privateKeyToAddress(privateKey) };
    }
  }
  throw new Error("No agent could be derived from this perps key.");
}

/** Which of the account's set-up steps on Aster are done: the agent registered, the builder approved, privacy mode on. */
export interface AsterSetup {
  agent: boolean;
  builder: boolean;
  privacy: boolean;
}

/** Aster's answer before the account's first deposit, to authenticated calls other than agent and builder management (X8). */
export const ASTER_NO_DEPOSIT = -5050;

const refusal = (e: unknown) => e instanceof AsterError && (e.code < 0 || (e.status >= 400 && e.status < 500));

/**
 * The set-up steps of `client`'s account on Aster still missing in `done`, each made once: the agent (the client's)
 * registered by the perps key when Aster refuses its signature; the builder approved at the client's fee rate when the
 * account's builders do not list it at that rate or more (D2); privacy mode turned on through the perps service's
 * pass-through (T6). Privacy refused because the account has had no deposit yet (`ASTER_NO_DEPOSIT`) is left undone, to
 * be made again after the first funding; any other refusal throws. Returns what is done now.
 */
export async function ensureAsterSetup(p: {
  key: PerpsKey;
  client: AsterClient;
  done?: AsterSetup;
  /** The perps service's base URL: the privacy-mode request goes through it. */
  passThroughUrl: string;
  builderName?: string;
  opts?: AsterOptions;
}): Promise<AsterSetup & { status?: AsterPrivacy }> {
  const main = perpsAccount(p.key);
  const c = p.client;
  if (c.user.toLowerCase() !== main.address.toLowerCase()) throw new Error("This client trades for another account than the perps key's.");
  const done: AsterSetup = { agent: !!p.done?.agent, builder: !!p.done?.builder, privacy: !!p.done?.privacy };
  const approved = (list: { builder: string; maxFeeRate: string }[]) =>
    list.some((b) => b.builder.toLowerCase() === c.builder.toLowerCase() && Number(b.maxFeeRate) >= Number(c.feeRate));
  if (!done.agent || !done.builder) {
    // The agent's signed read of the builders tells both: whether Aster takes the agent, and what the account approved.
    let builders: { builder: string; maxFeeRate: string }[] | undefined;
    try {
      builders = await c.builders();
    } catch (e) {
      if (!refusal(e)) throw e;
    }
    if (builders === undefined) {
      await registerAsterAgent(main, c.agent.address, p.opts);
      builders = await c.builders().catch((e: unknown) => {
        if (refusal(e)) return undefined;
        throw e;
      });
    }
    done.agent = true;
    if (!builders || !approved(builders)) await approveAsterBuilder(main, { builder: c.builder, maxFeeRate: c.feeRate, name: p.builderName ?? ASTER_BUILDER_NAME }, p.opts);
    done.builder = true;
  }
  let status: AsterPrivacy | undefined;
  if (!done.privacy) {
    try {
      status = await setAsterPrivacy(c, p.passThroughUrl);
      done.privacy = status === "PRIVATE";
    } catch (e) {
      if (!(e instanceof AsterError && e.code === ASTER_NO_DEPOSIT)) throw e;
    }
  }
  return { ...done, ...(status && { status }) };
}

/** The name the account approves stealth's builder under. */
export const ASTER_BUILDER_NAME = "stealth";

// ------------------------------------------------------------------
// How a box ended, read without naming it
// ------------------------------------------------------------------

/**
 * Blocks a box-ending read starts on: the box's first block rounded down to a multiple of this (about a day of BNB
 * Chain's 0.45-second blocks). The read then says only "a transfer began in this window", which every box of the window
 * shares.
 */
export const BOX_FROM_ROUNDING = 192_000n;

/** How an Out box ended: its BNB went to Relay (`sent`), or came back as a note (`refunded`). */
export type BoxEnding = "sent" | "refunded";

/**
 * How the bridge closed `box`, from its `Sent` and `Refunded` events from `fromBlock` (rounded down to
 * `BOX_FROM_ROUNDING`) on; undefined while neither is found. Every bridge event of that window is read, the same for
 * everyone, and the box is looked for here: no request names it. From the indexer's `/v2/aux/perps` when `indexerUrl` is
 * set (it serves events not confirmed yet too); otherwise, or when it fails, from the RPC with `eth_getLogs` filtered on
 * the two events only. What this says is shown, never acted on: funds move only by the bridge.
 */
export async function boxEnding(p: {
  box: Address;
  fromBlock: bigint;
  bridge: Address;
  indexerUrl?: string;
  /** For the RPC read: `getLogs` (and `getBlockNumber`) of a viem public client. */
  client: {
    getBlockNumber: (a?: { cacheTime?: number }) => Promise<bigint>;
    getLogs: (a: { address: Address; events: readonly unknown[]; fromBlock: bigint; toBlock: bigint }) => Promise<{ eventName?: string; args?: unknown }[]>;
  };
  fetcher?: typeof fetch;
}): Promise<BoxEnding | undefined> {
  const from = (p.fromBlock / BOX_FROM_ROUNDING) * BOX_FROM_ROUNDING;
  const box = p.box.toLowerCase();
  const ending = (kind: string | undefined): BoxEnding | undefined => (kind === "Sent" ? "sent" : kind === "Refunded" ? "refunded" : undefined);
  if (p.indexerUrl) {
    try {
      const base = p.indexerUrl.replace(/\/$/, "");
      let found: BoxEnding | undefined;
      for (let after: string | null = null; ; ) {
        const res = await (p.fetcher ?? fetch)(`${base}/v2/aux/perps?from=${from}${after ? `&after=${after}` : ""}`, { signal: fetchSignal() });
        if (!res.ok) throw new Error(`indexer: HTTP ${res.status}`);
        const page = (await res.json()) as { events: { kind: string; args: { box?: string } }[]; next: string | null };
        for (const e of page.events) if (String(e.args.box).toLowerCase() === box) found = ending(e.kind) ?? found;
        if (found || !page.next) return found;
        after = page.next;
      }
    } catch {
      // Indexer down, or one without the bridge's events: the chain, still without naming the box.
    }
  }
  const events = perpsBridgeAbi.filter((x) => x.type === "event" && (x.name === "Sent" || x.name === "Refunded"));
  const to = await p.client.getBlockNumber({ cacheTime: 0 });
  for (let start = from; start <= to; start += 5_000n) {
    const logs = await p.client.getLogs({ address: p.bridge, events, fromBlock: start, toBlock: start + 4_999n < to ? start + 4_999n : to });
    for (const l of logs) {
      const e = ending(l.eventName);
      if (e && String((l.args as { box?: string } | undefined)?.box).toLowerCase() === box) return e;
    }
  }
  return undefined;
}
