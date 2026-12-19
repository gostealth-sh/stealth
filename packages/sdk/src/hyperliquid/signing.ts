import { concatBytes, hexToBytes, isAddress, keccak256, serializeSignature, zeroAddress, type Address, type Hex, type LocalAccount } from "viem";
import { packb, type Packable } from "./msgpack.js";

/** A signature as Hyperliquid's exchange endpoint takes it. */
export interface HlSignature {
  r: Hex;
  s: Hex;
  v: number;
}

/** The chain id user-signed actions are signed under. Any id is taken; this is the one Hyperliquid's Python SDK uses. */
export const HL_SIGNATURE_CHAIN_ID = "0x66eee";

const U64 = 1n << 64n;

/** A u64 as 8 big-endian bytes; refuses anything else. */
function u64Bytes(n: number | bigint): Uint8Array {
  const b = toU64(n);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, b);
  return out;
}

function toU64(n: unknown): bigint {
  if (typeof n === "number" && !Number.isSafeInteger(n)) throw new Error(`not a u64: ${n}`);
  if (typeof n !== "number" && typeof n !== "bigint") throw new Error(`not a u64: ${String(n)}`);
  const b = BigInt(n);
  if (b < 0n || b >= U64) throw new Error(`not a u64: ${n}`);
  return b;
}

/**
 * The hash an L1 action (orders, cancels, leverage…) is signed through, as Hyperliquid's `action_hash`: the action's
 * msgpack, the nonce as 8 big-endian bytes, then 0x00 or 0x01 and the vault address, then, when there is an expiry,
 * 0x00 and the expiry as 8 big-endian bytes.
 */
export function actionHash(action: Packable, vaultAddress: Address | null, nonce: number | bigint, expiresAfter?: number | bigint | null): Hex {
  const parts = [packb(action), u64Bytes(nonce)];
  if (vaultAddress == null) parts.push(new Uint8Array([0]));
  else {
    if (!isAddress(vaultAddress, { strict: false })) throw new Error("not a vault address");
    parts.push(new Uint8Array([1]), hexToBytes(vaultAddress));
  }
  if (expiresAfter != null) parts.push(new Uint8Array([0]), u64Bytes(expiresAfter));
  return keccak256(concatBytes(parts));
}

/** The EIP-712 typed data an L1 action is signed as: the "phantom agent", whose connection id is the action's hash. */
export function l1TypedData(connectionId: Hex, mainnet: boolean) {
  return {
    domain: { name: "Exchange", version: "1", chainId: 1337, verifyingContract: zeroAddress },
    types: { Agent: [{ name: "source", type: "string" }, { name: "connectionId", type: "bytes32" }] },
    primaryType: "Agent",
    message: { source: mainnet ? "a" : "b", connectionId },
  } as const;
}

/** Signs an L1 action. */
export async function signL1Action(
  account: LocalAccount,
  action: Packable,
  opts: { nonce: number | bigint; mainnet: boolean; vaultAddress?: Address | null; expiresAfter?: number | bigint | null },
): Promise<HlSignature> {
  const connectionId = actionHash(action, opts.vaultAddress ?? null, opts.nonce, opts.expiresAfter);
  return splitSignature(await account.signTypedData(l1TypedData(connectionId, opts.mainnet)));
}

type Field = { readonly name: string; readonly type: "string" | "uint64" | "bool" | "address" };

/** The user-signed actions this SDK signs, with their EIP-712 types as Hyperliquid's Python SDK writes them. */
export const USER_ACTIONS = {
  usdSend: {
    primaryType: "HyperliquidTransaction:UsdSend",
    fields: [
      { name: "hyperliquidChain", type: "string" },
      { name: "destination", type: "string" },
      { name: "amount", type: "string" },
      { name: "time", type: "uint64" },
    ],
  },
  withdraw3: {
    primaryType: "HyperliquidTransaction:Withdraw",
    fields: [
      { name: "hyperliquidChain", type: "string" },
      { name: "destination", type: "string" },
      { name: "amount", type: "string" },
      { name: "time", type: "uint64" },
    ],
  },
  usdClassTransfer: {
    primaryType: "HyperliquidTransaction:UsdClassTransfer",
    fields: [
      { name: "hyperliquidChain", type: "string" },
      { name: "amount", type: "string" },
      { name: "toPerp", type: "bool" },
      { name: "nonce", type: "uint64" },
    ],
  },
  sendAsset: {
    primaryType: "HyperliquidTransaction:SendAsset",
    fields: [
      { name: "hyperliquidChain", type: "string" },
      { name: "destination", type: "string" },
      { name: "sourceDex", type: "string" },
      { name: "destinationDex", type: "string" },
      { name: "token", type: "string" },
      { name: "amount", type: "string" },
      { name: "fromSubAccount", type: "string" },
      { name: "nonce", type: "uint64" },
    ],
  },
  approveBuilderFee: {
    primaryType: "HyperliquidTransaction:ApproveBuilderFee",
    fields: [
      { name: "hyperliquidChain", type: "string" },
      { name: "maxFeeRate", type: "string" },
      { name: "builder", type: "address" },
      { name: "nonce", type: "uint64" },
    ],
  },
  // The Python SDK's sign_agent (hyperliquid/utils/signing.py).
  approveAgent: {
    primaryType: "HyperliquidTransaction:ApproveAgent",
    fields: [
      { name: "hyperliquidChain", type: "string" },
      { name: "agentAddress", type: "address" },
      { name: "agentName", type: "string" },
      { name: "nonce", type: "uint64" },
    ],
  },
} as const satisfies Record<string, { primaryType: string; fields: readonly Field[] }>;

export type UserActionType = keyof typeof USER_ACTIONS;

/** A user-signed action as the exchange endpoint takes it: its own fields, then the two the signer adds. */
export type UserAction = { type: UserActionType; signatureChainId: string; hyperliquidChain: "Mainnet" | "Testnet" } & Record<string, string | number | boolean>;

/** The nonce a user-signed action carries: its `time` or its `nonce` field, whichever its type has. */
export function userActionNonce(type: UserActionType, fields: Record<string, unknown>): number {
  const key = USER_ACTIONS[type].fields.some((f) => f.name === "time") ? "time" : "nonce";
  const n = fields[key];
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n <= 0) throw new Error(`${type}: ${key} is not a nonce`);
  return n;
}

/**
 * Signs a user-signed action (transfers, the builder-fee approval) as EIP-712 typed data under the
 * "HyperliquidSignTransaction" domain, as the Python SDK's `sign_user_signed_action`. `fields` are exactly the action's
 * own fields: one missing, one of another type, or one the type does not have is refused, so nothing is posted that
 * was not signed. Returns the completed action, which is what the exchange endpoint takes, and its nonce.
 */
export async function signUserAction(
  account: LocalAccount,
  type: UserActionType,
  fields: Record<string, string | number | boolean>,
  mainnet: boolean,
): Promise<{ action: UserAction; signature: HlSignature; nonce: number }> {
  const spec = USER_ACTIONS[type];
  const own = spec.fields.filter((f) => f.name !== "hyperliquidChain");
  for (const k of Object.keys(fields)) if (!own.some((f) => f.name === k)) throw new Error(`${type}: ${k} is not one of its fields`);
  const action = { type, ...fields, signatureChainId: HL_SIGNATURE_CHAIN_ID, hyperliquidChain: mainnet ? "Mainnet" : "Testnet" } as UserAction;
  const message: Record<string, unknown> = {};
  for (const f of spec.fields as readonly Field[]) {
    const v = action[f.name];
    if (v === undefined) throw new Error(`${type}: missing ${f.name}`);
    if (f.type === "uint64") message[f.name] = toU64(v);
    else if (f.type === "bool") {
      if (typeof v !== "boolean") throw new Error(`${type}: ${f.name} is not a boolean`);
      message[f.name] = v;
    } else if (f.type === "address") {
      if (typeof v !== "string" || !isAddress(v, { strict: false })) throw new Error(`${type}: ${f.name} is not an address`);
      message[f.name] = v;
    } else {
      if (typeof v !== "string") throw new Error(`${type}: ${f.name} is not a string`);
      message[f.name] = v;
    }
  }
  const sig = await account.signTypedData({
    domain: { name: "HyperliquidSignTransaction", version: "1", chainId: Number(BigInt(HL_SIGNATURE_CHAIN_ID)), verifyingContract: zeroAddress },
    types: { [spec.primaryType]: spec.fields },
    primaryType: spec.primaryType,
    message,
  } as Parameters<LocalAccount["signTypedData"]>[0]);
  return { action, signature: splitSignature(sig), nonce: userActionNonce(type, fields) };
}

/** A 65-byte signature as r, s and v (27 or 28), as the exchange endpoint takes it. */
export function splitSignature(sig: Hex): HlSignature {
  if (!/^0x[0-9a-fA-F]{130}$/.test(sig)) throw new Error("not a 65-byte signature");
  const v = parseInt(sig.slice(130, 132), 16);
  return { r: `0x${sig.slice(2, 66)}`, s: `0x${sig.slice(66, 130)}`, v: v < 27 ? v + 27 : v };
}

/** The 65-byte form of a split signature. */
export function joinSignature(sig: HlSignature): Hex {
  return serializeSignature({ r: sig.r, s: sig.s, v: BigInt(sig.v) });
}
