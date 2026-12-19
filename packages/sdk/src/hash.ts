import { BackendType, BarretenbergSync } from "@aztec-foundation/bb.js";
import { fromBytes, toBytes32 } from "./field.js";
import { walletKeyLimbs, type WalletKey } from "./wallet-key.js";

// Hash definitions shared with circuits/crates/note and contracts/src/libraries/NoteHash.sol.

/** BNB note: cm = H(DOMAIN_NOTE, stub, shares). */
export const DOMAIN_NOTE = 1n;
/** nf = H(DOMAIN_NULLIFIER, nk, cm, index). */
export const DOMAIN_NULLIFIER = 2n;
/** Token note: cm = H(DOMAIN_ASSET_NOTE, stub, shares, asset), asset = uint160(token). */
export const DOMAIN_ASSET_NOTE = 3n;

let bb: BarretenbergSync | undefined;

/**
 * Loads Barretenberg once, as WebAssembly in this process. Every other function in this module needs it.
 *
 * Not bb.js's default in Node, the native `bb` binary reached through shared memory: there every hash is a synchronous
 * wait on another process, and when that wait never ends (a stale shared-memory segment left by a process that died,
 * which bb.js does not clean up on macOS, met by a later process with the same pid), the event loop stops for good,
 * with no timeout able to fire. The hashes are the same either way.
 */
export async function initHash(): Promise<void> {
  if (!bb) bb = await BarretenbergSync.initSingleton({ backend: BackendType.Wasm });
}

/** Poseidon2 sponge over BN254, identical to Noir's `Poseidon2::hash(inputs, inputs.len())`. */
export function poseidon2(inputs: bigint[]): bigint {
  if (!bb) throw new Error("call initHash() first");
  return fromBytes(bb.poseidon2Hash({ inputs: inputs.map(toBytes32) }).hash);
}

/** opk = H(nk, wallet key): the owner key published in the registry. */
export function ownerKey(nk: bigint, walletKey: WalletKey): bigint {
  return poseidon2([nk, ...walletKeyLimbs(walletKey)]);
}

/** stub = H(opk, rho, r). */
export function noteStub(opk: bigint, rho: bigint, r: bigint): bigint {
  return poseidon2([opk, rho, r]);
}

/**
 * The commitment of a note of `asset` (0 = BNB), as the circuit's `asset_commitment`: H(DOMAIN_NOTE, stub, shares)
 * for BNB, and H(DOMAIN_ASSET_NOTE, stub, shares, asset) for a token.
 */
export function noteCommitment(stub: bigint, shares: bigint, asset = 0n): bigint {
  if (asset === 0n) return poseidon2([DOMAIN_NOTE, stub, shares]);
  return poseidon2([DOMAIN_ASSET_NOTE, stub, shares, asset]);
}

/** nf = H(DOMAIN_NULLIFIER, nk, cm, index). */
export function noteNullifier(nk: bigint, cm: bigint, index: number): bigint {
  return poseidon2([DOMAIN_NULLIFIER, nk, cm, BigInt(index)]);
}

export function merkleNode(left: bigint, right: bigint): bigint {
  return poseidon2([left, right]);
}
