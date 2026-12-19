import { encodeAbiParameters, encodeFunctionData, type Address, type Hex } from "viem";
import { toHex32 } from "./field.js";
import { TRANSACTION_ABI, type Transaction, type TransactParams } from "./transaction.js";

/** Canonical EntryPoint v0.8 address, the same on BNB Chain as on every chain. */
export const ENTRY_POINT_V08: Address = "0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108";

/**
 * Validation gas. An operation (three notes spent, four created, the real proof) used from 4.94M to 5.12M in
 * `validateUserOp` in the end-to-end test (test/e2e.anvil.test.ts, measured on 2026-11-05); the most was a token's first
 * exit, which writes the token's window. The limit keeps about 15% above that, since the operation fails outright when
 * validation runs out, while every unit of it raises the gas fee by only the gas price.
 */
export const DEFAULT_VERIFICATION_GAS = 6_000_000n;
/**
 * Execution gas of an exit: `execute4337` sends the BNB to the recipient, an account that may not exist yet (25,000
 * gas more) or a contract wallet whose receive function runs, or transfers the token to the recipient.
 */
export const EXIT_CALL_GAS = 150_000n;
/**
 * Execution gas of a private swap, fixed in the proof as `minCallGasLimit`, so that no bundler can starve it. Measured on
 * 2026-11-07 on a fork (contracts/test/VaultSwapFork.t.sol): 1.19M for a buy that lists a new token, in which the pool's
 * swap is about 290k and the new note about 800k; a refund is the note alone. The limit keeps 50% above that, since a
 * venue that does more work costs more, and a swap that runs out of gas waits for its deadline to refund.
 */
export const SWAP_CALL_GAS = 1_800_000n;
/** Execution gas of a spend without an exit: `execute4337` finds nothing to pay and returns. */
export const PLAIN_CALL_GAS = 60_000n;
/**
 * PrivateVault.MAX_PRE_VERIFICATION_GAS: the vault refuses an operation with a gas price whose preVerificationGas is
 * above it (`PreVerificationGasTooHigh`), so that a bundler cannot relabel unused verification gas as preVerificationGas,
 * which the EntryPoint pays out in full. The largest operation the SDK builds, a swap, needs about 241,000 with every
 * calldata byte priced as non-zero, 265,000 with the SDK's 10%. test/submitters.test.ts checks it against the contract.
 */
export const MAX_PRE_VERIFICATION_GAS = 300_000n;
/**
 * The SDK's margin on the bundler's preVerificationGas, in percent: it pays for a price or a calldata estimate moving
 * between the estimate and the send. The result is capped at MAX_PRE_VERIFICATION_GAS (see `preVerificationGasFor`).
 */
export const PRE_VERIFICATION_GAS_MARGIN_PERCENT = 10n;
/**
 * preVerificationGas assumed before the bundler estimates it: only for previews of the gas fee. The most the vault
 * takes, so a preview never shows less than the operation can cost.
 */
export const DEFAULT_PRE_VERIFICATION_GAS = MAX_PRE_VERIFICATION_GAS;

/**
 * The preVerificationGas an operation carries for the bundler's `estimated` one: 10% above it, capped at
 * MAX_PRE_VERIFICATION_GAS. Refused when the estimate itself is above the cap: the vault would refuse the operation,
 * and a bundler takes none priced below its own estimate, so nothing is signed.
 */
export function preVerificationGasFor(estimated: bigint): bigint {
  if (estimated > MAX_PRE_VERIFICATION_GAS) {
    throw new Error(
      `The bundler asks ${estimated} preVerificationGas for this operation, above the ${MAX_PRE_VERIFICATION_GAS} the vault allows: nothing was signed. Try again, or with another bundler.`,
    );
  }
  const padded = (estimated * (100n + PRE_VERIFICATION_GAS_MARGIN_PERCENT)) / 100n;
  return padded > MAX_PRE_VERIFICATION_GAS ? MAX_PRE_VERIFICATION_GAS : padded;
}
/** Bytes of a `transact` proof (EVM target, ZK): the placeholder used for estimation has the same size. */
export const PROOF_BYTES = 8768;

export interface GasParams {
  verificationGasLimit: bigint;
  callGasLimit: bigint;
  preVerificationGas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

export interface PackedUserOperation {
  sender: Address;
  nonce: bigint;
  initCode: Hex;
  callData: Hex;
  accountGasLimits: Hex;
  preVerificationGas: bigint;
  gasFees: Hex;
  paymasterAndData: Hex;
  signature: Hex;
}

const EXECUTE_ABI = [
  { type: "function", name: "execute4337", inputs: [{ name: "exitId", type: "uint256" }], outputs: [], stateMutability: "nonpayable" },
] as const;

function pack128(high: bigint, low: bigint): Hex {
  return toHex32((high << 128n) | low);
}

/**
 * The most BNB (wei) the EntryPoint may charge for this operation: (verificationGasLimit + callGasLimit +
 * preVerificationGas) × maxFeePerGas, exactly as the vault computes it in `validateUserOp`.
 */
export function maxGasCost(g: GasParams): bigint {
  return (g.verificationGasLimit + g.callGasLimit + g.preVerificationGas) * g.maxFeePerGas;
}

/**
 * The gas fee a private operation carries in its proof (`ext.gasFee`): its maximum cost, which the vault requires at
 * least and deposits into the EntryPoint in validation. What the operation does not use is swept to the fee collector.
 */
export function gasFeeFor(g: GasParams): bigint {
  return maxGasCost(g);
}

/**
 * The gas fee's ceiling ConfigureVault sets (0.007 BNB, from Elysium's 0.05 HYPE at about 7 HYPE per BNB on 2026-12-15).
 * The vault's own is read with `gasFeeCeiling`.
 */
export const MAX_GAS_FEE = 7_000_000_000_000_000n;

/**
 * Why the vault would refuse an operation with this gas fee (`GasFeeBelowCost`, `GasFeeAboveCeiling`), or nothing.
 */
export function gasFeeError(gasFee: bigint, g: GasParams, ceiling: bigint = MAX_GAS_FEE): string | undefined {
  if (ceiling === 0n) return "Private operations are closed right now.";
  if (gasFee > ceiling) return "Gas is too expensive for a private operation right now. Try again later.";
  if (gasFee >= maxGasCost(g)) return undefined;
  return "The gas fee in the proof is below the operation's maximum cost.";
}

/**
 * ext for an ERC-4337 transaction. The proof fixes the minimum call gas (so no bundler can starve the exit), the gas
 * fee, and the most the operation may pay per unit of gas: `g.maxFeePerGas`, the price the operation is sent at, from
 * the bundler's quote. The vault refuses an operation priced above it, so a submitter is paid at most the gas the
 * EntryPoint charges at that price, and the rest of the gas fee goes to the fee collector. Bundlers are free to
 * estimate the rest, as long as the gas fee covers the operation's maximum cost. `recipient` receives the exit, if
 * any, less the exit fee.
 */
export function accountExt(vault: Address, gasFee: bigint, g: GasParams, recipient: Address): TransactParams["ext"] {
  const data = encodeAbiParameters([{ type: "uint256" }], [g.callGasLimit]);
  return { recipient, caller: vault, gasFee, maxFeePerGas: g.maxFeePerGas, data };
}

export function buildUserOp(vault: Address, tx: Transaction, proof: Hex, g: GasParams): PackedUserOperation {
  return {
    sender: vault,
    nonce: (tx.nullifiers[0] & ((1n << 192n) - 1n)) << 64n,
    initCode: "0x",
    callData: encodeFunctionData({ abi: EXECUTE_ABI, functionName: "execute4337", args: [tx.nullifiers[0]] }),
    accountGasLimits: pack128(g.verificationGasLimit, g.callGasLimit),
    preVerificationGas: g.preVerificationGas,
    gasFees: pack128(g.maxPriorityFeePerGas, g.maxFeePerGas),
    paymasterAndData: "0x",
    signature: encodeAbiParameters([TRANSACTION_ABI, { type: "bytes" }], [tx, proof]),
  };
}
