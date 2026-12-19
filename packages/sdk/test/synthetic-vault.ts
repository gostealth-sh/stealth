import { bytesToHex, type Hex } from "viem";
import type { VaultLog } from "../src/events.js";
import { FIELD } from "../src/field.js";

// A vault's events as private sends, unshields and shields make them (PrivateVault.sol): random commitments, nullifiers
// and ciphertexts, the shapes and orders of the real events. For sizes and benchmarks.

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const field = () => BigInt(bytesToHex(random(32))) % FIELD;
const hash = () => bytesToHex(random(32));
const ciphertext = () => bytesToHex(random(306));

export interface SyntheticOptions {
  /** Operations, each in a block of its own. */
  ops: number;
  /** Share of unshields and shields among them; the rest are sends. */
  unshields?: number;
  shields?: number;
  /** With VaultUpdated (the indexer serves it; a wallet does not scan it). */
  withTotals?: boolean;
  firstBlock?: bigint;
  /** Replaces a note's commitment and ciphertext (a wallet's own notes). */
  note?: (leaf: number) => { cm: bigint; ciphertext: Hex } | undefined;
}

export function syntheticVault(o: SyntheticOptions): { logs: VaultLog[]; notes: number; lastBlock: bigint } {
  const logs: VaultLog[] = [];
  let leaf = 0;
  let block = o.firstBlock ?? 1n;
  let at = 1_760_000_000;
  for (let i = 0; i < o.ops; i++, block++) {
    at += 1 + (i % 7);
    const tx = hash();
    let logIndex = i % 3;
    const push = (kind: VaultLog["kind"], args: Record<string, unknown>) =>
      logs.push({ kind, blockNumber: block, logIndex: logIndex++, transactionHash: tx as Hex, args, at });
    const note = () => {
      const own = o.note?.(leaf);
      push("NoteAdded", { index: BigInt(leaf++), commitment: own?.cm ?? field(), ciphertext: own?.ciphertext ?? ciphertext() });
    };
    const r = (i * 0.618034) % 1;
    if (r < (o.shields ?? 0)) {
      const from = bytesToHex(random(20));
      push("Shielded", { from, index: BigInt(leaf), amount: 10n ** 18n + BigInt(i) });
      note();
      leaf++; // the pad leaf, which emits no event
      if (o.withTotals) push("VaultUpdated", { totalBacking: 10n ** 21n, pendingExitTotal: 0n });
      continue;
    }
    const unshield = r < (o.shields ?? 0) + (o.unshields ?? 0);
    const nullifiers = [field(), field(), field()];
    for (const nf of nullifiers) push("NullifierSpent", { nullifier: nf });
    for (let k = 0; k < 4; k++) note();
    const amount = unshield ? 2n * 10n ** 17n + BigInt(i) : 0n;
    const recipient = unshield ? bytesToHex(random(20)) : "0x0000000000000000000000000000000000000000";
    push("ExitCreated", { exitId: nullifiers[0], recipient, amount, exitFee: amount / 100n, gasFee: 21_000_000_000_000n + BigInt(i), payableAt: BigInt(at) });
    if (o.withTotals) push("VaultUpdated", { totalBacking: 10n ** 21n, pendingExitTotal: amount });
    if (unshield) {
      push("ExitPaid", { exitId: nullifiers[0], recipient, amount });
      if (o.withTotals) push("VaultUpdated", { totalBacking: 10n ** 21n, pendingExitTotal: 0n });
    }
  }
  return { logs, notes: leaf, lastBlock: block - 1n };
}

/** An event as the indexer's /events serves it in JSON. */
export const servedJson = (l: VaultLog) => ({
  block: l.blockNumber.toString(),
  logIndex: l.logIndex,
  txHash: l.transactionHash,
  kind: l.kind,
  args: Object.fromEntries(Object.entries(l.args).map(([k, v]) => [k, typeof v === "bigint" ? v.toString() : v])),
  ...(l.at !== undefined && { at: l.at }),
});
