
/**
 * A spend the notes do not cover (its message says what is short). Typed, so a caller can tell it from every other
 * failure without reading the message; the message stays as it was.
 */
export class InsufficientFunds extends Error {
  constructor(message?: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "InsufficientFunds";
  }
}

/** Basis points: 10,000 is 100%. */
export const BPS = 10_000n;

/** The exit fee: 1% of what an exit pays out after its gas fee (PrivateVault.EXIT_FEE_BPS). Shields and private sends pay none. */
export const EXIT_FEE_BPS = 100n;

/** How long an exit paying out more than the vault's `largeExitThreshold` waits before it can be paid (PrivateVault.LARGE_EXIT_DELAY). */
export const LARGE_EXIT_DELAY_SECONDS = 24 * 60 * 60;

/** A note, and an exit, hold less than 2^120 wei: the circuit range-checks every amount to 120 bits. */
export const MAX_AMOUNT = 1n << 120n;

/**
 * FeeCollector's split of the BNB that reaches it: half to the team (rounded down), the rest to StealthBurner, which
 * buys STEALTH and burns it. A fixed half in the contract (FeeCollector.split), mirrored here in basis points.
 */
export const TEAM_SHARE_BPS = 5_000n;

/**
 * The exit fee on `amount` leaving the notes (after the gas fee, for BNB), and what the recipient then receives
 * (PrivateVault.exitFeeOf). The same 1% for a token, in the token.
 */
export function exitFeeOf(amount: bigint): { fee: bigint; net: bigint } {
  const fee = (amount * EXIT_FEE_BPS) / BPS;
  return { fee, net: amount - fee };
}

/**
 * What a private spend moves once the gas fee is known. Amounts of the main pair (`sent`, `exit`, `exitFee`, `net`,
 * `change`, `exitAmount`) are in the asset's base units; `gasFee`, `feeAmount` and `feeChange` are wei of BNB.
 */
export interface SpendAmounts {
  /** The main pair's asset: 0n for BNB, otherwise the token's address as a bigint. */
  asset: bigint;
  /**
   * What leaves the main pair (PrivateVault Transaction.exitAmount): for BNB the gas fee, then the exit; for a token
   * the exit alone.
   */
  exitAmount: bigint;
  /** Into a note for someone (a private send, a payment link, a payment to a private address). */
  sent: bigint;
  /** Leaving to a public address, before the exit fee. */
  exit: bigint;
  exitFee: bigint;
  /** What the public recipient receives: `exit` less the exit fee. */
  net: bigint;
  /** Wei of BNB for the operation's gas. */
  gasFee: bigint;
  /** What stays in the spender's change note of the main pair. */
  change: bigint;
  /**
   * BNB leaving the fee pair (Transaction.feeAmount): the gas fee when a fee note pays it (every token operation, and a
   * BNB send with `gasFromFee`), else 0.
   */
  feeAmount: bigint;
  /** What stays in the fee note's change: the fee note less the gas fee. */
  feeChange: bigint;
}

/**
 * Splits `available` (the main notes a spend uses, in their asset) between a private send of `sent`, an exit of `exit`
 * to a public address ("all": everything left after the send, and after the gas fee for BNB) and, for BNB, the gas
 * fee; the rest is change. A token operation (`asset` not 0) pays the gas fee from its BNB fee note instead, which
 * holds `feeAvailable` wei; so does a BNB spend with `gasFromFee`, which then looks on-chain like a token one
 * (`exitAmount` 0 and `feeAmount` the gas fee for a private send). Throws when the notes do not cover it.
 */
export function spendAmounts(p: {
  available: bigint;
  gasFee: bigint;
  sent?: bigint;
  exit?: bigint | "all";
  asset?: bigint;
  feeAvailable?: bigint;
  /** BNB only: pay the gas fee from the fee note (`feeAvailable`) instead of the main notes. */
  gasFromFee?: boolean;
}): SpendAmounts {
  const asset = p.asset ?? 0n;
  const native = asset === 0n;
  const sent = p.sent ?? 0n;
  const fromFee = !native || p.gasFromFee === true;
  const gasInMain = fromFee ? 0n : p.gasFee;
  const exit = p.exit === "all" ? p.available - sent - gasInMain : (p.exit ?? 0n);
  const short = native ? "Not enough private balance for this amount plus the network gas." : "Not enough private balance of this token for this amount.";
  if (sent < 0n || exit < 0n || p.gasFee < 0n) throw new InsufficientFunds(short);
  const change = p.available - sent - exit - gasInMain;
  if (change < 0n) throw new InsufficientFunds(short);
  const exitAmount = gasInMain + exit;
  if (exitAmount >= MAX_AMOUNT || sent >= MAX_AMOUNT) throw new Error("Amount too large.");
  const { fee, net } = exitFeeOf(exit);
  let feeAmount = 0n;
  let feeChange = 0n;
  if (fromFee) {
    const feeAvailable = p.feeAvailable ?? 0n;
    if (feeAvailable < p.gasFee) {
      throw new Error(
        native
          ? "Not enough in the BNB note chosen for the network gas."
          : "Not enough private BNB for the network gas: a token operation pays its gas from one BNB note.",
      );
    }
    feeAmount = p.gasFee;
    feeChange = feeAvailable - p.gasFee;
  }
  return { asset, exitAmount, sent, exit, exitFee: fee, net, gasFee: p.gasFee, change, feeAmount, feeChange };
}

/**
 * The smallest exit whose net, after the exit fee, is at least `due`: what must leave the notes so that `due` reaches a
 * public address (a perps box, which needs its amount and fee in full).
 */
export function grossForNet(due: bigint): bigint {
  if (due <= 0n) throw new Error("Nothing to pay.");
  // exitFeeOf(g).net = g - floor(g / 100) is non-decreasing in g: start just below the exact quotient and step up.
  let gross = (due * BPS) / (BPS - EXIT_FEE_BPS);
  if (gross > due) gross -= 1n;
  while (exitFeeOf(gross).net < due) gross++;
  return gross;
}

/**
 * Why an exit paying out `net` (after the exit fee) would wait `LARGE_EXIT_DELAY_SECONDS`, as the vault decides it, or
 * nothing: above the asset's large-exit threshold, or above what is left of its window cap.
 */
export function exitHoldReason(terms: { largeExitThreshold: bigint; window?: { cap: bigint; used: bigint } }, net: bigint): "threshold" | "window" | undefined {
  if (net > terms.largeExitThreshold) return "threshold";
  if (terms.window && terms.window.used + net > terms.window.cap) return "window";
  return undefined;
}
