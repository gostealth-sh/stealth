import { BaseError, ContractFunctionRevertedError, toFunctionSelector, type Abi } from "viem";
import { privateVaultAbi, venueAdapterAbi } from "./abi.js";
import { depositFactoryAbi } from "./deposit.js";
import { perpsBridgeAbi } from "./perps.js";

/**
 * Plain words for the contracts' refusals a user can meet: the vault's, the deposit factory's and the perps bridge's.
 * A refusal reaches the SDK in two forms: a viem error that decoded the revert (a wallet transaction or a read), or a
 * bundler's message that names the error or carries its selector (a private spend). `contractErrorText` takes either.
 */
export type RefusingContract = "vault" | "depositFactory" | "perpsBridge";

/** Unix seconds as a UTC date and time, the same on every device. */
const when = (seconds: unknown) => {
  const s = typeof seconds === "bigint" ? Number(seconds) : Number(seconds);
  return Number.isFinite(s) ? `${new Date(s * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC` : "its deadline";
};

const VAULT_TEXT: Record<string, (args: readonly unknown[]) => string> = {
  AmountBelowMinimum: () => "This amount is below the least the vault takes in one deposit (its minimum shield). Deposit more at once.",
  AmountTooLarge: () => "This amount is too large for one note.",
  BadCiphertextLength: () => "A note's encrypted data is not the length the vault takes: this transaction was not built by the stealth SDK.",
  PreVerificationGasTooHigh: () =>
    "The bundler asked more gas for this operation than the vault allows (MAX_PRE_VERIFICATION_GAS). Nothing was spent: try again, or with another bundler.",
  GasFeeAboveCeiling: () => "Gas is too expensive for a private operation right now. Try again later.",
  GasFeeBelowCost: () => "The gas fee in the proof is below the operation's maximum cost.",
  UnknownRoot: () => "The vault no longer knows the note tree this was proven against (more than an hour passed). Refresh and try again.",
  NullifierAlreadySpent: () => "A note this would spend is already spent. Refresh and try again.",
  EntriesArePaused: () => "Deposits into the private balance are paused right now. Private balances stay spendable.",
  EnforcedPause: () => "The vault is paused right now: private spends and payouts wait until it resumes.",
  TokenNotListed: () => "The vault does not list this token.",
  NoSuchExit: () => "No exit with this id waits to be paid: it may already be paid.",
  ExitNotDue: () => "This exit is still waiting its 24 hours.",
  ExitIsStopped: () => "The guardian has stopped this exit. It is released when the stop ends (7 days at most), or earlier if resumed.",
  ExitNotStopped: () => "This exit is not stopped.",
  ExitAlreadyStopped: () => "This exit was already stopped once: a stop cannot be renewed.",
  SwapsArePaused: () => "Private swaps are paused right now.",
  SwapTooLarge: () => "This swap is above the most BNB one private swap may take.",
  OutputBelowMinimum: () => "The pool would pay less than the minimum this swap accepts: it was refunded.",
  SwapNotExpired: () => "This swap can be refunded only after its deadline.",
  NoSuchSwap: () => "No swap with this id waits: it was settled or refunded.",
};

const FACTORY_TEXT: Record<string, (args: readonly unknown[]) => string> = {
  AlreadyShielded: () => "This deposit is already in the private balance.",
  NotEnough: () => "Less than the deposit needs has arrived so far. Send the rest, or refund it after its deadline.",
  NotYet: (a) => `Not refundable yet: what arrived can go back after ${when(a[0])}.`,
  NothingToRefund: () => "Nothing waits at the deposit address.",
  TransferFailed: () => "The refund address did not accept the funds.",
  EnforcedPause: () => "Deposits are paused right now. What arrived waits at its address until they resume.",
  AmountOutOfRange: () => "This deposit is above what the factory takes now. It can be refunded after its deadline.",
  WrongCiphertext: () => "The saved note does not match this deposit.",
  NoRefundAddress: () => "This deposit has no refund address: the factory neither completes nor refunds it.",
  // The vault refuses the note the factory would shield.
  AmountBelowMinimum: () => "This deposit is below the vault's minimum shield: it never completes, and is refunded after its deadline.",
  EntriesArePaused: () => "Deposits into the private balance are paused right now. What arrived waits at its address until they resume.",
};

const BRIDGE_TEXT: Record<string, (args: readonly unknown[]) => string> = {
  WrongOwner: () => "This perps account is not the owner of this transfer: its key gives another owner hash.",
  NoOwner: () => "This transfer names no owner.",
  BadAmount: () => "This transfer's amount is out of range, or below the vault's minimum shield.",
  Listed: () => "The vault takes this asset: it becomes a private note, not a transfer to the perps account.",
  NotOwner: () => "Only the perps account itself can take this out.",
  NotYet: (a) => `Not possible yet: wait until after ${when(a[0])}.`,
  Expired: () => "This transfer's deadline has passed.",
  TooFar: () => "This transfer's deadline is too far ahead.",
  NothingThere: () => "Nothing of this asset waits at the transfer's address.",
  EnforcedPause: () => "Perps transfers are paused right now. Funds wait at their addresses until they resume.",
};

const TEXTS: Record<RefusingContract, Record<string, (args: readonly unknown[]) => string>> = {
  vault: VAULT_TEXT,
  depositFactory: FACTORY_TEXT,
  perpsBridge: BRIDGE_TEXT,
};

/** Error names and selectors of the ABIs the SDK carries, for messages that give only one of them. */
function errorsOf(abis: readonly Abi[]): { name: string; selector: string }[] {
  const out: { name: string; selector: string }[] = [];
  for (const abi of abis) {
    for (const item of abi) {
      if (item.type !== "error") continue;
      const e = item as { name: string; inputs: readonly { type: string }[] };
      out.push({ name: e.name, selector: toFunctionSelector(`${e.name}(${e.inputs.map((i) => i.type).join(",")})`).slice(2) });
    }
  }
  return out;
}

let known: { name: string; selector: string }[] | undefined;

/**
 * The name of the contract error `e` carries, and its decoded arguments when viem decoded it: from a decoded revert,
 * or else from a name or selector of the SDK's ABIs in the message of `e` or of an error it wraps.
 */
export function revertedError(e: unknown): { name: string; args: readonly unknown[] } | undefined {
  if (e instanceof BaseError) {
    const reverted = e.walk((x) => x instanceof ContractFunctionRevertedError) as ContractFunctionRevertedError | null;
    if (reverted?.data?.errorName) return { name: reverted.data.errorName, args: reverted.data.args ?? [] };
  }
  known ??= errorsOf([privateVaultAbi, depositFactoryAbi, perpsBridgeAbi, venueAdapterAbi]);
  for (let x = e, depth = 0; x !== undefined && x !== null && depth < 8; x = (x as { cause?: unknown }).cause, depth++) {
    const o = x as { message?: unknown; details?: unknown; shortMessage?: unknown; data?: unknown };
    const parts = typeof x === "string" ? [x] : [o.message, o.details, o.shortMessage, typeof o.data === "string" ? o.data : undefined];
    const text = parts.filter((t): t is string => typeof t === "string").join(" ");
    for (const k of known) {
      if (new RegExp(`\\b${k.name}\\(`).test(text) || new RegExp(`0x${k.selector}`, "i").test(text)) return { name: k.name, args: [] };
    }
  }
  return undefined;
}

/** What to tell the user about `contract` refusing with the error `e` carries; undefined for any other error. */
export function contractErrorText(e: unknown, contract: RefusingContract): string | undefined {
  const found = revertedError(e);
  if (!found) return undefined;
  return TEXTS[contract][found.name]?.(found.args);
}

/** `e`, or an Error with its plain words (and `e` as its cause) when it is a refusal `contractErrorText` knows. */
export function explainContractError(e: unknown, contract: RefusingContract): unknown {
  const text = contractErrorText(e, contract);
  return text === undefined ? e : new Error(text, { cause: e });
}

/**
 * A private spend whose operation was handed to the bundler, and then failed in a way that leaves its outcome unknown:
 * the vault's events show every note it spends as spent now (or could not be read), so it most likely landed, or
 * another operation of the same wallet spent those notes. The SDK builds, signs and sends nothing more for it: an app
 * shows it as pending, and reads the balance and the history again until it shows up.
 */
export class SpendOutcomeUnknown extends Error {
  constructor(
    message = "This operation was sent and its notes are spent now: it most likely went through, and shows in your history once the events catch up.",
    options?: { cause?: unknown },
  ) {
    super(message, options);
    this.name = "SpendOutcomeUnknown";
  }
}

/** Whether `e` is a `SpendOutcomeUnknown`, also one that crossed a realm or a worker (by its name). */
export function isSpendOutcomeUnknown(e: unknown): boolean {
  return e instanceof SpendOutcomeUnknown || (e instanceof Error && e.name === "SpendOutcomeUnknown");
}
