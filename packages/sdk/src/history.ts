import type { Address, Hex } from "viem";
import type { SpendMemo } from "./encryption.js";
import type { VaultLog } from "./events.js";
import { exitFeeOf } from "./fees.js";
import type { PaymentReceipt } from "./payment.js";

/** One of our notes, where it was created and how. */
export interface OwnedEvent {
  block: bigint;
  logIndex: number;
  txHash: Hex;
  /** The note's amount, in its asset's base units. */
  amount: bigint;
  /** The note's asset: 0n for BNB, otherwise the token's address as a bigint. Missing: BNB. */
  asset?: bigint;
  nullifier: bigint;
  /** "shield": a public asset shielded (see `shieldedBy`); "transact": a private transaction; "swap": a swap's end. */
  source: "shield" | "transact" | "swap";
  /** Who called shield: the user, or someone paying their private address. */
  shieldedBy?: Address;
  /** For a swap's note: the swap's id. */
  swapId?: bigint;
}

/** The memo found in one of our change notes, and where the note it describes sits. */
export interface SpendRecord {
  txHash: Hex;
  memo: SpendMemo;
  /** For a private send: the leaf index of the recipient's note. */
  sentIndex?: number;
  /** The asset of the change note carrying the memo, which is the asset of what was sent. Missing: BNB. */
  asset?: bigint;
}

/**
 * `shielded`: a public asset moved into a note. `received`: a note someone sent privately. `sent`: a private send to a
 * registered address. `unshielded`: an exit to a public address (see `exit` for whether it was paid). `gas`: a spend
 * that only paid its gas, such as merging notes. `link`: a payment link created (a private send to the link's own key,
 * see link.ts). `paid`: a private send to someone's private address (see private-address.ts). `inbox`: a payment to
 * the user's own private address, waiting there; `collected`: such payments moved into the user's balance. The client
 * sets these two, from the private address's own notes. `trade`: a private swap (see `swap` for whether it went through
 * or is still waiting for its refund). `refund`: a private swap that gave its input back.
 */
export type HistoryKind = "shielded" | "received" | "sent" | "unshielded" | "gas" | "link" | "paid" | "inbox" | "collected" | "trade" | "refund";

/**
 * Where an exit stands: `paid` to its recipient; `held` until `payableAt` (an exit above the vault's large-exit
 * threshold, or above a token's window cap, waits 24 hours); `pending` due but not paid yet (anyone can call
 * `releaseExit`); `stopped` by the guardian, until `stoppedUntil` at most (see EXIT_STOP_LIMIT_SECONDS).
 */
export type ExitState = "paid" | "held" | "pending" | "stopped";

/**
 * PrivateVault.STOP_LIMIT: the longest the guardian can stop an exit, once. The vault's `exits(id)` gives the stop's end
 * as `stoppedUntil` and `ExitStopped(exitId, until)` announces it: the exit is stopped while the chain's time is before
 * it, unless the guardian resumes it earlier (`ExitResumed`), and is then released: it can be paid from its `payableAt`.
 */
export const EXIT_STOP_LIMIT_SECONDS = 7 * 24 * 60 * 60;

export interface ExitInfo {
  /** The exit's id: its transaction's first nullifier. */
  id: bigint;
  /** What leaves: 0n for BNB, otherwise the token's address as a bigint. */
  asset: bigint;
  recipient: Address;
  /** What the recipient receives, after the exit fee, in the asset's base units. */
  amount: bigint;
  exitFee: bigint;
  /** Unix time (seconds) from which it can be paid. */
  payableAt: number;
  state: ExitState;
  /**
   * While `stopped`: the Unix time (seconds) the guardian's stop ends, after which the exit is released and can be paid
   * (from `payableAt`). Unset otherwise.
   */
  stoppedUntil?: number;
}

/**
 * Where a private swap stands: `settled`, with `out` in its note; `refunded`, its whole input back in a note; `pending`, recorded
 * with no end yet: its execution ran out of gas, and after `deadline` anyone can refund it.
 */
export type SwapState = "settled" | "refunded" | "pending";

export interface SwapInfo {
  /** The swap's id: its transaction's first nullifier. */
  id: bigint;
  assetIn: bigint;
  /** What left the notes for the swap, before the exit fee. */
  amountIn: bigint;
  assetOut: bigint;
  minOut: bigint;
  /** Unix seconds. */
  deadline: number;
  state: SwapState;
  /** What came back, when settled. */
  out?: bigint;
  /** The exit fee, in `assetIn`, when settled. A refund pays none. */
  fee: bigint;
}

export interface HistoryEntry {
  kind: HistoryKind;
  txHash: Hex;
  block: bigint;
  logIndex: number;
  /**
   * The asset the entry is about: 0n for BNB, otherwise the token's address as a bigint. A token operation spends a
   * BNB note for its gas too; that BNB shows in `gasFee`, not in `amount`.
   */
  asset: bigint;
  /**
   * What came in (positive) or went out (negative) in `asset`, change netted: for a spend, what reached the recipient
   * plus the exit fee, and, for BNB, the gas fee.
   */
  amount: bigint;
  /** Whom a spend paid (the private recipient, or the exit's address), from its memo or its exit. */
  to?: Address;
  /** For a private send: what proves it to a third party (see payment.ts). */
  receipt?: PaymentReceipt;
  /** What reached the recipient, in `asset`: the note of a private send, or an exit after its fee. */
  paid?: bigint;
  /** The spend's gas fee, in wei of BNB. */
  gasFee?: bigint;
  /** The exit fee, for an exit, in `asset`. */
  exitFee?: bigint;
  /** For an exit: its id, asset, recipient, amount and state. */
  exit?: ExitInfo;
  /** For a payment link: the nonce its key is derived from, with the link seed (see link.ts). */
  linkNonce?: Hex;
  /** For a payment to the user's private address: how the payer paid (public BNB shielded, or privately). */
  via?: "shielded" | "received";
  /** For a private swap: its two sides, and where it stands. */
  swap?: SwapInfo;
}

const position = (e: VaultLog) => [e.blockNumber, e.logIndex] as const;
const later = (a: VaultLog, b: VaultLog) => {
  const [ab, al] = position(a);
  const [bb, bl] = position(b);
  return ab === bb ? al > bl : ab > bb;
};

/** The asset of an exit event: a TokenExitCreated names its token; an ExitCreated is BNB. */
const exitAsset = (e: VaultLog): bigint => (e.kind === "TokenExitCreated" || e.kind === "TokenExitPaid" ? BigInt(e.args.token as string) : 0n);

/**
 * The state of every exit in `created` (ExitCreated and TokenExitCreated events), from the ExitPaid, TokenExitPaid,
 * ExitStopped and ExitResumed events, at `now` (Unix seconds), as the vault decides it: an exit is stopped while `now` is
 * before its stop's `until` and no resume came after the stop; once the stop ends it is released, held until its
 * `payableAt` or pending. An exit paying nothing out (a spend that only paid gas) gets none.
 */
export function exitStates(p: { created: VaultLog[]; paid: VaultLog[]; stops: VaultLog[]; now: number }): Map<bigint, ExitInfo> {
  const paid = new Set(p.paid.map((e) => e.args.exitId as bigint));
  const lastStop = new Map<bigint, VaultLog>();
  for (const e of p.stops) {
    const id = e.args.exitId as bigint;
    const prev = lastStop.get(id);
    if (!prev || later(e, prev)) lastStop.set(id, e);
  }
  const out = new Map<bigint, ExitInfo>();
  for (const e of p.created) {
    const amount = e.args.amount as bigint;
    if (amount === 0n) continue;
    const id = e.args.exitId as bigint;
    const payableAt = Number(e.args.payableAt as bigint);
    const stop = lastStop.get(id);
    // A stop with no end given is held as stopped: the vault's event always carries one.
    const until = stop?.kind === "ExitStopped" ? (stop.args.until === undefined ? Infinity : Number(stop.args.until as bigint)) : undefined;
    const stopped = until !== undefined && p.now < until;
    const state: ExitState = paid.has(id) ? "paid" : stopped ? "stopped" : payableAt > p.now ? "held" : "pending";
    out.set(id, {
      id,
      asset: exitAsset(e),
      recipient: e.args.recipient as Address,
      amount,
      exitFee: e.args.exitFee as bigint,
      payableAt,
      state,
      ...(state === "stopped" && Number.isFinite(until) && { stoppedUntil: until }),
    });
  }
  return out;
}

/**
 * Our history from our own notes: every note we received, and every transaction that spent some of them. A spend is
 * matched to its ExitCreated or TokenExitCreated by its first nullifier (bundles can mix several users' operations in
 * one transaction), which gives its gas fee and, for an unshield, the exit. A spend without an exit is told apart by
 * the memo in its change note. Amounts are netted per asset: an entry is about the token when the transaction moved
 * one of our token notes, and about BNB otherwise. `now` (Unix seconds) decides whether an exit not paid yet is still
 * held. Newest first.
 */
export function buildHistory(p: {
  owned: OwnedEvent[];
  spent: VaultLog[];
  /** ExitCreated and TokenExitCreated events. */
  exits: VaultLog[];
  /** ExitPaid and TokenExitPaid events. */
  exitsPaid?: VaultLog[];
  /** ExitStopped and ExitResumed events. */
  exitStops?: VaultLog[];
  records?: SpendRecord[];
  now?: number;
  /** SwapRecorded events. */
  swapsRecorded?: VaultLog[];
  /** SwapSettled and SwapRefunded events. */
  swapEnds?: VaultLog[];
}): HistoryEntry[] {
  const swapOf = new Map((p.swapsRecorded ?? []).map((e) => [e.args.id as bigint, e]));
  const swapEndOf = new Map((p.swapEnds ?? []).map((e) => [e.args.id as bigint, e]));
  const swapInfo = (e: VaultLog): SwapInfo => {
    const id = e.args.id as bigint;
    const end = swapEndOf.get(id);
    const settled = end?.kind === "SwapSettled";
    const amountIn = e.args.amountIn as bigint;
    return {
      id,
      assetIn: BigInt(e.args.assetIn as string),
      amountIn,
      assetOut: BigInt(e.args.assetOut as string),
      minOut: e.args.minOut as bigint,
      deadline: Number(e.args.deadline),
      state: settled ? "settled" : end ? "refunded" : "pending",
      ...(settled ? { out: end.args.out as bigint } : {}),
      fee: settled ? exitFeeOf(amountIn).fee : 0n,
    };
  };
  const recordOf = new Map((p.records ?? []).map((r) => [r.txHash, r]));
  const spendOf = new Map(p.spent.map((e) => [e.args.nullifier as bigint, e]));
  const createdOf = new Map(p.exits.map((e) => [e.args.exitId as bigint, e]));
  const states = exitStates({
    created: p.exits,
    paid: p.exitsPaid ?? [],
    stops: p.exitStops ?? [],
    now: p.now ?? Math.floor(Date.now() / 1000),
  });

  interface Tx {
    txHash: Hex;
    block: bigint;
    logIndex: number;
    /** Per asset: what our notes created here hold, and what our notes spent here held. */
    in: Map<bigint, bigint>;
    out: Map<bigint, bigint>;
    nullifiers: bigint[];
    sources: OwnedEvent[];
  }
  const txs = new Map<string, Tx>();
  const tx = (txHash: Hex, block: bigint, logIndex: number) => {
    let t = txs.get(txHash);
    if (!t) txs.set(txHash, (t = { txHash, block, logIndex, in: new Map(), out: new Map(), nullifiers: [], sources: [] }));
    if (logIndex < t.logIndex) t.logIndex = logIndex;
    return t;
  };
  const add = (m: Map<bigint, bigint>, asset: bigint, v: bigint) => m.set(asset, (m.get(asset) ?? 0n) + v);

  for (const n of p.owned) {
    const asset = n.asset ?? 0n;
    const created = tx(n.txHash, n.block, n.logIndex);
    add(created.in, asset, n.amount);
    created.sources.push(n);
    const spend = spendOf.get(n.nullifier);
    if (spend) {
      const s = tx(spend.transactionHash, spend.blockNumber, spend.logIndex);
      add(s.out, asset, n.amount);
      s.nullifiers.push(n.nullifier);
    }
  }

  const entries: HistoryEntry[] = [];
  for (const t of txs.values()) {
    const assets = [...new Set([...t.in.keys(), ...t.out.keys()])];
    const asset = assets.find((a) => a !== 0n) ?? 0n;
    const amount = (t.in.get(asset) ?? 0n) - (t.out.get(asset) ?? 0n);
    const entry: HistoryEntry = { kind: "received", txHash: t.txHash, block: t.block, logIndex: t.logIndex, asset, amount };
    if (t.nullifiers.length === 0) {
      if (t.sources[0]!.source === "shield") entry.kind = "shielded";
      // A swap's note in a transaction that spent none of ours: anyone's late refund of a swap whose execution never ended.
      // A settled one was someone else's swap paid to this wallet: anyone can name a note for a public view key.
      const id = t.sources[0]!.source === "swap" ? t.sources[0]!.swapId! : undefined;
      const late = id !== undefined && swapEndOf.get(id)?.kind === "SwapRefunded" ? swapOf.get(id) : undefined;
      if (late) {
        entry.kind = "refund";
        entry.swap = swapInfo(late);
      }
      entries.push(entry);
      continue;
    }

    const recorded = t.nullifiers.map((nf) => swapOf.get(nf)).find(Boolean);
    if (recorded) {
      const swap = swapInfo(recorded);
      entry.swap = swap;
      // A refund in this same transaction brought the input back; a late one comes as an entry of its own.
      entry.kind = swap.state === "refunded" && swapEndOf.get(swap.id)?.transactionHash === t.txHash ? "refund" : "trade";
      // What BNB our notes lost here, less what the swap took or brought, is the gas.
      const native = (t.in.get(0n) ?? 0n) - (t.out.get(0n) ?? 0n);
      const took = swap.assetIn === 0n && entry.kind === "trade" ? swap.amountIn : 0n;
      const brought = swap.assetOut === 0n && swap.state === "settled" ? swap.out! : 0n;
      entry.gasFee = brought - native - took;
      entries.push(entry);
      continue;
    }

    const created = t.nullifiers.map((nf) => createdOf.get(nf)).find(Boolean);
    if (created) entry.gasFee = created.args.gasFee as bigint;
    const exit = created ? states.get(created.args.exitId as bigint) : undefined;
    const record = recordOf.get(t.txHash);
    if (exit) {
      entry.kind = "unshielded";
      entry.to = exit.recipient;
      entry.paid = exit.amount;
      entry.exitFee = exit.exitFee;
      entry.exit = exit;
    } else if (record && record.memo.kind === "link") {
      entry.kind = "link";
      entry.to = record.memo.to;
      entry.linkNonce = record.memo.nonce;
      entry.paid = record.memo.shares;
    } else if (record && record.memo.kind === "paid") {
      entry.kind = "paid";
      entry.to = record.memo.to;
      entry.paid = record.memo.shares;
    } else if (record && record.memo.kind === "sent") {
      entry.kind = "sent";
      entry.to = record.memo.to;
      entry.paid = record.memo.shares;
      if (record.sentIndex !== undefined) {
        const { to, rho, r, shares } = record.memo;
        entry.receipt = { txHash: t.txHash, index: record.sentIndex, to, rho, r, shares, ...(record.asset ? { asset: record.asset } : {}) };
      }
    } else if (asset === 0n) {
      // No exit and no memo naming a recipient: only the gas left the notes (merging notes, or moving them between
      // the user's own keys), or a send without a memo when more did.
      entry.kind = -entry.amount <= (entry.gasFee ?? 0n) ? "gas" : "sent";
    } else {
      // A token operation pays its gas in BNB: when none of the token left, it only paid gas.
      entry.kind = entry.amount === 0n ? "gas" : "sent";
    }
    entries.push(entry);
  }
  return entries.sort((a, b) => (a.block === b.block ? b.logIndex - a.logIndex : a.block > b.block ? -1 : 1));
}
