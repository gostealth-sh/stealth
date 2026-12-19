import { describe, expect, it } from "vitest";
import { zeroAddress, type Address, type Hex } from "viem";
import { readFileSync } from "node:fs";
import { privateVaultAbi } from "../src/abi.js";
import { buildHistory, EXIT_STOP_LIMIT_SECONDS, exitStates, type OwnedEvent } from "../src/history.js";
import type { VaultLog } from "../src/events.js";
import { at } from "./helpers.js";

const ME: Address = "0x00000000000000000000000000000000000000bb";
const DAVE: Address = "0x00000000000000000000000000000000000000dd";
const h = (n: number) => `0x${n.toString(16).padStart(64, "0")}` as Hex;
const NOW = 1_800_000_000;

const note = (tx: number, amount: bigint, nf: bigint, source: OwnedEvent["source"], shieldedBy?: Address): OwnedEvent => ({
  block: BigInt(tx),
  logIndex: 1,
  txHash: h(tx),
  amount,
  nullifier: nf,
  source,
  shieldedBy,
});
const log = (kind: VaultLog["kind"], tx: number, args: Record<string, unknown>, logIndex = 0): VaultLog => ({
  kind,
  blockNumber: BigInt(tx),
  logIndex,
  transactionHash: h(tx),
  args,
});
const created = (tx: number, exitId: bigint, recipient: Address, amount: bigint, exitFee: bigint, gasFee: bigint, payableAt = NOW - 100) =>
  log("ExitCreated", tx, { exitId, recipient, amount, exitFee, gasFee, payableAt: BigInt(payableAt) });

describe("buildHistory, private swaps", () => {
  const TOKEN: Address = "0x0000000000000000000000000000000000007e57";
  const T = BigInt(TOKEN);
  const recorded = (tx: number, id: bigint, assetIn: Address, amountIn: bigint, assetOut: Address) =>
    log("SwapRecorded", tx, { id, assetIn, assetOut, amountIn, minOut: 1n, deadline: BigInt(NOW + 600), ciphertext: "0x" });
  const swapNote = (tx: number, amount: bigint, nf: bigint, asset: bigint, swapId: bigint): OwnedEvent => ({ ...note(tx, amount, nf, "swap"), asset, swapId });
  const change = (tx: number, amount: bigint, nf: bigint, asset = 0n): OwnedEvent => ({ ...note(tx, amount, nf, "transact"), asset });

  it("shows a settled buy as a trade: what came in, what went out, the fee and the gas", () => {
    const owned = [note(1, 1000n, 11n, "shield", ME), change(2, 880n, 12n), swapNote(2, 5000n, 13n, T, 11n)];
    const entry = at(buildHistory({
      owned,
      spent: [log("NullifierSpent", 2, { nullifier: 11n })],
      exits: [],
      now: NOW,
      swapsRecorded: [recorded(2, 11n, zeroAddress, 100n, TOKEN)],
      swapEnds: [log("SwapSettled", 2, { id: 11n, index: 8n, assetOut: TOKEN, out: 5000n }, 9)],
    }), 0);
    expect(entry.kind).toBe("trade");
    expect(entry.asset).toBe(T);
    expect(entry.amount).toBe(5000n);
    expect(entry.gasFee).toBe(20n);
    expect(entry.swap).toMatchObject({ id: 11n, state: "settled", assetIn: 0n, amountIn: 100n, assetOut: T, out: 5000n, fee: 1n });
  });

  it("shows a settled sale as a trade: the token out, BNB in, the gas from a BNB note", () => {
    const owned = [
      note(1, 50n, 11n, "shield", ME),
      { ...note(1, 1000n, 12n, "shield", ME), asset: T, logIndex: 2 },
      change(2, 30n, 13n),
      change(2, 900n, 14n, T),
      swapNote(2, 95n, 15n, 0n, 12n),
    ];
    const entry = at(buildHistory({
      owned,
      spent: [log("NullifierSpent", 2, { nullifier: 12n }), log("NullifierSpent", 2, { nullifier: 11n }, 1)],
      exits: [],
      now: NOW,
      swapsRecorded: [recorded(2, 12n, TOKEN, 100n, zeroAddress)],
      swapEnds: [log("SwapSettled", 2, { id: 12n, index: 8n, assetOut: zeroAddress, out: 95n }, 9)],
    }), 0);
    expect(entry.kind).toBe("trade");
    expect(entry.asset).toBe(T);
    expect(entry.amount).toBe(-100n);
    expect(entry.gasFee).toBe(20n);
    expect(entry.swap).toMatchObject({ state: "settled", out: 95n, fee: 1n });
  });

  it("shows a refund in the same transaction as a refund: only the gas is gone, and no fee", () => {
    const owned = [note(1, 1000n, 11n, "shield", ME), change(2, 880n, 12n), swapNote(2, 100n, 13n, 0n, 11n)];
    const entry = at(buildHistory({
      owned,
      spent: [log("NullifierSpent", 2, { nullifier: 11n })],
      exits: [],
      now: NOW,
      swapsRecorded: [recorded(2, 11n, zeroAddress, 100n, TOKEN)],
      swapEnds: [log("SwapRefunded", 2, { id: 11n, index: 8n, assetIn: zeroAddress, amountIn: 100n }, 9)],
    }), 0);
    expect(entry.kind).toBe("refund");
    expect(entry.gasFee).toBe(20n);
    expect(entry.amount).toBe(-20n);
    expect(entry.swap).toMatchObject({ state: "refunded", fee: 0n });
    expect(entry.swap?.out).toBeUndefined();
  });

  it("shows a swap with no end yet as a trade still pending", () => {
    const owned = [note(1, 1000n, 11n, "shield", ME), change(2, 880n, 12n)];
    const entry = at(buildHistory({
      owned,
      spent: [log("NullifierSpent", 2, { nullifier: 11n })],
      exits: [],
      now: NOW,
      swapsRecorded: [recorded(2, 11n, zeroAddress, 100n, TOKEN)],
      swapEnds: [],
    }), 0);
    expect(entry.kind).toBe("trade");
    expect(entry.swap).toMatchObject({ state: "pending", deadline: NOW + 600, fee: 0n });
    expect(entry.gasFee).toBe(20n);
  });

  // Anyone can swap into a stub and a ciphertext made for someone else, whose keys are public.
  it("shows a note someone else's swap sent here as received, never as a refund", () => {
    const owned = [swapNote(3, 5000n, 13n, T, 77n)];
    const entry = at(buildHistory({
      owned,
      spent: [],
      exits: [],
      now: NOW,
      swapsRecorded: [recorded(3, 77n, zeroAddress, 100n, TOKEN)],
      swapEnds: [log("SwapSettled", 3, { id: 77n, index: 8n, assetOut: TOKEN, out: 5000n })],
    }), 0);
    expect(entry.kind).toBe("received");
    expect(entry.amount).toBe(5000n);
  });

  it("shows a late refund as an entry of its own, and its swap as ended", () => {
    const owned = [note(1, 1000n, 11n, "shield", ME), change(2, 880n, 12n), swapNote(3, 100n, 13n, 0n, 11n)];
    const entries = buildHistory({
      owned,
      spent: [log("NullifierSpent", 2, { nullifier: 11n })],
      exits: [],
      now: NOW,
      swapsRecorded: [recorded(2, 11n, zeroAddress, 100n, TOKEN)],
      swapEnds: [log("SwapRefunded", 3, { id: 11n, index: 8n, assetIn: zeroAddress, amountIn: 100n })],
    });
    expect(entries.map((e) => [Number(e.block), e.kind, e.amount, e.swap?.state])).toEqual([
      [3, "refund", 100n, "refunded"],
      [2, "trade", -120n, "refunded"],
      [1, "shielded", 1000n, undefined],
    ]);
  });
});

describe("buildHistory", () => {
  it("classifies shields, receipts, sends, unshields and gas-only spends, and nets change against spends", () => {
    const owned = [
      note(1, 1000n, 11n, "shield", ME), // public BNB shielded
      note(2, 200n, 12n, "transact"), // received privately
      note(3, 790n, 13n, "transact"), // change of the send in tx 3
      note(4, 485n, 14n, "transact"), // change of the unshield in tx 4
      note(5, 480n, 15n, "transact"), // change of the merge in tx 5
    ];
    const spent = [
      log("NullifierSpent", 3, { nullifier: 11n }), // send 200 of 1000, gas 10
      log("NullifierSpent", 4, { nullifier: 13n }), // unshield 300 of 790: fee 3, net 297, gas 5
      log("NullifierSpent", 5, { nullifier: 14n }), // merge: only gas
    ];
    const exits = [created(3, 11n, zeroAddress, 0n, 0n, 10n), created(4, 13n, DAVE, 297n, 3n, 5n), created(5, 14n, zeroAddress, 0n, 0n, 5n)];
    const exitsPaid = [log("ExitPaid", 4, { exitId: 13n, recipient: DAVE, amount: 297n }, 1)];
    const records = [{ txHash: h(3), memo: { kind: "sent" as const, to: DAVE, rho: 7n, r: 8n, shares: 200n }, sentIndex: 4 }];

    const entries = buildHistory({ owned, spent, exits, exitsPaid, records, now: NOW });
    expect(entries.every((e) => e.asset === 0n)).toBe(true);
    expect(entries.map((e) => [Number(e.block), e.kind, e.amount, e.gasFee])).toEqual([
      [5, "gas", -5n, 5n],
      [4, "unshielded", -305n, 5n],
      [3, "sent", -210n, 10n],
      [2, "received", 200n, undefined],
      [1, "shielded", 1000n, undefined],
    ]);
    const sent = entries.find((e) => e.kind === "sent")!;
    expect(sent.to).toBe(DAVE);
    expect(sent.paid).toBe(200n);
    expect(sent.receipt).toEqual({ txHash: h(3), index: 4, to: DAVE, rho: 7n, r: 8n, shares: 200n });
    const unshielded = entries.find((e) => e.kind === "unshielded")!;
    expect(unshielded).toMatchObject({ to: DAVE, paid: 297n, exitFee: 3n });
    expect(unshielded.exit).toMatchObject({ id: 13n, asset: 0n, recipient: DAVE, amount: 297n, state: "paid" });
    expect(unshielded.receipt).toBeUndefined();
    expect(entries.find((e) => e.kind === "received")!.to).toBeUndefined();
  });
});

describe("buildHistory with tokens", () => {
  const TOKEN = 0x7e57n;
  const TOKEN_ADDRESS = "0x0000000000000000000000000000000000007e57";
  const tokenNote = (tx: number, amount: bigint, nf: bigint, source: OwnedEvent["source"]) => ({ ...note(tx, amount, nf, source), asset: TOKEN });

  it("nets the token and the BNB of a token operation apart: the token in `amount`, the BNB in `gasFee`", () => {
    const owned = [
      note(1, 1000n, 11n, "shield", ME), // BNB shielded
      tokenNote(2, 5000n, 21n, "shield"), // token shielded
      tokenNote(3, 3000n, 22n, "transact"), // token change of the send in tx 3
      note(3, 990n, 12n, "transact"), // BNB fee change of tx 3
      tokenNote(4, 1000n, 23n, "transact"), // token change of the unshield in tx 4
      note(4, 980n, 13n, "transact"), // BNB fee change of tx 4
      tokenNote(5, 700n, 24n, "transact"), // a token note received privately
    ];
    const spent = [
      log("NullifierSpent", 3, { nullifier: 21n }), // send 2000 of the token, gas 10 from the BNB note
      log("NullifierSpent", 3, { nullifier: 11n }, 1),
      log("NullifierSpent", 4, { nullifier: 22n }), // unshield 2000: fee 20, net 1980, gas 10, held
      log("NullifierSpent", 4, { nullifier: 12n }, 1),
    ];
    const exits = [
      created(3, 21n, zeroAddress, 0n, 0n, 10n),
      log("TokenExitCreated", 4, { exitId: 22n, token: TOKEN_ADDRESS, recipient: DAVE, amount: 1980n, exitFee: 20n, gasFee: 10n, payableAt: BigInt(NOW + 3600) }),
    ];
    const records = [{ txHash: h(3), memo: { kind: "sent" as const, to: DAVE, rho: 7n, r: 8n, shares: 2000n }, sentIndex: 6, asset: TOKEN }];

    const entries = buildHistory({ owned, spent, exits, records, now: NOW });
    expect(entries.map((e) => [Number(e.block), e.kind, e.asset, e.amount, e.gasFee])).toEqual([
      [5, "received", TOKEN, 700n, undefined],
      [4, "unshielded", TOKEN, -2000n, 10n],
      [3, "sent", TOKEN, -2000n, 10n],
      [2, "shielded", TOKEN, 5000n, undefined],
      [1, "shielded", 0n, 1000n, undefined],
    ]);
    const sent = entries.find((e) => e.kind === "sent")!;
    expect(sent.receipt).toEqual({ txHash: h(3), index: 6, to: DAVE, rho: 7n, r: 8n, shares: 2000n, asset: TOKEN });
    expect(entries.find((e) => e.kind === "unshielded")!.exit).toMatchObject({ id: 22n, asset: TOKEN, amount: 1980n, exitFee: 20n, state: "held" });
  });

  it("follows a token exit's payment, stop and resume like a BNB one", () => {
    const tokenExit = (id: bigint, payableAt: number) =>
      log("TokenExitCreated", Number(id), { exitId: id, token: TOKEN_ADDRESS, recipient: DAVE, amount: 10n, exitFee: 1n, gasFee: 1n, payableAt: BigInt(payableAt) });
    const states = exitStates({
      created: [tokenExit(1n, NOW - 1), tokenExit(2n, NOW + 10), tokenExit(3n, NOW + 10)],
      paid: [log("TokenExitPaid", 1, { exitId: 1n, token: TOKEN_ADDRESS })],
      stops: [log("ExitStopped", 9, { exitId: 3n, until: BigInt(NOW + EXIT_STOP_LIMIT_SECONDS) })],
      now: NOW,
    });
    expect([1n, 2n, 3n].map((id) => states.get(id)!.state)).toEqual(["paid", "held", "stopped"]);
    expect(states.get(3n)!.stoppedUntil).toBe(NOW + EXIT_STOP_LIMIT_SECONDS);
    expect(states.get(1n)!.asset).toBe(TOKEN);
  });
});

describe("exit states", () => {
  it("are paid, held until payableAt, pending once due, or stopped by the guardian until resumed or the stop's end", () => {
    const states = exitStates({
      created: [
        created(1, 1n, DAVE, 10n, 1n, 1n),
        created(2, 2n, DAVE, 10n, 1n, 1n, NOW + 3600),
        created(3, 3n, DAVE, 10n, 1n, 1n),
        created(4, 4n, DAVE, 10n, 1n, 1n, NOW + 3600),
        created(5, 5n, DAVE, 10n, 1n, 1n, NOW + 3600),
        created(6, 6n, zeroAddress, 0n, 0n, 1n),
      ],
      paid: [log("ExitPaid", 1, { exitId: 1n }, 1)],
      stops: [
        log("ExitStopped", 7, { exitId: 4n, until: BigInt(NOW + 100) }),
        log("ExitStopped", 7, { exitId: 5n, until: BigInt(NOW + 100) }),
        log("ExitResumed", 8, { exitId: 5n }),
      ],
      now: NOW,
    });
    expect([1n, 2n, 3n, 4n, 5n].map((id) => states.get(id)!.state)).toEqual(["paid", "held", "pending", "stopped", "held"]);
    expect(states.get(4n)!.stoppedUntil).toBe(NOW + 100);
    expect(states.get(5n)!.stoppedUntil).toBeUndefined();
    // A spend that only paid gas is no exit.
    expect(states.has(6n)).toBe(false);
  });

  it("are released when the guardian's stop ends: stopped while now < stoppedUntil, then held or pending as before", () => {
    const stopAt = NOW - 1000;
    const ending = (now: number) =>
      exitStates({
        created: [created(1, 1n, DAVE, 10n, 1n, 1n, NOW - 2000), created(2, 2n, DAVE, 10n, 1n, 1n, NOW + 30 * 24 * 3600)],
        paid: [],
        stops: [log("ExitStopped", 3, { exitId: 1n, until: BigInt(stopAt + EXIT_STOP_LIMIT_SECONDS) }), log("ExitStopped", 3, { exitId: 2n, until: BigInt(stopAt + EXIT_STOP_LIMIT_SECONDS) })],
        now,
      });
    const end = stopAt + EXIT_STOP_LIMIT_SECONDS;
    expect([...ending(end - 1).values()].map((e) => e.state)).toEqual(["stopped", "stopped"]);
    // At the stop's end the vault pays it (releaseExit checks block.timestamp < stoppedUntil): due, or still held.
    expect([...ending(end).values()].map((e) => e.state)).toEqual(["pending", "held"]);
    expect([...ending(end).values()].every((e) => e.stoppedUntil === undefined)).toBe(true);
  });

  it("EXIT_STOP_LIMIT_SECONDS is the vault's STOP_LIMIT, and its ABI carries the stop's end", () => {
    const source = readFileSync(new URL("../../../contracts/src/PrivateVault.sol", import.meta.url), "utf8");
    expect(source).toMatch(/uint256 public constant STOP_LIMIT = 7 days;/);
    expect(EXIT_STOP_LIMIT_SECONDS).toBe(7 * 24 * 3600);
    const stopped = privateVaultAbi.find((i) => i.type === "event" && i.name === "ExitStopped");
    expect(stopped && "inputs" in stopped && stopped.inputs.map((i) => i.name)).toEqual(["exitId", "until"]);
    const exits = privateVaultAbi.find((i) => i.type === "function" && i.name === "exits");
    expect(exits && "outputs" in exits && exits.outputs.map((o) => o.name)).toEqual(["amount", "payableAt", "stoppedUntil", "recipient", "asset"]);
  });
});
