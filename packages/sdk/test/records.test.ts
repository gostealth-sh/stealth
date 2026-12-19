import { describe, expect, it } from "vitest";
import { SCANNED_EVENTS, type VaultLog } from "../src/events.js";
import { decodeEnvelope, decodeKeys, decodeRecords, encodeEnvelope, encodeKeys, encodeRecords, parseManifest, RECORD_KINDS } from "../src/records.js";
import { servedJson, syntheticVault } from "./synthetic-vault.js";

const scanned = (logs: VaultLog[]) => logs.filter((l) => (SCANNED_EVENTS as readonly string[]).includes(l.kind));
const plain = (logs: VaultLog[]) =>
  logs.map((l) => ({
    ...l,
    transactionHash: l.transactionHash.toLowerCase(),
    args: Object.fromEntries(Object.entries(l.args).map(([k, v]) => [k, typeof v === "string" ? v.toLowerCase() : v])),
  }));

describe("records", () => {
  it("cover exactly the scanned events", () => {
    expect([...RECORD_KINDS].sort()).toEqual([...SCANNED_EVENTS].sort());
  });

  it("give back every scanned event as it was, and leave the others out", () => {
    const { logs, lastBlock } = syntheticVault({ ops: 300, unshields: 0.2, shields: 0.2, withTotals: true });
    const tx = (b: string) => `0x${b.repeat(32)}` as const;
    const extra: VaultLog[] = [
      { kind: "TreeCompleted", blockNumber: lastBlock + 1n, logIndex: 0, transactionHash: tx("ab"), args: { treeNumber: 0n, finalRoot: 123n } },
      {
        kind: "SwapRecorded",
        blockNumber: lastBlock + 2n,
        logIndex: 4,
        transactionHash: tx("cd"),
        args: { id: 5n, assetIn: "0x0000000000000000000000000000000000000000", assetOut: "0x00000000000000000000000000000000000000Ee", amountIn: 7n, minOut: 6n, deadline: 99n, ciphertext: `0x${"11".repeat(306)}` },
      },
      { kind: "NoteAdded", blockNumber: lastBlock + 3n, logIndex: 0, transactionHash: tx("ef"), args: { index: 0n, commitment: 9n, ciphertext: "0x" } },
      { kind: "SwapSettled", blockNumber: lastBlock + 3n, logIndex: 1, transactionHash: tx("ef"), args: { id: 5n, index: 0n, assetOut: "0x00000000000000000000000000000000000000ee", out: 70n } },
      { kind: "ExitStopped", blockNumber: lastBlock + 3n, logIndex: 300, transactionHash: tx("01"), args: { exitId: 5n, until: 3n } },
      { kind: "NoteAdded", blockNumber: lastBlock + 4n, logIndex: 0, transactionHash: tx("02"), args: { index: 2n, commitment: 9n, ciphertext: "0x0102" } },
    ];
    const all = [...logs, ...extra];
    const file = encodeRecords(all, 1n, lastBlock + 4n);
    const back = decodeRecords(file);
    expect(back.fromBlock).toBe(1n);
    expect(back.toBlock).toBe(lastBlock + 4n);
    expect(back.logs).toEqual(plain(scanned(all)));
    // Indexer rows (decimal strings) give the same bytes.
    const rows = all.map((l) => ({ ...l, args: servedJson(l).args }));
    expect(encodeRecords(rows, 1n, lastBlock + 4n)).toEqual(file);
  });

  it("refuse a damaged file", () => {
    const { logs, lastBlock } = syntheticVault({ ops: 3 });
    const file = encodeRecords(logs, 1n, lastBlock);
    expect(() => decodeRecords(file.slice(0, file.length - 1))).toThrow();
    expect(() => decodeRecords(new Uint8Array([...file, 0]))).toThrow();
    const wrong = file.slice();
    wrong[0] = 0;
    expect(() => decodeRecords(wrong)).toThrow();
  });

  // A send's commitments and ciphertexts (4 x 338), nullifiers (3 x 32) and transaction hash (32) alone are 370 bytes per
  // note: the plan's 366 (indexing-plan.md, 2.1) left the hash out, which the history links each entry to. The rest (the
  // block, its time, the exit record, framing) costs about 3.5 bytes per note.
  it("take about 373 bytes per note on a send-heavy vault, against about 1,200-1,335 in JSON", () => {
    const { logs, notes, lastBlock } = syntheticVault({ ops: 1000, unshields: 0.1, shields: 0.05, withTotals: true });
    const bin = encodeRecords(logs, 1n, lastBlock).length / notes;
    const json = JSON.stringify(logs.map(servedJson)).length / notes;
    const jsonScanned = JSON.stringify(scanned(logs).map(servedJson)).length / notes;
    console.log(JSON.stringify({ notes, binaryPerNote: Math.round(bin * 10) / 10, jsonPerNote: Math.round(json), jsonScannedPerNote: Math.round(jsonScanned) }));
    expect(bin).toBeLessThanOrEqual(375);
    expect(json / bin).toBeGreaterThan(3.2);
  });

  it("carry a tail's tip and a key directory", () => {
    const env = decodeEnvelope(encodeEnvelope({ tip: { block: "5" } }, new Uint8Array([1, 2])));
    expect(env.meta).toEqual({ tip: { block: "5" } });
    expect([...env.records]).toEqual([1, 2]);
    const entries = [{ owner: "0x00000000000000000000000000000000000000aa" as const, opk: 7n, viewKey: `0x${"33".repeat(32)}` as const }];
    expect(decodeKeys(encodeKeys(entries, 4, 9n))).toEqual({ from: 4, through: 9n, entries });
    expect(() => decodeKeys(encodeKeys(entries, 4, 9n).slice(0, 50))).toThrow();
  });

  it("check a manifest's shape: epochs that follow on, and file names only", () => {
    const keys = { count: 0, bytes: 0, sha256: "0x00", file: "keys-0.bin" };
    const epoch = { n: 0, fromBlock: "1", toBlock: "9", firstNote: 0, notes: 4, bytes: 10, sha256: "0xab", file: "0-ab.bin", keys };
    const m = { epochNotes: 4, epochs: [epoch], openFrom: "10", openFirstNote: 4, confirmed: "12" };
    expect(parseManifest(m).epochs[0]!.toBlock).toBe(9n);
    expect(() => parseManifest({ ...m, openFrom: "11" })).toThrow();
    expect(() => parseManifest({ ...m, epochs: [{ ...epoch, file: "../x" }] })).toThrow();
  });
});
