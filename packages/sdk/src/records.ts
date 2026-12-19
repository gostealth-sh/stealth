/**
 * The vault's events in binary (docs/bnb/indexing-plan.md, 5.1, step 7): what the indexer serves in sealed epoch
 * files and on /v2/tail, and what a wallet keeps in its cache. Self-contained (no import but types) so that the indexer
 * uses the same code.
 *
 * One format for the scanned events, whole: the plan's split into headers and bodies only pays with chunk mode (step
 * 10, an owner decision), and a full download fetches both anyway. What a wallet needs per note is its commitment and
 * ciphertext, about 338 bytes of random data that nothing compresses; the format spends a few bytes on the rest:
 *
 *   file    = magic "STLR" | version u8 | varint fromBlock | varint toBlock | varint count | record*
 *   record  = op u8 | [tx header] | [varint gap] | fields of the kind
 *   op      = kind (bits 0-4) | a new transaction (bit 5) | logIndex gap (bits 6-7: 0-2, or 3 and a varint)
 *   tx      = varint block delta | [block time: 0 absent, else zigzag(at - previous at) + 1, when the block changes] |
 *             tx hash (32 bytes)
 *   fields  = per kind (SCHEMAS): fixed 32-byte words (commitments, nullifiers, roots); LEB128 amounts; addresses
 *             from a dictionary of the file (0 and 20 bytes for a new one, else its position + 1); leaf indexes as
 *             zigzag deltas from the last note's; an exit's or swap's id as 0 when it is the first nullifier of its
 *             transaction (as the vault makes it), else 1 and 32 bytes; times as zigzag deltas from the block's time.
 *             A NoteAdded's kind says whether its ciphertext is 306 bytes, empty, or of a length given.
 *
 * Decoded events read as the indexer's JSON does once parsed (servedLog): numbers as bigints, addresses in lower case.
 */
import type { Hex } from "viem";
import type { VaultEvent, VaultLog } from "./events.js";

/** The events a wallet scans, in this format: events.ts's SCANNED_EVENTS (a test keeps them equal). */
export const RECORD_KINDS = [
  "NoteAdded",
  "Shielded",
  "TokenShielded",
  "NullifierSpent",
  "TreeCompleted",
  "ExitCreated",
  "ExitPaid",
  "TokenExitCreated",
  "TokenExitPaid",
  "ExitStopped",
  "ExitResumed",
  "SwapRecorded",
  "SwapSettled",
  "SwapRefunded",
] as const;

/** A note ciphertext's length (the vault takes it or none). */
export const NOTE_CIPHERTEXT_BYTES = 306;

/** F: 32-byte word; U: LEB128; A: address; I: leaf index; X: exit or swap id; T: time; B: bytes. */
type Field = "F" | "U" | "A" | "I" | "X" | "T" | "B";
const SCHEMAS: Record<string, [string, Field][]> = {
  NoteAdded: [
    ["index", "I"],
    ["commitment", "F"],
  ],
  Shielded: [
    ["from", "A"],
    ["index", "I"],
    ["amount", "U"],
  ],
  TokenShielded: [
    ["from", "A"],
    ["token", "A"],
    ["index", "I"],
    ["amount", "U"],
  ],
  NullifierSpent: [["nullifier", "F"]],
  TreeCompleted: [
    ["treeNumber", "U"],
    ["finalRoot", "F"],
  ],
  ExitCreated: [
    ["exitId", "X"],
    ["recipient", "A"],
    ["amount", "U"],
    ["exitFee", "U"],
    ["gasFee", "U"],
    ["payableAt", "T"],
  ],
  ExitPaid: [
    ["exitId", "X"],
    ["recipient", "A"],
    ["amount", "U"],
  ],
  TokenExitCreated: [
    ["exitId", "X"],
    ["token", "A"],
    ["recipient", "A"],
    ["amount", "U"],
    ["exitFee", "U"],
    ["gasFee", "U"],
    ["payableAt", "T"],
  ],
  TokenExitPaid: [
    ["exitId", "X"],
    ["token", "A"],
    ["recipient", "A"],
    ["amount", "U"],
  ],
  ExitStopped: [
    ["exitId", "X"],
    ["until", "T"],
  ],
  ExitResumed: [["exitId", "X"]],
  SwapRecorded: [
    ["id", "X"],
    ["assetIn", "A"],
    ["assetOut", "A"],
    ["amountIn", "U"],
    ["minOut", "U"],
    ["deadline", "T"],
    ["ciphertext", "B"],
  ],
  SwapSettled: [
    ["id", "X"],
    ["index", "I"],
    ["assetOut", "A"],
    ["out", "U"],
  ],
  SwapRefunded: [
    ["id", "X"],
    ["index", "I"],
    ["assetIn", "A"],
    ["amountIn", "U"],
  ],
};

/** Op codes: NoteAdded takes three (306-byte, empty, other ciphertext), the other kinds one each after it. */
const NOTE_306 = 0;
const NOTE_EMPTY = 1;
const NOTE_OTHER = 2;
const CODE = new Map<string, number>(RECORD_KINDS.slice(1).map((k, i) => [k, i + 3]));
const KIND_OF: string[] = ["NoteAdded", "NoteAdded", "NoteAdded", ...RECORD_KINDS.slice(1)];

const MAGIC = [0x53, 0x54, 0x4c, 0x52]; // "STLR"
const VERSION = 1;

// ---------------------------------------------------------------------------------------------------------------------
// Bytes
// ---------------------------------------------------------------------------------------------------------------------

/** Each byte's two hex digits as character codes, and each character code's value as a hex digit (255: none). */
const DIGITS = new Uint16Array(256);
const VALUE = new Uint8Array(128).fill(255);
for (let i = 0; i < 256; i++) {
  const s = i.toString(16).padStart(2, "0");
  DIGITS[i] = (s.charCodeAt(0) << 8) | s.charCodeAt(1);
}
for (let i = 0; i < 16; i++) {
  VALUE["0123456789abcdef".charCodeAt(i)] = i;
  VALUE["0123456789ABCDEF".charCodeAt(i)] = i;
}
const ascii = new TextDecoder("latin1");

/** `b[from..to]` as lower-case 0x hex: digits written as bytes and decoded once (hundreds of MB/s, not a concat per byte). */
export function toHex(b: Uint8Array, from = 0, to = b.length): Hex {
  const out = new Uint8Array(2 + 2 * (to - from));
  out[0] = 48;
  out[1] = 120;
  for (let i = from, o = 2; i < to; i++, o += 2) {
    const d = DIGITS[b[i]!]!;
    out[o] = d >> 8;
    out[o + 1] = d & 0xff;
  }
  return ascii.decode(out) as Hex;
}

function hexInto(out: Writer, hex: string, bytes: number) {
  const off = hex.startsWith("0x") ? 2 : 0;
  if (hex.length - off !== bytes * 2) throw new Error(`expected ${bytes} bytes of hex`);
  out.reserve(bytes);
  for (let i = 0; i < bytes; i++) {
    const hi = VALUE[hex.charCodeAt(off + 2 * i)] ?? 255;
    const lo = VALUE[hex.charCodeAt(off + 2 * i + 1)] ?? 255;
    if (hi === 255 || lo === 255) throw new Error(`expected ${bytes} bytes of hex`);
    out.buf[out.pos++] = (hi << 4) | lo;
  }
}

/** A growing byte buffer. */
export class Writer {
  buf = new Uint8Array(1 << 16);
  pos = 0;
  reserve(n: number) {
    if (this.pos + n <= this.buf.length) return;
    let size = this.buf.length * 2;
    while (size < this.pos + n) size *= 2;
    const next = new Uint8Array(size);
    next.set(this.buf.subarray(0, this.pos));
    this.buf = next;
  }
  byte(v: number) {
    this.reserve(1);
    this.buf[this.pos++] = v;
  }
  bytes(b: Uint8Array) {
    this.reserve(b.length);
    this.buf.set(b, this.pos);
    this.pos += b.length;
  }
  /** LEB128 of a non-negative number or bigint. */
  varint(v: number | bigint) {
    let x = BigInt(v);
    if (x < 0n) throw new Error("varint of a negative value");
    if (x < 0x80n) return this.byte(Number(x));
    while (x >= 0x80n) {
      this.byte(Number(x & 0x7fn) | 0x80);
      x >>= 7n;
    }
    this.byte(Number(x));
  }
  zigzag(v: bigint) {
    this.varint(v >= 0n ? v << 1n : (-v << 1n) - 1n);
  }
  word(v: bigint) {
    if (v < 0n || v >= 1n << 256n) throw new Error("not a 32-byte word");
    hexInto(this, v.toString(16).padStart(64, "0"), 32);
  }
  done(): Uint8Array {
    return this.buf.slice(0, this.pos);
  }
}

/** Reads what a Writer wrote; every read past the end throws. */
export class Reader {
  pos = 0;
  constructor(readonly buf: Uint8Array) {}
  get left(): number {
    return this.buf.length - this.pos;
  }
  byte(): number {
    if (this.pos >= this.buf.length) throw new Error("records: truncated");
    return this.buf[this.pos++]!;
  }
  take(n: number): Uint8Array {
    if (n < 0 || this.pos + n > this.buf.length) throw new Error("records: truncated");
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  hex(n: number): Hex {
    const from = this.pos;
    this.take(n);
    return toHex(this.buf, from, from + n);
  }
  varint(): bigint {
    let shift = 0n;
    let x = 0n;
    for (let i = 0; ; i++) {
      // 2^256 needs 37 groups of seven bits: anything longer is not one of ours.
      if (i > 40) throw new Error("records: varint too long");
      const b = this.byte();
      x |= BigInt(b & 0x7f) << shift;
      if (!(b & 0x80)) return x;
      shift += 7n;
    }
  }
  small(): number {
    const v = this.varint();
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("records: value too large");
    return Number(v);
  }
  zigzag(): bigint {
    const v = this.varint();
    return v & 1n ? -((v + 1n) >> 1n) : v >> 1n;
  }
  word(): bigint {
    return BigInt(this.hex(32));
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------------------------------

const big = (v: unknown, name: string): bigint => {
  if (typeof v === "bigint") return v;
  if (typeof v === "number" && Number.isSafeInteger(v)) return BigInt(v);
  if (typeof v === "string" && /^(0x[0-9a-fA-F]+|[0-9]+)$/.test(v)) return BigInt(v);
  throw new Error(`records: ${name} is not a number`);
};

const sortLogs = (logs: readonly VaultLog[]) =>
  [...logs].sort((a, b) => (a.blockNumber === b.blockNumber ? a.logIndex - b.logIndex : a.blockNumber < b.blockNumber ? -1 : 1));

/**
 * The scanned events of `logs` that lie in blocks `fromBlock` to `toBlock`, in chain order, as a records file. Other
 * kinds are left out. Arguments as viem decodes them or as the indexer serves them (decimal strings).
 */
export function encodeRecords(logs: readonly VaultLog[], fromBlock: bigint, toBlock: bigint): Uint8Array {
  const kept = sortLogs(logs.filter((l) => SCHEMAS[l.kind] && l.blockNumber >= fromBlock && l.blockNumber <= toBlock));
  const w = new Writer();
  for (const b of MAGIC) w.byte(b);
  w.byte(VERSION);
  w.varint(fromBlock);
  w.varint(toBlock);
  w.varint(kept.length);
  const dict = new Map<string, number>();
  let block = fromBlock;
  let at = 0;
  let blockAt: number | undefined;
  let first = true;
  let tx = "";
  let logIndex = -1;
  let lastIndex = -1n;
  let firstNullifier: bigint | undefined;
  for (const e of kept) {
    const newBlock = first || e.blockNumber !== block;
    const hash = e.transactionHash.toLowerCase();
    const newTx = newBlock || hash !== tx;
    const expected = newBlock ? 0 : logIndex + 1;
    const gap = e.logIndex - expected;
    if (gap < 0) throw new Error("records: events out of order");
    const a = e.args;
    let code = CODE.get(e.kind);
    if (e.kind === "NoteAdded") {
      const c = String(a.ciphertext ?? "0x");
      code = c === "0x" ? NOTE_EMPTY : c.length === 2 + 2 * NOTE_CIPHERTEXT_BYTES ? NOTE_306 : NOTE_OTHER;
    }
    w.byte(code! | (newTx ? 0x20 : 0) | (Math.min(gap, 3) << 6));
    if (newTx) {
      w.varint(e.blockNumber - block);
      if (newBlock) {
        if (e.at === undefined) w.varint(0);
        else w.varint((e.at >= at ? BigInt(e.at - at) << 1n : (BigInt(at - e.at) << 1n) - 1n) + 1n);
        if (e.at !== undefined) at = e.at;
        blockAt = e.at;
      }
      hexInto(w, hash, 32);
      firstNullifier = undefined;
    }
    if (gap >= 3) w.varint(gap - 3);
    for (const [name, type] of SCHEMAS[e.kind]!) {
      const v = a[name];
      switch (type) {
        case "F":
          w.word(big(v, name));
          break;
        case "U":
          w.varint(big(v, name));
          break;
        case "T":
          w.zigzag(big(v, name) - BigInt(blockAt ?? 0));
          break;
        case "I": {
          const i = big(v, name);
          w.zigzag(i - (e.kind === "NoteAdded" ? lastIndex + 1n : lastIndex));
          if (e.kind === "NoteAdded") lastIndex = i;
          break;
        }
        case "X": {
          const id = big(v, name);
          if (id === firstNullifier) w.byte(0);
          else {
            w.byte(1);
            w.word(id);
          }
          break;
        }
        case "A": {
          const addr = String(v).toLowerCase();
          const k = dict.get(addr);
          if (k !== undefined) w.varint(k + 1);
          else {
            w.varint(0);
            hexInto(w, addr, 20);
            dict.set(addr, dict.size);
          }
          break;
        }
        case "B": {
          const hex = String(v ?? "0x");
          w.varint((hex.length - 2) / 2);
          hexInto(w, hex, (hex.length - 2) / 2);
          break;
        }
      }
    }
    if (e.kind === "NoteAdded" && code === NOTE_306) hexInto(w, String(a.ciphertext), NOTE_CIPHERTEXT_BYTES);
    if (e.kind === "NoteAdded" && code === NOTE_OTHER) {
      const hex = String(a.ciphertext);
      w.varint((hex.length - 2) / 2);
      hexInto(w, hex, (hex.length - 2) / 2);
    }
    if (e.kind === "NullifierSpent" && firstNullifier === undefined) firstNullifier = big(a.nullifier, "nullifier");
    first = false;
    block = e.blockNumber;
    tx = hash;
    logIndex = e.logIndex;
  }
  return w.done();
}

/** What a records file says of itself. */
export interface RecordsHeader {
  fromBlock: bigint;
  toBlock: bigint;
  count: number;
}

function readHeader(r: Reader): RecordsHeader {
  for (const b of MAGIC) if (r.byte() !== b) throw new Error("records: not a records file");
  const version = r.byte();
  if (version !== VERSION) throw new Error(`records: version ${version} is not one this client reads`);
  const fromBlock = r.varint();
  const toBlock = r.varint();
  const count = r.small();
  if (toBlock < fromBlock - 1n) throw new Error("records: bad range");
  return { fromBlock, toBlock, count };
}

/** A records file's header alone. */
export function recordsHeader(bytes: Uint8Array): RecordsHeader {
  return readHeader(new Reader(bytes));
}

/** The events of a records file, in chain order, with its range. Throws on anything malformed. */
export function decodeRecords(bytes: Uint8Array): RecordsHeader & { logs: VaultLog[] } {
  const r = new Reader(bytes);
  const header = readHeader(r);
  const logs: VaultLog[] = new Array(header.count);
  const dict: string[] = [];
  let block = header.fromBlock;
  let at: number | undefined;
  let lastAt = 0;
  let tx: Hex | undefined;
  let logIndex = -1;
  let lastIndex = -1n;
  let firstNullifier: bigint | undefined;
  for (let n = 0; n < header.count; n++) {
    const op = r.byte();
    const code = op & 0x1f;
    const kind = KIND_OF[code];
    if (!kind) throw new Error("records: unknown kind");
    let gap = op >> 6;
    let newBlock = false;
    if (op & 0x20) {
      const delta = r.varint();
      newBlock = n === 0 || delta > 0n;
      block += delta;
      if (newBlock) {
        const t = r.varint();
        if (t === 0n) at = undefined;
        else {
          const z = t - 1n;
          at = lastAt + Number(z & 1n ? -((z + 1n) >> 1n) : z >> 1n);
          lastAt = at;
        }
      }
      tx = r.hex(32);
      firstNullifier = undefined;
    } else if (tx === undefined) throw new Error("records: no transaction");
    if (block > header.toBlock) throw new Error("records: event past the file's range");
    if (gap === 3) gap = 3 + r.small();
    logIndex = (newBlock ? 0 : logIndex + 1) + gap;
    const args: Record<string, unknown> = {};
    for (const [name, type] of SCHEMAS[kind]!) {
      switch (type) {
        case "F":
          args[name] = r.word();
          break;
        case "U":
          args[name] = r.varint();
          break;
        case "T":
          args[name] = r.zigzag() + BigInt(at ?? 0);
          break;
        case "I": {
          const i = r.zigzag() + (kind === "NoteAdded" ? lastIndex + 1n : lastIndex);
          if (kind === "NoteAdded") lastIndex = i;
          args[name] = i;
          break;
        }
        case "X": {
          const flag = r.byte();
          if (flag === 0) {
            if (firstNullifier === undefined) throw new Error("records: no nullifier to refer to");
            args[name] = firstNullifier;
          } else if (flag === 1) args[name] = r.word();
          else throw new Error("records: bad id");
          break;
        }
        case "A": {
          const k = r.small();
          if (k === 0) {
            const a = r.hex(20);
            dict.push(a);
            args[name] = a;
          } else {
            const a = dict[k - 1];
            if (a === undefined) throw new Error("records: unknown address");
            args[name] = a;
          }
          break;
        }
        case "B":
          args[name] = r.hex(r.small());
          break;
      }
    }
    if (code === NOTE_306) args.ciphertext = r.hex(NOTE_CIPHERTEXT_BYTES);
    else if (code === NOTE_EMPTY) args.ciphertext = "0x";
    else if (code === NOTE_OTHER) args.ciphertext = r.hex(r.small());
    if (kind === "NullifierSpent" && firstNullifier === undefined) firstNullifier = args.nullifier as bigint;
    logs[n] = { kind: kind as VaultEvent, blockNumber: block, logIndex, transactionHash: tx!, args, ...(at !== undefined && { at }) };
  }
  if (r.left !== 0) throw new Error("records: trailing bytes");
  return { ...header, logs };
}

// ---------------------------------------------------------------------------------------------------------------------
// /v2/tail: a JSON head, then records
// ---------------------------------------------------------------------------------------------------------------------

const TAIL_MAGIC = [0x53, 0x54, 0x4c, 0x54]; // "STLT"

/** /v2/tail's answer: `meta` (JSON: the tip, as /v2/head) and the records after it. */
export function encodeEnvelope(meta: unknown, records: Uint8Array): Uint8Array {
  const json = new TextEncoder().encode(JSON.stringify(meta));
  const w = new Writer();
  for (const b of TAIL_MAGIC) w.byte(b);
  w.byte(VERSION);
  w.varint(json.length);
  w.bytes(json);
  w.bytes(records);
  return w.done();
}

export function decodeEnvelope(bytes: Uint8Array): { meta: unknown; records: Uint8Array } {
  const r = new Reader(bytes);
  for (const b of TAIL_MAGIC) if (r.byte() !== b) throw new Error("records: not a tail answer");
  if (r.byte() !== VERSION) throw new Error("records: tail version unknown");
  const meta = JSON.parse(new TextDecoder().decode(r.take(r.small()))) as unknown;
  return { meta, records: bytes.subarray(r.pos) };
}

// ---------------------------------------------------------------------------------------------------------------------
// The key directory: /v2/keys and its snapshots
// ---------------------------------------------------------------------------------------------------------------------

const KEYS_MAGIC = [0x53, 0x54, 0x4c, 0x4b]; // "STLK"
/** owner 20 | opk 32 | viewKey 32. */
export const KEY_ENTRY_BYTES = 84;

/** One `KeysRegistered`, in the directory's order. */
export interface KeyEntry {
  owner: Hex;
  opk: bigint;
  viewKey: Hex;
}

/** Registrations `from` on (their position in the directory), complete through block `through`. */
export function encodeKeys(entries: readonly KeyEntry[], from: number, through: bigint): Uint8Array {
  const w = new Writer();
  for (const b of KEYS_MAGIC) w.byte(b);
  w.byte(VERSION);
  w.varint(from);
  w.varint(entries.length);
  w.varint(through);
  for (const e of entries) {
    hexInto(w, e.owner.toLowerCase(), 20);
    w.word(e.opk);
    hexInto(w, e.viewKey.toLowerCase(), 32);
  }
  return w.done();
}

export function decodeKeys(bytes: Uint8Array): { from: number; through: bigint; entries: KeyEntry[] } {
  const r = new Reader(bytes);
  for (const b of KEYS_MAGIC) if (r.byte() !== b) throw new Error("keys: not a key directory");
  if (r.byte() !== VERSION) throw new Error("keys: version unknown");
  const from = r.small();
  const count = r.small();
  const through = r.varint();
  if (r.left !== count * KEY_ENTRY_BYTES) throw new Error("keys: wrong length");
  const entries: KeyEntry[] = new Array(count);
  for (let i = 0; i < count; i++) entries[i] = { owner: r.hex(20), opk: r.word(), viewKey: r.hex(32) };
  return { from, through, entries };
}

// ---------------------------------------------------------------------------------------------------------------------
// The manifest: GET /v2/epochs
// ---------------------------------------------------------------------------------------------------------------------

/** A sealed epoch: whole confirmed blocks, never changed, served at `file` (named after its SHA-256) for good. */
export interface EpochInfo {
  n: number;
  fromBlock: bigint;
  toBlock: bigint;
  /** The vault's NoteAdded count before the epoch, and in it. */
  firstNote: number;
  notes: number;
  bytes: number;
  sha256: Hex;
  file: string;
  /** The key directory through `toBlock`: how many registrations, and its file. */
  keys: { count: number; bytes: number; sha256: Hex; file: string };
}

export interface EpochManifest {
  /** NoteAdded events per epoch: an epoch ends with the first block at which it holds that many. */
  epochNotes: number;
  epochs: EpochInfo[];
  /** Where the blocks not sealed yet start: /v2/tail serves them. */
  openFrom: bigint;
  openFirstNote: number;
  /** The last confirmed block the manifest was made at. */
  confirmed: bigint;
}

const hex = (v: unknown): v is Hex => typeof v === "string" && /^0x[0-9a-f]*$/.test(v);
const fileName = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(v);
const count = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/** The manifest as /v2/epochs serves it (numbers of blocks as decimal strings), checked for shape; throws otherwise. */
export function parseManifest(json: unknown): EpochManifest {
  const m = json as Record<string, unknown>;
  const bad = () => new Error("epochs: not a manifest");
  if (!m || !count(m.epochNotes) || m.epochNotes === 0 || !Array.isArray(m.epochs) || !count(m.openFirstNote)) throw bad();
  const blockOf = (v: unknown) => {
    if (typeof v !== "string" || !/^[0-9]{1,20}$/.test(v)) throw bad();
    return BigInt(v);
  };
  let prevTo: bigint | undefined;
  let notes = 0;
  const epochs = m.epochs.map((x, i): EpochInfo => {
    const e = x as Record<string, unknown>;
    const k = e.keys as Record<string, unknown> | undefined;
    if (e.n !== i || !count(e.firstNote) || !count(e.notes) || !count(e.bytes) || !hex(e.sha256) || !fileName(e.file)) throw bad();
    if (!k || !count(k.count) || !count(k.bytes) || !hex(k.sha256) || !fileName(k.file)) throw bad();
    const fromBlock = blockOf(e.fromBlock);
    const toBlock = blockOf(e.toBlock);
    if (toBlock < fromBlock || (prevTo !== undefined && fromBlock !== prevTo + 1n) || e.firstNote !== notes) throw bad();
    prevTo = toBlock;
    notes += e.notes;
    return {
      n: i,
      fromBlock,
      toBlock,
      firstNote: e.firstNote,
      notes: e.notes,
      bytes: e.bytes,
      sha256: e.sha256,
      file: e.file,
      keys: { count: k.count, bytes: k.bytes, sha256: k.sha256, file: k.file },
    };
  });
  const openFrom = blockOf(m.openFrom);
  if (prevTo !== undefined && openFrom !== prevTo + 1n) throw bad();
  if (m.openFirstNote !== notes) throw bad();
  return { epochNotes: m.epochNotes, epochs, openFrom, openFirstNote: m.openFirstNote, confirmed: blockOf(m.confirmed) };
}
