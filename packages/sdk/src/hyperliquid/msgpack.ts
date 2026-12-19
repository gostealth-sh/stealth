/**
 * MessagePack as Hyperliquid hashes an L1 action: Python's `msgpack.packb` with its defaults. Maps keep their keys in
 * insertion order, integers take their smallest encoding, strings are UTF-8 `str`, byte arrays `bin`.
 *
 * Only what an action holds is encoded. Floats are refused: Python packs them as float64 and the server hashes what it
 * parsed, so a float would sign something else than what is sent (prices and sizes travel as strings). A map with an
 * integer-like key is refused too: JavaScript lists such keys first, whatever order they were written in, so the map
 * would not hash as Python's.
 */
export type Packable = null | boolean | number | bigint | string | Uint8Array | readonly Packable[] | { readonly [key: string]: Packable | undefined };

const U64_MAX = (1n << 64n) - 1n;
const I64_MIN = -(1n << 63n);
const INTEGER_KEY = /^(0|[1-9]\d*)$/;

export function packb(value: Packable): Uint8Array {
  const out: number[] = [];
  put(out, value);
  return Uint8Array.from(out);
}

function put(out: number[], v: Packable): void {
  if (v === null) return void out.push(0xc0);
  if (v === false) return void out.push(0xc2);
  if (v === true) return void out.push(0xc3);
  switch (typeof v) {
    case "number":
      if (!Number.isSafeInteger(v)) throw new Error(`msgpack: ${v} is not a safe integer (prices and sizes go as strings)`);
      return putInt(out, BigInt(v));
    case "bigint":
      return putInt(out, v);
    case "string":
      return putStr(out, v);
  }
  if (v instanceof Uint8Array) {
    putLength(out, v.length, [0xc4, 0xc5, 0xc6]);
    for (const b of v) out.push(b);
    return;
  }
  if (Array.isArray(v)) {
    if (v.length <= 15) out.push(0x90 | v.length);
    else putLength(out, v.length, [0, 0xdc, 0xdd]);
    for (const x of v) put(out, x);
    return;
  }
  if (typeof v !== "object" || Object.getPrototypeOf(v) !== Object.prototype) throw new Error("msgpack: only plain objects are maps");
  // An absent field, as a key left out of a Python dict.
  const entries = Object.entries(v).filter(([, x]) => x !== undefined) as [string, Packable][];
  if (entries.some(([k]) => INTEGER_KEY.test(k))) throw new Error("msgpack: an integer-like map key would be reordered");
  if (entries.length <= 15) out.push(0x80 | entries.length);
  else putLength(out, entries.length, [0, 0xde, 0xdf]);
  for (const [k, x] of entries) {
    putStr(out, k);
    put(out, x);
  }
}

/** A length after one of three markers: 8, 16 or 32 bits (a marker of 0: no 8-bit form). */
function putLength(out: number[], n: number, [m8, m16, m32]: [number, number, number]): void {
  if (m8 && n <= 0xff) out.push(m8, n);
  else if (n <= 0xffff) out.push(m16, ...bigEndian(BigInt(n), 2));
  else if (n <= 0xffffffff) out.push(m32, ...bigEndian(BigInt(n), 4));
  else throw new Error("msgpack: too long");
}

function putInt(out: number[], n: bigint): void {
  if (n > U64_MAX || n < I64_MIN) throw new Error(`msgpack: ${n} does not fit 64 bits`);
  if (n >= 0n) {
    if (n <= 0x7fn) out.push(Number(n));
    else if (n <= 0xffn) out.push(0xcc, Number(n));
    else if (n <= 0xffffn) out.push(0xcd, ...bigEndian(n, 2));
    else if (n <= 0xffffffffn) out.push(0xce, ...bigEndian(n, 4));
    else out.push(0xcf, ...bigEndian(n, 8));
  } else if (n >= -32n) out.push(Number(BigInt.asUintN(8, n)));
  else if (n >= -0x80n) out.push(0xd0, Number(BigInt.asUintN(8, n)));
  else if (n >= -0x8000n) out.push(0xd1, ...bigEndian(BigInt.asUintN(16, n), 2));
  else if (n >= -0x80000000n) out.push(0xd2, ...bigEndian(BigInt.asUintN(32, n), 4));
  else out.push(0xd3, ...bigEndian(BigInt.asUintN(64, n), 8));
}

function putStr(out: number[], s: string): void {
  const b = new TextEncoder().encode(s);
  if (b.length <= 31) out.push(0xa0 | b.length);
  else putLength(out, b.length, [0xd9, 0xda, 0xdb]);
  for (const x of b) out.push(x);
}

function bigEndian(n: bigint, bytes: number): number[] {
  const r: number[] = [];
  for (let i = bytes - 1; i >= 0; i--) r.push(Number((n >> BigInt(8 * i)) & 0xffn));
  return r;
}
