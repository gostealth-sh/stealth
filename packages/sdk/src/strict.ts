import { getAddress, isAddress, type Address, type Hex } from "viem";

// Strict parsers for JSON from a service: a value that is not exactly what is expected is refused, not coerced.

/** A decimal string of a non-negative integer below 2^bits, and nothing else: no "", " 1", "0x10", "-1", "1e3", numbers or booleans. */
export function strictUint(v: unknown, bits = 256): bigint {
  if (typeof v !== "string" || !/^(0|[1-9]\d{0,77})$/.test(v)) throw new Error(`not a decimal amount: ${JSON.stringify(v)}`);
  const n = BigInt(v);
  if (n >= 1n << BigInt(bits)) throw new Error("amount out of range");
  return n;
}

/** A checksummed address, or one in lower case; a mixed case that fails its checksum is refused. */
export function strictAddress(v: unknown): Address {
  if (typeof v !== "string" || !isAddress(v)) throw new Error(`not an address: ${JSON.stringify(v)}`);
  return getAddress(v);
}

export function strictBytes32(v: unknown): Hex {
  if (typeof v !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(v)) throw new Error("not 32 bytes");
  return v.toLowerCase() as Hex;
}
