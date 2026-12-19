/** BN254 scalar field, shared by the circuits and `NoteHash.sol`. */
export const FIELD = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

export function toField(value: bigint): bigint {
  const v = value % FIELD;
  return v < 0n ? v + FIELD : v;
}

export function toBytes32(value: bigint): Uint8Array {
  if (value < 0n || value >= 1n << 256n) throw new RangeError("value does not fit in 32 bytes");
  const out = new Uint8Array(32);
  let v = value;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function fromBytes(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

export function toHex32(value: bigint): `0x${string}` {
  return `0x${value.toString(16).padStart(64, "0")}`;
}

/** A uniformly random field element. */
export function randomField(): bigint {
  const bytes = new Uint8Array(64);
  crypto.getRandomValues(bytes);
  return toField(fromBytes(bytes));
}
