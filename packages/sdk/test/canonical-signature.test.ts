import { beforeAll, describe, expect, it } from "vitest";
import { bytesToHex, getAddress, hexToBytes, numberToHex, type Hex } from "viem";
import { initHash } from "../src/hash.js";
import { keyDerivationMessage, keysFromSignature } from "../src/keys.js";
import { linkKeyMessage, linkSeedFromSignature } from "../src/link.js";
import { privateKeyToAccount } from "viem/accounts";

const account = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const VAULT = getAddress("0x00000000000000000000000000000000000000aa");

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const MESSAGE = keyDerivationMessage({ domain: "localhost", address: account.address, chainId: 56, vault: VAULT });
const LINK_MESSAGE = linkKeyMessage({ domain: "localhost", address: account.address, chainId: 56, vault: VAULT });

/** The same signature with v as 0/1 instead of 27/28. */
function withYParity(sig: Hex): Hex {
  const b = hexToBytes(sig);
  b[64] = b[64]! - 27;
  return bytesToHex(b);
}

/** The same signature in EIP-2098 compact form: r ‖ (yParity << 255 | s). */
function compact(sig: Hex): Hex {
  const b = hexToBytes(sig);
  const s = BigInt(bytesToHex(b.slice(32, 64)));
  const yParity = BigInt(b[64]! - 27);
  return `${bytesToHex(b.slice(0, 32))}${numberToHex((yParity << 255n) | s, { size: 32 }).slice(2)}` as Hex;
}

/** The same signature with the high s (N - s) and the other v: it recovers the same signer. */
function highS(sig: Hex): Hex {
  const b = hexToBytes(sig);
  const s = BigInt(bytesToHex(b.slice(32, 64)));
  const out = new Uint8Array(65);
  out.set(b.slice(0, 32), 0);
  out.set(hexToBytes(numberToHex(N - s, { size: 32 })), 32);
  out[64] = b[64] === 27 ? 28 : 27;
  return bytesToHex(out);
}

beforeAll(async () => {
  await initHash();
});

describe("privacy keys and link seeds from a signature written another way", () => {
  it("derives the same privacy keys whether the wallet writes v as 27/28 or 0/1", async () => {
    const sig = await account.signMessage({ message: MESSAGE });
    const a = await keysFromSignature(MESSAGE, sig);
    const b = await keysFromSignature(MESSAGE, withYParity(sig));
    expect(b.opk).toBe(a.opk);
  });

  it("derives the same privacy keys from the EIP-2098 compact form", async () => {
    const sig = await account.signMessage({ message: MESSAGE });
    const a = await keysFromSignature(MESSAGE, sig);
    const b = await keysFromSignature(MESSAGE, compact(sig));
    expect(b.opk).toBe(a.opk);
  });

  it("derives the same privacy keys from the high-s form of the same signature", async () => {
    const sig = await account.signMessage({ message: MESSAGE });
    const a = await keysFromSignature(MESSAGE, sig);
    const b = await keysFromSignature(MESSAGE, highS(sig));
    expect(b.opk).toBe(a.opk);
  });

  it("derives the same link seed whether the wallet writes v as 27/28 or 0/1", async () => {
    const sig = await account.signMessage({ message: LINK_MESSAGE });
    expect(linkSeedFromSignature(withYParity(sig))).toBe(linkSeedFromSignature(sig));
  });
});
