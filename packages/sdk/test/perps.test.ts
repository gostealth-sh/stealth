import { beforeAll, describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { hkdfSync } from "node:crypto";
import { getAddress, hexToBytes, keccak256, toBytes, type Address, type Hex, type PublicClient } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { PrivacyClient } from "../src/client.js";
import { tryDecryptNote } from "../src/encryption.js";
import { EXIT_FEE_BPS, exitFeeOf, grossForNet } from "../src/fees.js";
import { FIELD } from "../src/field.js";
import { initHash, noteStub } from "../src/hash.js";
import { keyDerivationMessage, keysFromSeed } from "../src/keys.js";
import { walletKeyFromPublicKey } from "../src/wallet-key.js";
import { addMulticall } from "./client-fakes.js";
import {
  canonicalSignature,
  openPerpsKey,
  perpsAccount,
  perpsAddressOf,
  perpsBoxAddress,
  perpsBoxOwner,
  perpsInAddress,
  perpsInFromJson,
  perpsInSalt,
  perpsInToJson,
  perpsKeyFromSignature,
  perpsKeyMessage,
  perpsLateArrivals,
  perpsLateCall,
  perpsBridgeAbi,
  perpsOutAddress,
  perpsOwnerHash,
  perpsOwnerHashFor,
  perpsOwnerSalt,
  PERPS_OWNER_SALT_DOMAIN,
  perpsOutFromJson,
  perpsOutSalt,
  perpsOutToJson,
  PERPS_IN_COMPONENTS,
  PERPS_IN_TAG,
  PERPS_OUT_COMPONENTS,
  PERPS_OUT_TAG,
  PERPS_ABANDON_AFTER_SECONDS,
  PERPS_LATE_GRACE_SECONDS,
  sameSignature,
  strictUint,
  type PerpsIn,
  type PerpsOut,
} from "../src/perps.js";

/** A listed token other than BNB: what a box may receive by mistake. */
const TOKEN: Address = "0xb47c4C8F73F009CC0C0d3f92B388d13E293F0B65";
const DEPOSITORY: Address = "0x4cD00E387622C35bDDB9b4c962C136462338BC31";
/** A perps account's key: a public test key (anvil's fifth), never used for anything real. */
const PERPS_KEY: Hex = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a";
const PERPS: Address = privateKeyToAccount(PERPS_KEY).address;
const BNB: Address = "0x0000000000000000000000000000000000000000";
const N = secp256k1.Point.CURVE().n;

// ---------------------------------------------------------------------------------------------------------------------
// The perps key
// ---------------------------------------------------------------------------------------------------------------------

describe("the perps key", () => {
  const wallet = privateKeyToAccount(generatePrivateKey());
  const message = perpsKeyMessage({ domain: "app.example", address: wallet.address });
  const rewrite = (sig: Hex) => {
    const r = sig.slice(2, 66);
    const s = BigInt(`0x${sig.slice(66, 130)}`);
    const y = parseInt(sig.slice(130), 16) - 27;
    const hex = (n: bigint) => n.toString(16).padStart(64, "0");
    return {
      v01: `0x${r}${hex(s)}${y.toString(16).padStart(2, "0")}` as Hex,
      compact: `0x${r}${hex(s | (BigInt(y) << 255n))}` as Hex,
      highS: `0x${r}${hex(N - s)}${(28 - y).toString(16)}` as Hex,
      upper: `0x${sig.slice(2).toUpperCase()}` as Hex,
    };
  };

  it("is never the message of the privacy keys, names the site and the wallet, and is fixed", () => {
    expect(message).not.toBe(keyDerivationMessage({ domain: "app.example", address: wallet.address, chainId: 56, vault: TOKEN }));
    expect(message).toContain("app.example wants you to sign in");
    expect(message).toContain(wallet.address);
    expect(perpsKeyMessage({ domain: "app.example", address: wallet.address.toLowerCase() as Address })).toBe(message);
  });

  it("names the account it opens: the perps account on Aster, never another venue", () => {
    expect(message).toContain("the key of your perps account on Aster");
    expect(message).not.toMatch(/Hyperliquid/i);
    expect(message).toContain("Nonce: stealthperpskey2");
  });

  it("the same signature however written (v 0/1 or 27/28, EIP-2098 compact, high s, case) opens the same key", async () => {
    const sig = await wallet.signMessage({ message });
    const key = perpsKeyFromSignature(sig);
    for (const [form, alt] of Object.entries(rewrite(sig))) {
      expect(perpsKeyFromSignature(alt), form).toBe(key);
      expect(sameSignature(sig, alt), form).toBe(true);
    }
    expect(secp256k1.utils.isValidSecretKey(hexToBytes(key))).toBe(true);
    const other = await privateKeyToAccount(generatePrivateKey()).signMessage({ message });
    expect(perpsKeyFromSignature(other)).not.toBe(key);
  });

  it("what is not a signature is refused", () => {
    for (const bad of [
      "0x1234",
      `0x${"00".repeat(65)}`,
      `0x${"00".repeat(64)}`,
      `0x${"11".repeat(64)}1d`,
      `0x${"ff".repeat(32)}${"11".repeat(32)}1b`,
      `0x${"11".repeat(32)}${N.toString(16)}1b`,
      "not a signature, just sixty-four characters of plain text.....!",
    ]) {
      expect(() => canonicalSignature(bad as Hex), bad).toThrow(/not a wallet signature/);
    }
    expect(() => perpsKeyFromSignature(new Uint8Array(65) as never)).toThrow();
  });

  it("opens with the wallet's signature, twice the first time, and refuses another wallet, a wallet that signs differently, another account", async () => {
    const sign = (m: string) => wallet.signMessage({ message: m });
    let asked = 0;
    const counted = async (m: string) => (asked++, sign(m));
    const key = await openPerpsKey({ domain: "app.example", wallet: wallet.address, sign: counted, firstTime: true });
    expect(asked).toBe(2);
    expect(key.address).toBe(perpsAddressOf(key.privateKey));
    expect(perpsAccount(key).address).toBe(key.address);
    // Exported, the key is the account.
    expect(privateKeyToAccount(key.privateKey).address).toBe(key.address);
    asked = 0;
    expect(await openPerpsKey({ domain: "app.example", wallet: wallet.address, sign: counted, firstTime: false, expected: key.address })).toEqual(key);
    expect(asked).toBe(1);
    // The key does not depend on how the wallet writes v.
    expect(await openPerpsKey({ domain: "app.example", wallet: wallet.address, sign: async (m) => rewrite(await sign(m)).v01, firstTime: false })).toEqual(key);

    const stranger = privateKeyToAccount(generatePrivateKey());
    await expect(openPerpsKey({ domain: "app.example", wallet: wallet.address, sign: (m) => stranger.signMessage({ message: m }), firstTime: false })).rejects.toThrow(/connected wallet/);
    let n = 0;
    const random = async (m: string) => (n++ === 0 ? sign(m) : rewrite(await stranger.signMessage({ message: m })).v01);
    await expect(openPerpsKey({ domain: "app.example", wallet: wallet.address, sign: random, firstTime: true })).rejects.toThrow(/differently each time/);
    await expect(openPerpsKey({ domain: "app.example", wallet: wallet.address, sign, firstTime: false, expected: PERPS })).rejects.toThrow(/another perps account/);
    await expect(openPerpsKey({ domain: "other.example", wallet: wallet.address, sign, firstTime: false, expected: key.address })).rejects.toThrow(/another perps account/);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Box salts and addresses
// ---------------------------------------------------------------------------------------------------------------------

const out: PerpsOut = {
  asset: BNB,
  amount: 5n * 10n ** 16n,
  fee: 10n ** 14n,
  target: DEPOSITORY,
  callHash: keccak256(toBytes("call")),
  deadline: 1_800_000_000n,
  refundStub: 12345n,
  refundCiphertextHash: keccak256(toBytes("rc")),
  ownerHash: perpsOwnerHashFor(PERPS_KEY, 12345n),
};
const inn: PerpsIn = {
  asset: BNB,
  minAmount: 5n * 10n ** 17n,
  fee: 10n ** 15n,
  deadline: 1_800_000_001n,
  stub: 0x1234567890abcdefn,
  ciphertextHash: keccak256(toBytes("c")),
  ownerHash: perpsOwnerHashFor(PERPS_KEY, 0x1234567890abcdefn),
};
const BRIDGE: Address = "0x5aAdFB43eF8dAF45DD80F4676345b7676f1D70e3";
const BOX_CODE_HASH: Hex = keccak256(toBytes("PerpsBox init code"));

const cast = (() => {
  try {
    execFileSync("cast", ["--version"], { stdio: "ignore" });
    return (...args: string[]) => execFileSync("cast", args, { encoding: "utf8" }).trim();
  } catch {
    return undefined;
  }
})();

describe("box salts and addresses", () => {
  it("every field moves the salt; an Out and an In never share one", () => {
    const base = perpsOutSalt(out);
    for (const k of Object.keys(out) as (keyof PerpsOut)[]) {
      const v = out[k];
      const changed = typeof v === "bigint" ? v + 1n : k.endsWith("Hash") ? keccak256(toBytes(k)) : "0x6666666666666666666666666666666666666666";
      expect(perpsOutSalt({ ...out, [k]: changed }), k).not.toBe(base);
    }
    const ib = perpsInSalt(inn);
    for (const k of Object.keys(inn) as (keyof PerpsIn)[]) {
      const v = inn[k];
      const changed = typeof v === "bigint" ? v + 1n : k.endsWith("Hash") ? keccak256(toBytes(k)) : "0x6666666666666666666666666666666666666666";
      expect(perpsInSalt({ ...inn, [k]: changed }), k).not.toBe(ib);
    }
    expect(PERPS_OUT_TAG).not.toBe(PERPS_IN_TAG);
  });

  it("out-of-range values are refused, not wrapped; a stub that is not a field element gets no address", () => {
    expect(() => perpsOutSalt({ ...out, deadline: 1n << 64n })).toThrow();
    expect(() => perpsOutSalt({ ...out, amount: -1n })).toThrow();
    expect(() => perpsInSalt({ ...inn, fee: 1n << 256n })).toThrow();
    expect(() => perpsOutAddress(BRIDGE, BOX_CODE_HASH, { ...out, refundStub: FIELD })).toThrow(/field element/);
    expect(() => perpsInAddress(BRIDGE, BOX_CODE_HASH, { ...inn, stub: FIELD })).toThrow(/field element/);
    expect(perpsInAddress(BRIDGE, BOX_CODE_HASH, { ...inn, stub: FIELD - 1n })).toMatch(/^0x[0-9a-fA-F]{40}$/);
  });

  it.runIf(cast)("salts are Solidity's keccak256(abi.encode(TAG, struct)) and addresses CREATE2, by cast", () => {
    const tuple = (c: readonly { type: string }[]) => `(${c.map((x) => x.type).join(",")})`;
    const values = <T extends object>(o: T, c: readonly { name: keyof T & string }[]) => `(${c.map((x) => String(o[x.name])).join(",")})`;
    expect(cast!("keccak", "stealth.perps.out")).toBe(PERPS_OUT_TAG);
    expect(cast!("keccak", "stealth.perps.in")).toBe(PERPS_IN_TAG);
    const outEnc = cast!("abi-encode", `f(bytes32,${tuple(PERPS_OUT_COMPONENTS)})`, PERPS_OUT_TAG, values(out, PERPS_OUT_COMPONENTS));
    expect(cast!("keccak", outEnc)).toBe(perpsOutSalt(out));
    const inEnc = cast!("abi-encode", `f(bytes32,${tuple(PERPS_IN_COMPONENTS)})`, PERPS_IN_TAG, values(inn, PERPS_IN_COMPONENTS));
    expect(cast!("keccak", inEnc)).toBe(perpsInSalt(inn));
    const addr = cast!("compute-address", BRIDGE, "--salt", perpsOutSalt(out), "--init-code-hash", BOX_CODE_HASH);
    expect(addr).toContain(perpsBoxAddress(BRIDGE, BOX_CODE_HASH, perpsOutSalt(out)));
  });

  // The compiled contract itself is compared in perps-bridge.test.ts.
});

describe("late arrivals", () => {
  const OTHER: Address = "0x7777777777777777777777777777777777777777";
  const outBox = { kind: "out" as const, out, ciphertext: "0x01" as Hex };
  const inBox = { kind: "in" as const, inn, ciphertext: "0x01" as Hex };
  const at = (now: number, closed: boolean, balances: [Address, bigint, boolean, bigint?][]) => ({
    now,
    closed,
    balances: balances.map(([asset, amount, listed, minShield]) => ({ asset, amount, listed, ...(minShield !== undefined && { minShield }) })),
  });
  const before = Number(out.deadline) - 1;

  it("the box's own asset waits for its closing; once closed, more of it becomes a note", () => {
    expect(perpsLateArrivals(outBox, at(before, false, [[BNB, 5n, true]]))).toEqual([]);
    expect(perpsLateArrivals(outBox, at(before, true, [[BNB, 5n, true]]))).toEqual([{ call: "shieldOut", asset: BNB, amount: 5n }]);
    expect(perpsLateArrivals(inBox, at(before, false, [[BNB, 5n, true]]))).toEqual([]);
    expect(perpsLateArrivals(inBox, at(before, true, [[BNB, 5n, true]]))).toEqual([{ call: "shieldIn", asset: BNB, amount: 5n }]);
  });

  it("another listed asset (a token sent to a BNB box by mistake) becomes a note at any time, with no fee", () => {
    expect(perpsLateArrivals(inBox, at(before, false, [[BNB, 0n, true], [TOKEN, 19_000_000n, true]]))).toEqual([{ call: "shieldIn", asset: TOKEN, amount: 19_000_000n }]);
    expect(perpsLateArrivals(outBox, at(before, false, [[TOKEN, 10n ** 16n, true]]))).toEqual([{ call: "shieldOut", asset: TOKEN, amount: 10n ** 16n }]);
  });

  it("an unlisted asset goes to the owner, by whoever knows its salt; a listed one by the owner only, ABANDON_AFTER past the deadline", () => {
    expect(perpsLateArrivals(inBox, at(before, false, [[OTHER, 9n, false]]))).toEqual([{ call: "sweepIn", asset: OTHER, amount: 9n }]);
    const late = Number(inn.deadline) + PERPS_ABANDON_AFTER_SECONDS + 1;
    expect(perpsLateArrivals(inBox, at(late, false, [[TOKEN, 9n, true]]))).toEqual([
      { call: "shieldIn", asset: TOKEN, amount: 9n },
      { call: "sweepIn", asset: TOKEN, amount: 9n, ownerOnly: true },
    ]);
    expect(perpsLateArrivals(inBox, at(late - 1, false, [[TOKEN, 9n, true]]))).toEqual([{ call: "shieldIn", asset: TOKEN, amount: 9n }]);
  });

  it("an open In box's own asset at or below its fee becomes the note after the grace; above it, it waits for complete", () => {
    const graced = Number(inn.deadline) + PERPS_LATE_GRACE_SECONDS;
    expect(perpsLateArrivals(inBox, at(graced, false, [[BNB, inn.fee, true]]))).toEqual([]);
    expect(perpsLateArrivals(inBox, at(graced + 1, false, [[BNB, inn.fee, true]]))).toEqual([{ call: "shieldIn", asset: BNB, amount: inn.fee }]);
    expect(perpsLateArrivals(inBox, at(graced + 1, false, [[BNB, inn.fee + 1n, true]]))).toEqual([]);
    // An Out box's own asset is the refund's, at any amount.
    expect(perpsLateArrivals(outBox, at(Number(out.deadline) + PERPS_LATE_GRACE_SECONDS + 1, false, [[BNB, 1n, true]]))).toEqual([]);
  });

  it("the owner's way out of a listed asset the vault refuses is offered wherever the bridge allows it: an open box's own asset too", () => {
    const abandoned = Number(inn.deadline) + PERPS_ABANDON_AFTER_SECONDS + 1;
    // At or below the fee: the note, or the owner's sweep while the vault refuses it.
    expect(perpsLateArrivals(inBox, at(abandoned, false, [[BNB, inn.fee / 2n, true]]))).toEqual([
      { call: "shieldIn", asset: BNB, amount: inn.fee / 2n },
      { call: "sweepIn", asset: BNB, amount: inn.fee / 2n, ownerOnly: true },
    ]);
    // Above it: `complete`, or the owner's sweep while the vault refuses the note.
    expect(perpsLateArrivals(inBox, at(abandoned, false, [[BNB, 2n * 10n ** 16n, true]]))).toEqual([{ call: "sweepIn", asset: BNB, amount: 2n * 10n ** 16n, ownerOnly: true }]);
    expect(perpsLateArrivals(outBox, at(Number(out.deadline) + PERPS_ABANDON_AFTER_SECONDS + 1, false, [[BNB, 7n, true]]))).toEqual([{ call: "sweepOut", asset: BNB, amount: 7n, ownerOnly: true }]);
    // The vault refusing the box's own asset: it goes to the owner, by whoever knows its salt, the box open or not.
    expect(perpsLateArrivals(outBox, at(before, false, [[BNB, 7n, false]]))).toEqual([{ call: "sweepOut", asset: BNB, amount: 7n }]);
  });

  it("below the vault's minimum shield, a balance gets no shield, only the owner's sweep ABANDON_AFTER past the deadline", () => {
    const min = 10n ** 15n;
    // A closing below the minimum left its rest in the closed box: the vault would refuse its note.
    expect(perpsLateArrivals(outBox, at(before, true, [[BNB, min - 1n, true, min]]))).toEqual([]);
    expect(perpsLateArrivals(outBox, at(before, true, [[BNB, min, true, min]]))).toEqual([{ call: "shieldOut", asset: BNB, amount: min }]);
    const abandoned = Number(out.deadline) + PERPS_ABANDON_AFTER_SECONDS + 1;
    expect(perpsLateArrivals(outBox, at(abandoned, true, [[BNB, min - 1n, true, min]]))).toEqual([{ call: "sweepOut", asset: BNB, amount: min - 1n, ownerOnly: true }]);
    expect(perpsLateArrivals(inBox, at(Number(inn.deadline) + PERPS_ABANDON_AFTER_SECONDS + 1, true, [[BNB, 5n, true, 10n ** 16n]]))).toEqual([
      { call: "sweepIn", asset: BNB, amount: 5n, ownerOnly: true },
    ]);
    // At or above it, the note: the sweep is listed as before, and the bridge refuses it while the vault takes the note.
    expect(perpsLateArrivals(outBox, at(abandoned, true, [[BNB, min, true, min]]))).toEqual([
      { call: "shieldOut", asset: BNB, amount: min },
      { call: "sweepOut", asset: BNB, amount: min, ownerOnly: true },
    ]);
  });
});

describe("a box's owner, named only by a salted hash", () => {
  const OTHER: Address = "0x7777777777777777777777777777777777777777";
  const outBox = { kind: "out" as const, out, ciphertext: "0x01" as Hex };
  const inBox = { kind: "in" as const, inn, ciphertext: "0x01" as Hex };

  it("the salt is HKDF-SHA256 of the account's key, domain-separated, over the box's stub", () => {
    // Node's own HKDF, apart from the SDK's.
    const expected = `0x${Buffer.from(hkdfSync("sha256", hexToBytes(PERPS_KEY), PERPS_OWNER_SALT_DOMAIN, toBytes(12345n, { size: 32 }), 32)).toString("hex")}`;
    expect(PERPS_OWNER_SALT_DOMAIN).toBe("stealth/perps-owner-salt/v1");
    expect(perpsOwnerSalt(PERPS_KEY, 12345n)).toBe(expected);
    // One per box, one per account: another stub or another key gives another salt.
    expect(perpsOwnerSalt(PERPS_KEY, 12346n)).not.toBe(expected);
    expect(perpsOwnerSalt(generatePrivateKey(), 12345n)).not.toBe(expected);
    expect(() => perpsOwnerSalt(PERPS_KEY, FIELD)).toThrow(/field element/);
    expect(() => perpsOwnerSalt("0x1234", 1n)).toThrow(/32 bytes/);
  });

  it("the hash is keccak256(abi.encode(owner, ownerSalt)), from the account's own address", () => {
    const salt = perpsOwnerSalt(PERPS_KEY, inn.stub);
    expect(perpsOwnerHash(PERPS, salt)).toBe(keccak256(`0x${PERPS.slice(2).toLowerCase().padStart(64, "0")}${salt.slice(2)}`));
    expect(perpsOwnerHashFor(PERPS_KEY, inn.stub)).toBe(perpsOwnerHash(PERPS, salt));
    expect(inn.ownerHash).not.toBe(out.ownerHash);
  });

  it("perpsBoxOwner recovers the owner and salt from the key alone, Out by refundStub and In by stub, and refuses another key", () => {
    expect(perpsBoxOwner(PERPS_KEY, outBox)).toEqual({ owner: PERPS, ownerSalt: perpsOwnerSalt(PERPS_KEY, out.refundStub) });
    expect(perpsBoxOwner(PERPS_KEY, inBox)).toEqual({ owner: PERPS, ownerSalt: perpsOwnerSalt(PERPS_KEY, inn.stub) });
    expect(() => perpsBoxOwner(generatePrivateKey(), inBox)).toThrow(/another perps account/);
  });

  it("a sweep's calldata names the owner and the salt; without them, or with another account's, nothing is built", () => {
    const owner = perpsBoxOwner(PERPS_KEY, inBox);
    const data = perpsLateCall(inBox, { call: "sweepIn", asset: OTHER, amount: 9n }, owner);
    expect(data.toLowerCase()).toContain(PERPS.slice(2).toLowerCase());
    expect(data).toContain(owner.ownerSalt.slice(2));
    expect(() => perpsLateCall(inBox, { call: "sweepIn", asset: OTHER, amount: 9n })).toThrow(/owner and its salt/);
    expect(() => perpsLateCall(outBox, { call: "sweepOut", asset: OTHER, amount: 9n }, owner)).toThrow(/another perps account/);
    // A shield names no owner.
    expect(perpsLateCall(inBox, { call: "shieldIn", asset: OTHER, amount: 9n })).toMatch(/^0x/);
    expect(perpsBridgeAbi.some((i) => i.type === "function" && i.name === "ownerHashOf")).toBe(true);
  });
});

describe("box JSON", () => {
  it("round-trips, checksums addresses, refuses a bad checksum and short hashes", () => {
    const j = JSON.parse(JSON.stringify(perpsOutToJson({ ...out, ownerHash: out.ownerHash.toUpperCase().replace("0X", "0x") as Hex })));
    expect(j.ownerHash).toMatch(/^0x[0-9A-F]{64}$/);
    expect("owner" in j).toBe(false);
    expect(perpsOutFromJson(j)).toEqual(out);
    expect(() => perpsOutFromJson({ ...j, ownerHash: undefined, owner: PERPS })).toThrow();
    expect(perpsInFromJson(JSON.parse(JSON.stringify(perpsInToJson(inn))))).toEqual(inn);
    expect(() => perpsOutFromJson({ ...j, target: "0x4cD00E387622C35bDDB9b4c962C136462338bc31" })).toThrow();
    expect(() => perpsOutFromJson({ ...j, callHash: "0x12" })).toThrow();
  });

  it("amounts are strict: '', ' ', true, '-1', '0x10', '1e3', '01', numbers and out-of-range values are refused", () => {
    const j = perpsOutToJson(out) as Record<string, unknown>;
    for (const bad of ["", " ", true, "-1", "0x10", "1e3", "01", " 1", 1, null]) expect(() => perpsOutFromJson({ ...j, fee: bad }), JSON.stringify(bad)).toThrow();
    const i = perpsInToJson(inn) as Record<string, unknown>;
    expect(() => perpsInFromJson({ ...i, deadline: (1n << 64n).toString() })).toThrow();
    expect(() => perpsInFromJson({ ...i, minAmount: (1n << 256n).toString() })).toThrow();
    expect(strictUint("0")).toBe(0n);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// What leaves the notes for a box
// ---------------------------------------------------------------------------------------------------------------------

describe("grossForNet", () => {
  const netOf = (a: bigint) => a - (a * 100n) / 10_000n;

  it("is the vault's own fee (100 bps, floor)", () => {
    expect(EXIT_FEE_BPS).toBe(100n);
    for (const a of [0n, 1n, 99n, 100n, 199n, 10n ** 18n + 12345n]) expect(exitFeeOf(a).net).toBe(netOf(a));
  });

  it("the smallest exit whose net covers what is due, for every due from 1 to 50,000 and large ones", () => {
    const dues: bigint[] = [];
    for (let d = 1n; d <= 50_000n; d++) dues.push(d);
    let x = 0x9e3779b97f4a7c15n;
    for (let i = 0; i < 2000; i++) {
      x = (x * 6364136223846793005n + 1442695040888963407n) % (1n << 128n);
      dues.push((x % (1n << 120n)) + 1n);
    }
    dues.push(99n * 10n ** 16n, 10n ** 18n, (1n << 120n) - 1n);
    for (const d of dues) {
      const g = grossForNet(d);
      if (netOf(g) < d || netOf(g - 1n) >= d) throw new Error(`due ${d}: gross ${g}`);
    }
    expect(() => grossForNet(0n)).toThrow();
    expect(() => grossForNet(-5n)).toThrow();
  });
});

describe("the privacy client: receiving notes and paying a box", () => {
  beforeAll(async () => {
    await initHash();
  });
  const wallet = privateKeyToAccount(generatePrivateKey());
  const VAULT: Address = "0x00000000000000000000000000000000000000aa";
  const make = (o: { threshold?: bigint; windowCap?: bigint; windowOut?: bigint } = {}) => {
    const reads: string[] = [];
    const publicClient = addMulticall({
      chain: { id: 56 },
      getBlock: async () => ({ timestamp: 1_800_000_000n }),
      readContract: async ({ functionName }: { functionName: string }) => {
        reads.push(functionName);
        if (functionName === "largeExitThreshold") return o.threshold ?? 10n ** 30n;
        if (functionName === "nativeWindow") return [0n, 0n, 10n ** 30n];
        if (functionName === "tokenConfig") return [true, false, o.threshold ?? 10n ** 30n, o.windowCap ?? 10n ** 30n, 0n];
        if (functionName === "tokenBook") return [0n, 0n, 0n, 1_800_000_000n - 60n, o.windowOut ?? 0n, 0n];
        throw new Error(`unexpected read ${functionName}`);
      },
    }, { head: () => 100n, time: () => 1_800_000_000n }) as unknown as PublicClient;
    const client = new PrivacyClient(publicClient, { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    const keys = keysFromSeed(new Uint8Array(32).fill(3), walletKeyFromPublicKey(wallet.publicKey));
    const unshields: unknown[][] = [];
    Object.assign(client, { keys, unshieldNow: async (...a: unknown[]) => (unshields.push(a), { ok: true }) });
    return { client, keys, unshields, reads };
  };

  it("receivingNote is a note of amount 0 and asset 0, to the user's own keys, with a fresh field stub each time", () => {
    const { client, keys } = make();
    const a = client.receivingNote();
    const b = client.receivingNote();
    expect(a.stub).not.toBe(b.stub);
    expect(a.stub < FIELD).toBe(true);
    for (const n of [a, b]) {
      const pt = tryDecryptNote(keys.viewPrivateKey, hexToBytes(n.ciphertext))!;
      expect(pt.shares).toBe(0n);
      expect(pt.asset ?? 0n).toBe(0n);
      expect(noteStub(keys.opk, pt.rho, pt.r)).toBe(n.stub);
    }
  });

  it("payPerpsBox exits grossForNet(due) of BNB to the box through the unshield path", async () => {
    const due = out.amount + out.fee;
    const a = make();
    await a.client.payPerpsBox(PERPS, due);
    expect(a.unshields[0]).toEqual([grossForNet(due), PERPS, undefined]);
    const b = make();
    await b.client.payPerpsBox(PERPS, due, BNB);
    expect(b.unshields[0]).toEqual([grossForNet(due), PERPS, BNB]);
  });

  it("refuses a token: Out boxes are funded in BNB only", async () => {
    const { client, unshields } = make();
    await expect(client.payPerpsBox(PERPS, 50_200_000n, TOKEN)).rejects.toThrow(/BNB only/);
    expect(unshields).toHaveLength(0);
  });

  it("refuses an exit the vault would hold, above BNB's large-exit threshold (read again)", async () => {
    const due = out.amount + out.fee;
    const g = grossForNet(due);
    const held = make({ threshold: exitFeeOf(g).net - 1n });
    await expect(held.client.payPerpsBox(PERPS, due)).rejects.toThrow(/24 hours/);
    expect(held.unshields).toHaveLength(0);
    const ok = make({ threshold: exitFeeOf(g).net });
    await ok.client.payPerpsBox(PERPS, due);
    await ok.client.payPerpsBox(PERPS, due);
    expect(ok.unshields[0]![0]).toBe(g);
    expect(ok.reads.filter((r) => r === "largeExitThreshold").length).toBeGreaterThanOrEqual(2);
  });
});
