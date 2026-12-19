import { describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { bytesToHex, concatBytes, keccak256, recoverTypedDataAddress, zeroAddress, type Hex } from "viem";
import { packb } from "../src/hyperliquid/msgpack.js";
import { actionHash, HL_SIGNATURE_CHAIN_ID, joinSignature, l1TypedData, signL1Action, signUserAction, USER_ACTIONS, type HlSignature, type UserActionType } from "../src/hyperliquid/signing.js";
import { floatToIntForHashing, floatToWire, orderAction, orderWire, type OrderType } from "../src/hyperliquid/wire.js";

/**
 * Hyperliquid's own vectors, from its Python SDK: github.com/hyperliquid-dex/hyperliquid-python-sdk, file
 * tests/signing_test.py, at commit 4e436273ab1bec32ca9cd78918f203daaf4fc0a5 (master on 2026-11-25). Every vector of that
 * file that signs is here, mainnet and testnet, signature for signature: if one differs, the exchange would refuse what
 * we sign. The Python SDK prints r and s without leading zeros, so they are compared as numbers.
 */
const wallet = privateKeyToAccount("0x0123456789012345678901234567890123456789012345678901234567890123");

const same = (sig: HlSignature, r: string, s: string, v: number) => {
  expect(BigInt(sig.r)).toBe(BigInt(r));
  expect(BigInt(sig.s)).toBe(BigInt(s));
  expect(sig.v).toBe(v);
};

/** order_request_to_order_wire + order_wires_to_order_action, for ETH (asset 1 in the vectors unless named). */
const order = (o: { asset?: number; px: number; sz: number; type: OrderType; cloid?: string }) =>
  orderAction([orderWire({ asset: o.asset ?? 1, isBuy: true, price: floatToWire(o.px), size: floatToWire(o.sz), reduceOnly: false, type: o.type, cloid: o.cloid })]);

const l1 = (action: Parameters<typeof signL1Action>[1], mainnet: boolean, vaultAddress?: `0x${string}`) => signL1Action(wallet, action, { nonce: 0, mainnet, vaultAddress });

describe("Hyperliquid's Python SDK vectors (tests/signing_test.py)", () => {
  it("test_phantom_agent_creation_matches_production", () => {
    const action = order({ asset: 4, px: 1670.1, sz: 0.0147, type: { limit: { tif: "Ioc" } } });
    expect(actionHash(action, null, 1677777606040)).toBe("0x0fcbeda5ae3c4950a548021552a4fea2226858c4453571bf3f24ba017eac2908");
  });

  it("test_l1_action_signing_matches", async () => {
    const action = { type: "dummy", num: floatToIntForHashing(1000) };
    same(await l1(action, true), "0x53749d5b30552aeb2fca34b530185976545bb22d0b3ce6f62e31be961a59298", "0x755c40ba9bf05223521753995abb2f73ab3229be8ec921f350cb447e384d8ed8", 27);
    same(await l1(action, false), "0x542af61ef1f429707e3c76c5293c80d01f74ef853e34b76efffcb57e574f9510", "0x17b8b32f086e8cdede991f1e2c529f5dd5297cbe8128500e00cbaf766204a613", 28);
  });

  it("test_l1_action_signing_order_matches", async () => {
    const action = order({ px: 100, sz: 100, type: { limit: { tif: "Gtc" } } });
    same(await l1(action, true), "0xd65369825a9df5d80099e513cce430311d7d26ddf477f5b3a33d2806b100d78e", "0x2b54116ff64054968aa237c20ca9ff68000f977c93289157748a3162b6ea940e", 28);
    same(await l1(action, false), "0x82b2ba28e76b3d761093aaded1b1cdad4960b3af30212b343fb2e6cdfa4e3d54", "0x6b53878fc99d26047f4d7e8c90eb98955a109f44209163f52d8dc4278cbbd9f5", 27);
  });

  it("test_l1_action_signing_order_with_cloid_matches", async () => {
    const action = order({ px: 100, sz: 100, type: { limit: { tif: "Gtc" } }, cloid: "0x00000000000000000000000000000001" });
    same(await l1(action, true), "0x41ae18e8239a56cacbc5dad94d45d0b747e5da11ad564077fcac71277a946e3", "0x3c61f667e747404fe7eea8f90ab0e76cc12ce60270438b2058324681a00116da", 27);
    same(await l1(action, false), "0xeba0664bed2676fc4e5a743bf89e5c7501aa6d870bdb9446e122c9466c5cd16d", "0x7f3e74825c9114bc59086f1eebea2928c190fdfbfde144827cb02b85bbe90988", 28);
  });

  it("test_l1_action_signing_matches_with_vault", async () => {
    const action = { type: "dummy", num: floatToIntForHashing(1000) };
    const vault = "0x1719884eb866cb12b2287399b15f7db5e7d775ea";
    same(await l1(action, true, vault), "0x3c548db75e479f8012acf3000ca3a6b05606bc2ec0c29c50c515066a326239", "0x4d402be7396ce74fbba3795769cda45aec00dc3125a984f2a9f23177b190da2c", 28);
    same(await l1(action, false, vault), "0xe281d2fb5c6e25ca01601f878e4d69c965bb598b88fac58e475dd1f5e56c362b", "0x7ddad27e9a238d045c035bc606349d075d5c5cd00a6cd1da23ab5c39d4ef0f60", 27);
  });

  it("test_l1_action_signing_tpsl_order_matches", async () => {
    const action = order({ px: 100, sz: 100, type: { trigger: { isMarket: true, triggerPx: floatToWire(103), tpsl: "sl" } } });
    same(await l1(action, true), "0x98343f2b5ae8e26bb2587daad3863bc70d8792b09af1841b6fdd530a2065a3f9", "0x6b5bb6bb0633b710aa22b721dd9dee6d083646a5f8e581a20b545be6c1feb405", 27);
    same(await l1(action, false), "0x971c554d917c44e0e1b6cc45d8f9404f32172a9d3b3566262347d0302896a2e4", "0x206257b104788f80450f8e786c329daa589aa0b32ba96948201ae556d5637eac", 28);
  });

  it("test_float_to_int_for_hashing", () => {
    expect(floatToIntForHashing(123123123123)).toBe(12312312312300000000n);
    expect(floatToIntForHashing(0.00001231)).toBe(1231n);
    expect(floatToIntForHashing(1.033)).toBe(103300000n);
    expect(() => floatToIntForHashing(0.000012312312)).toThrow();
  });

  it("test_sign_usd_transfer_action", async () => {
    const fields = { destination: "0x5e9ee1089755c3435139848e47e6635505d5a13a", amount: "1", time: 1687816341423 };
    same((await signUserAction(wallet, "usdSend", fields, false)).signature, "0x637b37dd731507cdd24f46532ca8ba6eec616952c56218baeff04144e4a77073", "0x11a6a24900e6e314136d2592e2f8d502cd89b7c15b198e1bee043c9589f9fad7", 27);
  });

  it("test_sign_withdraw_from_bridge_action", async () => {
    const fields = { destination: "0x5e9ee1089755c3435139848e47e6635505d5a13a", amount: "1", time: 1687816341423 };
    same((await signUserAction(wallet, "withdraw3", fields, false)).signature, "0x8363524c799e90ce9bc41022f7c39b4e9bdba786e5f9c72b20e43e1462c37cf9", "0x58b1411a775938b83e29182e8ef74975f9054c8e97ebf5ec2dc8d51bfc893881", 28);
  });

  it("test_create_sub_account_action", async () => {
    const action = { type: "createSubAccount", name: "example" };
    same(await l1(action, true), "0x51096fe3239421d16b671e192f574ae24ae14329099b6db28e479b86cdd6caa7", "0xb71f7d293af92d3772572afb8b102d167a7cef7473388286bc01f52a5c5b423", 27);
    same(await l1(action, false), "0xa699e3ed5c2b89628c746d3298b5dc1cca604694c2c855da8bb8250ec8014a5b", "0x53f1b8153a301c72ecc655b1c315d64e1dcea3ee58921fd7507e35818fcc1584", 28);
  });

  it("test_sub_account_transfer_action", async () => {
    const action = { type: "subAccountTransfer", subAccountUser: "0x1d9470d4b963f552e6f671a81619d395877bf409", isDeposit: true, usd: 10 };
    same(await l1(action, true), "0x43592d7c6c7d816ece2e206f174be61249d651944932b13343f4d13f306ae602", "0x71a926cb5c9a7c01c3359ec4c4c34c16ff8107d610994d4de0e6430e5cc0f4c9", 28);
    same(await l1(action, false), "0xe26574013395ad55ee2f4e0575310f003c5bb3351b5425482e2969fa51543927", "0xefb08999196366871f919fd0e138b3a7f30ee33e678df7cfaf203e25f0a4278", 28);
  });

  it("test_schedule_cancel_action", async () => {
    // Without a time: the key is absent, as in the Python dict.
    const none = { type: "scheduleCancel", time: undefined };
    same(await l1(none, true), "0x6cdfb286702f5917e76cd9b3b8bf678fcc49aec194c02a73e6d4f16891195df9", "0x6557ac307fa05d25b8d61f21fb8a938e703b3d9bf575f6717ba21ec61261b2a0", 27);
    same(await l1(none, false), "0xc75bb195c3f6a4e06b7d395acc20bbb224f6d23ccff7c6a26d327304e6efaeed", "0x342f8ede109a29f2c0723bd5efb9e9100e3bbb493f8fb5164ee3d385908233df", 28);
    const timed = { type: "scheduleCancel", time: 123456789 };
    same(await l1(timed, true), "0x609cb20c737945d070716dcc696ba030e9976fcf5edad87afa7d877493109d55", "0x16c685d63b5c7a04512d73f183b3d7a00da5406ff1f8aad33f8ae2163bab758b", 28);
    same(await l1(timed, false), "0x4e4f2dbd4107c69783e251b7e1057d9f2b9d11cee213441ccfa2be63516dc5bc", "0x706c656b23428c8ba356d68db207e11139ede1670481a9e01ae2dfcdb0e1a678", 27);
  });
});

describe("the action hash and the typed data around it", () => {
  const u64 = (x: bigint) => {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, x);
    return b;
  };

  it("msgpack | nonce (8 bytes, big endian) | 0x00, or 0x01 and the vault | 0x00 and the expiry when there is one", () => {
    const action = { type: "claimRewards" };
    const n = 1_700_000_000_123n;
    expect(actionHash(action, null, n)).toBe(keccak256(concatBytes([packb(action), u64(n), new Uint8Array([0])])));
    const vault = "0x1719884eb866cb12b2287399b15f7db5e7d775ea" as const;
    expect(actionHash(action, vault, n, 5n)).toBe(keccak256(concatBytes([packb(action), u64(n), new Uint8Array([1]), Buffer.from(vault.slice(2), "hex"), new Uint8Array([0]), u64(5n)])));
    expect(() => actionHash(action, null, -1)).toThrow();
    expect(() => actionHash(action, null, 1n << 64n)).toThrow();
    expect(() => actionHash(action, null, 1.5)).toThrow();
  });

  it("an L1 signature recovers to the signer, source a on mainnet and b on testnet", async () => {
    const action = { type: "claimRewards" };
    for (const mainnet of [true, false]) {
      const sig = await signL1Action(wallet, action, { nonce: 7, mainnet });
      const signer = await recoverTypedDataAddress({ ...l1TypedData(actionHash(action, null, 7), mainnet), signature: joinSignature(sig) });
      expect(signer).toBe(wallet.address);
    }
  });

  it("every user-signed action has the Python SDK's types and recovers to the signer", async () => {
    // The Python SDK's *_SIGN_TYPES, hyperliquid/utils/signing.py at the same commit.
    const py: Record<UserActionType, [string, string[]]> = {
      usdSend: ["HyperliquidTransaction:UsdSend", ["hyperliquidChain", "destination", "amount", "time"]],
      withdraw3: ["HyperliquidTransaction:Withdraw", ["hyperliquidChain", "destination", "amount", "time"]],
      usdClassTransfer: ["HyperliquidTransaction:UsdClassTransfer", ["hyperliquidChain", "amount", "toPerp", "nonce"]],
      sendAsset: ["HyperliquidTransaction:SendAsset", ["hyperliquidChain", "destination", "sourceDex", "destinationDex", "token", "amount", "fromSubAccount", "nonce"]],
      approveBuilderFee: ["HyperliquidTransaction:ApproveBuilderFee", ["hyperliquidChain", "maxFeeRate", "builder", "nonce"]],
      // sign_agent.
      approveAgent: ["HyperliquidTransaction:ApproveAgent", ["hyperliquidChain", "agentAddress", "agentName", "nonce"]],
    };
    const d = "0x1111111111111111111111111111111111111111";
    const fields: Record<UserActionType, Record<string, string | number | boolean>> = {
      usdSend: { destination: d, amount: "1", time: 1 },
      withdraw3: { destination: d, amount: "1", time: 1 },
      usdClassTransfer: { amount: "1", toPerp: true, nonce: 1 },
      sendAsset: { destination: d, sourceDex: "", destinationDex: "spot", token: "USDC", amount: "1", fromSubAccount: "", nonce: 1 },
      approveBuilderFee: { maxFeeRate: "0.025%", builder: d, nonce: 1 },
      approveAgent: { agentAddress: d, agentName: "stealth", nonce: 1 },
    };
    for (const t of Object.keys(py) as UserActionType[]) {
      const spec = USER_ACTIONS[t];
      expect([spec.primaryType, spec.fields.map((f) => f.name)]).toEqual(py[t]);
      const { action, signature, nonce } = await signUserAction(wallet, t, fields[t], true);
      expect(nonce).toBe(1);
      expect(action).toMatchObject({ type: t, signatureChainId: "0x66eee", hyperliquidChain: "Mainnet" });
      const message = Object.fromEntries(spec.fields.map((f) => [f.name, f.type === "uint64" ? BigInt(action[f.name] as number) : action[f.name]]));
      const signer = await recoverTypedDataAddress({
        domain: { name: "HyperliquidSignTransaction", version: "1", chainId: Number(HL_SIGNATURE_CHAIN_ID), verifyingContract: zeroAddress },
        types: { [spec.primaryType]: spec.fields },
        primaryType: spec.primaryType,
        message,
        signature: joinSignature(signature),
      } as never);
      expect(signer).toBe(wallet.address);
    }
  });

  it("a user-signed action carries exactly its own fields: none added, none missing, none overriding the chain", async () => {
    const d = "0x1111111111111111111111111111111111111111";
    await expect(signUserAction(wallet, "usdSend", { destination: d, amount: "1", time: 1, extra: "x" }, true)).rejects.toThrow(/not one of its fields/);
    await expect(signUserAction(wallet, "usdSend", { destination: d, amount: "1", time: 1, hyperliquidChain: "Testnet" }, true)).rejects.toThrow(/not one of its fields/);
    await expect(signUserAction(wallet, "usdSend", { destination: d, amount: "1" }, true)).rejects.toThrow(/missing time/);
    await expect(signUserAction(wallet, "usdSend", { destination: d, amount: 1, time: 1 }, true)).rejects.toThrow(/not a string/);
    await expect(signUserAction(wallet, "usdClassTransfer", { amount: "1", toPerp: "yes", nonce: 1 }, true)).rejects.toThrow(/not a boolean/);
    await expect(signUserAction(wallet, "approveBuilderFee", { maxFeeRate: "0.025%", builder: "nope", nonce: 1 }, true)).rejects.toThrow(/not an address/);
    await expect(signUserAction(wallet, "usdSend", { destination: d, amount: "1", time: 1.5 }, true)).rejects.toThrow();
  });
});

describe("msgpack, as Python's msgpack.packb", () => {
  const hex = (b: Uint8Array) => bytesToHex(b).slice(2);

  it("integers take their smallest form at every boundary", () => {
    const cases: [number | bigint, string][] = [
      [0, "00"], [127, "7f"], [128, "cc80"], [255, "ccff"], [256, "cd0100"], [65535, "cdffff"], [65536, "ce00010000"],
      [2 ** 32 - 1, "ceffffffff"], [2 ** 32, "cf0000000100000000"], [(1n << 64n) - 1n, "cfffffffffffffffff"],
      [-1, "ff"], [-32, "e0"], [-33, "d0df"], [-128, "d080"], [-129, "d1ff7f"], [-32768, "d18000"], [-32769, "d2ffff7fff"],
      [-(2 ** 31), "d280000000"], [-(2 ** 31) - 1, "d3ffffffff7fffffff"], [-(1n << 63n), "d38000000000000000"],
    ];
    for (const [n, h] of cases) expect(hex(packb(n))).toBe(h);
    expect(() => packb(1n << 64n)).toThrow();
    expect(() => packb(-(1n << 63n) - 1n)).toThrow();
  });

  it("strings, bytes, arrays and maps take their headers by length, strings by UTF-8 length", () => {
    expect(hex(packb("a".repeat(31))).slice(0, 2)).toBe("bf");
    expect(hex(packb("a".repeat(32))).slice(0, 4)).toBe("d920");
    expect(hex(packb("a".repeat(256))).slice(0, 6)).toBe("da0100");
    expect(hex(packb("a".repeat(65536))).slice(0, 10)).toBe("db00010000");
    expect(hex(packb("é"))).toBe("a2c3a9");
    expect(hex(packb("€".repeat(11))).slice(0, 4)).toBe("d921");
    expect(hex(packb(new Uint8Array([1, 2])))).toBe("c4020102");
    expect(hex(packb(new Uint8Array(256))).slice(0, 6)).toBe("c50100");
    expect(hex(packb(Array(15).fill(0))).slice(0, 2)).toBe("9f");
    expect(hex(packb(Array(16).fill(0))).slice(0, 6)).toBe("dc0010");
    expect(hex(packb(Array(65536).fill(0))).slice(0, 10)).toBe("dd00010000");
    expect(hex(packb(Object.fromEntries(Array.from({ length: 16 }, (_, i) => [`k${i}`, i])))).slice(0, 6)).toBe("de0010");
    expect(hex(packb({ b: 1, a: 2 }))).toBe("82a16201a16102");
    expect(hex(packb([null, true, false]))).toBe("93c0c3c2");
  });

  it("refuses what Python would hash differently: floats, integer-like keys, objects that are not plain maps", () => {
    expect(() => packb(1.5)).toThrow();
    expect(() => packb(Number.MAX_SAFE_INTEGER + 1)).toThrow();
    expect(() => packb({ z: 1, "1": 2 })).toThrow(/integer-like/);
    expect(() => packb(new Date() as never)).toThrow();
    expect(hex(packb({ "01": 1 }))).toBe("81a23031" + "01");
  });
});

void (null as unknown as Hex);
