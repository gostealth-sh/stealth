import { beforeAll, describe, expect, it } from "vitest";
import { parseEther, type PublicClient } from "viem";
import { initHash } from "../src/hash.js";
import { hasRegisteredKey, readExitTerms, readRegisteredOpk } from "../src/reads.js";
import { account, BOB, fakeClient, NOW, TOKEN, VAULT } from "./client-fakes.js";

// The reads a page makes before any proof, from `@stealth/sdk/reads` with no prover loaded: the same answers as the
// PrivacyClient methods, from the same requests (the methods make them through these functions), on the same fake chain.

beforeAll(async () => {
  await initHash();
});

type Fixture = ReturnType<typeof fakeClient>;
const publicOf = (f: Fixture) => (f.client as unknown as { publicClient: PublicClient }).publicClient;

/** What `read` answers (or throws) and the requests it makes, on a fresh fake chain changed by `setup`. */
async function run<T>(read: (f: Fixture) => Promise<T>, setup: (f: Fixture) => void = () => undefined) {
  const f = fakeClient();
  setup(f);
  f.calls.length = 0;
  const answer = await read(f).then(
    (value) => ({ value }),
    (e: Error) => ({ error: e.message }),
  );
  return { answer, calls: [...f.calls] };
}

describe("readRegisteredOpk and hasRegisteredKey", () => {
  for (const [who, owner] of [
    ["a registered address", BOB],
    ["an address with no keys", account.address],
  ] as const) {
    it(`answer as registeredOpk for ${who}, with the same one keysOf read`, async () => {
      const method = await run((f) => f.client.registeredOpk(owner));
      const light = await run((f) => readRegisteredOpk(publicOf(f), VAULT, owner));
      expect(light).toEqual(method);
      expect(method.calls).toEqual([{ method: "readContract", functionName: "keysOf", args: [owner], blockNumber: undefined }]);
      const has = await run((f) => hasRegisteredKey(publicOf(f), VAULT, owner));
      expect(has.answer).toEqual({ value: owner === BOB });
      expect(has.calls).toEqual(method.calls);
    });
  }

  it("share the client's minute-long read when given its public client: the connect screen and activate read keysOf once", async () => {
    const f = fakeClient();
    f.calls.length = 0;
    expect(await hasRegisteredKey(publicOf(f), VAULT, BOB)).toBe(true);
    expect(await f.client.registeredOpk(BOB)).toBe(123n);
    expect(await f.client.isRegistered(BOB)).toBe(false);
    expect(f.calls.filter((c) => c.functionName === "keysOf")).toHaveLength(1);
    // Another public client (another chain connection) reads for itself.
    const other = fakeClient();
    other.calls.length = 0;
    expect(await readRegisteredOpk(publicOf(other), VAULT, BOB)).toBe(123n);
    expect(other.calls.filter((c) => c.functionName === "keysOf")).toHaveLength(1);
  });
});

describe("readExitTerms", () => {
  const window = (f: Fixture, book: readonly bigint[], config?: readonly unknown[]) => {
    const pc = publicOf(f) as unknown as { readContract: (c: { functionName: string }) => Promise<unknown> };
    const read = pc.readContract;
    // The fake's own read first, so that it is recorded; then the book (and config) of the case.
    pc.readContract = async (c) => {
      const r = await read(c);
      if (c.functionName === "tokenBook") return book;
      if (config && c.functionName === "tokenConfig") return config;
      return r;
    };
  };
  const cases: [string, Parameters<typeof readExitTerms>[2], ((f: Fixture) => void)?][] = [
    ["BNB, by default", undefined],
    ["BNB, named", 0n],
    ["a token", TOKEN],
    ["a token within its window", TOKEN, (f) => window(f, [0n, 0n, 0n, NOW - 3_600n, 500n, 0n])],
    ["a token past its window", TOKEN, (f) => window(f, [0n, 0n, 0n, NOW - 90_000n, 500n, 0n])],
    ["a token the vault does not list", TOKEN, (f) => window(f, [0n, 0n, 0n, 0n, 0n, 0n], [false, false, 0n, 0n, 0n])],
  ];
  for (const [what, asset, setup] of cases) {
    it(`answers as exitTerms for ${what}, from the same requests`, async () => {
      const method = await run((f) => f.client.exitTerms(asset), setup);
      const light = await run((f) => readExitTerms(publicOf(f), VAULT, asset), setup);
      expect(light).toEqual(method);
    });
  }

  for (const [what, start, used] of [
    ["within its window", NOW - 3_600n, 700n],
    ["past its window", NOW - 90_000n, 0n],
  ] as const) {
    it(`answers as exitTerms for BNB ${what}, from the same requests`, async () => {
      const setup = (f: Fixture) => void (f.chain.nativeWindow = [start, 700n, parseEther("5000")]);
      const method = await run((f) => f.client.exitTerms(), setup);
      const light = await run((f) => readExitTerms(publicOf(f), VAULT), setup);
      expect(light).toEqual(method);
      expect(light.answer).toMatchObject({ value: { window: { cap: parseEther("5000"), used, resetsAt: Number(start) + 86_400 } } });
    });
  }

  it("reads BNB's threshold and window, and a token's terms, with the chain's time in one eth_call", async () => {
    const native = await run((f) => readExitTerms(publicOf(f), VAULT));
    expect(native.answer).toEqual({
      value: { asset: 0n, exitFeeBps: 100n, delaySeconds: 86_400, largeExitThreshold: parseEther("1000"), window: { cap: 10n ** 30n, used: 0n, resetsAt: 86_400, seconds: 86_400 } },
    });
    expect(native.calls.map((c) => c.functionName)).toEqual(["largeExitThreshold", "nativeWindow"]);
    const token = await run((f) => readExitTerms(publicOf(f), VAULT, TOKEN), (f) => window(f, [0n, 0n, 0n, NOW - 3_600n, 500n, 0n]));
    expect(token.answer).toMatchObject({ value: { window: { cap: 10n ** 30n, used: 500n, resetsAt: Number(NOW) - 3_600 + 86_400, seconds: 86_400 } } });
    // tokenConfig and tokenBook at the multicall's block; getCurrentBlockTimestamp is Multicall3's own, not recorded.
    expect(token.calls.map((c) => c.functionName)).toEqual(["tokenConfig", "tokenBook"]);
  });
});
