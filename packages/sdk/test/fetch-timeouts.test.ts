import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getAddress, type Address } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { depositStatus, depositTerms } from "../src/deposit.js";
import { fetchEpoch, fetchManifest, fetchTail, indexerVaultLogs } from "../src/events.js";
import { HlError, HlExchange, hlInfo } from "../src/hyperliquid/api.js";
import { KeyDirectory } from "../src/key-directory.js";
import { FETCH_TIMEOUTS } from "../src/net.js";
import { boxEnding, relayFundingQuote, relayStatus, relayWithdrawQuote } from "../src/perps.js";

// Every request to a service (the indexer, the deposit service, Relay, the perps service, Hyperliquid) gives up after
// FETCH_TIMEOUTS instead of waiting for good on a server that accepted the connection and never answers. A signed
// Hyperliquid action that times out may have gone through: it says so, and is never reported as refused.

const CONTRACT = getAddress("0x00000000000000000000000000000000000000c1");
const PERPS = getAddress("0x00000000000000000000000000000000000000d1");
const BOX = getAddress("0x00000000000000000000000000000000000000b1");
const saved = { ...FETCH_TIMEOUTS };

/** A server that never answers: the request ends only when its signal aborts it. */
const silent = vi.fn((_url: string | URL | Request, init?: RequestInit) => {
  const signal = init?.signal;
  return new Promise<Response>((_, reject) => {
    if (!signal) return;
    signal.addEventListener("abort", () => reject(signal.reason), { once: true });
  });
});

beforeEach(() => {
  Object.assign(FETCH_TIMEOUTS, { request: 30, file: 30 });
  silent.mockClear();
  vi.stubGlobal("fetch", silent);
});

afterEach(() => {
  Object.assign(FETCH_TIMEOUTS, saved);
  vi.unstubAllGlobals();
});

const timesOut = async (p: Promise<unknown>) => {
  const e = await p.then(
    () => undefined,
    (x: unknown) => x,
  );
  expect(e).toBeDefined();
  expect(String((e as Error).name ?? e)).toMatch(/TimeoutError|HlError/);
  return e;
};

describe("a service that never answers", () => {
  it("the indexer's events, manifest, epochs and tail", async () => {
    await timesOut(indexerVaultLogs("https://indexer.test", 0n));
    await timesOut(fetchManifest("https://indexer.test"));
    await timesOut(fetchEpoch("https://indexer.test", { n: 0, file: "x", sha256: "0x00", fromBlock: 0n, toBlock: 1n } as never));
    await timesOut(fetchTail("https://indexer.test", 0n));
  });

  it("the indexer's key directory", async () => {
    const dir = new KeyDirectory({} as never, CONTRACT, 0n) as unknown as { readServed(url: string): Promise<boolean> };
    await timesOut(dir.readServed("https://indexer.test"));
  });

  it("the deposit service", async () => {
    await timesOut(depositTerms("https://deposits.test"));
    await timesOut(depositStatus("https://deposits.test", BOX));
  });

  it("Relay and the perps service", async () => {
    const request = { amount: 5n * 10n ** 16n, perpsAddress: PERPS, refundBox: BOX, boxDeadline: 1_800_000_000, now: 1_799_990_000 };
    await timesOut(relayFundingQuote(request));
    await timesOut(relayFundingQuote({ ...request, quoteService: "https://perps.test" }));
    await timesOut(relayWithdrawQuote({ amount: 20_000_000n, perpsAddress: PERPS, inBox: BOX, boxDeadline: 1_800_000_000, now: 1_799_990_000 }));
    await timesOut(relayStatus(`0x${"12".repeat(32)}`));
  });

  it("the indexer's perps events, read from the chain instead", async () => {
    const ending = await boxEnding({
      box: BOX,
      fromBlock: 0n,
      bridge: PERPS as Address,
      indexerUrl: "https://indexer.test",
      client: { getBlockNumber: async () => 0n, getLogs: async () => [] },
    });
    expect(ending).toBeUndefined();
  });

  it("Hyperliquid's reads", async () => {
    await timesOut(hlInfo({ type: "meta" }));
  });

  it("a Hyperliquid action: it may have gone through, never refused", async () => {
    const exchange = new HlExchange(privateKeyToAccount(generatePrivateKey()));
    const e = (await timesOut(exchange.post({ type: "order" }, { r: "0x01", s: "0x02", v: 27 } as never, 1))) as HlError;
    expect(e).toBeInstanceOf(HlError);
    expect(e.refused).toBe(false);
    expect(e.message).toMatch(/may have gone through/);
  });
});
