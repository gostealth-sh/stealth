import { afterEach, describe, expect, it, vi } from "vitest";
import { getAddress, type Address, type PublicClient } from "viem";
import { PrivacyClient } from "../src/client.js";

const VAULT = "0x5a17000000000000000000000000000000000001" as Address;
const A = "0x1111111111111111111111111111111111111111" as Address;
const B = "0x2222222222222222222222222222222222222222" as Address;

/** What the fake indexer was asked, by path and query. */
let asked: string[] = [];

/** An indexer serving the tokens as TokenListed events only (an older one: no /v2/config), and a chain with nothing newer. */
function indexerWith(tokens: Address[]) {
  vi.stubGlobal("fetch", async (url: string) => {
    asked.push(url.replace("https://indexer.test", ""));
    if (url.includes("/v2/config")) return new Response("not found", { status: 404 });
    return new Response(
      JSON.stringify({
        events: tokens.map((token, i) => ({ block: String(10 + i), logIndex: 0, txHash: `0x${"ab".repeat(32)}`, kind: "TokenListed", args: { token, largeExitThreshold: "5", windowCap: "25" } })),
        next: null,
        head: "100",
      }),
    );
  });
}

/** An indexer serving `/v2/config` for `vault` with `tokens`, and the events of `eventTokens`. */
function indexerWithConfig(tokens: Address[], vault: Address = VAULT, eventTokens: Address[] = []) {
  vi.stubGlobal("fetch", async (url: string) => {
    asked.push(url.replace("https://indexer.test", ""));
    if (url.includes("/v2/config")) {
      return new Response(
        JSON.stringify({
          chainId: 56,
          vault,
          block: "500",
          at: 1,
          paused: false,
          entriesPaused: false,
          minShield: "1",
          largeExitThreshold: "2",
          swapState: { router: "0x00000000000000000000000000000000000000fe", paused: false, maxSwapIn: "3", pending: "0", maxGasFee: "4" },
          eip712Domain: { name: "stealth", version: "1", chainId: "56", verifyingContract: vault },
          tokens: tokens.map((address) => ({ address: address.toLowerCase(), symbol: "SERVED", name: "Served", decimals: 99, listed: true, entriesPaused: false })),
        }),
      );
    }
    return new Response(
      JSON.stringify({
        events: eventTokens.map((token, i) => ({ block: String(10 + i), logIndex: 0, txHash: `0x${"ab".repeat(32)}`, kind: "TokenListed", args: { token } })),
        next: null,
        head: "100",
      }),
    );
  });
}

function clientWith(multicall: PublicClient["multicall"]) {
  const rpc: string[] = [];
  const publicClient = {
    getBlockNumber: async () => (rpc.push("getBlockNumber"), 100n),
    getLogs: async () => (rpc.push("getLogs"), []),
    multicall,
  } as unknown as PublicClient;
  const c = new PrivacyClient(publicClient, { vault: VAULT, entryPoint: VAULT, deployBlock: 1n, appDomain: "gostealth.sh" }, {} as never, undefined as never);
  c.indexerUrl = "https://indexer.test";
  return Object.assign(c, { rpc });
}

const ok = (result: unknown) => ({ status: "success" as const, result });
const failed = { status: "failure" as const, error: new Error("execution reverted") };

describe("listedTokens", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    asked = [];
  });

  it("reads every token's details in one call, and names a token whose symbol cannot be read by its address", async () => {
    indexerWith([A, B]);
    const calls: unknown[][] = [];
    const multicall = (async ({ contracts }: { contracts: unknown[] }) => {
      calls.push(contracts);
      return [ok([true, false, 5n, 25n]), ok("AAA"), ok("Token A"), ok(18), ok([true, true, 5n, 25n]), failed, failed, ok(6)];
    }) as unknown as PublicClient["multicall"];
    const tokens = await clientWith(multicall).listedTokens();
    expect(calls).toHaveLength(1);
    expect(calls[0]).toHaveLength(8);
    expect(tokens.map((t) => [t.symbol, t.name, t.decimals, t.entriesPaused])).toEqual([
      ["AAA", "Token A", 18, false],
      ["0x2222…2222", "", 6, true],
    ]);
  });

  it("leaves out a token the vault does not list, or whose decimals cannot be read", async () => {
    indexerWith([A, B]);
    const multicall = (async () => [ok([false, false, 0n, 0n]), ok("AAA"), ok("A"), ok(18), ok([true, false, 5n, 25n]), ok("BBB"), ok("B"), failed]) as unknown as PublicClient["multicall"];
    expect(await clientWith(multicall).listedTokens()).toEqual([]);
  });

  it("tries again when the node refuses the call, such as a rate limit", async () => {
    indexerWith([A]);
    let n = 0;
    const multicall = (async () => {
      if (n++ === 0) throw new Error("Rate Limit Exceeded");
      return [ok([true, false, 5n, 25n]), ok("AAA"), ok("A"), ok(18)];
    }) as unknown as PublicClient["multicall"];
    const tokens = await clientWith(multicall).listedTokens();
    expect(n).toBe(2);
    expect(tokens.map((t) => t.symbol)).toEqual(["AAA"]);
  });

  it("without /v2/config, asks the indexer for the TokenListed events only", async () => {
    indexerWith([A]);
    const multicall = (async () => [ok([true, false, 5n, 25n]), ok("AAA"), ok("A"), ok(18)]) as unknown as PublicClient["multicall"];
    await clientWith(multicall).listedTokens();
    expect(asked.filter((u) => u.startsWith("/events"))).toEqual(["/events?from=1&kinds=TokenListed"]);
  });

  // The token list used to read every vault event from the deployment block, at every Refresh and after every swap.
  it("takes the list from /v2/config and checks it in one multicall: no event is read, again with `fresh`", async () => {
    indexerWithConfig([A, B]);
    const calls: { address: string; functionName: string }[][] = [];
    const multicall = (async ({ contracts }: { contracts: { address: string; functionName: string }[] }) => {
      calls.push(contracts);
      return [ok([true, false, 5n, 25n, 7n]), ok("AAA"), ok("Token A"), ok(18), ok([true, false, 5n, 25n, 0n]), ok("BBB"), ok("Token B"), ok(6)];
    }) as unknown as PublicClient["multicall"];
    const client = clientWith(multicall);
    const tokens = await client.listedTokens();
    await client.listedTokens(true);
    expect(asked).toEqual(["/v2/config", "/v2/config"]);
    expect(client.rpc).toEqual([]);
    expect(calls).toHaveLength(2);
    // The names, symbols and decimals shown are the chain's, not the indexer's.
    expect(tokens.map((t) => [t.address, t.symbol, t.decimals, t.minShield])).toEqual([
      [getAddress(A), "AAA", 18, 7n],
      [getAddress(B), "BBB", 6, 0n],
    ]);
  });

  it("drops a token the indexer names and the vault does not list", async () => {
    indexerWithConfig([A, B]);
    const multicall = (async () => [ok([true, false, 5n, 25n, 0n]), ok("AAA"), ok("A"), ok(18), ok([false, false, 0n, 0n, 0n]), ok("BBB"), ok("B"), ok(18)]) as unknown as PublicClient["multicall"];
    expect((await clientWith(multicall).listedTokens()).map((t) => t.symbol)).toEqual(["AAA"]);
  });

  it("ignores a config served for another vault, and reads the events instead", async () => {
    indexerWithConfig([A], "0x5a17000000000000000000000000000000000002", [B]);
    const multicall = (async ({ contracts }: { contracts: { address: string }[] }) => {
      expect(contracts[1]!.address).toBe(getAddress(B));
      return [ok([true, false, 5n, 25n, 0n]), ok("BBB"), ok("B"), ok(18)];
    }) as unknown as PublicClient["multicall"];
    expect((await clientWith(multicall).listedTokens()).map((t) => t.symbol)).toEqual(["BBB"]);
  });
});
