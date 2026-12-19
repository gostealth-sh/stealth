import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { createWalletClient, getAddress, http, parseEther, type Hex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PrivacyClient } from "../src/client.js";
import { initHash } from "../src/hash.js";
import { keyDerivationMessage, keysFromSignature } from "../src/keys.js";
import { MerkleTree } from "../src/merkle.js";
import { bundlerSubmitter } from "../src/submitters.js";
import { account, BOB, fakeClient, notesFor, OWNER_KEY, scanOf, TOKEN, VAULT, type RecordedCall } from "./client-fakes.js";

// What a private action waits for before the wallet is asked to sign (docs/bnb/indexing-plan.md, step 3): one
// eth_call with every read the spend checks (the root's validity, the chain's time, the domain, the gas fee's ceiling,
// the exit threshold, a token's terms), a swap's quotes in one more, and nothing from the bundler when a form fetched
// the price and the estimate as it opened.

beforeAll(async () => {
  await initHash();
});

afterEach(() => vi.unstubAllGlobals());

/**
 * Counts the sequential rounds of requests to the public client: a request that starts while none is in flight opens a
 * new round. Requests a multicall makes inside the fake are part of its round. Only those before `stop()` count.
 */
function rounds(client: PrivacyClient) {
  const rpc = (client as unknown as { publicClient: Record<string, unknown> }).publicClient;
  let inFlight = 0;
  let multicalls = 0;
  let stopped = false;
  const log: string[][] = [];
  for (const [name, fn] of Object.entries(rpc)) {
    if (typeof fn !== "function") continue;
    rpc[name] = async (...a: unknown[]) => {
      // The reads a multicall is made of, in the fake: part of its one request.
      const inner = multicalls > 0 && (name === "readContract" || name === "simulateContract");
      if (!stopped && !inner) {
        if (inFlight === 0) log.push([]);
        log.at(-1)!.push(name);
      }
      if (!inner) inFlight++;
      if (name === "multicall") multicalls++;
      try {
        return await (fn as (...x: unknown[]) => Promise<unknown>)(...a);
      } finally {
        if (name === "multicall") multicalls--;
        if (!inner) inFlight--;
      }
    };
  }
  return { log, stop: () => (stopped = true) };
}

/** The client of client-fakes.ts with notes, its rounds counted until the wallet is asked to sign. */
function withNotes() {
  const f = fakeClient();
  const tree = new MerkleTree();
  Object.assign(f.client, { scan: scanOf(notesFor(f.keys, tree, [parseEther("5"), parseEther("3"), parseEther("1")]), tree) });
  const r = rounds(f.client);
  f.client.onStep = (s) => s === "signing" && r.stop();
  return { ...f, rounds: r.log };
}

describe("rounds before the wallet is asked", () => {
  it("an unshield: one eth_call", async () => {
    const { client, rounds } = withNotes();
    await client.unshield(parseEther("1"), getAddress("0x00000000000000000000000000000000000000dd"));
    expect(rounds).toEqual([["multicall"]]);
  });

  it("a send to a recipient the directory already holds: one eth_call", async () => {
    const { client, rounds } = withNotes();
    expect(await client.canReceive(BOB)).toBe(true);
    rounds.length = 0;
    await client.send(BOB, parseEther("1"));
    expect(rounds).toEqual([["multicall"]]);
  });

  it("a swap: the spend's reads, then both quotes at that block", async () => {
    const { client, rounds, calls } = withNotes();
    await client.privateSwap({ assetOut: TOKEN, amountIn: parseEther("1"), slippageBps: 300 });
    expect(rounds).toEqual([["multicall"], ["multicall"]]);
    // The quotes were read at the block the first eth_call gave.
    const quotes = calls.filter((c) => c.method === "simulateContract");
    expect(quotes).toHaveLength(2);
    expect(quotes.every((q) => q.blockNumber === 100n)).toBe(true);
  });

  it("the spend's one eth_call holds the root's validity, the chain's time, the domain, the ceiling and the threshold", async () => {
    const { client, calls } = withNotes();
    await client.unshield(parseEther("1"), getAddress("0x00000000000000000000000000000000000000dd"));
    const read = new Set(calls.filter((c: RecordedCall) => c.method === "readContract").map((c) => c.functionName));
    for (const f of ["isKnownRoot", "isFinalRoot", "rootReplacedAt", "eip712Domain", "swapState", "largeExitThreshold"]) expect(read.has(f)).toBe(true);
    expect(calls.some((c) => c.method === "getBlock")).toBe(false);
  });

  it("a swap quote on its own: two rounds", async () => {
    const { client, rounds } = withNotes();
    await client.quoteSwap(0n, parseEther("1"), TOKEN);
    expect(rounds).toEqual([["multicall"], ["multicall"]]);
  });
});

describe("the bundler, after a form fetched the price and the estimate", () => {
  /** A bundler answering every request, recording the methods. */
  function bundler() {
    const methods: string[] = [];
    vi.stubGlobal("fetch", async (_url: string, init: { body: string }) => {
      const { method } = JSON.parse(init.body) as { method: string };
      methods.push(method);
      const result =
        method === "pimlico_getUserOperationGasPrice"
          ? { standard: { maxFeePerGas: "0x8f0d180", maxPriorityFeePerGas: "0x0" } }
          : method === "eth_estimateUserOperationGas"
            ? { preVerificationGas: "0x30000" }
            : method === "eth_sendUserOperation"
              ? `0x${"aa".repeat(32)}`
              : { success: true, logs: [], receipt: { transactionHash: `0x${"11".repeat(32)}`, logs: [] } };
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
    });
    return methods;
  }

  for (const kind of ["send", "unshield", "swap"] as const) {
    it(`${kind}: asks the bundler nothing before the wallet`, async () => {
      const { client } = withNotes();
      Object.assign(client, { submitter: bundlerSubmitter("https://bundler.test") });
      const methods = bundler();
      await client.prepareSpend(kind);
      expect(methods).toEqual(["pimlico_getUserOperationGasPrice", "eth_estimateUserOperationGas"]);
      methods.length = 0;
      let atPrompt: string[] | undefined;
      client.onStep = (s) => s === "signing" && (atPrompt = [...methods]);
      if (kind === "send") await client.send(BOB, parseEther("1"));
      else if (kind === "unshield") await client.unshield(parseEther("1"), getAddress("0x00000000000000000000000000000000000000dd"));
      else await client.privateSwap({ assetOut: TOKEN, amountIn: parseEther("1"), slippageBps: 300 });
      expect(atPrompt).toEqual([]);
      expect(methods.slice(0, 1)).toEqual(["eth_sendUserOperation"]);
    });
  }

  it("the warm estimate carries none of the user's notes, and works before any scan with the price alone", async () => {
    const { client, keys } = withNotes();
    const estimated: Hex[] = [];
    Object.assign(client, {
      submitter: { gasPrice: async () => ({ maxFeePerGas: 1n, maxPriorityFeePerGas: 0n }), estimate: async (op: { signature: Hex }) => (estimated.push(op.signature), {}) },
    });
    await client.prepareSpend("send");
    const own = (client as unknown as { scan: { notes: { nk: bigint }[] } }).scan.notes;
    expect(estimated).toHaveLength(1);
    expect(own.length).toBeGreaterThan(0);
    expect(estimated[0]!.toLowerCase()).not.toContain(keys.opk.toString(16));
    Object.assign(client, { scan: undefined });
    await client.prepareSpend("send");
    expect(estimated).toHaveLength(1);
  });
});

describe("reads made once", () => {
  it("keysOf(own): the connect screen, activate and isRegistered read it once", async () => {
    const message = keyDerivationMessage({ domain: "localhost", address: account.address, chainId: 56, vault: VAULT });
    const wallet = createWalletClient({ account: privateKeyToAccount(OWNER_KEY), transport: http("http://127.0.0.1:1") });
    const keys = await keysFromSignature(message, await wallet.signMessage({ message }));
    const reads: string[] = [];
    const publicClient = {
      chain: { id: 56 },
      readContract: async ({ functionName }: { functionName: string }) => (reads.push(functionName), [keys.opk, `0x${"00".repeat(32)}`]),
    } as unknown as PublicClient;
    const client = new PrivacyClient(publicClient, { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    expect(await client.registeredOpk(account.address)).toBe(keys.opk);
    await client.activate(wallet as never);
    expect(await client.isRegistered(account.address)).toBe(true);
    expect(reads).toEqual(["keysOf"]);
  });

  it("minShield: a form's check and the shield it starts read it once", async () => {
    const reads: string[] = [];
    const publicClient = { readContract: async ({ functionName }: { functionName: string }) => (reads.push(functionName), 5n) } as unknown as PublicClient;
    const client = new PrivacyClient(publicClient, { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    expect(await client.minShield()).toBe(5n);
    expect(await client.minShield()).toBe(5n);
    expect(reads).toEqual(["minShield"]);
  });
});
