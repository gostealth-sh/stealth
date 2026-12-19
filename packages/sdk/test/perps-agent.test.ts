import { describe, expect, it } from "vitest";
import { recoverTypedDataAddress, zeroAddress, type Hex } from "viem";
import { closeWires, MARKET_SLIPPAGE, ticketWires, type HlExchange } from "../src/hyperliquid/api.js";
import { HL_SIGNATURE_CHAIN_ID, joinSignature, USER_ACTIONS } from "../src/hyperliquid/signing.js";
import { ensurePerpsAgent, newPerpsAgent, PERPS_AGENT_NAME, perpsAgentExchange, perpsMasterExchange, type PerpsKey } from "../src/perps.js";

// The perps key owns the account and only moves funds and approves; an agent wallet it approved does the trading.

const master: PerpsKey = { privateKey: "0x0123456789012345678901234567890123456789012345678901234567890123", address: "0x14dC79964da2C08b23698B3D3cc7Ca32193d9955" };

/** A Hyperliquid that records what is posted to /exchange and answers /info from `agents`. */
function hl(agents: unknown[] = []) {
  const posted: { action: Record<string, unknown>; signature: { r: Hex; s: Hex; v: number }; nonce: number }[] = [];
  const f = (async (url: string, init: RequestInit) => {
    const body = JSON.parse(init.body as string);
    if (url.endsWith("/info")) {
      expect(body).toMatchObject({ type: "extraAgents" });
      return new Response(JSON.stringify(agents));
    }
    posted.push(body);
    return new Response(JSON.stringify({ status: "ok", response: { type: "default", data: { statuses: ["success"] } } }));
  }) as typeof fetch;
  return { fetch: f, posted };
}

const market = { asset: 0, szDecimals: 2, mark: 100 };
const order = (ex: HlExchange) => ex.order(ticketWires({ market, isBuy: true, size: 1, type: "market" }).orders);

describe("the perps key and its agent wallet", () => {
  it("approves an agent with an ApproveAgent signature by the perps key", async () => {
    const { fetch, posted } = hl();
    const agent = newPerpsAgent();
    const ex = perpsMasterExchange({ ...master, address: (await import("viem/accounts")).privateKeyToAddress(master.privateKey) }, { fetch });
    await ex.approveAgent(agent.address, PERPS_AGENT_NAME);
    const { action, signature } = posted[0]!;
    expect(action).toMatchObject({ type: "approveAgent", agentAddress: agent.address.toLowerCase(), agentName: PERPS_AGENT_NAME, hyperliquidChain: "Mainnet", signatureChainId: HL_SIGNATURE_CHAIN_ID });
    const spec = USER_ACTIONS.approveAgent;
    const signer = await recoverTypedDataAddress({
      domain: { name: "HyperliquidSignTransaction", version: "1", chainId: Number(BigInt(HL_SIGNATURE_CHAIN_ID)), verifyingContract: zeroAddress },
      types: { [spec.primaryType]: spec.fields },
      primaryType: spec.primaryType,
      message: { hyperliquidChain: "Mainnet", agentAddress: agent.address, agentName: PERPS_AGENT_NAME, nonce: BigInt(action.nonce as number) },
      signature: joinSignature(signature),
    } as never);
    expect(signer).toBe(ex.account.address);
  });

  it("the perps key refuses to trade; the agent trades", async () => {
    const { fetch, posted } = hl();
    await expect(order(perpsMasterExchange(master, { fetch }))).rejects.toThrow(/does not trade/);
    await expect(perpsMasterExchange(master, { fetch }).updateLeverage(0, true, 5)).rejects.toThrow(/does not trade/);
    expect(posted).toHaveLength(0);
    await order(perpsAgentExchange(newPerpsAgent(), { fetch }));
    expect(posted[0]!.action).toMatchObject({ type: "order" });
  });

  it("the agent refuses to move funds or approve", async () => {
    const { fetch, posted } = hl();
    const ex = perpsAgentExchange(newPerpsAgent(), { fetch });
    const dest = "0x00000000000000000000000000000000000000dd";
    await expect(ex.withdraw3(dest, "1")).rejects.toThrow(/trades only/);
    await expect(ex.usdSend(dest, "1")).rejects.toThrow(/trades only/);
    await expect(ex.approveAgent(dest, "x")).rejects.toThrow(/trades only/);
    await expect(ex.approveBuilderFee(dest, 10)).rejects.toThrow(/trades only/);
    expect(posted).toHaveLength(0);
  });

  it("keeps an agent Hyperliquid lists as approved, and approves a new one otherwise", async () => {
    const agent = newPerpsAgent();
    const valid = [{ name: PERPS_AGENT_NAME, address: agent.address, validUntil: Date.now() + 30 * 86_400_000 }];
    const kept = hl(valid);
    const same = await ensurePerpsAgent({ master: perpsMasterExchange(master, { fetch: kept.fetch }), agent, opts: { fetch: kept.fetch } });
    expect(same).toEqual({ agent, approved: false });
    expect(kept.posted).toHaveLength(0);

    for (const agents of [[], [{ ...valid[0], validUntil: Date.now() + 1_000 }], [{ ...valid[0], name: "other" }]]) {
      const h = hl(agents);
      const r = await ensurePerpsAgent({ master: perpsMasterExchange(master, { fetch: h.fetch }), agent, opts: { fetch: h.fetch } });
      expect(r.approved).toBe(true);
      expect(r.agent.address).not.toBe(agent.address);
      expect(h.posted[0]!.action).toMatchObject({ type: "approveAgent", agentAddress: r.agent.address.toLowerCase() });
    }
  });
});

describe("market slippage", () => {
  it("is 5% by default and can be set per order", () => {
    expect(MARKET_SLIPPAGE).toBe(0.05);
    expect(ticketWires({ market, isBuy: true, size: 1, type: "market" }).orders[0]!.p).toBe("105");
    expect(ticketWires({ market, isBuy: true, size: 1, type: "market", slippage: 0.01 }).orders[0]!.p).toBe("101");
    expect(ticketWires({ market, isBuy: false, size: 1, type: "market", slippage: 0.02 }).orders[0]!.p).toBe("98");
    expect(closeWires(market, 2, 0.03)[0]!.p).toBe("97");
    // A trigger fills through the book by the same slippage.
    expect(ticketWires({ market, isBuy: true, size: 1, type: "market", slippage: 0.01, stopLoss: 90 }).orders[1]!.p).toBe("89.1");
  });

  it("refuses a slippage that is not a fraction between 0 and 1", () => {
    for (const slippage of [0, -0.01, 1, 2, Number.NaN]) {
      expect(() => ticketWires({ market, isBuy: true, size: 1, type: "market", slippage })).toThrow(/Slippage/);
    }
  });
});
