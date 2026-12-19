import { describe, expect, it } from "vitest";
import { parseEther, zeroAddress, type Address, type Hex } from "viem";
import { countPrivateTransactions, poolStats } from "../src/analytics.js";
import type { VaultLog } from "../src/events.js";

const VAULT: Address = "0x0000000000000000000000000000000000000a01";
const COLLECTOR: Address = "0x0000000000000000000000000000000000000a02";
const BURNER: Address = "0x0000000000000000000000000000000000000a03";
const TOKEN: Address = "0x0000000000000000000000000000000000007777";
const TEAM: Address = "0x0000000000000000000000000000000000000a06";
const h = (n: number) => `0x${n.toString(16).padStart(64, "0")}` as Hex;

/**
 * A chain with one shield into the vault and, once the fee contracts exist, their events: one split of 1 BNB (the
 * vault's fees and STEALTH's tax), half paid to the burner; a buy of 100 STEALTH for 0.4 BNB; 30 STEALTH burned as held;
 * 0.4 BNB left in the burner. STEALTH's tax: 3% on buys, 5% on sells. Records every contract read.
 */
function chainWith() {
  const reads: { address: Address; functionName: string; args?: unknown[] }[] = [];
  const logReads: Address[] = [];
  const logFrom = new Map<Address, bigint>();
  const log = (eventName: string, block: bigint, logIndex: number, args: Record<string, unknown>) => ({
    eventName,
    args,
    blockNumber: block,
    logIndex,
    transactionHash: h(Number(block)),
  });
  const client = {
    chain: { id: 56 },
    getBlockNumber: async () => 20n,
    getBlock: async ({ blockNumber }: { blockNumber: bigint }) => ({ timestamp: 1_000n + blockNumber }),
    getBalance: async ({ address }: { address: Address }) => (address === BURNER ? parseEther("0.4") : 0n),
    getLogs: async ({ address, fromBlock }: { address: Address | Address[]; fromBlock: bigint }) => {
      const asked = [address].flat();
      for (const a of asked) {
        logReads.push(a);
        if (!logFrom.has(a)) logFrom.set(a, fromBlock);
      }
      if (address === VAULT) {
        return [
          log("Shielded", 11n, 0, { amount: parseEther("2") }),
          log("NoteAdded", 11n, 1, { index: 0n }),
          log("NoteAdded", 11n, 2, { index: 1n }),
          log("VaultUpdated", 11n, 3, { totalBacking: parseEther("2"), pendingExitTotal: 0n }),
          log("ExitCreated", 12n, 0, { exitId: 1n, recipient: VAULT, amount: parseEther("0.99"), exitFee: parseEther("0.01"), gasFee: 0n, payableAt: 0n }),
          log("VaultUpdated", 12n, 1, { totalBacking: parseEther("1"), pendingExitTotal: 0n }),
        ];
      }
      return [
        ...(asked.includes(COLLECTOR)
          ? [
              log("Split", 13n, 0, { amount: parseEther("1"), teamShare: parseEther("0.5"), burnShare: parseEther("0.5") }),
              log("BurnerPaid", 13n, 1, { burner: BURNER, amount: parseEther("0.5") }),
              log("TeamPaid", 13n, 2, { recipient: TEAM, amount: parseEther("0.5") }),
            ]
          : []),
        ...(asked.includes(BURNER)
          ? [
              // Out of order: the stats sort them.
              log("HeldBurned", 16n, 0, { amount: parseEther("30") }),
              log("Burned", 15n, 0, { bnbSpent: parseEther("0.4"), tokensBurned: parseEther("100") }),
            ]
          : []),
      ];
    },
    readContract: async ({ address, functionName, args }: { address: Address; functionName: string; args?: unknown[] }) => {
      reads.push({ address, functionName, args });
      switch (functionName) {
        case "nextLeafIndex":
          return 2n;
        case "totalBacking":
          return parseEther("1");
        case "pendingExitTotal":
          return 0n;
        case "unsplit":
          return parseEther("0.001");
        case "totalBurned":
          return parseEther("130");
        case "token":
          return TOKEN;
        case "buyTaxRate":
          return 300;
        case "sellTaxRate":
          return 500;
        default:
          throw new Error(`unexpected read ${functionName}`);
      }
    },
  };
  return { client: client as never, reads, logReads, logFrom };
}

describe("poolStats", () => {
  it("loads the vault's figures with the vault alone, before STEALTH's launch, and leaves the burn out", async () => {
    const { client, reads, logReads } = chainWith();
    const s = await poolStats(client, { vault: VAULT, deployBlock: 10n });
    expect(reads.every((r) => r.address === VAULT)).toBe(true);
    expect(logReads.every((a) => a === VAULT)).toBe(true);
    expect(s.totalShielded).toBe(parseEther("1"));
    expect(s.notes).toBe(2);
    expect(s.shields).toBe(1);
    expect(s.shieldedVolume).toBe(parseEther("2"));
    expect(s.exits).toBe(1);
    expect(s.exitFees).toBe(parseEther("0.01"));
    expect(s.series.shielded).toHaveLength(2);
    expect(s.burn).toBeUndefined();
    expect(s.series.burned).toEqual([]);
    expect(s.split).toEqual({ teamBps: 5000, burnBps: 5000, team: 0n, toBurner: 0n, unsplit: 0n });
    expect(s.fees).toEqual({ exitFeeBps: 100, buyTaxBps: 0, sellTaxBps: 0 });
  });

  it("treats zero addresses as not given", async () => {
    const { client, reads } = chainWith();
    const s = await poolStats(client, { vault: VAULT, deployBlock: 10n, collector: zeroAddress, burner: zeroAddress, token: zeroAddress });
    expect(reads.every((r) => r.address === VAULT)).toBe(true);
    expect(s.burn).toBeUndefined();
  });

  it("adds StealthBurner's burns, FeeCollector's split and STEALTH's tax once the fee contracts are given", async () => {
    const { client, reads } = chainWith();
    const s = await poolStats(client, { vault: VAULT, deployBlock: 10n, collector: COLLECTOR, burner: BURNER });
    expect(s.burn).toEqual({
      total: parseEther("130"),
      bought: parseEther("100"),
      boughtBnb: parseEther("0.4"),
      held: parseEther("30"),
      pending: parseEther("0.4"),
      // 0.8 BNB spent and held: 0.5 from the collector, the rest (perps) 0.3.
      received: { collector: parseEther("0.5"), other: parseEther("0.3") },
    });
    expect(s.split).toEqual({ teamBps: 5000, burnBps: 5000, team: parseEther("0.5"), toBurner: parseEther("0.5"), unsplit: parseEther("0.001") });
    expect(s.fees).toEqual({ exitFeeBps: 100, buyTaxBps: 300, sellTaxBps: 500 });
    // Burned, then HeldBurned, in chain order.
    expect(s.series.burned.map((p) => p.value)).toEqual([100, 130]);
    // STEALTH as the burner names it.
    expect(reads.find((r) => r.functionName === "buyTaxRate")).toMatchObject({ address: TOKEN });
  });

  it("reads the fee contracts' events from their own deploy block", async () => {
    const { client, logFrom } = chainWith();
    // A deploy block no other test uses: the SDK keeps the fee contracts' logs per (contracts, start block) between calls.
    await poolStats(client, { vault: VAULT, deployBlock: 11n, collector: COLLECTOR, burner: BURNER, collectorFromBlock: 15n });
    expect(logFrom.get(COLLECTOR)).toBe(15n);
    expect(logFrom.get(BURNER)).toBe(15n);
  });

  // An indexer computing the stats itself gives its stored events, instead of asking itself for them over HTTP.
  it("takes the vault's events from a supplied source, with the same figures as read from the chain", async () => {
    const fromChain = chainWith();
    const want = await poolStats(fromChain.client, { vault: VAULT, deployBlock: 10n });
    const vaultLogs = (await (fromChain.client as { getLogs: (args: unknown) => Promise<unknown> }).getLogs({ address: VAULT, fromBlock: 10n })) as { eventName: string; args: Record<string, unknown>; blockNumber: bigint; logIndex: number; transactionHash: Hex }[];
    const supplied: VaultLog[] = vaultLogs.map((l) => ({ kind: l.eventName as VaultLog["kind"], blockNumber: l.blockNumber, logIndex: l.logIndex, transactionHash: l.transactionHash, args: l.args }));
    const { client, logReads } = chainWith();
    let asked = 0;
    const got = await poolStats(client, { vault: VAULT, deployBlock: 10n }, async () => (asked++, [...supplied].reverse()));
    expect(asked).toBe(1);
    expect(logReads).toEqual([]);
    expect(got).toEqual(want);
  });

  it("uses the token it is given", async () => {
    const { client, reads } = chainWith();
    const token: Address = "0x0000000000000000000000000000000000008888";
    await poolStats(client, { vault: VAULT, deployBlock: 10n, collector: COLLECTOR, burner: BURNER, token });
    expect(reads.some((r) => r.functionName === "token")).toBe(false);
    expect(reads.find((r) => r.functionName === "sellTaxRate")!.address).toBe(token);
  });
});

describe("countPrivateTransactions", () => {
  it("counts one per run of nullifiers, several operations per bundle", () => {
    const spent = (tx: number, logIndex: number): VaultLog => ({ kind: "NullifierSpent", blockNumber: BigInt(tx), logIndex, transactionHash: h(tx), args: { nullifier: BigInt(tx * 100 + logIndex) } });
    const logs = [
      spent(1, 0), spent(1, 1), spent(1, 2),
      spent(2, 3), spent(2, 4), spent(2, 5),
      spent(3, 0), spent(3, 1), spent(3, 2), spent(3, 9), spent(3, 10), spent(3, 11), // a bundle of two operations
    ];
    expect(countPrivateTransactions(logs.reverse())).toBe(4);
  });
});
