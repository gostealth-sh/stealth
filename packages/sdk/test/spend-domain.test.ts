import { beforeAll, describe, expect, it } from "vitest";
import { getAddress, parseEther, type Address, type Hex, type PublicClient } from "viem";
import { initHash } from "../src/hash.js";
import { MerkleTree } from "../src/merkle.js";
import { BOB, fakeClient, notesFor, scanOf, VAULT } from "./client-fakes.js";

// The domain a spend is signed under (security review of 2026-12-03, R5). `spendDomain()` used to take the RPC's answer
// to `eip712Domain()` as it came, and kept it: an RPC that answered another contract or chain got the wallet to sign a
// Spend under it. (The vault computes its own digest, so such a signature could not spend here.) The domain's contract
// must now be the deployment's vault and its chain the client's, before anything is signed, and a refused domain is
// not kept.

beforeAll(async () => {
  await initHash();
});

const OTHER = getAddress("0x00000000000000000000000000000000000000bb");

/** The client of client-fakes.ts, its RPC answering `eip712Domain` with `domain`; records the domains signed under. */
function clientWithDomain(initial: readonly unknown[]) {
  let domain = initial;
  const { client, keys } = fakeClient();
  const tree = new MerkleTree();
  Object.assign(client, { scan: scanOf(notesFor(keys, tree, [parseEther("10"), parseEther("10")]), tree) });
  const rpc = (client as unknown as { publicClient: PublicClient }).publicClient as unknown as {
    readContract: (a: { functionName: string }) => Promise<unknown>;
  };
  const read = rpc.readContract;
  rpc.readContract = async (a) => (a.functionName === "eip712Domain" ? domain : read(a));
  const signed: { name?: string; chainId?: number; verifyingContract?: Address }[] = [];
  const wallet = (client as unknown as { wallet: { signTypedData: (a: { domain: never }) => Promise<Hex> } }).wallet;
  const sign = wallet.signTypedData.bind(wallet);
  wallet.signTypedData = async (a) => {
    signed.push(a.domain);
    return sign(a);
  };
  return { client, signed, answer: (d: readonly unknown[]) => (domain = d) };
}

describe("the domain the wallet is asked to sign a spend under", () => {
  it("is never another contract than the deployment's vault", async () => {
    const { client, signed } = clientWithDomain(["0x0f", "stealth", "1", 56n, OTHER, `0x${"00".repeat(32)}`, []]);
    await expect(client.unshield(parseEther("3"), BOB)).rejects.toThrow(/another contract than the vault/);
    expect(signed).toEqual([]);
  }, 30_000);

  it("is never another chain than the client's", async () => {
    const { client, signed } = clientWithDomain(["0x0f", "stealth", "1", 1n, VAULT, `0x${"00".repeat(32)}`, []]);
    await expect(client.unshield(parseEther("3"), BOB)).rejects.toThrow(/another chain than this one/);
    expect(signed).toEqual([]);
  }, 30_000);

  it("does not keep a domain it refused: the vault's own, answered next, is used", async () => {
    const { client, signed, answer } = clientWithDomain(["0x0f", "stealth", "1", 56n, OTHER, `0x${"00".repeat(32)}`, []]);
    await expect(client.spendDomain()).rejects.toThrow(/another contract/);
    answer(["0x0f", "stealth", "1", 56n, VAULT, `0x${"00".repeat(32)}`, []]);
    expect(await client.spendDomain()).toEqual({ name: "stealth", version: "1", chainId: 56, verifyingContract: VAULT });
    await client.unshield(parseEther("3"), BOB);
    expect(signed.map((d) => [d.verifyingContract, d.chainId])).toEqual([[VAULT, 56]]);
  }, 30_000);

  it("takes the vault's address in any case", async () => {
    const { client } = clientWithDomain(["0x0f", "stealth", "1", 56n, VAULT.toLowerCase(), `0x${"00".repeat(32)}`, []]);
    expect((await client.spendDomain()).chainId).toBe(56);
  });
});
