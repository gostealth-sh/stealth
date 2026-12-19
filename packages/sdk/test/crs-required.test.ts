import { beforeAll, describe, expect, it, vi } from "vitest";
import { getAddress, parseEther } from "viem";
import { initHash } from "../src/hash.js";
import { MerkleTree } from "../src/merkle.js";
import { NO_CRS_BASE_URL, TransactProver } from "../src/prover.js";
import { account, fakeClient, notesFor, scanOf } from "./client-fakes.js";

// Without crsBaseUrl the prover would load its data from Aztec's CDN, which would see the user's IP: nothing proves.

beforeAll(async () => {
  await initHash();
});

describe("proving without a CRS address", () => {
  it("creates no prover", async () => {
    await expect(TransactProver.create({ bytecode: "", abi: {} } as never)).rejects.toThrow(NO_CRS_BASE_URL);
  });

  it("refuses a private action before anything is signed", async () => {
    const { client, keys, sent } = fakeClient();
    const tree = new MerkleTree();
    Object.assign(client, { prover: undefined, scan: scanOf(notesFor(keys, tree, [parseEther("3")]), tree) });
    const sign = vi.spyOn((client as unknown as { wallet: { signTypedData: () => unknown } }).wallet, "signTypedData");
    await expect(client.unshield(parseEther("1"), getAddress("0x00000000000000000000000000000000000000dd"))).rejects.toThrow(NO_CRS_BASE_URL);
    expect(sign).not.toHaveBeenCalled();
    expect(sent).toHaveLength(0);
  });

  it("refuses a provenance proof", async () => {
    const { client } = fakeClient();
    await expect(client.proveProvenance(1n, [account.address])).rejects.toThrow(NO_CRS_BASE_URL);
  });
});
