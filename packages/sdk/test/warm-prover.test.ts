import { beforeAll, describe, expect, it } from "vitest";
import { initHash } from "../src/hash.js";
import { NO_CRS_BASE_URL } from "../src/prover.js";
import { fakeClient } from "./client-fakes.js";

beforeAll(async () => {
  await initHash();
});

describe("warmProver", () => {
  it("creates the prover once, and a proof asked for meanwhile waits for that one", async () => {
    const { client } = fakeClient();
    let created = 0;
    let finish!: () => void;
    const prover = { destroy: async () => {} };
    // A worker whose prover takes a while to come up.
    Object.assign(client, {
      prover: undefined,
      crsBaseUrl: "https://app.test/crs",
      worker: {
        prover: () => {
          created++;
          return new Promise((resolve) => {
            finish = () => resolve(prover);
          });
        },
      },
    });
    const warming = client.warmProver();
    const forProof = (client as unknown as { getProver: () => Promise<unknown> }).getProver();
    finish();
    await warming;
    expect(await forProof).toBe(prover);
    expect(created).toBe(1);
    // Once created, it is the one every later proof uses.
    await client.warmProver();
    expect(created).toBe(1);
  });

  it("refuses without a CRS address, as proving does", async () => {
    const { client } = fakeClient();
    Object.assign(client, { prover: undefined });
    await expect(client.warmProver()).rejects.toThrow(NO_CRS_BASE_URL);
  });
});
