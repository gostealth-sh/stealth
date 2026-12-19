import { beforeAll, describe, expect, it } from "vitest";
import { initHash } from "../src/hash.js";
import type { PrivacyKeys } from "../src/keys.js";
import type { Prover } from "../src/prover.js";
import { fakeClient } from "./client-fakes.js";

// One Barretenberg instance per circuit and client: a sub-client (a payment link's, the private address's) proves with
// its parent's prover, even one still being created, and never makes one of its own that nobody destroys. The provenance
// prover is made once, however many proofs ask for it at once.

beforeAll(async () => {
  await initHash();
});

type Internals = {
  warmProver(): Promise<void>;
  destroy(): Promise<void>;
  getProver(): Promise<Prover>;
  getProvenanceProver(): Promise<Prover>;
  subClient(keys: PrivacyKeys, wallet: undefined): Internals;
};

/** A client whose worker makes provers slowly, counting them and their destructions by circuit. */
function slowProvers() {
  const { client, keys } = fakeClient();
  const made: string[] = [];
  const destroyed: string[] = [];
  const finish: (() => void)[] = [];
  Object.assign(client, {
    prover: undefined,
    crsBaseUrl: "https://app.test/crs",
    worker: {
      prover: (_circuit: unknown, opts: { srsSize?: number }) => {
        const kind = opts.srsSize ? "provenance" : "transact";
        made.push(kind);
        return new Promise<Prover>((resolve) => {
          finish.push(() =>
            resolve({
              prove: async () => ({ proof: "0x", publicInputs: [] }),
              destroy: async () => void destroyed.push(kind),
            }),
          );
        });
      },
    },
  });
  const release = async () => {
    for (let i = 0; i < 20 && finish.length === 0; i++) await new Promise((r) => setTimeout(r, 5));
    for (const f of finish.splice(0)) f();
  };
  return { client: client as unknown as Internals, keys, made, destroyed, release };
}

describe("a sub-client's prover", () => {
  it("is its parent's, even while the parent is still creating it", async () => {
    const { client, keys, made, release } = slowProvers();
    const warming = client.warmProver();
    const sub = client.subClient(keys, undefined);
    const forSub = sub.getProver();
    await release();
    await warming;
    expect(await forSub).toBe(await client.getProver());
    expect(made).toEqual(["transact"]);
  });

  it("is created by the parent when the sub-client asks first, and destroyed once with it", async () => {
    const { client, keys, made, destroyed, release } = slowProvers();
    const sub = client.subClient(keys, undefined);
    const forSub = sub.getProver();
    await release();
    const p = await forSub;
    expect(await client.getProver()).toBe(p);
    expect(made).toEqual(["transact"]);
    await client.destroy();
    expect(destroyed).toEqual(["transact"]);
  });
});

describe("the provenance prover", () => {
  it("is created once for proofs asked at once, shared with sub-clients, and destroyed with the client", async () => {
    const { client, keys, made, destroyed, release } = slowProvers();
    const a = client.getProvenanceProver();
    const b = client.getProvenanceProver();
    const c = client.subClient(keys, undefined).getProvenanceProver();
    await release();
    const [pa, pb, pc] = await Promise.all([a, b, c]);
    expect(pb).toBe(pa);
    expect(pc).toBe(pa);
    expect(made).toEqual(["provenance"]);
    await client.destroy();
    expect(destroyed).toEqual(["provenance"]);
  });
});
