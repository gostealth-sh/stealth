import { beforeAll, describe, expect, it } from "vitest";
import { getAddress, type PublicClient } from "viem";
import { PrivacyClient } from "../src/client.js";
import { initHash } from "../src/hash.js";
import type { Prover } from "../src/prover.js";
import { isPrivacyWorkerStopped, PrivacyWorker, PrivacyWorkerStopped, serveWorker, type MessagePortLike } from "../src/worker.js";

// A PrivacyWorker over a real Worker handles the worker's failure itself: requests waiting for an answer fail with
// PrivacyWorkerStopped instead of waiting for good, the worker is terminated, its owner is told once, and a client
// holding it goes on without it (its scans on the page, a prover made again). `ready` checks that a new worker answers;
// `terminate` stops one. An app needs nothing of the protocol between the two.

const RPC = "https://rpc.test";
const VAULT = getAddress("0x00000000000000000000000000000000000000aa");

beforeAll(async () => {
  await initHash();
});

function channel(): [MessagePortLike, MessagePortLike] {
  const listeners: ((e: { data: unknown }) => void)[][] = [[], []];
  const end = (me: number): MessagePortLike => ({
    postMessage: (m) => setTimeout(() => listeners[1 - me]!.forEach((l) => l({ data: structuredClone(m) })), 0),
    addEventListener: (_type, l) => listeners[me]!.push(l),
  });
  return [end(0), end(1)];
}

/** A stand-in for a Worker: its messages go to `inside`, and `crash` fires its "error" event. */
function fakeWorker() {
  const [page, inside] = channel();
  const errors: ((e: { data: unknown }) => void)[] = [];
  let terminated = 0;
  const worker = {
    postMessage: (m: unknown) => page.postMessage(m),
    addEventListener: (type: string, l: (e: { data: unknown }) => void) => (type === "message" ? page.addEventListener("message", l) : errors.push(l)),
    terminate: () => void terminated++,
  };
  return { worker, inside, crash: () => errors.forEach((l) => l({ data: "out of memory" })), terminated: () => terminated };
}

/** A worker side whose provers never finish proving, counting the provers made. */
function serveHanging(inside: MessagePortLike) {
  let made = 0;
  serveWorker(inside, {
    createProver: async (): Promise<Prover> => {
      made++;
      return { prove: () => new Promise(() => undefined), destroy: async () => undefined };
    },
  });
  return { made: () => made };
}

describe("a PrivacyWorker over a Worker that fails", () => {
  it("fails the requests waiting, terminates the worker, tells its owner once, and refuses the next requests at once", async () => {
    const f = fakeWorker();
    serveHanging(f.inside);
    const failures: unknown[] = [];
    const w = new PrivacyWorker(f.worker, RPC, { onFailure: (e) => failures.push(e) });
    const prover = await w.prover({} as never, {});
    const waiting = prover.prove({});
    f.crash();
    const e = await waiting.then(
      () => undefined,
      (x: unknown) => x,
    );
    expect(e).toBeInstanceOf(PrivacyWorkerStopped);
    expect(isPrivacyWorkerStopped(e)).toBe(true);
    expect(w.stopped).toBe(true);
    expect(f.terminated()).toBe(1);
    f.crash();
    expect(failures).toHaveLength(1);
    await expect(prover.prove({})).rejects.toBeInstanceOf(PrivacyWorkerStopped);
  });

  it("terminate stops it: requests waiting fail, the worker is terminated, the owner is not told of a failure", async () => {
    const f = fakeWorker();
    serveHanging(f.inside);
    const failures: unknown[] = [];
    const w = new PrivacyWorker(f.worker, RPC, { onFailure: (e) => failures.push(e) });
    const waiting = (await w.prover({} as never, {})).prove({});
    w.terminate();
    await expect(waiting).rejects.toBeInstanceOf(PrivacyWorkerStopped);
    expect(f.terminated()).toBe(1);
    expect(failures).toEqual([]);
  });

  it("ready: true once a worker answers; false for one that does not within the time, which is then terminated", async () => {
    const live = fakeWorker();
    serveWorker(live.inside);
    expect(await new PrivacyWorker(live.worker, RPC).ready(1_000)).toBe(true);
    const silent = fakeWorker();
    const w = new PrivacyWorker(silent.worker, RPC);
    expect(await w.ready(50)).toBe(false);
    expect(silent.terminated()).toBe(1);
    expect(w.stopped).toBe(true);
  });
});

describe("a PrivacyClient whose worker failed", () => {
  it("goes on without it, and makes its prover again rather than keep the dead worker's", async () => {
    const client = new PrivacyClient({ chain: { id: 56 } } as unknown as PublicClient, { vault: VAULT, entryPoint: VAULT, deployBlock: 0n, appDomain: "localhost" }, {} as never, {} as never);
    client.crsBaseUrl = "https://app.test/crs";
    const first = fakeWorker();
    serveHanging(first.inside);
    client.worker = new PrivacyWorker(first.worker, RPC);
    await client.warmProver();
    first.crash();
    await new Promise((r) => setTimeout(r, 5));
    expect(client.worker).toBeUndefined();
    // A new worker: the next proof's prover is made there.
    const second = fakeWorker();
    const made = serveHanging(second.inside);
    client.worker = new PrivacyWorker(second.worker, RPC);
    await client.warmProver();
    expect(made.made()).toBe(1);
    // Destroying the client does not fail on the dead worker's prover.
    await client.destroy();
  });
});
