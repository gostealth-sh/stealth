import { BarretenbergSync } from "@aztec-foundation/bb.js";
import { describe, expect, it } from "vitest";
import { initHash } from "../src/hash.js";

/**
 * The hasher runs in this process, as WebAssembly. bb.js's default in Node is a native `bb` process reached through
 * shared memory, each hash a synchronous wait on it: when that wait never ends (a stale segment left by a process that
 * died, which bb.js does not clean up on macOS), the event loop stops for good and no timeout can fire.
 */
describe("the hasher", () => {
  it("runs in-process as WebAssembly, never through a native process", async () => {
    await initHash();
    const backend = (BarretenbergSync.getSingleton() as unknown as { backend: object }).backend;
    expect(backend.constructor.name).not.toMatch(/Native|Shm|Socket|Pipe/i);
    expect(backend.constructor.name).toMatch(/Wasm/i);
  });
});
