import { describe, expect, it } from "vitest";
import type { Hex, PublicClient } from "viem";
import { PrivacyClient } from "../src/client.js";
import type { PrivateAddress } from "../src/private-address.js";

// Its own file, so the hash module starts unloaded, as on a page that only pays a private address.
describe("shield into someone's private address", () => {
  it("works without activation: it loads the hash itself", async () => {
    const client = new PrivacyClient(
      // The vault's minimum shield, its only read.
      { readContract: async () => 0n } as unknown as PublicClient,
      { vault: "0x0000000000000000000000000000000000000001", entryPoint: "0x0000000000000000000000000000000000000002", deployBlock: 0n, appDomain: "test" } as never,
      {} as never,
      {} as never,
    );
    const to: PrivateAddress = { opk: 123n, viewKey: new Uint8Array(32).fill(9) } as never;
    let sent: { args?: unknown[]; value?: bigint } | undefined;
    const wallet = {
      writeContract: async (req: { args: unknown[]; value: bigint }) => {
        sent = req;
        throw new Error("sent");
      },
    };
    await expect(client.shield(wallet as never, 5n, to)).rejects.toThrow("sent");
    expect(sent?.value).toBe(5n);
    expect(typeof (sent?.args?.[0] as bigint)).toBe("bigint");
    expect((sent?.args?.[1] as Hex).startsWith("0x")).toBe(true);
  });
});
