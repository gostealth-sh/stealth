import { describe, expect, it } from "vitest";
import type { PublicClient } from "viem";
import { PrivacyClient } from "../src/client.js";

const TOKEN = "0x0000000000000000000000000000000000007e57";

function clientWith(tokenPaused: boolean, allPaused: boolean) {
  const reads: string[] = [];
  const publicClient = {
    readContract: async ({ functionName }: { functionName: string }) => {
      reads.push(functionName);
      if (functionName === "tokenConfig") return [true, tokenPaused, 10n ** 21n, 10n ** 22n, 0n];
      if (functionName === "entriesPaused") return allPaused;
      if (functionName === "allowance") return 0n;
      throw new Error(`unexpected read ${functionName}`);
    },
  } as unknown as PublicClient;
  const client = new PrivacyClient(
    publicClient,
    { vault: "0x0000000000000000000000000000000000000001", entryPoint: "0x0000000000000000000000000000000000000002", deployBlock: 0n, appDomain: "test" } as never,
    {} as never,
    {} as never,
  );
  (client as unknown as { keys: unknown }).keys = { opk: 1n, viewPublicKey: new Uint8Array(32).fill(9) };
  const wallet = {
    account: { address: "0x00000000000000000000000000000000000000aa" },
    writeContract: async () => {
      throw new Error("sent");
    },
  };
  return { client, wallet, reads };
}

describe("shield of a token", () => {
  it("is refused while the vault's global entries pause is on, before asking the wallet anything", async () => {
    const { client, wallet } = clientWith(false, true);
    await expect(client.shield(wallet as never, 5n, undefined, TOKEN)).rejects.toThrow("Deposits of this token are paused.");
  });

  it("is refused while the token's own pause is on", async () => {
    const { client, wallet } = clientWith(true, false);
    await expect(client.shield(wallet as never, 5n, undefined, TOKEN)).rejects.toThrow("Deposits of this token are paused.");
  });

  it("goes on to the approval when neither pause is on", async () => {
    const { client, wallet, reads } = clientWith(false, false);
    await expect(client.shield(wallet as never, 5n, undefined, TOKEN)).rejects.toThrow("sent");
    expect(reads).toContain("allowance");
  });
});
