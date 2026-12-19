import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { toFunctionSelector, toFunctionSignature, type Abi, type AbiFunction } from "viem";
import { privateVaultAbi } from "../src/abi.js";
import { depositFactoryAbi } from "../src/deposit.js";
import { contractErrorText, revertedError } from "../src/errors.js";

/**
 * The SDK's ABIs of the vault and the deposit factory against the contracts as forge builds them: every function (with
 * its outputs), event (with which arguments are indexed) and error the SDK names must be the contract's. A shape the
 * contract changed (a struct, a view's return values, an event's arguments) fails here. Runs where forge is installed.
 */
const CONTRACTS = fileURLToPath(new URL("../../../contracts/", import.meta.url));
const forge = (() => {
  try {
    execFileSync("forge", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

const artifact = (file: string, name: string) => JSON.parse(readFileSync(`${CONTRACTS}out/${file}/${name}.json`, "utf8")).abi as Abi;

/** An ABI item as text: its signature, a function's outputs, an event's indexed arguments. */
function shape(item: Abi[number]): string {
  if (item.type === "function") return `function ${toFunctionSignature(item)} -> (${(item as AbiFunction).outputs.map((o) => o.type).join(",")})`;
  if (item.type === "event") return `event ${toFunctionSignature(item)} indexed ${item.inputs.map((i) => (i.indexed ? 1 : 0)).join("")}`;
  if (item.type === "error") return `error ${item.name}(${item.inputs.map((i) => i.type).join(",")})`;
  return item.type;
}

describe.runIf(forge)("the SDK's contract ABIs, against the compiled contracts", () => {
  execFileSync("forge", ["build", "src/PrivateVault.sol", "src/deposit/DepositFactory.sol"], { cwd: CONTRACTS, stdio: "ignore" });

  it("every function, event and error of privateVaultAbi is the vault's (its libraries' events and errors included)", () => {
    const built = new Set(
      [...artifact("PrivateVault.sol", "PrivateVault"), ...artifact("SwapLib.sol", "SwapLib"), ...artifact("AdminLib.sol", "AdminLib")].map(shape),
    );
    for (const item of privateVaultAbi) expect(built.has(shape(item)), shape(item)).toBe(true);
  });

  it("every function, event and error of depositFactoryAbi is the factory's", () => {
    const built = new Set(artifact("DepositFactory.sol", "DepositFactory").map(shape));
    for (const item of depositFactoryAbi) expect(built.has(shape(item)), shape(item)).toBe(true);
  });

  it("names the shapes the contract changes brought", () => {
    const names = new Set(privateVaultAbi.map(shape));
    expect(names).toContain("function tokenConfig(address) -> (bool,bool,uint256,uint256,uint256)");
    expect(names).toContain("function swapState() -> (address,bool,uint256,uint256,uint256)");
    expect(names).toContain("function exits(uint256) -> (uint128,uint64,uint64,address,address)");
    expect(names).toContain("event ExitStopped(uint256,uint64) indexed 10");
    expect([...names].some((n) => n.includes("SwapWindowFull"))).toBe(false);
    expect(new Set(depositFactoryAbi.map(shape))).toContain("event TokenSwept(address,bytes32,address,address,uint256) indexed 11100");
  });
});

describe("the contracts' new refusals, in plain words", () => {
  const selector = (sig: string) => toFunctionSelector(sig);

  it("reads a bundler's message by the error's name or by its selector", () => {
    expect(revertedError(new Error("bundler eth_estimateUserOperationGas: reverted with PreVerificationGasTooHigh()"))?.name).toBe("PreVerificationGasTooHigh");
    expect(revertedError(new Error(`UserOperation reverted during simulation with reason: ${selector("BadCiphertextLength()")}`))?.name).toBe("BadCiphertextLength");
    expect(revertedError(new Error("something else entirely"))).toBeUndefined();
  });

  it("has a sentence for each refusal the contract changes added", () => {
    const vault = ["AmountBelowMinimum()", "BadCiphertextLength()", "PreVerificationGasTooHigh()", "ExitAlreadyStopped()", "ExitIsStopped()", "UnknownRoot()"];
    for (const sig of vault) expect(contractErrorText(new Error(`reverted: ${selector(sig)}`), "vault"), sig).toMatch(/\w{4,}/);
    expect(contractErrorText(new Error("reverted with AmountBelowMinimum()"), "vault")).toMatch(/minimum shield/);
    expect(contractErrorText(new Error("reverted with PreVerificationGasTooHigh()"), "vault")).toMatch(/Nothing was spent/);
    expect(contractErrorText(new Error("reverted with NoRefundAddress()"), "depositFactory")).toMatch(/no refund address/);
    expect(contractErrorText(new Error("reverted with NothingToRefund()"), "depositFactory")).toMatch(/Nothing waits/);
    expect(contractErrorText(new Error("reverted with WrongOwner()"), "perpsBridge")).toMatch(/not the owner/);
  });

  it("keeps the error it does not know, and wraps the one it does with the original as its cause", async () => {
    const { explainContractError } = await import("../src/errors.js");
    const other = new Error("network down");
    expect(explainContractError(other, "vault")).toBe(other);
    const known = new Error("reverted with ExitAlreadyStopped()");
    const explained = explainContractError(known, "vault") as Error;
    expect(explained.message).toMatch(/cannot be renewed/);
    expect(explained.cause).toBe(known);
  });
});
