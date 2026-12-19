import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import circuit from "../src/circuits/transact.json" with { type: "json" };
import { PROOF_BYTES } from "../src/userop.js";

// The circuit the app proves with is the one the on-chain verifier was generated from: the constraint system of the
// multi-asset circuit v2 (circuits/crates/transact) that bb 6.1.0 turned into contracts/src/verifier/TransactVerifier.sol
// (pinned in TransactVerifier.t.sol). The pinned nargo 1.0.0 compiles the circuit's source to these same bytes. A Noir
// upgrade must leave this hash unchanged, or come with a new verifier.
// See docs/bnb/dependency-check.md and docs/bnb/multi-asset.md.
describe("circuit", () => {
  it("is the pinned constraint system", () => {
    const sha = createHash("sha256").update((circuit as { bytecode: string }).bytecode).digest("hex");
    expect(sha).toBe("652c1ae8a62bc232ba1e6cf5cca50a4250cecda999f546021b76a1899604e106");
  });

  it("makes proofs of PROOF_BYTES, the size of the placeholder proof that estimates use", () => {
    const proof = readFileSync(new URL("../../../contracts/test/fixtures/transact.proof", import.meta.url));
    expect(proof.length).toBe(PROOF_BYTES);
  });

  it("takes the v2 inputs: three notes in, four out, the asset and the fee pair", () => {
    const params = (circuit as unknown as { abi: { parameters: { name: string; visibility: string }[] } }).abi.parameters;
    expect(params.filter((p) => p.visibility === "public").map((p) => p.name)).toEqual([
      "root",
      "nullifiers",
      "out_commitments",
      "exit_shares",
      "exit_asset",
      "fee_shares",
      "ext_data_hash",
      "digest_hi",
      "digest_lo",
    ]);
    expect(params.map((p) => p.name)).toContain("asset");
  });
});
