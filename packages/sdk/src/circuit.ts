import type { CompiledCircuit } from "@noir-lang/noir_js";
import circuit from "./circuits/transact.json" with { type: "json" };

/** The compiled `transact` circuit (circuits/crates/transact), kept in sync by circuits/scripts/gen-fixture.sh. */
export const transactCircuit = circuit as unknown as CompiledCircuit;
