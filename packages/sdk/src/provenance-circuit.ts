import type { CompiledCircuit } from "@noir-lang/noir_js";
import circuit from "./circuits/provenance.json" with { type: "json" };

/**
 * The compiled provenance circuit (circuits/crates/provenance), kept in sync by circuits/scripts/gen-provenance.sh.
 * Imported on demand, so an app that never proves provenance does not load it.
 */
export const provenanceCircuit = circuit as unknown as CompiledCircuit;
