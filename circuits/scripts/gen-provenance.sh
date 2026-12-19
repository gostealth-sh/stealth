#!/usr/bin/env bash
# Compiles the provenance circuit (docs/elysium/provenance.md) for noir_js and prints its size. It has no on-chain
# verifier: proofs are checked off-chain, with the circuit's verification key.
set -euo pipefail
cd "$(dirname "$0")/.."
# The pinned nargo and bb, never the global ones: see scripts/toolchain.sh.
source scripts/toolchain.sh

nargo compile --package provenance < /dev/null
bb gates -b target/provenance.json
# Only what noir_js needs: the debug symbols and file map carry absolute paths of this machine.
node -e 'const f=require("fs");const c=JSON.parse(f.readFileSync("target/provenance.json"));delete c.debug_symbols;delete c.file_map;f.writeFileSync(process.argv[1],JSON.stringify(c))' ../packages/sdk/src/circuits/provenance.json
echo "circuit written to packages/sdk/src/circuits/provenance.json"
