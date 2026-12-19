#!/usr/bin/env bash
# Real proofs of a private swap, for contracts/test/VaultSwapFork.t.sol. The circuit and the verifier do not change for
# swaps, so this writes neither: it proves with the circuit as it is, and bb checks each proof against the verifying key
# before it is kept. Scenarios: packages/sdk/scripts/gen-swap-fixture.ts.
set -euo pipefail
cd "$(dirname "$0")/.."
# The pinned nargo and bb, never the global ones: see scripts/toolchain.sh.
source scripts/toolchain.sh

nargo compile --package transact < /dev/null
bb write_vk -b target/transact.json -o target -t evm

FIX=../contracts/test/fixtures
for scenario in buy sell; do
    (cd ../packages/sdk && npx tsx scripts/gen-swap-fixture.ts "$scenario")
    nargo execute --package transact < /dev/null
    bb prove -b target/transact.json -w target/transact.gz -o target -k target/vk -t evm
    bb verify -k target/vk -p target/proof -i target/public_inputs -t evm
    cp target/proof "$FIX/swap-$scenario.proof"
    cp target/public_inputs "$FIX/swap-$scenario.public_inputs"
done
echo "swap fixtures written to $FIX"
