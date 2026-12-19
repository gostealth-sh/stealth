#!/usr/bin/env bash
# Recompiles the transact circuit, regenerates the Solidity verifier and a real proof for the
# fixture used by contracts/test/TransactVerifier.t.sol and the vault's end-to-end test. Run it after any circuit
# change. Scenario (a token exit with a HYPE fee note) and fixed test wallet: packages/sdk/scripts/gen-fixture.ts.
set -euo pipefail
cd "$(dirname "$0")/.."
# The pinned nargo and bb, never the global ones: see scripts/toolchain.sh.
source scripts/toolchain.sh

nargo compile --package transact < /dev/null
bb write_vk -b target/transact.json -o target -t evm
bb write_solidity_verifier -k target/vk -o ../contracts/src/verifier/TransactVerifier.sol -t evm
# The verifier must open the small-subgroup IPA grand sum at 1: without it, proofs of false statements verify.
grep -q "NUM_SMALL_IPA_OPENING_CLAIMS = 5" ../contracts/src/verifier/TransactVerifier.sol ||
    { echo "TransactVerifier.sol lacks the small-subgroup IPA boundary opening" >&2; exit 1; }
# Every Fiat-Shamir challenge must be a full field element (bb 6.x), not a 127-bit half.
! grep -q "splitChallenge" ../contracts/src/verifier/TransactVerifier.sol ||
    { echo "TransactVerifier.sol splits its Fiat-Shamir challenges" >&2; exit 1; }

# The witness carries a wallet signature, so it is built in TypeScript with a fixed test key.
(cd ../packages/sdk && npx tsx scripts/gen-fixture.ts)

nargo execute --package transact < /dev/null
bb prove -b target/transact.json -w target/transact.gz -o target -k target/vk -t evm
bb verify -k target/vk -p target/proof -i target/public_inputs -t evm

FIX=../contracts/test/fixtures
mkdir -p "$FIX"
cp target/proof "$FIX/transact.proof"
cp target/public_inputs "$FIX/transact.public_inputs"
# Only what noir_js needs: the debug symbols and file map carry absolute paths of this machine.
node -e 'const f=require("fs");const c=JSON.parse(f.readFileSync("target/transact.json"));delete c.debug_symbols;delete c.file_map;f.writeFileSync(process.argv[1],JSON.stringify(c))' ../packages/sdk/src/circuits/transact.json
echo "fixture written to $FIX"
