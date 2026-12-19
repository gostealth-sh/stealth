#!/usr/bin/env bash
# Real proofs the vault must refuse, for contracts/test/VaultDigestBinding.t.sol: valid proofs of the fixture's token
# exit, each carrying the digest of something else the wallet signed (packages/sdk/scripts/gen-binding-fixture.ts),
# on the direct and the ERC-4337 path, and the honest ERC-4337 proof. The circuit and the verifier do not change, so
# this writes neither: bb checks each proof against the verifying key, with its own public inputs, before it is kept.
# Run it after gen-fixture.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
# The pinned nargo and bb, never the global ones: see scripts/toolchain.sh.
source scripts/toolchain.sh

nargo compile --package transact < /dev/null
bb write_vk -b target/transact.json -o target -t evm

KINDS="root nullifier commitment exitShares exitAsset feeShares extDataHash chainId vault"
rm -rf target/binding
mkdir -p target/binding
for path in direct erc4337; do
    for kind in honest $KINDS; do
        # The direct path's honest proof is the transact fixture.
        [ "$path/$kind" = "direct/honest" ] && continue
        (cd ../packages/sdk && npx tsx scripts/gen-binding-fixture.ts witness "$path" "$kind")
        nargo execute --package transact < /dev/null
        bb prove -b target/transact.json -w target/transact.gz -o target -k target/vk -t evm
        bb verify -k target/vk -p target/proof -i target/public_inputs -t evm
        cp target/proof "target/binding/$path-$kind.proof"
        cp target/public_inputs "target/binding/$path-$kind.public_inputs"
    done
done
(cd ../packages/sdk && npx tsx scripts/gen-binding-fixture.ts assemble)
