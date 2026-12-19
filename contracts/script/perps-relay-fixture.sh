#!/usr/bin/env bash
# Records a Relay quote, 0.05 BNB on BNB Chain -> Hyperliquid perps USDC, with BNB Chain's block at that time, for
# test/PerpsBridgeFork.t.sol. Out boxes send native BNB only, so the quote's one call is a native deposit into Relay's
# depository, with the amount as its value. The call does not depend on the block: the fork test runs at the latest
# block (or FORK_BLOCK), and the block is kept for the record. Read-only: a quote sends nothing. The user, recipient and
# refund address are a placeholder.
# Usage: script/perps-relay-fixture.sh [bnb chain rpc]
set -euo pipefail
rpc="${1:-${BSC_RPC:-https://bsc-rpc.publicnode.com}}"
cd "$(dirname "$0")/.."
out=test/fixtures/perps/relay-quotes.json
placeholder=0x2222222222222222222222222222222222222222
amount=50000000000000000

block=$(cast block-number --rpc-url "$rpc")
native=$(curl -sSf -X POST https://api.relay.link/quote -H 'content-type: application/json' --data-binary @- <<JSON
{"user":"$placeholder","recipient":"$placeholder","refundTo":"$placeholder","originChainId":56,
 "destinationChainId":1337,"originCurrency":"0x0000000000000000000000000000000000000000",
 "destinationCurrency":"0x00000000000000000000000000000000","amount":"$amount","tradeType":"EXACT_INPUT"}
JSON
)

# A native route has one step, the deposit, with one transaction: no approval comes before it.
steps=$(jq '.steps | length' <<<"$native")
items=$(jq '.steps[0].items | length' <<<"$native")
if [ "$steps" != 1 ] || [ "$items" != 1 ]; then
  echo "expected one step with one transaction, got $steps steps, $items items in the first" >&2
  exit 1
fi

mkdir -p "$(dirname "$out")"
jq -n --argjson block "$block" --argjson native "$native" --arg amount "$amount" '
  def call: .steps[0].items[0].data | {to: (.to | ascii_downcase), value: ((.value // "0") | tostring), data};
  {block: $block, native: ($native | call + {amount: $amount})}' > "$out"
echo "wrote $out at block $block"
