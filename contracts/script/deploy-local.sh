#!/usr/bin/env bash
# Deploys stealth to a local anvil fork of BNB Chain (`pnpm fork`, chain id 31337) as the real rollout does
# (docs/bnb/deploy.md), with anvil's first account holding every role: the verifier, the vault and its EntryPoint
# deposit, StealthBurner and the fee collector, the router (no adapters: private trading is off at launch), the
# vault's configuration, and the check of the chain.
# STEALTH is not launched here, as the real rollout does not launch it (the team launches it on Flap): TOKEN names it,
# by default a Flap Tax Token V3 already migrated to its PancakeSwap V2 pair (0x8F4f…7777), standing in for STEALTH on
# the fork. The burner's keeper is the deployer unless KEEPER is set.
# Records go to deployments/31337.*.json (gitignored); `pnpm --filter @stealth/web sync 31337` then points the app at them.
# Usage: pnpm deploy:local (from the repository's root), or [TOKEN=0x…] script/deploy-local.sh [rpc]
set -euo pipefail
rpc="${1:-http://127.0.0.1:8545}"
cd "$(dirname "$0")/.."

# anvil's first default account: a public test key, never used for anything real.
key=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
# The team recipient of the exit fees, which the fee collector's deploy requires: anvil's second account unless set.
export TEAM_RECIPIENT="${TEAM_RECIPIENT:-0x70997970C51812dc3A010C7d01b50e0d17dc79C8}"

# The token standing in for STEALTH: a Flap Tax Token V3 trading against WBNB on PancakeSwap V2, as the burner requires.
export TOKEN="${TOKEN:-0x8F4fA09A800ff2934Af9f37C6C775695de8A7777}"
# Its minimum shield, which ConfigureVault requires below the token's 5,000,000 threshold: 35,000 tokens unless set.
# That is about what 0.0015 BNB (Deploy's DEFAULT_MIN_SHIELD for BNB) buys of a Flap launch just after its migration
# (about 23.2M tokens per BNB in the stand-in's pair on 2026-12-15), before its tax; for any other token it is only a
# value under the threshold.
stealth_min_shield="${STEALTH_MIN_SHIELD:-35000000000000000000000}"

run() { forge script "script/$1" --rpc-url "$rpc" --broadcast --private-key "$key" "${@:2}"; }

if [ "$(cast chain-id --rpc-url "$rpc")" != 31337 ]; then
  echo "$rpc is not a local fork with chain id 31337 (pnpm fork starts one)" >&2
  exit 1
fi
# anvil's public test accounts may carry EIP-7702 delegations on BNB Chain that sweep whatever they receive: on the
# fork, the deployer and the team recipient are plain accounts again.
for account in "$(cast wallet address "$key")" "$TEAM_RECIPIENT"; do
  cast rpc anvil_setCode "$account" 0x --rpc-url "$rpc" >/dev/null
done
forge build
run DeployVerifier.s.sol
run Deploy.s.sol
vault=$(jq -r .vault deployments/31337.vault.json)
# The vault's own EntryPoint deposit (docs/bnb/deploy.md), without which no wallet can estimate an operation's gas.
cast send 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108 'depositTo(address)' "$vault" --value 0.001ether \
  --rpc-url "$rpc" --private-key "$key"
run Deploy.s.sol --sig 'deployFees()'
run DeployTerminal.s.sol
STEALTH_MIN_SHIELD=$stealth_min_shield run ConfigureVault.s.sol
forge script script/VerifyTerminal.s.sol --rpc-url "$rpc"
