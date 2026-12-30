#!/usr/bin/env bash
# Rebuilds the two contracts deployed on testnet and checks that each is byte for byte the Wasm
# recorded in deployments/testnet-recovery-proof.json (`wasm_sha256`, which was read back from
# the network after deploying): the code on chain is the code in this tree. It also leaves in
# target/ the builds the tests import. Exit status 1 if a build differs.
#
#   ./scripts/check-deployed.sh
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
RECORD=deployments/testnet-recovery-proof.json

check() { # <wasm> <contract, as the record names it>
  local want got
  want=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]]["wasm_sha256"])' "$RECORD" "$2")
  got=$(sha256sum "$1" | cut -d' ' -f1)
  if [ "$got" = "$want" ]; then
    echo "same bytes as on testnet: $1 ($RECORD, $2)"
  else
    echo "DIFFERENT from $RECORD ($2): $1 is $got, deployed $want" >&2
    fail=1
  fi
}

# The seed proof's verifier and the contract that asks it, both deployed without the spec entries
# they do not use (SHAKE=1).
SEED=1 FAST=1 SHAKE=1 ./scripts/build-contract.sh
check target/wasm32v1-none/contract-fast/stwo_soroban_seed.shaken.wasm verifier
RECOVERY_PROOF=1 SHAKE=1 ./scripts/build-contract.sh
check target/wasm32v1-none/contract/stwo_soroban_recovery_proof.shaken.wasm recovery
exit $fail
