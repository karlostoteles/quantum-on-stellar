#!/usr/bin/env bash
# Builds one of the two Soroban contracts of this tree. Needs the nightly toolchain of
# rust-toolchain.toml with the rust-src component (rustup component add rust-src).
#
#   SEED=1 FAST=1 ./scripts/build-contract.sh      the seed proof's verifier (contracts/seed) on the
#                                                  cheaper verifier (feature `fast`: PATCHES.md,
#                                                  change 6), which is the build on testnet
#   RECOVERY_PROOF=1 ./scripts/build-contract.sh   the recovery in one transaction
#                                                  (contracts/recovery-proof), which asks the
#                                                  verifier above to check the proof
#   SHAKE=1 with either                            also writes <name>.shaken.wasm next to the build:
#                                                  the same contract without the spec entries it
#                                                  does not use (crates/shake), which is what
#                                                  `stellar contract build` leaves and what is on
#                                                  testnet. The build itself is unchanged. The size
#                                                  limit is then checked on the shaken build.
#
# soroban-sdk 29 expects to be built by `stellar contract build` (stellar-cli >= 25.2), which also
# removes unused entries from the contract spec. This script builds with cargo directly, because
# the contract needs -Zbuild-std; it sets the variable stellar-cli sets.
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE=contract
FEATURES=()
PKG=
if [ "${SEED:-0}" = "1" ]; then PKG=stwo-soroban-seed; fi
if [ "${RECOVERY_PROOF:-0}" = "1" ]; then PKG=stwo-soroban-recovery-proof; fi
if [ -z "$PKG" ]; then
  echo "usage: SEED=1 FAST=1 [SHAKE=1] $0, or RECOVERY_PROOF=1 [SHAKE=1] $0" >&2
  exit 1
fi
if [ "${FAST:-0}" = "1" ]; then
  PROFILE=contract-fast; FEATURES+=(--features fast)
  # memory.copy / memory.fill instead of byte loops: Soroban's wasmi enables bulk memory. This
  # variable replaces the flags of .cargo/config.toml, so they are repeated here.
  export CARGO_TARGET_WASM32V1_NONE_RUSTFLAGS="-Zlocation-detail=none -Zfmt-debug=none -Zunstable-options -Cpanic=immediate-abort -Ctarget-feature=+bulk-memory"
fi
SOROBAN_SDK_BUILD_SYSTEM_SUPPORTS_SPEC_SHAKING_V2=1 cargo build \
  -p "$PKG" --target wasm32v1-none --profile "$PROFILE" -Zbuild-std=core,alloc ${FEATURES[@]+"${FEATURES[@]}"}
WASM=target/wasm32v1-none/$PROFILE/${PKG//-/_}.wasm
SIZE=$(stat -c %s "$WASM")
echo "$WASM: $SIZE bytes (Soroban limit 131072)"
# The limit applies to what would be deployed: with SHAKE=1 that is the shaken build.
DEPLOYABLE=$WASM
if [ "${SHAKE:-0}" = "1" ]; then
  DEPLOYABLE=${WASM%.wasm}.shaken.wasm
  cargo run -q -p stwo-soroban-shake -- "$WASM" --out "$DEPLOYABLE"
  SIZE=$(stat -c %s "$DEPLOYABLE")
fi
[ "$SIZE" -le 131072 ] || { echo "contract too large for Soroban: $DEPLOYABLE is $SIZE bytes" >&2; exit 1; }
