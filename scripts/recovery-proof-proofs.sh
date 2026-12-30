#!/usr/bin/env bash
# Makes the three proofs that contracts/recovery-proof/tests/onchain.rs reads. TEST SEEDS ONLY: the
# seeds are accounts 0 and 1 of SEP-0005's test 1, published test vectors.
#
#   ./scripts/recovery-proof-proofs.sh [output directory, default proofs/seed]
#
#   recovery-owner.bin          the owner of account 0 proves its seed, for a new key of 1,312 bytes 0xA5
#   recovery-other-seed.bin     someone proves the seed of account 1, for account 0 and a key of 0x5A
#   recovery-owner-compact.bin  the first again, at the compact setting (9 queries), which the verifier
#                               has refused since 23 December: the tests expect it to recover nothing
#
# A proof is bound to SHA-256(tag || network id || contract || account || SHA-256(new key)), as
# the contract computes it. The test's network is testnet's id and its contract address is 32
# bytes 0x5e; the test recomputes both bindings and says so if these files are for other values.
# The blinding is random, so the files differ from run to run.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-proofs/seed}
ACCOUNT_0=e3726830a0b60cb5f52c844cffcd4eed65eba5c155e89b26411562724e71e544
SEED_0=4d691bc19b44a1383b1a0a130aaca3e05c3c1a371dbe45930ef9b761f7a74691
SEED_1=88f296c601bafd56fd19d1856ee46670b9e2c87db0455ca792b5d8d588a353f1

# binding <account, 64 hex> <the byte the 1,312-byte new key is filled with, 2 hex>
binding() {
  python3 -c '
import hashlib, sys
tag = b"stellar-seed-recovery-proof-v0"
network = hashlib.sha256(b"Test SDF Network ; September 2015").digest()
# The contract address as XDR: an ScVal of type address (18) holding a contract (1), then its id.
contract = bytes.fromhex("0000001200000001") + bytes([0x5E]) * 32
account = bytes.fromhex(sys.argv[1])
new_key = bytes([int(sys.argv[2], 16)]) * 1312
print(hashlib.sha256(tag + network + contract + account + hashlib.sha256(new_key).digest()).hexdigest())
' "$1" "$2"
}

mkdir -p "$OUT"
# prove <seed> <binding> <name> [more arguments for the prover]
prove() {
  cargo run --release -q -p stwo-soroban-prover --features seed -- seed-prove --seed "$1" --binding "$2" --out "$OUT/$3.bin" "${@:4}" > "$OUT/$3.json"
  echo "$OUT/$3.bin: $(stat -c %s "$OUT/$3.bin") bytes, bound to $2"
}
prove "$SEED_0" "$(binding "$ACCOUNT_0" a5)" recovery-owner
prove "$SEED_1" "$(binding "$ACCOUNT_0" 5a)" recovery-other-seed
prove "$SEED_0" "$(binding "$ACCOUNT_0" a5)" recovery-owner-compact --security compact --below-floor allow
