# Changes to the vendored Stwo crates

Source: `starkware-libs/proving` at `150a06b3c3a959b3c82d1dab9d3ede8aa5006c33` (2026-10-04),
crates `stwo` (2.4.0) and `stwo-constraint-framework` (2.4.0). The default build of the first
verifier uses the vendored source with no opt-in feature: against the original only the manifest
of `stwo` differs for it (1 and 2). Changes 3 and 5 to 8 add opt-in features that the default build
does not enable. The other deployed contracts do enable one: the Keccak build, change 3; the
`fast` builds (the first verifier's `fast` build, and the verifiers of the preimage, the
nullifier, the withdrawal and the seed proof), change 6.

(Corrected on 25 December, second reading, after comparing `vendor/` file by file with the
original at `150a06b`. This said "the deployed contract uses the vendored source unchanged; only
the manifests differ", which is true of the default build alone; "both manifests" in 2, where
the constraint framework's is the original's; and, in 6 and 8, "every change is behind `#[cfg]`".
That last one holds but for three kinds of line, none of which changes a build without the
feature: the `op_count!` calls in the field arithmetic, a macro that is empty without `op-count`
(5); lines of the original rewritten so that a `cfg` fits in them (an import split in two in
`queries.rs` and in `vcs_lifted/verifier.rs`, a struct literal in `vcs/blake2_hash.rs`, a `let`
around the last call of `decommit` in `fri.rs`); and the condition of the test module of
`vcs/keccak256_hash.rs`.)

1. `vendor/stwo/Cargo.toml`: `dashmap` is now optional and enabled by the `prover` feature.
   Only the prover uses it, and it pulls `parking_lot_core`, which needs `std` and does not build
   for `wasm32v1-none`, the target Soroban requires. Upstream candidate: make it prover-only.
2. `vendor/stwo/Cargo.toml`: `[dev-dependencies]` and `[[bench]]` targets removed (their tests
   and benchmarks are not built here; `benches/` is not copied). `vendor/stwo-constraint-framework`
   is the original's, manifest included.
3. `vendor/stwo/src/core/vcs/keccak256_hash.rs` and `vendor/stwo/Cargo.toml`: new feature
   `host-keccak`. With it, `Keccak256Hasher` buffers its input and calls an external
   `stwo_host_keccak256(data, len, out)`, which the contract defines with Soroban's `keccak256`
   host function. The output is the same Keccak-256. Off by default; used only by the
   `KECCAK=1` build.

5. `vendor/stwo/Cargo.toml`, `src/lib.rs`, `src/core/mod.rs`, new `src/core/op_count.rs`,
   `src/core/fields/{m31,cm31,qm31}.rs`, `src/core/vcs/blake2_hash.rs`, `src/core/verifier.rs`,
   `src/core/pcs/verifier.rs`, `src/core/fri.rs`: new feature `op-count` (profiling, 22 October).
   With it, the field operations (M31 add/sub/neg/mul/inverse, CM31 mul/inverse, QM31 mul/inverse)
   and Blake2s hashes bump atomic counters, and the verifier records a checkpoint after each of its
   phases. Off by default: the `op_count!` macro and the checkpoints compile to nothing, and the
   deployed contract build is byte-for-byte unchanged (SHA-256 `22143bfe…`, 126,650 bytes). Used by
   `stwo-soroban-prover count-ops` (see `profiling/`).

6. Feature `fast` (22 October; soundness fix 9 November, see the fix note below): the same
   verification, cheaper on Soroban. Off by default; every change is behind
   `#[cfg(feature = "fast")]` (or `cfg_attr`) and the default build is unchanged. The results must
   match the default build — the same proofs accepted, the same tampered AND structurally malformed
   ones rejected — which is now checked on both headline proofs and a structural-mutation suite
   (`crates/air/tests/structure.rs`, `contracts/verifier/tests/onchain.rs`), on each build.
   Re-measured on the soroban host after the fix, compact / standard: 45.8 M → 18.4 M and
   207.0 M → 95.5 M instructions (default → fast). On testnet, redeployed on 10 November, simulation
   declares 48.2 M → 19.7 M and 217.9 M → 101.9 M, and the network metered 46.3 M → 19.0 M and
   209.5 M → 98.0 M (README, "On testnet").
   - `src/core/circle.rs`: `CirclePointIndex::to_point` adds one entry per non-zero 4-bit digit of
     the index from a compile-time table `GEN · (d << 4w)` (1 KB), instead of a double-and-add
     over 31 bits. Every twiddle and domain point goes through it.
   - `src/core/fields/{m31,cm31,qm31,mod}.rs`, `circle.rs`: `#[inline(always)]` on the small
     field operations and the circle addition (Soroban charges 67 fuel per Wasm call).
   - `src/core/vcs_lifted/blake2_merkle.rs`: `update_leaf` hashes the leaf's values in one update
     (same bytes); `hash_children` hashes the 64-byte node in one compression through the `blake2`
     crate's core API (`src/core/vcs/blake2_hash.rs`, `fast_blake2s::hash_two`).
   - `src/core/vcs_lifted/verifier.rs`: `MerkleVerifierLifted::verify` without the hash map, the
     sorts and the per-position vectors of the original (same hashing and witness order), plus
     `verify_ref` on borrowed inputs. Where the columns or the positions do not arrive in order it
     sorts their indices by insertion (`sort_indices_by_key`; 19 November). Until then it called
     the standard library's stable sort, which in a contract is some 5 KB of Wasm for each of the
     two, for a path no proof of ours takes (`host_merkle.rs` shares it).
   - `src/core/queries.rs` (19 November): `Queries::new` puts each drawn position in its place as
     it comes, in ascending order and without repeats, instead of collecting them through a
     `BTreeSet`, whose sort and tree are another 5.8 KB of Wasm. Same positions. With the two
     changes the nullifier contract goes from 129,462 to 113,247 bytes (without its unused spec).
     `crates/prover/tests/merkle_order.rs` runs the same cases against the original and the patch.
   - `src/core/pcs/verifier.rs`: no clone of the sampled values (`mix_felts`) nor of the queried
     values in `verify_values`; the decommitment loop iterates the trees against the proof's
     decommitments, queried values and query positions by borrow. It first checks that those three
     have one entry per committed tree and returns `InvalidStructure` otherwise — the default build
     gets this from `zip_eq`, which panics on a mismatch. (An earlier version of this patch used a
     plain `zip`, which stops at the shortest list and could skip a tree's Merkle check; that was
     the 9 November soundness bug — see the fix note.)
   - `src/core/vcs_lifted/verifier.rs` (3 December): `verify_ref` returns
     `MerkleVerificationError::RootMismatch` (no new variant: such values do not open to the root)
     when a tree's queried values are not one per column and query position, or differ where a
     position repeats. The original stops at a failed assertion there. The positions come from
     the transcript, so a changed proof whose proof of work still passes can reach a tree with
     another count of positions than its values were written for: two drawn positions that
     coincide are one. Honest proofs get the same answer; these changed ones get the contract's
     error where they got a trap (the transaction fails either way). Found by the differential
     run of `hardening/`. Tests: `crates/prover/tests/merkle_order.rs`
     (`values_that_do_not_match_the_positions_are_refused`, which fails with the assertions put
     back, and `the_original_stops_at_an_assertion_where_values_do_not_match_the_positions` for
     the default build) and `crates/air/tests/withdrawal.rs` (`another_nonce_is_refused`).
   - `src/core/pcs/quotients.rs`: `fri_answers` builds the sample batches directly (same order and
     random powers as `build_samples_with_randomness_and_periodicity` + `ColumnSampleBatch::new_vec`)
     and factors each batch's numerator as `c·Σαᵢvᵢ − y·Σαᵢaᵢ − Σαᵢbᵢ`, so a query costs one
     QM31×M31 multiply per column; no per-query allocations.
   - `src/core/fri.rs`: `fold_coset` and `fold_circle_into_line` take their twiddles by stepping
     along the coset (one circle addition each, `double_x` between levels) and invert them in one
     batch; the layer verifiers call `verify_ref` instead of cloning the witness.
   - Also: `src/core/op_count.rs` gains nothing; feature `probe` (7) only marks a few verifier
     functions `#[inline(never)]` so the profiler in `profiling/` can see them. Not for deployment.

   Fix (9 November): an external review found that the `fast` decommitment loop above used `zip`
   instead of `zip_eq`, dropping the check that every committed tree has a decommitment. A proof
   with the composition tree's decommitment removed was accepted, which let a forged value of `last`
   pass. Fixed in two layers: the loop now checks the counts (above), and `verify_envelope`
   (`crates/air/src/lib.rs`) now requires exactly three `sampled_values`, `decommitments` and
   `queried_values` trees, so the contract pins the proof shape whatever the vendored code does.
   Regression tests reject 0/1/2/4 decommitments, an extra queried-values tree, reordered
   decommitments and trailing bytes, on both builds (`crates/air/tests/structure.rs`,
   `contracts/verifier/tests/onchain.rs`).

8. Features `host-merkle` and `host-blake2s` (11 November; the prototype host functions of
   `hostfn/`, measurement only). Off by default, every change behind `#[cfg]`; the six deployed
   builds were rebuilt with them in place and are byte-for-byte unchanged (`wasm_sha256` of
   `deployments/`). Both imply `fast`. A contract built with either runs only in the forked host.
   - `Cargo.toml`: the two features.
   - `src/core/vcs_lifted/merkle_hasher.rs`: `MerkleHasherLifted::verify_decommitment_externally`,
     a default method that returns `None` (not handled).
   - `src/core/vcs_lifted/verifier.rs`: `verify_ref` (`fast`) calls it after its structure checks
     and returns its result when it handles the check.
   - `src/core/vcs_lifted/blake2_merkle.rs`: the Blake2s Merkle hasher handles it with
     `host_merkle::verify`.
   - New `src/core/vcs_lifted/host_merkle.rs`. With `host-merkle`: the root, height, column log
     sizes, query positions, queried values and witness go in one buffer to the external
     `stwo_host_merkle_verify_blake2s`, which the contract defines with the forked host's
     `stwo_merkle_verify_blake2s`; the host runs this same `verify_ref` natively. With
     `host-blake2s`: `verify_ref`'s steps in its order (columns, query dedup, sibling pairing,
     witness), with the leaves hashed in one call and then each layer in one call, through the
     external `stwo_host_blake2s_batch`.
     (25 December: two different values for one position are an error there too, `RootMismatch`,
     as in `verify_ref` since 3 December. It was still the assertion, which stops the verifier:
     the one place where two of our builds answered differently, on an input no proof reaches.
     `crates/air/tests/host_blake2s_duplicates.rs` failed before.)
   - `src/core/vcs/blake2_hash.rs`: with `host-blake2s`, `Blake2sHasherGeneric` buffers its input
     and hashes it at `finalize` through `stwo_host_blake2s_batch` (one message), as change 3 does
     for Keccak; `host_blake2s_batch` is the wrapper both paths use.

Outside the vendored code:

4. `contracts/verifier`: registers a `getrandom` backend that always fails. `stwo` depends on
   `starknet-ff` (for its Poseidon252 channel), which depends on `getrandom`, which has no
   backend on `wasm32v1-none`. The verifier never asks for randomness; the stub only lets the
   contract link. Upstream candidate: make the Poseidon252 channel an optional feature.

5. `crates/air` (feature `fast`): `FibSqFastComponent`, the same component as the framework one
   written by hand for the verifier: no constraint-framework info pass at run time, mask points
   without a point addition per column, constraints evaluated directly in the framework's order.
   `verify_envelope` uses it when `fast` is on; the prover keeps the framework component.
6. `scripts/build-contract.sh` with `FAST=1` builds with `-Ctarget-feature=+bulk-memory`
   (`memory.copy`/`memory.fill` instead of byte loops; Soroban's wasmi has bulk memory enabled
   and testnet accepted the contract). Profile `contract-fast`, deployed on testnet as
   `CDSF6RMU7BDO57RKOUHI2LJAQLWFBMSKRW2YJYSMO34WSOJBBCWC2EOD` (117,225 bytes).
9. `contracts/hostfn_glue.rs`, `contracts/{verifier,preimage}` (11 November, measurement only):
   features `host-merkle` and `host-blake2s` with the raw imports of the forked host's functions
   (`c.A`, `c.B`) and the external functions of change 8. Built only by `hostfn/build-wasm.sh`.
   The fork itself (soroban-env-common and soroban-env-host 29.0.1) is `hostfn/patches/`; see
   `hostfn/README.md`.
