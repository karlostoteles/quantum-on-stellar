//! The two places where the `fast` build puts things in order by hand instead of calling the
//! standard library (PATCHES.md, change 6: `MerkleVerifierLifted::verify_ref` and `Queries::new`).
//! A Soroban contract pays some 16 KB of Wasm for the library's stable sort and ordered set, and
//! these inputs are short and nearly always in order already.
//!
//! The same file runs against StarkWare's code and against the patch:
//!
//!     cargo test --release -p stwo-soroban-prover --test merkle_order
//!     cargo test --release -p stwo-soroban-prover --test merkle_order --features fast
//!
//! The proofs a contract verifies never take the sorting path (their queries arrive in order and
//! their columns have one size), so these cases are built to take it.

use std::collections::BTreeSet;

use stwo::core::fields::m31::BaseField;
use stwo::core::queries::Queries;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;
use stwo::core::vcs_lifted::verifier::{MerkleVerificationError, MerkleVerifierLifted};
use stwo::prover::backend::CpuBackend;
use stwo::prover::vcs_lifted::prover::MerkleProverLifted;

/// SplitMix64: a fixed stream, so every run sees the same cases.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Columns of mixed sizes in no particular order, opened at positions in no particular order with
/// repeats: the decommitment verifies, and stops verifying when a value or the witness changes.
#[test]
fn a_tree_opened_at_positions_in_any_order() {
    let mut rng = Rng(0x4D45_524B);
    let (mut unordered_columns, mut unordered_positions, mut repeated) = (0, 0, 0);
    for case in 0..200 {
        let n_columns = 1 + rng.below(12);
        let log_sizes: Vec<u32> = (0..n_columns).map(|_| 2 + rng.below(4) as u32).collect();
        let columns: Vec<Vec<BaseField>> = log_sizes
            .iter()
            .map(|&log_size| (0..1 << log_size).map(|_| BaseField::from(rng.below(1 << 30) as u32)).collect())
            .collect();
        let max_log_size = *log_sizes.iter().max().unwrap();
        let merkle =
            MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(columns.iter().collect(), max_log_size, 0);

        let n_queries = 1 + rng.below(9);
        let mut positions: Vec<usize> = (0..n_queries).map(|_| rng.below(1 << max_log_size)).collect();
        if case % 3 == 0 {
            // A repeat, away from its first appearance.
            positions.push(positions[0]);
        }
        unordered_columns += !log_sizes.is_sorted() as usize;
        unordered_positions += !positions.is_sorted() as usize;
        repeated += (positions.iter().collect::<BTreeSet<_>>().len() < positions.len()) as usize;

        let (values, decommitment) = merkle.decommit(&positions, columns.iter().collect());
        let witness = decommitment.decommitment;
        let verifier = MerkleVerifierLifted::new(merkle.root(), log_sizes.clone(), max_log_size);
        assert_eq!(verifier.verify(&positions, values.clone(), witness.clone()), Ok(()), "case {case}");

        // One opened value changed, at every position where that value appears.
        let column = rng.below(n_columns);
        let position = positions[rng.below(positions.len())];
        let mut changed = values.clone();
        for (at, &p) in positions.iter().enumerate() {
            if p == position {
                changed[column][at] += BaseField::from(1);
            }
        }
        assert_eq!(
            verifier.verify(&positions, changed, witness.clone()),
            Err(MerkleVerificationError::RootMismatch),
            "case {case}: a changed value"
        );

        // A hash of the witness changed, dropped, or one too many.
        if !witness.hash_witness.is_empty() {
            let mut other = witness.clone();
            let at = rng.below(other.hash_witness.len());
            other.hash_witness[at] = other.hash_witness[(at + 1) % other.hash_witness.len()];
            if other.hash_witness != witness.hash_witness {
                assert_eq!(
                    verifier.verify(&positions, values.clone(), other),
                    Err(MerkleVerificationError::RootMismatch),
                    "case {case}: a changed witness"
                );
            }
            let mut short = witness.clone();
            short.hash_witness.pop();
            assert_eq!(
                verifier.verify(&positions, values.clone(), short),
                Err(MerkleVerificationError::WitnessTooShort),
                "case {case}: a short witness"
            );
        }
        let mut long = witness.clone();
        long.hash_witness.push(merkle.root());
        assert_eq!(
            verifier.verify(&positions, values, long),
            Err(MerkleVerificationError::WitnessTooLong),
            "case {case}: a long witness"
        );
    }
    // The cases do take the paths that put things in order.
    assert!(unordered_columns > 100 && unordered_positions > 100 && repeated > 60);
}

/// The positions a proof is queried at: whatever order they are drawn in, in ascending order and
/// each once.
#[test]
fn query_positions_in_order_and_once() {
    let mut rng = Rng(0x5155_4552);
    let fixed: [&[usize]; 7] = [&[], &[5], &[5, 5, 5], &[9, 7, 5, 3, 1], &[1, 3, 5, 7, 9], &[0, 255, 0, 255], &[2, 1, 2, 1, 0]];
    let drawn: Vec<Vec<usize>> = (0..2000)
        .map(|case| {
            // Few distinct values in some cases, so that repeats are common.
            let range = if case % 2 == 0 { 1 << 17 } else { 1 + rng.below(40) };
            (0..rng.below(257)).map(|_| rng.below(range)).collect()
        })
        .collect();
    for raw in fixed.iter().map(|raw| raw.to_vec()).chain(drawn) {
        let expected: Vec<usize> = raw.iter().copied().collect::<BTreeSet<_>>().into_iter().collect();
        let queries = Queries::new(&raw, 17);
        assert_eq!(queries.positions, expected, "{raw:?}");
        assert_eq!(queries.log_domain_size, 17);
    }
}

/// Values that are not one per column and position, or that differ where a position repeats, are
/// refused with an error (`fast` build, 3 December). The positions of a proof come from its
/// transcript, so a changed proof can reach a tree with another count of positions than its values
/// were written for: two drawn positions that coincide are one position. StarkWare's verifier
/// stops at a failed assertion there (the test below), which in a contract is a trap: the
/// transaction fails all the same, but without the contract's error.
#[cfg(feature = "fast")]
#[test]
fn values_that_do_not_match_the_positions_are_refused() {
    let mut rng = Rng(0x5641_4C53);
    for case in 0..200 {
        let n_columns = 1 + rng.below(12);
        let log_sizes: Vec<u32> = (0..n_columns).map(|_| 2 + rng.below(4) as u32).collect();
        let columns: Vec<Vec<BaseField>> = log_sizes
            .iter()
            .map(|&log_size| (0..1 << log_size).map(|_| BaseField::from(rng.below(1 << 30) as u32)).collect())
            .collect();
        let max_log_size = *log_sizes.iter().max().unwrap();
        let merkle =
            MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(columns.iter().collect(), max_log_size, 0);
        // In order and once each, as the positions of a proof are, or in any order.
        let mut positions: Vec<usize> = (0..2 + rng.below(8)).map(|_| rng.below(1 << max_log_size)).collect();
        if case % 2 == 0 {
            positions.sort();
            positions.dedup();
        }
        let (values, decommitment) = merkle.decommit(&positions, columns.iter().collect());
        let witness = decommitment.decommitment;
        let verifier = MerkleVerifierLifted::new(merkle.root(), log_sizes.clone(), max_log_size);
        assert_eq!(verifier.verify(&positions, values.clone(), witness.clone()), Ok(()), "case {case}");
        // The error of values that do not open to the root: the patch adds no variant of its own.
        let refused = Err(MerkleVerificationError::RootMismatch);

        // A value fewer in one column, and one more in every column.
        let mut short = values.clone();
        short[rng.below(n_columns)].pop();
        assert_eq!(verifier.verify(&positions, short, witness.clone()), refused, "case {case}: a value fewer");
        let mut long = values.clone();
        long.iter_mut().for_each(|column| column.push(column[0]));
        assert_eq!(verifier.verify(&positions, long, witness.clone()), refused, "case {case}: a value more");
        // A column fewer.
        let mut fewer = values.clone();
        fewer.pop();
        assert_eq!(verifier.verify(&positions, fewer, witness.clone()), refused, "case {case}: a column fewer");
        // A position fewer or more than the values were written for: what a changed transcript does.
        assert_eq!(verifier.verify(&positions[1..], values.clone(), witness.clone()), refused, "case {case}: a position fewer");
        let mut more = positions.clone();
        more.push((positions[0] + 1) % (1 << max_log_size));
        assert_eq!(verifier.verify(&more, values.clone(), witness.clone()), refused, "case {case}: a position more");
        // The same position twice with two different values.
        let mut twice = positions.clone();
        twice.push(positions[0]);
        let mut differing = values.clone();
        differing.iter_mut().for_each(|column| column.push(column[0]));
        let column = rng.below(n_columns);
        *differing[column].last_mut().unwrap() += BaseField::from(1);
        assert_eq!(verifier.verify(&twice, differing, witness), refused, "case {case}: two values for one position");
    }
}

/// The same input stops StarkWare's verifier at a failed assertion.
#[cfg(not(feature = "fast"))]
#[test]
#[should_panic(expected = "assertion `left == right` failed")]
fn the_original_stops_at_an_assertion_where_values_do_not_match_the_positions() {
    let columns: Vec<Vec<BaseField>> = vec![(0..16).map(BaseField::from).collect()];
    let merkle = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(columns.iter().collect(), 4, 0);
    let positions = [1usize, 5, 9];
    let (values, decommitment) = merkle.decommit(&positions, columns.iter().collect());
    let verifier = MerkleVerifierLifted::new(merkle.root(), vec![4], 4);
    let _ = verifier.verify(&positions[1..], values, decommitment.decommitment);
}
