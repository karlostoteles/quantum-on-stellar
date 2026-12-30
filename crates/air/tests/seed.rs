//! The seed statement (src/seed.rs): its two verifier components against each other, the shape of
//! its proofs, and the blinding count against the committed proofs. The rules themselves are in
//! tests/sha2.rs; proofs are made and broken in crates/prover/src/seed.rs.
//!
//!   cargo test -p stwo-soroban-air --test seed --features seed
//!   cargo test -p stwo-soroban-air --test seed --features seed,fast
#![cfg(feature = "seed")]
use stwo::core::fields::m31::BaseField;
use stwo_soroban_air::seed::{is_clamped, scalar_bytes, scalar_of, verify_seed_envelope, SeedEnvelope, N_COLUMNS, N_FIXED};
use stwo_soroban_air::sha2::{blinding_rows, free_columns_cover, other_values_shown, SHA512, WORD_OFFSETS};
use stwo_soroban_air::VerifyError;

/// The scalar of the committed proofs: account m/44'/148'/0' of SEP-0005's test 1.
const SCALAR: &str = "406f5c48cb41e1cec23aa006aea9eda7a1aa7536c821087fa762c470fa3cd946";

fn load(name: &str) -> SeedEnvelope {
    let path = format!("{}/../../proofs/seed/{name}.bin", env!("CARGO_MANIFEST_DIR"));
    postcard::from_bytes(&std::fs::read(&path).expect("proof file")).expect("decodes")
}

/// A proof at the least setting the verifier takes: 24 bits of proof of work and 16 queries.
fn honest() -> SeedEnvelope {
    load("q16-9")
}

#[test]
fn the_committed_proofs_verify() {
    for (name, bits) in [("q16-9", 152), ("q21-9", 192)] {
        let envelope = load(name);
        let scalar: String = scalar_bytes(&envelope.statement.scalar).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(scalar, SCALAR, "{name}");
        assert_eq!(verify_seed_envelope(envelope), Ok(bits), "{name}");
    }
    for name in ["q16-9-bad-scalar", "q16-9-bad-binding", "q16-9-bad-proof"] {
        assert_eq!(verify_seed_envelope(load(name)), Err(VerifyError::InvalidProof), "{name}");
    }
}

/// The floor on the setting and the one trace height (23 December), and the rest of the setting
/// (24 December). `compact-9` and `compact-10`
/// are honest proofs at the compact setting (24 bits of proof of work, 9 queries), of 2^9 and
/// 2^10 rows, which the verifier took until then: the first is refused for its setting, the
/// second for its height, which is looked at first. The prover's tests make honest proofs at
/// other settings below the floor (`the_verifier_refuses_settings_below_the_floor`).
#[test]
fn proofs_below_the_floor_are_refused() {
    assert_eq!(verify_seed_envelope(load("compact-9")), Err(VerifyError::WeakSecurity));
    assert_eq!(verify_seed_envelope(load("compact-10")), Err(VerifyError::UnsupportedStatement));
    let with = |pow_bits: u32, n_queries: usize| {
        let mut envelope = honest();
        envelope.fri_config.pow_bits = pow_bits;
        envelope.fri_config.n_queries = n_queries;
        verify_seed_envelope(envelope)
    };
    // Less proof of work or fewer queries than the floor, whatever Stwo's formula adds up to: 96
    // and 152 with no proof of work, one bit and one query short, and each at the most the other
    // can be (30 bits; 256 queries, 2,048 by the formula).
    for (pow_bits, n_queries) in [(0, 12), (0, 19), (23, 16), (24, 15), (30, 15), (0, 256), (23, 256)] {
        assert_eq!(with(pow_bits, n_queries), Err(VerifyError::WeakSecurity), "{pow_bits} bits of proof of work, {n_queries} queries");
    }
    // More of either is a setting the verifier takes, up to 40 queries (24 December: past them
    // the count of what hides the seed does not hold at this height). This proof was not made
    // for it.
    for (pow_bits, n_queries) in [(25, 16), (24, 17), (30, 40)] {
        assert_eq!(with(pow_bits, n_queries), Err(VerifyError::InvalidProof), "{pow_bits} bits of proof of work, {n_queries} queries");
    }
    for (pow_bits, n_queries) in [(24, 41), (30, 41), (30, 256)] {
        assert_eq!(with(pow_bits, n_queries), Err(VerifyError::WeakSecurity), "{pow_bits} bits of proof of work, {n_queries} queries");
    }
    // The fold step and the last layer are asked for too (24 December): the shape the prover
    // makes, 3 and one coefficient. `tests/seed_setting.rs` goes through the others.
    for (fold_step, last) in [(1, 0), (2, 0), (4, 0), (3, 1), (3, 8)] {
        let mut envelope = honest();
        envelope.fri_config.fold_step = fold_step;
        envelope.fri_config.log_last_layer_degree_bound = last;
        assert_eq!(verify_seed_envelope(envelope), Err(VerifyError::WeakSecurity), "fold step {fold_step}, last layer 2^{last}");
    }
    assert_eq!(with(24, 16), Ok(152));
}

/// Clamping: bits 0 to 2 of the first byte clear, bit 7 of the last clear and its bit 6 set.
#[test]
fn only_a_clamped_scalar_is_a_statement() {
    let scalar = scalar_of(&[u64::MAX; 8]);
    assert_eq!(scalar_bytes(&scalar)[0], 0xf8);
    assert_eq!(scalar_bytes(&scalar)[31], 0x7f);
    assert_eq!(scalar_bytes(&scalar_of(&[0; 8]))[31], 0x40);
    assert!(is_clamped(&scalar) && is_clamped(&scalar_of(&[0; 8])));
    for (word, bit) in [(0, 24), (0, 25), (0, 26), (7, 7), (7, 6)] {
        let mut envelope = honest();
        envelope.statement.scalar[word] ^= 1 << bit;
        assert_eq!(verify_seed_envelope(envelope), Err(VerifyError::UnsupportedStatement));
    }
}

#[test]
fn tree_and_column_counts_are_pinned() {
    for keep in 0..3 {
        let mut e = honest();
        e.proof.0.decommitments.0.truncate(keep);
        assert_eq!(verify_seed_envelope(e), Err(VerifyError::InvalidProof), "{keep} decommitments");
    }
    for tree in 0..3 {
        let mut e = honest();
        e.proof.0.sampled_values.0[tree].pop();
        assert_eq!(verify_seed_envelope(e), Err(VerifyError::InvalidProof), "sampled, tree {tree}");
        let mut e = honest();
        e.proof.0.queried_values.0[tree].pop();
        assert_eq!(verify_seed_envelope(e), Err(VerifyError::InvalidProof), "queried, tree {tree}");
    }
    // Each trace column carries one sampled value per row it is read at: no fewer, no more. One
    // column of each kind: a bit, a limb of the word, a computed word, a mask.
    let e = honest();
    assert_eq!((e.proof.0.sampled_values.0[0].len(), e.proof.0.sampled_values.0[1].len()), (N_FIXED, N_COLUMNS));
    for (column, samples) in [(0, 3), (64, 6), (67, 2), (79, 1), (107, 1)] {
        assert_eq!(e.proof.0.sampled_values.0[1][column].len(), samples);
        let mut short = honest();
        short.proof.0.sampled_values.0[1][column].pop();
        assert_eq!(verify_seed_envelope(short), Err(VerifyError::InvalidProof), "column {column}, one fewer");
        let mut long = honest();
        let extra = long.proof.0.sampled_values.0[1][column][0];
        long.proof.0.sampled_values.0[1][column].push(extra);
        assert_eq!(verify_seed_envelope(long), Err(VerifyError::InvalidProof), "column {column}, one more");
    }
}

#[test]
fn changed_values_are_rejected() {
    // One queried trace value: the Merkle check fails.
    let mut e = honest();
    e.proof.0.queried_values.0[1][17][0] = e.proof.0.queried_values.0[1][17][0] + BaseField::from(1);
    assert_eq!(verify_seed_envelope(e), Err(VerifyError::InvalidProof));
    // One sampled value, of a column read at several rows: the transcript changes.
    let mut e = honest();
    let v = e.proof.0.sampled_values.0[1][64][4];
    e.proof.0.sampled_values.0[1][64][4] = v + v + stwo::core::fields::qm31::SecureField::from(BaseField::from(1));
    assert_eq!(verify_seed_envelope(e), Err(VerifyError::InvalidProof));
    // Two sampled values of one column swapped: each is the right value at the wrong row.
    let mut e = honest();
    e.proof.0.sampled_values.0[1][5].swap(1, 2);
    assert_eq!(verify_seed_envelope(e), Err(VerifyError::InvalidProof));
    // Decommitments swapped between the trace and composition trees.
    let mut e = honest();
    e.proof.0.decommitments.0.swap(1, 2);
    assert_eq!(verify_seed_envelope(e), Err(VerifyError::InvalidProof));
}

/// The two blinding counts against the proofs themselves: no column shows more values than the
/// rows asked for (less the one of margin), what a proof shows besides the trace columns is
/// within `other_values_shown`, and the trace has the rows and the free columns asked for.
#[test]
fn the_blinding_counts_cover_what_a_proof_shows() {
    for name in ["q16-9", "q21-9"] {
        let e = load(name);
        let (fri, log_n_rows) = (e.fri_config, e.statement.log_n_rows);
        let p = &e.proof.0;
        let per_column = (0..N_COLUMNS).map(|c| p.queried_values.0[1][c].len() + 4 * p.sampled_values.0[1][c].len()).max().unwrap();
        assert_eq!(fri.n_queries + 4 * WORD_OFFSETS.len(), blinding_rows(&fri) - 1);
        assert!(per_column < blinding_rows(&fri), "{name}");
        assert!(blinding_rows(&fri) <= SHA512.deep_rows(log_n_rows), "{name}");
        let composition: usize = (0..8).map(|c| p.queried_values.0[2][c].len() + 4 * p.sampled_values.0[2][c].len()).sum();
        let f = &p.fri_proof;
        let witnesses = f.first_layer.fri_witness.len() + f.inner_layers.iter().map(|layer| layer.fri_witness.len()).sum::<usize>();
        let other = composition + 4 * (witnesses + f.last_layer_poly.len());
        assert!(other <= other_values_shown(&fri, log_n_rows), "{name}: {other} shown");
        assert!(free_columns_cover(&fri, log_n_rows), "{name}");
        eprintln!("{name}: at most {per_column} values of a column ({} deep rows), {other} others", SHA512.deep_rows(log_n_rows));
    }
}

// ---- The hand-written verifier component against the framework's (feature `fast`). ----

#[cfg(feature = "fast")]
#[test]
fn fast_component_agrees_with_the_framework_component() {
    use stwo::core::air::accumulation::PointEvaluationAccumulator;
    use stwo::core::air::Component;
    use stwo::core::circle::CirclePoint;
    use stwo::core::fields::qm31::SecureField;
    use stwo::core::pcs::TreeVec;
    use stwo_soroban_air::seed::{component, fast_component, N_CONSTRAINTS};
    use stwo_soroban_air::ProofChannel;

    let mut state = 6u64;
    let mut next = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        BaseField::from((state >> 34) as u32)
    };
    let mut secure = || SecureField::from_m31(next(), next(), next(), next());
    let statement = honest().statement;
    let framework = component(&statement);
    let fast = fast_component(&statement);

    assert_eq!(framework.n_constraints(), N_CONSTRAINTS);
    assert_eq!(fast.n_constraints(), N_CONSTRAINTS);
    assert_eq!(framework.max_constraint_log_degree_bound(), fast.max_constraint_log_degree_bound());
    assert_eq!(framework.trace_log_degree_bounds().0, fast.trace_log_degree_bounds().0);
    assert_eq!(Component::preprocessed_column_indices(&framework), fast.preprocessed_column_indices());

    let channel = &mut ProofChannel::default();
    for _ in 0..5 {
        let point = CirclePoint::<SecureField>::get_random_point(channel);
        // The same sample points, column by column and in the same order.
        assert_eq!(framework.mask_points(point, 9).0[1], fast.mask_points(point, 9).0[1]);
        // Arbitrary values in every column: the two must agree on any input, not only on valid rows.
        let mask = TreeVec::new(vec![
            (0..N_FIXED).map(|_| vec![secure()]).collect::<Vec<_>>(),
            (0..N_COLUMNS).map(|c| (0..SHA512.samples(c)).map(|_| secure()).collect()).collect::<Vec<_>>(),
        ]);
        let alpha = secure();
        let mut a = PointEvaluationAccumulator::new(alpha);
        framework.evaluate_constraint_quotients_at_point(point, &mask, &mut a, 9);
        let mut b = PointEvaluationAccumulator::new(alpha);
        fast.evaluate_constraint_quotients_at_point(point, &mask, &mut b, 9);
        assert_eq!(a.finalize(), b.finalize());
    }

    // A free column enters the composition polynomial: with every other value at zero the
    // constraints add up to zero (the public limbs aside, which are off with the selectors), and
    // a free column makes the sum move as soon as the two selectors of its rule are not zero.
    let point = CirclePoint::<SecureField>::get_random_point(channel);
    let zero = SecureField::from(BaseField::from(0));
    let (alpha, some, other) = (secure(), secure(), secure());
    let evaluate = |free: SecureField, selectors: SecureField| {
        let mut fixed = vec![vec![zero]; N_FIXED];
        fixed[0] = vec![selectors];
        fixed[5] = vec![selectors];
        let mut trace: Vec<Vec<SecureField>> = (0..N_COLUMNS).map(|c| vec![zero; SHA512.samples(c)]).collect();
        trace[N_COLUMNS - 1] = vec![free];
        let mut acc = PointEvaluationAccumulator::new(alpha);
        fast.evaluate_constraint_quotients_at_point(point, &TreeVec::new(vec![fixed, trace]), &mut acc, 9);
        acc.finalize()
    };
    assert_eq!(evaluate(some, zero), zero);
    assert_eq!(evaluate(zero, other), zero);
    assert_ne!(evaluate(some, other), zero);
}
