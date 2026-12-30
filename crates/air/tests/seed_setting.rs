//! Second reading (24 December): what the seed proof's verifier takes of a setting, field by
//! field, and how it reads a proof's bytes. No proof is made here: the committed honest proof
//! `proofs/seed/q16-9.bin` and altered copies of it, as in `tests/seed.rs`.
//!
//!   cargo test -p stwo-soroban-air --test seed_setting --features seed
//!   cargo test -p stwo-soroban-air --test seed_setting --features seed,fast
//!
//! Two of these tests failed on the code of 23 December (27f5491) and said what they asked for:
//! `the_setting_is_asked_for_whole` and `no_setting_is_taken_that_the_blinding_count_does_not_cover`.
//! They pass since the verifier takes one fold step, one last layer and no more than 40 queries
//! (24 December; `seed::FOLD_STEP`, `LOG_LAST_LAYER`, `MAX_QUERIES`). The others passed then and
//! pass now: they pin what was read in the code, so that it stays so.
#![cfg(feature = "seed")]
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fri::FriConfig;
use stwo_soroban_air::seed::{
    check_seed_envelope, check_seed_setting, verify_seed_bytes, verify_seed_envelope, SeedEnvelope, FOLD_STEP, LOG_LAST_LAYER,
    MAX_LOG_ROWS, MAX_QUERIES, MIN_LOG_ROWS, MIN_POW_BITS, MIN_QUERIES, N_COLUMNS, N_FIXED,
};
use stwo_soroban_air::sha2::{blinding_rows, free_columns_cover, SHA512};
use stwo_soroban_air::VerifyError;

fn load(name: &str) -> SeedEnvelope {
    let path = format!("{}/../../proofs/seed/{name}.bin", env!("CARGO_MANIFEST_DIR"));
    postcard::from_bytes(&std::fs::read(&path).expect("proof file")).expect("decodes")
}

/// The honest proof at the least setting: 24 bits of proof of work, 16 queries, fold step 3, a
/// last layer of one coefficient.
fn honest() -> SeedEnvelope {
    load("q16-9")
}

fn encode(envelope: &SeedEnvelope) -> Vec<u8> {
    postcard::to_allocvec(envelope).expect("encodes")
}

/// A setting at the one blowup with a pinned root. Written field by field: `FriConfig::new`
/// asserts ranges, and what is looked at here is what the verifier does with any value.
fn setting(pow_bits: u32, n_queries: usize, fold_step: u32, log_last_layer_degree_bound: u32) -> FriConfig {
    FriConfig { pow_bits, log_blowup_factor: 8, log_last_layer_degree_bound, n_queries, fold_step }
}

// ---- What changed on 24 December (these two failed on 27f5491). ----

/// Failed on 27f5491. The README and the notes said the verifier "asks for the setting whole". It
/// asks for a least proof of work and a least number of queries, at one blowup and one height; the
/// fold step (1 to 4) and the size of the last layer (2^0 to 2^10 by this check, 2^0 to 2^8 once
/// FRI has run) are still the sender's. The count of proven bits was made, tested and measured for
/// fold step 3 and a last layer of one coefficient, which is all the prover makes by default.
/// Asking for those two as well leaves the sender nothing but more proof of work or more queries.
#[test]
fn the_setting_is_asked_for_whole() {
    assert_eq!((FOLD_STEP, LOG_LAST_LAYER), (3, 0));
    assert_eq!(check_seed_setting(&setting(MIN_POW_BITS, MIN_QUERIES, 3, 0)), Ok(152));
    let mut taken = Vec::new();
    for fold_step in 1..=4u32 {
        for last in 0..=10u32 {
            if (fold_step, last) != (3, 0) && check_seed_setting(&setting(MIN_POW_BITS, MIN_QUERIES, fold_step, last)).is_ok() {
                taken.push((fold_step, last));
            }
        }
    }
    assert!(
        taken.is_empty(),
        "{} settings with another fold step or last layer are taken (fold step, log of the last layer): {taken:?}",
        taken.len()
    );
}

/// Failed on 27f5491. Since 23 December the verifier takes one trace height, 2^9 rows. At that
/// height the repo's own count of what hides the seed (`sha2::blinding_rows`,
/// `sha2::free_columns_cover`) holds up to 40 queries with fold step 3, and up to 20 with fold
/// step 4; the prover refuses to make a proof past it unless told `--thin-blinding allow`. The
/// verifier took up to 256 queries at any fold step. So there were settings it took at which
/// every proof it could be given was made without the blinding the count asks for. A verifier
/// cannot see whether a proof hides the seed, but it can refuse the settings at which the count
/// says it does not: since 24 December it takes fold step 3 alone and no more than `MAX_QUERIES`,
/// which is the most the count covers.
#[test]
fn no_setting_is_taken_that_the_blinding_count_does_not_cover() {
    let log_n_rows = MAX_LOG_ROWS;
    assert_eq!(MIN_LOG_ROWS, MAX_LOG_ROWS, "one trace height");
    let rows = SHA512.deep_rows(log_n_rows);
    // The least setting is covered: the test is about the others.
    let least = setting(MIN_POW_BITS, MIN_QUERIES, 3, 0);
    assert!(blinding_rows(&least) <= rows && free_columns_cover(&least, log_n_rows));
    // `MAX_QUERIES` is the count's own limit at the shape the verifier takes, not a round number.
    let covered = |n_queries: usize| {
        let fri = setting(MIN_POW_BITS, n_queries, FOLD_STEP, LOG_LAST_LAYER);
        blinding_rows(&fri) <= rows && free_columns_cover(&fri, log_n_rows)
    };
    assert!(covered(MAX_QUERIES) && !covered(MAX_QUERIES + 1), "MAX_QUERIES is not where the count stops");

    let mut uncovered = Vec::new();
    for n_queries in MIN_QUERIES..=256usize {
        for fold_step in 1..=4u32 {
            // The last layers FRI lets through at this fold step (`FriVerifier::commit`).
            for last in 0..=(log_n_rows - fold_step) {
                let fri = setting(MIN_POW_BITS, n_queries, fold_step, last);
                let covered = blinding_rows(&fri) <= rows && free_columns_cover(&fri, log_n_rows);
                if check_seed_setting(&fri).is_ok() && !covered {
                    uncovered.push((n_queries, fold_step, last));
                }
            }
        }
    }
    let fewest = uncovered.iter().map(|&(n_queries, _, _)| n_queries).min();
    assert!(
        uncovered.is_empty(),
        "{} settings are taken that the blinding count does not cover; the fewest queries among them: {fewest:?}; the first: {:?}",
        uncovered.len(),
        &uncovered[..uncovered.len().min(6)]
    );
}

// ---- What was read in the code and holds. ----

/// The floor, and the ranges around it: what is left to the sender of the five FRI parameters.
/// Until 24 December the queries went up to 256, the fold step from 1 to 4 and the last layer up
/// to 2^10 by this check; this test said so then, and says what is left now.
#[test]
fn what_the_floor_leaves_to_the_sender() {
    let weak = Err(VerifyError::WeakSecurity);
    // Proof of work: 24 to 30 bits.
    assert_eq!(check_seed_setting(&setting(23, 16, 3, 0)), weak);
    assert_eq!(check_seed_setting(&setting(24, 16, 3, 0)), Ok(152));
    assert_eq!(check_seed_setting(&setting(30, 16, 3, 0)), Ok(158));
    assert_eq!(check_seed_setting(&setting(31, 16, 3, 0)), weak);
    // Queries: 16 to 40.
    assert_eq!(check_seed_setting(&setting(30, 15, 3, 0)), weak);
    assert_eq!(check_seed_setting(&setting(24, 40, 3, 0)), Ok(24 + 8 * 40));
    assert_eq!(check_seed_setting(&setting(30, 40, 3, 0)), Ok(30 + 8 * 40));
    for n_queries in [41, 64, 256, 257] {
        assert_eq!(check_seed_setting(&setting(30, n_queries, 3, 0)), weak, "{n_queries} queries");
    }
    // Fold step: 3 alone.
    for fold_step in [0, 1, 2, 4, 5] {
        assert_eq!(check_seed_setting(&setting(24, 16, fold_step, 0)), weak, "fold step {fold_step}");
    }
    // Last layer: one coefficient alone.
    for last in [1, 2, 6, 8, 10, 11] {
        assert_eq!(check_seed_setting(&setting(24, 16, 3, last)), weak, "last layer 2^{last}");
    }
}

/// The blowup is not the sender's: one has a pinned root. And the trace height is one.
#[test]
fn one_blowup_and_one_height() {
    for log_blowup_factor in (1..=16u32).filter(|&b| b != 8) {
        let mut e = honest();
        e.fri_config.log_blowup_factor = log_blowup_factor;
        e.proof.0.config.fri_config.log_blowup_factor = log_blowup_factor;
        e.proof.0.config.trace_lifting_log_size = 9 + log_blowup_factor;
        e.proof.0.config.preprocessed_lifting_log_size = 9 + log_blowup_factor;
        let answer = check_seed_envelope(&e);
        assert!(
            answer == Err(VerifyError::WeakSecurity) || answer == Err(VerifyError::UnsupportedStatement),
            "blowup 2^{log_blowup_factor}: {answer:?}"
        );
    }
    let mut e = honest();
    e.fri_config.log_blowup_factor = 7;
    e.proof.0.config.fri_config.log_blowup_factor = 7;
    assert_eq!(check_seed_envelope(&e), Err(VerifyError::WeakSecurity), "blowup 2^7: not the one blowup every verifier takes");
    for log_n_rows in [0, 8, 10, 11, 31] {
        let mut e = honest();
        e.statement.log_n_rows = log_n_rows;
        assert_eq!(check_seed_envelope(&e), Err(VerifyError::UnsupportedStatement), "2^{log_n_rows} rows");
    }
}

/// The commitment scheme's setting has seven fields, and a proof carries all seven: the five FRI
/// parameters again and the two heights its trees are committed at. The two heights are not in
/// the transcript. They are not the sender's either: the verifier derives all seven from the
/// claim and the envelope's FRI parameters, and a proof that states anything else is refused
/// before it is used (`reading::check_proof`). A larger domain cannot be asked for.
#[test]
fn the_domain_is_the_statements_not_the_proofs() {
    let e = honest();
    let config = e.proof.0.config;
    assert_eq!(config.fri_config, e.fri_config);
    assert_eq!((config.trace_lifting_log_size, config.preprocessed_lifting_log_size), (9 + 8, 9 + 8));

    let changes: [(&str, fn(&mut SeedEnvelope)); 11] = [
        ("the trace trees one level taller", |e| e.proof.0.config.trace_lifting_log_size += 1),
        ("the trace trees one level shorter", |e| e.proof.0.config.trace_lifting_log_size -= 1),
        ("the trace trees at 2^31", |e| e.proof.0.config.trace_lifting_log_size = 31),
        ("the preprocessed tree one level taller", |e| e.proof.0.config.preprocessed_lifting_log_size += 1),
        ("the preprocessed tree one level shorter", |e| e.proof.0.config.preprocessed_lifting_log_size -= 1),
        ("no preprocessed tree", |e| e.proof.0.config.preprocessed_lifting_log_size = 0),
        ("more queries in the proof's copy", |e| e.proof.0.config.fri_config.n_queries += 1),
        ("less proof of work in the proof's copy", |e| e.proof.0.config.fri_config.pow_bits = 0),
        ("another fold step in the proof's copy", |e| e.proof.0.config.fri_config.fold_step = 4),
        ("another last layer in the proof's copy", |e| e.proof.0.config.fri_config.log_last_layer_degree_bound = 1),
        ("another blowup in the proof's copy", |e| e.proof.0.config.fri_config.log_blowup_factor = 9),
    ];
    for (name, change) in changes {
        let mut e = honest();
        change(&mut e);
        assert_eq!(check_seed_envelope(&e).map(|_| ()), Err(VerifyError::InvalidProof), "{name}");
        assert_eq!(verify_seed_envelope(e.clone()), Err(VerifyError::InvalidProof), "{name}");
        assert_eq!(verify_seed_bytes(&encode(&e)).map(|_| ()), Err(VerifyError::InvalidProof), "{name}");
    }
}

/// What Stwo's FRI verifier takes of a fold step and a last layer, for columns of 2^9 rows:
/// its commitment phase (`FriVerifier::commit`) run on the honest proof's FRI part with every
/// fold step, every last layer the range check lets through and every number of inner layers.
/// That phase does not depend on the transcript being the proof's: it counts layers and
/// coefficients. It takes a last layer of 2^L coefficients only for L <= 9 - fold step, and then
/// with one number of inner layers. So a last layer as large as the columns (L = 9 or 10) is
/// refused whatever else the proof holds: what FRI tests is always closeness to degree below 2^9
/// at rate 2^-8, never to a higher degree, and a setting has one shape of proof.
#[test]
fn what_fri_takes_of_a_fold_step_and_a_last_layer() {
    use stwo::core::fri::{CirclePolyDegreeBound, FriVerificationError, FriVerifier};
    use stwo::core::poly::line::LinePoly;
    use stwo_soroban_air::{MerkleChannel, ProofChannel};

    let fri_proof = honest().proof.0.fri_proof;
    let layer = fri_proof.inner_layers[0].clone();
    let coefficient = fri_proof.last_layer_poly[0];
    let mut taken = Vec::new();
    for fold_step in 1..=4u32 {
        for last in 0..=10u32 {
            for n_layers in 0..=10usize {
                let mut proof = fri_proof.clone();
                proof.inner_layers = vec![layer.clone(); n_layers];
                proof.last_layer_poly = LinePoly::new(vec![coefficient; 1usize << last]);
                let config = setting(MIN_POW_BITS, MIN_QUERIES, fold_step, last);
                let channel = &mut ProofChannel::default();
                match FriVerifier::<MerkleChannel>::commit(channel, config, proof, CirclePolyDegreeBound::new(9)) {
                    Ok(_) => taken.push((fold_step, last, n_layers)),
                    Err(FriVerificationError::InvalidNumFriLayers) => {}
                    Err(other) => panic!("fold step {fold_step}, last layer 2^{last}, {n_layers} inner layers: {other:?}"),
                }
            }
        }
    }
    // (fold step, log of the last layer, inner layers): the first fold takes 2^9 to
    // 2^(9 - fold step), each inner layer folds by the step, and the last one by what is left.
    let expected: Vec<(u32, u32, usize)> = (1..=4u32)
        .flat_map(|fold_step| (0..=(9 - fold_step)).map(move |last| (fold_step, last, (9 - fold_step - last).div_ceil(fold_step) as usize)))
        .collect();
    assert_eq!(taken, expected);
    assert_eq!(taken.len(), 9 + 8 + 7 + 6);
    assert!(taken.iter().all(|&(_, last, _)| last <= 8));
}

/// No value out of the field reaches the verifier, in any place a seed proof carries one: the
/// sampled values of the three trees, the queried values of the three, the FRI witnesses of the
/// first and of the inner layers, and the last layer's coefficient. From the bytes (the reader
/// written by hand) and from the value (`check_proof`).
#[test]
fn no_value_out_of_the_field_in_a_seed_proof() {
    type Place = (&'static str, fn(&mut SeedEnvelope) -> &mut u32);
    let places: [Place; 13] = [
        ("a sampled preprocessed value", |e| &mut e.proof.0.sampled_values.0[0][0][0].0 .0 .0),
        ("a sampled preprocessed value, last column, fourth coordinate", |e| &mut e.proof.0.sampled_values.0[0][N_FIXED - 1][0].1 .1 .0),
        ("a sampled bit column, third row", |e| &mut e.proof.0.sampled_values.0[1][0][2].0 .0 .0),
        ("a sampled limb column, sixth row, second coordinate", |e| &mut e.proof.0.sampled_values.0[1][64][5].0 .1 .0),
        ("a sampled free column, third coordinate", |e| &mut e.proof.0.sampled_values.0[1][N_COLUMNS - 1][0].1 .0 .0),
        ("a sampled composition value", |e| &mut e.proof.0.sampled_values.0[2][7][0].0 .0 .0),
        ("a queried preprocessed value", |e| &mut e.proof.0.queried_values.0[0][3][0].0),
        ("a queried trace value", |e| &mut e.proof.0.queried_values.0[1][50][2].0),
        ("a queried composition value", |e| &mut e.proof.0.queried_values.0[2][0][1].0),
        ("a witness of the first FRI layer", |e| &mut e.proof.0.fri_proof.first_layer.fri_witness[1].1 .0 .0),
        ("a witness of the first inner FRI layer", |e| &mut e.proof.0.fri_proof.inner_layers[0].fri_witness[0].0 .1 .0),
        ("a witness of the last inner FRI layer", |e| &mut e.proof.0.fri_proof.inner_layers[1].fri_witness[0].1 .1 .0),
        ("the coefficient of the last layer", |e| &mut e.proof.0.fri_proof.last_layer_poly[0].0 .0 .0),
    ];
    assert_eq!(honest().proof.0.fri_proof.inner_layers.len(), 2, "fold step 3 from 2^9: two inner layers");
    for (name, place) in places {
        // The same field element written as v + P; then P itself and the largest u32.
        for spelling in [|v: u32| v + P, |_| P, |_| u32::MAX] {
            let mut e = honest();
            let value = place(&mut e);
            assert!(*value < P, "{name}: the honest value is in the field");
            *value = spelling(*value);
            assert_eq!(check_seed_envelope(&e).map(|_| ()), Err(VerifyError::Malformed), "{name}");
            assert_eq!(verify_seed_envelope(e.clone()), Err(VerifyError::Malformed), "{name}");
            assert_eq!(verify_seed_bytes(&encode(&e)).map(|_| ()), Err(VerifyError::Malformed), "{name}");
        }
    }
}

/// The two proof-of-work nonces are 64-bit integers, not field elements, and every bit of them
/// is used: the high half is hashed and mixed too, so no two nonces spell the same proof.
#[test]
fn every_bit_of_a_nonce_matters() {
    for bit in [0u32, 31, 32, 63] {
        let mut e = honest();
        e.proof.0.proof_of_work ^= 1 << bit;
        assert_eq!(verify_seed_bytes(&encode(&e)).map(|_| ()), Err(VerifyError::InvalidProof), "FRI nonce, bit {bit}");
        let mut e = honest();
        e.proof.0.oods_proof_of_work ^= 1 << bit;
        assert_eq!(verify_seed_bytes(&encode(&e)).map(|_| ()), Err(VerifyError::InvalidProof), "nonce before the sample point, bit {bit}");
    }
}

/// The inputs of the count of proven bits that the code fixes, counted with the code: 284 values
/// sampled, which is what the README says a proof carries, and 296 terms in the round that
/// batches them. Stwo adds one term (a "periodicity sample", with its own power of the random
/// number) for each column that has exactly two sampled values, and the twelve limb columns of
/// the computed words do. The count in the notes takes 284 - 1 for the degree of that batching;
/// by its own formula 296 - 1 is 0.06 bits less (84.02 to 83.96, and 58.79 to 58.73).
#[test]
fn the_batching_round_has_296_terms_for_284_sampled_values() {
    use stwo::core::circle::CirclePoint;
    use stwo::core::fields::qm31::SecureField;
    use stwo::core::pcs::quotients::{build_samples_with_randomness_and_periodicity, PointSample};
    use stwo::core::pcs::TreeVec;
    use stwo_soroban_air::ProofChannel;

    let channel = &mut ProofChannel::default();
    let point = CirclePoint::<SecureField>::get_random_point(channel);
    let value = SecureField::from(BaseField::from(1));
    let column = |n: usize| -> Vec<PointSample> { (0..n).map(|_| PointSample { point, value }).collect() };
    let samples = TreeVec::new(vec![
        (0..N_FIXED).map(|_| column(1)).collect::<Vec<_>>(),
        (0..N_COLUMNS).map(|c| column(SHA512.samples(c))).collect::<Vec<_>>(),
        (0..8).map(|_| column(1)).collect::<Vec<_>>(),
    ]);
    let sampled: usize = samples.iter().flatten().map(|column| column.len()).sum();
    assert_eq!(sampled, 284);
    // The same shape in the honest proof.
    let e = honest();
    let in_the_proof: usize = e.proof.0.sampled_values.0.iter().flatten().map(|column| column.len()).sum();
    assert_eq!(in_the_proof, 284);
    let read_twice = (0..N_COLUMNS).filter(|&c| SHA512.samples(c) == 2).count();
    assert_eq!(read_twice, 12);

    // Every column is committed at the trace's extended domain, 2^(9 + 8).
    let sizes: Vec<std::vec::IntoIter<u32>> = [N_FIXED, N_COLUMNS, 8].iter().map(|&n| vec![17u32; n].into_iter()).collect();
    let mixed = build_samples_with_randomness_and_periodicity(&samples, sizes, 17, value);
    let terms: usize = mixed.iter().flatten().map(|column| column.len()).sum();
    assert_eq!(terms, 296);
    assert_eq!(terms, sampled + read_twice);
}
