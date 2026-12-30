//! Second reading (24 December): honest proofs, made with this prover, at the settings the seed
//! proof's verifier left to the sender until then. Test seeds only (a made-up one: the bytes 0
//! to 31).
//! Included from `seed.rs` (`mod second_reading`), so that it reaches `prove_seed`.
//!
//!   cargo test --release -p stwo-soroban-prover --features seed second_reading -- --nocapture
//!   cargo test --release -p stwo-soroban-prover --features seed,fast second_reading -- --nocapture
//!
//! On the code of 23 December (27f5491) the verifier took the proofs of the last two tests, and
//! they said so. Since 24 December the setting is asked for whole (`check_seed_setting`; the
//! tests that asked for it are in `crates/air/tests/seed_setting.rs`) and the last two say what
//! holds now: the verifier refuses those proofs for their setting, and by the same steps without
//! that check (`verify_seed_bytes_below_the_floor`) they are still good proofs.
use stwo_soroban_air::VerifyError;

use super::*;

const BINDING: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const LOG_ROWS: u32 = 9;

/// A made-up seed, nobody's: the bytes 0, 1, .. 31.
fn test_seed() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

/// Every fold step (1 to 4) with every last layer FRI lets through (2^0 to 2^(9 - fold step)):
/// thirty settings, none but (3, 0) ever made or checked by the repo's tests. An honest proof at
/// each has the one shape `FriVerifier::commit` takes and verifies by the verifier's steps. Made
/// with no proof of work, to be quick, so through `verify_seed_bytes_below_the_floor`: the same
/// steps without the floor on the setting, which the verifier itself refuses them for.
#[test]
fn honest_proofs_at_every_fold_step_and_last_layer_verify() {
    let mut refused = Vec::new();
    for fold_step in 1..=4u32 {
        for last in 0..=(LOG_ROWS - fold_step) {
            let fri = FriConfig::new(0, last, 8, MIN_QUERIES, fold_step);
            let envelope = prove_seed(&test_seed(), BINDING, LOG_ROWS, fri).expect("proves");
            let f = &envelope.proof.0.fri_proof;
            let inner_layers = (LOG_ROWS - fold_step - last).div_ceil(fold_step) as usize;
            assert_eq!(f.inner_layers.len(), inner_layers, "fold step {fold_step}, last layer 2^{last}");
            assert_eq!(f.last_layer_poly.len(), 1usize << last, "fold step {fold_step}, last layer 2^{last}");
            let bytes = postcard::to_allocvec(&envelope).unwrap();
            assert_eq!(verify_seed_bytes(&bytes), Err(VerifyError::WeakSecurity), "no proof of work");
            let answer = verify_seed_bytes_below_the_floor(&bytes);
            eprintln!("fold step {fold_step}, last layer 2^{last}: {inner_layers} inner layers, {} bytes, {answer:?}", bytes.len());
            if answer != Ok((envelope.statement, 8 * MIN_QUERIES as u32)) {
                refused.push((fold_step, last, answer));
            }
        }
    }
    assert!(refused.is_empty(), "honest proofs that do not verify (fold step, log of the last layer, answer): {refused:?}");
}

/// The verifier refuses an honest proof at the two ends of what it left to the sender until
/// 24 December, and in between: fold step 1 with a last layer of 2^8 coefficients (one fold, then
/// the polynomial in the clear), fold step 4 (folds of 16) and fold step 2. Each carries the 24
/// bits of proof of work the floor asks for (a few seconds of grinding) and 16 queries, so the
/// one thing refused is its shape. On 27f5491 the verifier took all four (`Ok(152)`).
#[test]
fn the_verifier_refuses_other_fold_steps_and_last_layers() {
    for (fold_step, last) in [(1u32, 8u32), (4, 0), (4, 5), (2, 0)] {
        let fri = FriConfig::new(MIN_POW_BITS, last, 8, MIN_QUERIES, fold_step);
        let envelope = prove_seed(&test_seed(), BINDING, LOG_ROWS, fri).expect("proves");
        let bytes = postcard::to_allocvec(&envelope).unwrap();
        let weak = Err(VerifyError::WeakSecurity);
        assert_eq!(verify_seed_bytes(&bytes), weak, "fold step {fold_step}, last layer 2^{last}");
        assert_eq!(verify_seed_bytes_below_the_floor(&bytes), Ok((envelope.statement, 152)), "fold step {fold_step}, last layer 2^{last}");
        assert_eq!(verify_seed_envelope(envelope), Err(VerifyError::WeakSecurity), "fold step {fold_step}, last layer 2^{last}");
    }
}

/// With 41 queries at fold step 3, or 21 at fold step 4, the count of what hides the seed fails
/// at 2^9 rows, the one height the verifier takes: `seed-prove` refuses to make such a proof
/// unless told `--thin-blinding allow`. On 27f5491 the verifier took it; now it refuses it for
/// its setting, and the most queries it takes, 40 at fold step 3, are the most the count covers.
#[test]
fn the_verifier_refuses_proofs_the_prover_would_not_make() {
    for (n_queries, fold_step) in [(41usize, 3u32), (21, 4)] {
        let fri = FriConfig::new(MIN_POW_BITS, 0, 8, n_queries, fold_step);
        assert!(check_blinding(&fri, LOG_ROWS).is_err(), "{n_queries} queries, fold step {fold_step}");
        assert!(check_seed_setting(&fri).is_err(), "{n_queries} queries, fold step {fold_step}");
        let envelope = prove_seed(&test_seed(), BINDING, LOG_ROWS, fri).expect("proves");
        let bytes = postcard::to_allocvec(&envelope).unwrap();
        let bits = MIN_POW_BITS + 8 * n_queries as u32;
        assert_eq!(verify_seed_bytes(&bytes), Err(VerifyError::WeakSecurity), "{n_queries} queries, fold step {fold_step}");
        assert_eq!(verify_seed_bytes_below_the_floor(&bytes), Ok((envelope.statement, bits)), "{n_queries} queries, fold step {fold_step}");
    }
    let most = FriConfig::new(MIN_POW_BITS, LOG_LAST_LAYER, 8, MAX_QUERIES, FOLD_STEP);
    assert!(check_blinding(&most, LOG_ROWS).is_ok() && check_seed_setting(&most).is_ok());
}
