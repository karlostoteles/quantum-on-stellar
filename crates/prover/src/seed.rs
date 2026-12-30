//! Prover commands for the seed-knowledge prototype (crates/air/src/seed.rs). TEST SEEDS ONLY:
//! the hiding is not reviewed, so no seed that guards anything should be typed here.
//! Build with `--features seed`.
//!
//!   stwo-soroban-prover seed-prove --seed <64 hex> [--binding <64 hex>] [--log-rows 9]
//!                                  [--security q16 | --fri pow,log_blowup,queries,fold,log_last]
//!                                  [--below-floor allow] [--thin-blinding allow] --out proof.bin
//!   stwo-soroban-prover seed-root --log-rows 9 --log-blowup 8
//!   stwo-soroban-prover seed-inspect --in proof.bin
//!   stwo-soroban-prover seed-tamper --in proof.bin --out bad.bin [--mode scalar|binding|proof]
use std::collections::HashMap;
use std::time::Instant;

use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fri::FriConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::utils::{bit_reverse_index, coset_index_to_circle_domain_index};
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::{Col, Column};
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::{prove, CommitmentSchemeProver};
use stwo_soroban_air::seed::{
    block, block_of, check_seed_setting, component, fixed_root, mix_statement, pcs_config, scalar_bytes, scalar_of,
    verify_seed_bytes, verify_seed_bytes_below_the_floor, verify_seed_envelope, SeedEnvelope, SeedStatement, FOLD_STEP,
    LOG_LAST_LAYER, MAX_LOG_ROWS, MAX_QUERIES, MIN_LOG_ROWS, MIN_POW_BITS, MIN_QUERIES, N_COLUMNS, N_CONSTRAINTS, N_FIXED,
};
use stwo_soroban_air::sha2::{blinding_rows, fixed_columns, free_columns_cover, other_values_shown, witness, N_FREE, SHA512};
use stwo_soroban_air::{MerkleChannel, ProofChannel};

type Evaluation = CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;

/// A uniform field element from the operating system's generator.
fn random_felt() -> Result<BaseField, String> {
    loop {
        let mut bytes = [0u8; 4];
        getrandom::getrandom(&mut bytes).map_err(|e| format!("no system randomness: {e}"))?;
        let v = u32::from_le_bytes(bytes) >> 1;
        if v < P {
            return Ok(BaseField::from(v));
        }
    }
}

/// Columns given row by row, as evaluations on the trace domain: row r + 1 is row r moved one
/// step along the coset, which is what a mask offset of 1 reads.
fn evaluations(log_n_rows: u32, n_columns: usize, cell: impl Fn(usize, usize) -> BaseField) -> Vec<Evaluation> {
    let n = 1usize << log_n_rows;
    let domain = CanonicCoset::new(log_n_rows).circle_domain();
    (0..n_columns)
        .map(|column| {
            let mut values = Col::<SimdBackend, BaseField>::zeros(n);
            for row in 0..n {
                values.set(bit_reverse_index(coset_index_to_circle_domain_index(row, log_n_rows), log_n_rows), cell(row, column));
            }
            Evaluation::new(domain, values)
        })
        .collect()
}

/// The preprocessed columns: the layout, the IV, K and the padding of a seed's block.
fn fixed(log_n_rows: u32) -> Vec<Evaluation> {
    let columns = fixed_columns(&SHA512, log_n_rows, &block());
    evaluations(log_n_rows, N_FIXED, |row, column| columns[column][row])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(name: &str, text: &str) -> Result<[u8; N], String> {
    let err = || format!("--{name} must be {} hex digits", 2 * N);
    if text.len() != 2 * N {
        return Err(err());
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| err())?;
    }
    Ok(out)
}

fn words(bytes: &[u8; 32]) -> [u32; 8] {
    core::array::from_fn(|i| u32::from_be_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
}

fn twiddles(log_n_rows: u32, fri: &FriConfig) -> stwo::prover::poly::twiddles::TwiddleTree<SimdBackend> {
    SimdBackend::precompute_twiddles(CanonicCoset::new(log_n_rows + 1 + fri.log_blowup_factor).circle_domain().half_coset)
}

/// The Merkle root of the preprocessed columns alone, for the verifier's pinned table.
fn compute_fixed_root(log_n_rows: u32, log_blowup_factor: u32) -> [u8; 32] {
    let fri = FriConfig::new(0, 0, log_blowup_factor, 1, 1);
    let twiddles = twiddles(log_n_rows, &fri);
    let mut scheme = CommitmentSchemeProver::<SimdBackend, MerkleChannel>::new(pcs_config(fri, log_n_rows), &twiddles);
    let mut builder = scheme.tree_builder();
    builder.extend_evals(fixed(log_n_rows));
    builder.commit(&mut ProofChannel::default());
    scheme.roots()[0].0
}

/// The two counts of `sha2`: the blinding rows a trace height leaves against the rows asked for,
/// and the free columns against what a proof shows besides the trace columns.
fn check_blinding(fri: &FriConfig, log_n_rows: u32) -> Result<(), String> {
    let (have, asked) = (SHA512.deep_rows(log_n_rows), blinding_rows(fri));
    if have < asked {
        return Err(format!(
            "2^{log_n_rows} rows leave {have} blinding rows; the counting rule asks for {asked} with {} queries. \
             Use a taller trace, or --thin-blinding allow to measure anyway",
            fri.n_queries
        ));
    }
    if !free_columns_cover(fri, log_n_rows) {
        return Err(format!(
            "the {N_FREE} free columns of 2^{log_n_rows} rows do not cover the {} values a proof with {} queries shows \
             besides the trace columns. Use a taller trace, or --thin-blinding allow to measure anyway",
            other_values_shown(fri, log_n_rows),
            fri.n_queries
        ));
    }
    Ok(())
}

/// Proves that `seed` gives the scalar of the returned statement, bound to `binding`.
fn prove_seed(seed: &[u8; 32], binding: [u32; 8], log_n_rows: u32, fri_config: FriConfig) -> Result<SeedEnvelope, String> {
    let trace = witness(&SHA512, log_n_rows, &block_of(seed), &mut random_felt)?;
    let statement = SeedStatement { log_n_rows, scalar: scalar_of(&trace.digest), binding };
    prove_statement(statement, &trace.cells, fri_config)
}

/// Proves `statement` from a trace given row by row. Stwo's prover checks its own proof at the
/// sample point, so this fails when the trace breaks a rule or does not match the statement.
fn prove_statement(statement: SeedStatement, cells: &[BaseField], fri_config: FriConfig) -> Result<SeedEnvelope, String> {
    let log_n_rows = statement.log_n_rows;
    let twiddles = twiddles(log_n_rows, &fri_config);
    let channel = &mut ProofChannel::default();
    mix_statement(channel, &statement, &fri_config);
    let mut scheme = CommitmentSchemeProver::<SimdBackend, MerkleChannel>::new(pcs_config(fri_config, log_n_rows), &twiddles);

    // Preprocessed trace.
    let mut builder = scheme.tree_builder();
    builder.extend_evals(fixed(log_n_rows));
    builder.commit(channel);
    let root = scheme.roots()[0].0;
    if fixed_root(log_n_rows, fri_config.log_blowup_factor) != Some(root) {
        return Err(format!(
            "the verifier has no pinned root for log_n_rows {log_n_rows}, log_blowup {}: add\n    ({log_n_rows}, {}, {:?}),\nto FIXED_ROOTS in crates/air/src/seed.rs",
            fri_config.log_blowup_factor, fri_config.log_blowup_factor, root
        ));
    }

    // Execution trace.
    let mut builder = scheme.tree_builder();
    builder.extend_evals(evaluations(log_n_rows, N_COLUMNS, |row, column| cells[row * N_COLUMNS + column]));
    builder.commit(channel);

    let component = component(&statement);
    let proof = prove::<SimdBackend, MerkleChannel>(&[&component], channel, scheme)
        .map_err(|e| format!("proving failed: {e:?}"))?;
    Ok(SeedEnvelope { statement, fri_config, proof })
}

fn read_envelope(path: &str) -> Result<(Vec<u8>, SeedEnvelope), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let env = postcard::from_bytes(&bytes).map_err(|e| format!("{path} is not a seed proof envelope: {e}"))?;
    Ok((bytes, env))
}

fn encoded_len<T: serde::Serialize>(value: &T) -> usize {
    postcard::to_allocvec(value).map(|v| v.len()).unwrap_or(0)
}

fn summary(env: &SeedEnvelope, bytes: usize) -> serde_json::Value {
    let s = env.statement;
    let f = env.fri_config;
    let p = &env.proof.0;
    let binding: Vec<u8> = s.binding.iter().flat_map(|w| w.to_be_bytes()).collect();
    serde_json::json!({
        "statement": { "log_n_rows": s.log_n_rows, "scalar": hex(&scalar_bytes(&s.scalar)), "binding": hex(&binding) },
        "air": {
            "columns": N_COLUMNS, "preprocessed_columns": N_FIXED, "constraints": N_CONSTRAINTS,
            "rows": 1usize << s.log_n_rows, "rows_of_the_computation": SHA512.row_out(3) + 1,
            "sampled_values": (0..N_COLUMNS).map(|c| SHA512.samples(c)).sum::<usize>() + N_FIXED + 8,
        },
        "blinding": {
            "rows": SHA512.deep_rows(s.log_n_rows),
            "rows_asked_by_counting_rule": blinding_rows(&f),
            "free_columns": N_FREE,
            "free_columns_cover_the_rest": free_columns_cover(&f, s.log_n_rows),
            "reviewed": false,
        },
        "fri": { "pow_bits": f.pow_bits, "log_blowup_factor": f.log_blowup_factor, "n_queries": f.n_queries,
                 "fold_step": f.fold_step, "log_last_layer_degree_bound": f.log_last_layer_degree_bound,
                 "stwo_formula_bits": f.security_bits(),
                 // Whether the verifier takes this setting (`check_seed_setting`).
                 "taken_by_the_verifier": check_seed_setting(&f).is_ok() },
        "proof_bytes": bytes,
        // Encoded size of each part of the proof.
        "proof_bytes_by_part": {
            "sampled_values": encoded_len(&p.sampled_values),
            "queried_values": encoded_len(&p.queried_values),
            "trace_decommitments": encoded_len(&p.decommitments),
            "fri": encoded_len(&p.fri_proof),
        },
    })
}

fn num(map: &HashMap<String, String>, key: &str, default: Option<u32>) -> Result<u32, String> {
    match map.get(key) {
        Some(v) => v.parse().map_err(|_| format!("--{key} must be a number")),
        None => default.ok_or_else(|| format!("--{key} is required")),
    }
}

/// Runs a `seed-*` command. `fri` is the FRI config chosen by --security or --fri.
pub fn run(cmd: &str, map: &HashMap<String, String>, fri: Option<FriConfig>) -> Result<(), String> {
    match cmd {
        "seed-prove" => {
            let log_n_rows = num(map, "log-rows", Some(MIN_LOG_ROWS))?;
            if !(MIN_LOG_ROWS..=MAX_LOG_ROWS).contains(&log_n_rows) {
                return Err(format!("--log-rows must be between {MIN_LOG_ROWS} and {MAX_LOG_ROWS}"));
            }
            let fri = fri.ok_or("choose --security or --fri")?;
            // A setting the verifier refuses: only for measuring, and for the proofs the tests
            // expect refused.
            let below_floor = check_seed_setting(&fri).is_err();
            if below_floor && map.get("below-floor").map(String::as_str) != Some("allow") {
                return Err(format!(
                    "the verifier does not take this setting: it asks for at least {MIN_POW_BITS} bits of proof of work, \
                     {MIN_QUERIES} to {MAX_QUERIES} queries, fold step {FOLD_STEP} and a last layer of 2^{LOG_LAST_LAYER} \
                     coefficients, besides what every statement asks (stwo_soroban_air::check_fri_config). \
                     Use --security q16, or --below-floor allow to measure anyway"
                ));
            }
            // Fewer blinding rows than the counting rule asks for: only for measuring.
            if map.get("thin-blinding").map(String::as_str) != Some("allow") {
                check_blinding(&fri, log_n_rows)?;
            }
            let seed: [u8; 32] = unhex("seed", map.get("seed").ok_or("--seed is required (a test seed, 64 hex digits)")?)?;
            let binding = match map.get("binding") {
                Some(text) => words(&unhex("binding", text)?),
                None => [0; 8],
            };
            let out = map.get("out").ok_or("--out is required")?;
            let t = Instant::now();
            let env = prove_seed(&seed, binding, log_n_rows, fri)?;
            let prove_ms = t.elapsed().as_millis();
            let bytes = postcard::to_allocvec(&env).map_err(|e| e.to_string())?;
            let t = Instant::now();
            if below_floor {
                verify_seed_bytes_below_the_floor(&bytes).map_err(|e| format!("self-check failed: {e:?}"))?;
            } else {
                verify_seed_envelope(env.clone()).map_err(|e| format!("self-check failed: {e:?}"))?;
            }
            let verify_us = t.elapsed().as_micros();
            std::fs::write(out, &bytes).map_err(|e| format!("cannot write {out}: {e}"))?;
            let mut s = summary(&env, bytes.len());
            s["prove_ms"] = (prove_ms as u64).into();
            s["native_verify_us"] = (verify_us as u64).into();
            s["file"] = out.clone().into();
            println!("{}", serde_json::to_string_pretty(&s).unwrap());
        }
        "seed-root" => {
            let log_n_rows = num(map, "log-rows", None)?;
            let log_blowup = num(map, "log-blowup", None)?;
            let root = compute_fixed_root(log_n_rows, log_blowup);
            println!("    ({log_n_rows}, {log_blowup}, {root:?}),");
            eprintln!("root {} (pinned: {})", hex(&root), fixed_root(log_n_rows, log_blowup) == Some(root));
        }
        "seed-inspect" => {
            let input = map.get("in").ok_or("--in is required")?;
            let (bytes, env) = read_envelope(input)?;
            let mut s = summary(&env, bytes.len());
            // Native verification time: median of 21 runs (decoding excluded).
            let mut times: Vec<u128> = (0..21)
                .map(|_| {
                    let t = Instant::now();
                    let _ = verify_seed_envelope(env.clone());
                    t.elapsed().as_micros()
                })
                .collect();
            times.sort();
            // The verdict is the contract's: from the file's bytes, which must be the canonical
            // encoding of one envelope (`stwo_soroban_air::reading`).
            s["native_verify"] = format!("{:?}", verify_seed_bytes(&bytes).map(|(_, bits)| bits)).into();
            s["native_verify_us_median"] = (times[10] as u64).into();
            println!("{}", serde_json::to_string_pretty(&s).unwrap());
        }
        "seed-tamper" => {
            let input = map.get("in").ok_or("--in is required")?;
            let out = map.get("out").ok_or("--out is required")?;
            let (_, mut env) = read_envelope(input)?;
            match map.get("mode").map(String::as_str).unwrap_or("proof") {
                // Same proof, another account's scalar claimed (still a clamped one).
                "scalar" => env.statement.scalar[3] ^= 1,
                // Same proof, presented for another new key.
                "binding" => env.statement.binding[0] ^= 1,
                // Same claim, one queried trace value changed.
                "proof" => {
                    let col = env.proof.0.queried_values[1]
                        .iter_mut()
                        .find(|c| !c.is_empty())
                        .ok_or("proof has no queried trace values")?;
                    col[0] = col[0] + BaseField::from(1);
                }
                other => return Err(format!("unknown --mode '{other}' (use scalar, binding or proof)")),
            }
            let bytes = postcard::to_allocvec(&env).map_err(|e| e.to_string())?;
            let native = verify_seed_envelope(env);
            std::fs::write(out, &bytes).map_err(|e| format!("cannot write {out}: {e}"))?;
            println!("{}", serde_json::json!({ "file": out, "native_verify": format!("{native:?}") }));
        }
        other => return Err(format!("unknown command '{other}'")),
    }
    Ok(())
}

/// Run with `cargo test --release -p stwo-soroban-prover --features seed` (and again with
/// `--features seed,fast`, the verifier the contract compiles). A proof that goes to the verifier
/// carries the 24 bits of proof of work it asks for, a few seconds of grinding; the others are
/// made without, in about a second.
#[cfg(test)]
mod tests {
    use sha2::Digest;
    use stwo_soroban_air::seed::{is_clamped, SeedEval};
    use stwo_soroban_air::sha2::{aux_words, violations, Rule};
    use stwo_soroban_air::VerifyError;

    use super::*;

    /// Accounts m/44'/148'/0', 1' and 2' of SEP-0005's test 1 and 0' of its test 3: the seed (what a
    /// S... key encodes) and the public key (what the G... address encodes). Published test
    /// vectors, re-derived from the mnemonics for this file.
    const ACCOUNTS: [(&str, &str); 4] = [
        ("4d691bc19b44a1383b1a0a130aaca3e05c3c1a371dbe45930ef9b761f7a74691", "e3726830a0b60cb5f52c844cffcd4eed65eba5c155e89b26411562724e71e544"),
        ("88f296c601bafd56fd19d1856ee46670b9e2c87db0455ca792b5d8d588a353f1", "416edcd6746d5293579a7039ac67bcf1a8698efecf81183bbb0ac877da86ada3"),
        ("c085ac991481ef8e847eef47e53f6e0df51ab1673d707d5d85ad441803a6459b", "31d7c4074e8e8c07025e6f33a07e93ea45b9d83e96179f6b1f23465e96d8dd89"),
        ("0964555baada44eec44c73781860975b536838960658c8fc32ab3976376d483e", "b6c64ae1b1d7e13dc0a92324a277f84fff629aeeac65d1cce8937d93f4163219"),
    ];
    const BINDING: [u32; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    const LOG_ROWS: u32 = 9;
    const NC: usize = N_COLUMNS;
    const W: usize = 64;
    const NL: usize = 3;

    /// The least the verifier takes, which `seed-prove` makes by default: 152 bits by Stwo's
    /// formula.
    fn fri() -> FriConfig {
        FriConfig::new(MIN_POW_BITS, 0, 8, MIN_QUERIES, 3)
    }

    /// The same with no proof of work: quick to make, and refused by the verifier for it. For the
    /// tests that stop before the verifier, and for those of what the verifier does after it has
    /// checked the setting, which go through `verify_seed_bytes_below_the_floor`.
    fn quick() -> FriConfig {
        FriConfig::new(0, 0, 8, MIN_QUERIES, 3)
    }

    fn seed(i: usize) -> [u8; 32] {
        unhex("seed", ACCOUNTS[i].0).unwrap()
    }

    /// RFC 8032's scalar, from a reference SHA-512.
    fn reference_scalar(seed: &[u8; 32]) -> [u8; 32] {
        let mut h: [u8; 32] = sha2::Sha512::digest(seed)[..32].try_into().unwrap();
        h[0] &= 248;
        h[31] &= 127;
        h[31] |= 64;
        h
    }

    /// An honest trace of account `i` and the statement it proves.
    fn honest(i: usize) -> (SeedStatement, Vec<BaseField>) {
        let trace = witness(&SHA512, LOG_ROWS, &block_of(&seed(i)), &mut random_felt).unwrap();
        (SeedStatement { log_n_rows: LOG_ROWS, scalar: scalar_of(&trace.digest), binding: BINDING }, trace.cells)
    }

    fn broken(statement: &SeedStatement, cells: &[BaseField]) -> Vec<(usize, Rule)> {
        violations(&SHA512, cells, &fixed_columns(&SHA512, LOG_ROWS, &block()), &SeedEval::new(statement).outputs())
    }

    fn cannot_be_proven(statement: SeedStatement, cells: &[BaseField]) {
        let err = prove_statement(statement, cells, quick()).unwrap_err();
        assert!(err.contains("ConstraintsNotSatisfied"), "{err}");
    }

    #[test]
    fn the_test_accounts_prove_their_seed() {
        for (i, (_, public_key)) in ACCOUNTS.iter().enumerate() {
            let envelope = prove_seed(&seed(i), BINDING, LOG_ROWS, fri()).expect("proves");
            let scalar = scalar_bytes(&envelope.statement.scalar);
            // The scalar the proof shows is RFC 8032's, by a reference SHA-512, and it is the
            // account's: [s]B is the published public key.
            assert_eq!(scalar, reference_scalar(&seed(i)));
            assert!(is_clamped(&envelope.statement.scalar));
            let s = curve25519_dalek::Scalar::from_bytes_mod_order(scalar);
            assert_eq!(hex(curve25519_dalek::EdwardsPoint::mul_base(&s).compress().as_bytes()), *public_key);
            // It verifies, as a value and from its bytes.
            assert_eq!(verify_seed_envelope(envelope.clone()), Ok(152));
            let bytes = postcard::to_allocvec(&envelope).unwrap();
            assert_eq!(verify_seed_bytes(&bytes), Ok((envelope.statement, 152)));
        }
    }

    /// The floor on the setting (23 December): honest proofs made below it, which the verifier
    /// took until then, are refused for their setting, and a proof at the floor verifies. The
    /// settings: 96 bits by Stwo's formula with no proof of work, the least the formula alone let
    /// through; 152 with none; the compact setting (9 queries); one query short of the floor; one
    /// bit of proof of work short of it; the floor.
    #[test]
    fn the_verifier_refuses_settings_below_the_floor() {
        let settings = [(0, 12), (0, 19), (24, 9), (24, 15), (23, 16), (24, 16)];
        let mut answers = Vec::new();
        for (pow_bits, queries) in settings {
            let envelope = prove_seed(&seed(0), BINDING, LOG_ROWS, FriConfig::new(pow_bits, 0, 8, queries, 3)).expect("proves");
            let bytes = postcard::to_allocvec(&envelope).unwrap();
            let answer = verify_seed_envelope(envelope.clone());
            assert_eq!(verify_seed_bytes(&bytes).map(|(_, bits)| bits), answer, "{pow_bits} bits of proof of work, {queries} queries");
            // Each is a good proof of its statement: only its setting is refused.
            assert_eq!(verify_seed_bytes_below_the_floor(&bytes), Ok((envelope.statement, envelope.fri_config.security_bits())));
            answers.push(((pow_bits, queries), answer));
        }
        let weak = Err(VerifyError::WeakSecurity);
        let expected = [weak, weak, weak, weak, weak, Ok(152)];
        assert_eq!(answers, settings.into_iter().zip(expected).collect::<Vec<_>>());
        // What `seed-prove` makes when no setting is given is the floor itself.
        let default = crate::security_preset("q16").unwrap();
        assert_eq!((default.pow_bits, default.n_queries, check_seed_setting(&default)), (MIN_POW_BITS, MIN_QUERIES, Ok(152)));
        assert_eq!(check_seed_setting(&crate::security_preset("compact").unwrap()), weak);
    }

    /// The honest trace satisfies every rule by the plain checker too, so the two agree on it.
    #[test]
    fn an_honest_trace_breaks_no_rule() {
        let (statement, cells) = honest(0);
        assert!(broken(&statement, &cells).is_empty());
    }

    #[test]
    fn a_seed_proves_no_other_scalar() {
        let (statement, cells) = honest(0);
        // Another account's scalar.
        let (other, _) = honest(1);
        cannot_be_proven(SeedStatement { scalar: other.scalar, ..statement }, &cells);
        // One bit away, next to the bits that clamping hides (bit 3 of byte 0, bit 5 of byte 31)
        // and in the middle.
        for (word, bit) in [(0, 27), (7, 5), (3, 0), (4, 31)] {
            let mut scalar = statement.scalar;
            scalar[word] ^= 1 << bit;
            assert!(is_clamped(&scalar));
            let claim = SeedStatement { scalar, ..statement };
            assert_eq!(broken(&claim, &cells).iter().map(|(_, rule)| *rule).collect::<Vec<_>>(), vec![Rule::OutputPublic]);
            cannot_be_proven(claim, &cells);
        }
    }

    /// The test accounts cover the case that matters for the clamped bits: digests whose five
    /// overwritten bits are not what clamping writes. The proofs above show the clamped scalar for
    /// them all the same; what those five bits were is not in the statement.
    #[test]
    fn the_test_accounts_have_digests_that_clamping_changes() {
        let changed = (0..ACCOUNTS.len()).filter(|&i| {
            let digest = sha2::Sha512::digest(seed(i));
            digest[0] & 7 != 0 || digest[31] & 0xc0 != 0x40
        });
        assert!(changed.count() >= 3);
    }

    fn set_word(cells: &mut [BaseField], row: usize, value: u64) {
        for j in 0..W {
            cells[row * NC + j] = BaseField::from((value >> j & 1) as u32);
        }
        for (l, limb) in SHA512.limbs_of(value).into_iter().enumerate() {
            cells[row * NC + W + l] = BaseField::from(limb as u32);
        }
    }

    /// Flips bit `bit` of the word on `row` and keeps the row itself consistent: its limbs and the
    /// computed words of the rows that read its bits.
    fn flip(cells: &mut [BaseField], row: usize, bit: usize) {
        let value = (0..W).map(|j| (cells[row * NC + j].0 as u64) << j).sum::<u64>() ^ 1 << bit;
        set_word(cells, row, value);
        let n = cells.len() / NC;
        for r in [row, row + 3, row + 6] {
            let bits = |r: usize| cells[r * NC..r * NC + W].to_vec();
            let computed = aux_words(&SHA512, |a, b| a * b, &bits(r), &bits((r + n - 3) % n), &bits((r + n - 6) % n));
            for (k, limbs) in computed.into_iter().enumerate() {
                for (l, limb) in limbs.into_iter().enumerate() {
                    cells[r * NC + W + NL + k * NL + l] = limb;
                }
            }
        }
    }

    /// Each rule, through the real prover: a trace that breaks it (by the plain checker) cannot be
    /// proven. The checker is what the mass comparison of crates/air/tests/sha2.rs relies on; this
    /// ties it to the component the proofs are made with.
    #[test]
    fn a_trace_that_breaks_a_rule_cannot_be_proven() {
        let (statement, honest) = honest(0);
        let one = BaseField::from(1);
        let (e, a, w) = (SHA512.row_e(40), SHA512.row_a(40), SHA512.row_w(40));
        let cases: Vec<(Rule, usize, Box<dyn Fn(&mut Vec<BaseField>)>)> = vec![
            (Rule::Bit, e, Box::new(move |c| c[e * NC + 17] = c[e * NC + 17] + one + one)),
            (Rule::CarryBit, e, Box::new(move |c| c[e * NC + W + 9 * NL + 4] = c[e * NC + W + 9 * NL + 4] + one + one)),
            (Rule::Limb, a, Box::new(move |c| c[a * NC + W + 1] = c[a * NC + W + 1] + one)),
            (Rule::AuxA, a, Box::new(move |c| c[a * NC + W + NL] = c[a * NC + W + NL] + one)),
            (Rule::AuxE, e, Box::new(move |c| c[e * NC + W + 2 * NL + 2] = c[e * NC + W + 2 * NL + 2] + one)),
            (Rule::Sigma0, w, Box::new(move |c| c[w * NC + W + 3 * NL + 1] = c[w * NC + W + 3 * NL + 1] + one)),
            (Rule::Sigma1, w, Box::new(move |c| c[w * NC + W + 4 * NL] = c[w * NC + W + 4 * NL] + one)),
            (Rule::UpdateE, e, Box::new(move |c| flip(c, e, 33))),
            (Rule::UpdateA, a, Box::new(move |c| flip(c, a, 63))),
            (Rule::Schedule, w, Box::new(move |c| flip(c, w, 0))),
            // d of the IV, the one bit of the padding and the length.
            (Rule::Fixed, SHA512.row_a(0), Box::new(|c| flip(c, SHA512.row_a(0), 5))),
            (Rule::Fixed, SHA512.row_w(8), Box::new(|c| flip(c, SHA512.row_w(8), 62))),
            (Rule::Fixed, SHA512.row_w(19), Box::new(|c| flip(c, SHA512.row_w(19), 9))),
            // A digest word that is not IV + A, in a bit that the statement does not show.
            (Rule::OutputAdd, SHA512.row_out(0), Box::new(|c| flip(c, SHA512.row_out(0), 7))),
        ];
        for (rule, row, tamper) in cases {
            let mut cells = honest.clone();
            tamper(&mut cells);
            let found = broken(&statement, &cells);
            assert!(found.contains(&(row, rule)), "{rule:?} on row {row}: the checker found {found:?}");
            cannot_be_proven(statement, &cells);
        }
    }

    /// A proof is for one binding, one scalar and one trace height.
    #[test]
    fn a_proof_is_bound_to_its_statement() {
        let envelope = prove_seed(&seed(2), BINDING, LOG_ROWS, fri()).expect("proves");
        for word in 0..8 {
            let mut other = envelope.clone();
            other.statement.binding[word] ^= 1 << (4 * word);
            assert_eq!(verify_seed_envelope(other), Err(VerifyError::InvalidProof));
        }
        let mut other = envelope.clone();
        other.statement.scalar[2] ^= 1;
        assert_eq!(verify_seed_envelope(other), Err(VerifyError::InvalidProof));
        let mut other = envelope.clone();
        other.statement.scalar[0] |= 1 << 24;
        assert_eq!(verify_seed_envelope(other), Err(VerifyError::UnsupportedStatement));
        // 2^10 rows had a pinned root until 23 December; such a claim got as far as the proof.
        let mut other = envelope.clone();
        other.statement.log_n_rows = 10;
        assert_eq!(verify_seed_envelope(other), Err(VerifyError::UnsupportedStatement));
        assert_eq!(verify_seed_envelope(envelope), Ok(152));
    }

    /// The mass check on tampered proofs: one honest proof, and a copy for every one of its bytes
    /// with one bit of that byte flipped, plus copies cut short, copies with a byte added and
    /// copies with another proof-of-work nonce. None may verify. Prints how each was refused, to
    /// compare the two verifier builds. Done twice.
    ///
    /// First with a proof as the verifier takes it, through the verifier (`verify_seed_bytes`).
    /// With 24 bits of proof of work almost every copy that changes the transcript stops at the
    /// proof-of-work check.
    ///
    /// Then with a proof that carries no proof of work (`quick()`), which the verifier refuses for
    /// that, through `verify_seed_bytes_below_the_floor`: the same steps without the floor on the
    /// setting. There a copy with another nonce or another FRI commitment gets as far as the
    /// trees, with other query positions. When two of those coincide the proof's values are one
    /// more than the positions. The `fast` build, the contracts' one, refuses that with an error;
    /// StarkWare's verifier stops at a failed assertion (3 December:
    /// `crates/prover/tests/merkle_order.rs`, and `another_nonce_is_refused` in
    /// `crates/air/tests/withdrawal.rs`). So a stop is counted as a refusal on StarkWare's build
    /// and is a failure on the `fast` one. About one copy in 1,100 of those that get there, with
    /// 16 queries.
    #[test]
    fn tampered_proofs_are_rejected() {
        let envelope = prove_seed(&seed(3), BINDING, LOG_ROWS, fri()).expect("proves");
        assert!(verify_seed_bytes(&postcard::to_allocvec(&envelope).unwrap()).is_ok());
        mass_check("as the verifier takes it", &envelope, verify_seed_bytes, 2_000);

        let envelope = prove_seed(&seed(3), BINDING, LOG_ROWS, quick()).expect("proves");
        let honest = postcard::to_allocvec(&envelope).unwrap();
        assert_eq!(verify_seed_bytes(&honest), Err(VerifyError::WeakSecurity));
        assert!(verify_seed_bytes_below_the_floor(&honest).is_ok());
        assert_eq!((envelope.fri_config.pow_bits, envelope.proof.0.proof_of_work), (0, 0));
        mass_check("with no proof of work, below the floor", &envelope, verify_seed_bytes_below_the_floor, 20_000);
    }

    /// The tampered copies of one proof, each given to `verify`: none may verify, and none may stop
    /// the verifier anywhere but at the one assertion known.
    fn mass_check(
        label: &str,
        envelope: &SeedEnvelope,
        verify: fn(&[u8]) -> Result<(SeedStatement, u32), VerifyError>,
        other_nonces: u64,
    ) {
        let honest = postcard::to_allocvec(envelope).unwrap();
        let queries = envelope.fri_config.n_queries;
        let mut refused = [0usize; 5];
        let mut verified: Vec<String> = Vec::new();
        let mut other_stops: Vec<String> = Vec::new();
        let mut check = |raw: Vec<u8>, what: String| match std::panic::catch_unwind(move || verify(&raw)) {
            Ok(Ok(_)) => verified.push(what),
            Ok(Err(VerifyError::Malformed)) => refused[0] += 1,
            Ok(Err(VerifyError::UnsupportedStatement)) => refused[1] += 1,
            Ok(Err(VerifyError::WeakSecurity)) => refused[2] += 1,
            Ok(Err(VerifyError::InvalidProof)) => refused[3] += 1,
            Err(stop) => {
                // The one stop known: a column's values, one per query, against fewer positions.
                let text = stop.downcast_ref::<String>().cloned().unwrap_or_default();
                let fewer = (1..=3).any(|k| text.contains(&format!("right: {}", queries - k)));
                if text.contains(&format!("left: {queries}")) && fewer {
                    refused[4] += 1
                } else {
                    other_stops.push(format!("{what}: {text}"))
                }
            }
        };
        for at in 0..honest.len() {
            let mut raw = honest.clone();
            raw[at] ^= 1 << (at % 8);
            check(raw, format!("bit {} of byte {at} flipped", at % 8));
        }
        for at in (0..honest.len()).step_by(97) {
            check(honest[..at].to_vec(), format!("cut at {at}"));
            let mut raw = honest.clone();
            raw.insert(at, 0);
            check(raw.clone(), format!("a zero byte added at {at}"));
            raw[at] = 0x80;
            check(raw, format!("a 0x80 byte added at {at}"));
        }
        let nonce = envelope.proof.0.proof_of_work;
        for other_nonce in (0..=other_nonces).filter(|n| *n != nonce) {
            let mut other = envelope.clone();
            other.proof.0.proof_of_work = other_nonce;
            check(postcard::to_allocvec(&other).unwrap(), format!("nonce {other_nonce}"));
        }
        let total: usize = refused.iter().sum();
        println!(
            "{label}: {total} tampered copies of a {}-byte proof, none verified: {} malformed, {} unsupported statement, {} weak security, {} invalid proof, {} stopped at an assertion",
            honest.len(), refused[0], refused[1], refused[2], refused[3], refused[4]
        );
        assert!(verified.is_empty(), "{label}: tampered proofs verified: {verified:?}");
        assert!(other_stops.is_empty(), "{label}: the verifier stopped somewhere else: {other_stops:?}");
        if cfg!(feature = "fast") {
            assert_eq!(refused[4], 0, "{label}: the fast build answers with an error; it does not stop");
        }
    }

    /// The blinding is drawn afresh: two proofs of the same statement share no commitment to the
    /// trace, and no sampled or queried value of a trace column.
    #[test]
    fn two_proofs_of_the_same_statement_differ() {
        let a = prove_seed(&seed(0), BINDING, LOG_ROWS, quick()).expect("proves");
        let b = prove_seed(&seed(0), BINDING, LOG_ROWS, quick()).expect("proves");
        assert_eq!(a.statement, b.statement);
        assert_eq!(a.proof.0.commitments[0], b.proof.0.commitments[0]);
        assert_ne!(a.proof.0.commitments[1], b.proof.0.commitments[1]);
        let same = a.proof.0.sampled_values[1].iter().zip(&b.proof.0.sampled_values[1]).filter(|(x, y)| x == y).count();
        assert_eq!(same, 0);
    }

    /// The first count, on the real domains: what a proof shows of a column is as many
    /// independent combinations of its deep rows as values shown. So with random deep rows those
    /// values are uniform whatever the other rows hold. Checked for the most-read column (16
    /// queries and six sampled rows, 40 values over 242 deep rows) and for a mask column, whose
    /// free rows are the other 270 (16 queries and one sampled row, 20 values).
    #[test]
    fn what_a_proof_shows_of_a_column_is_independent_on_its_free_rows() {
        use stwo::core::circle::CirclePoint;
        use stwo::core::fields::qm31::SecureField;
        use stwo::prover::backend::CpuBackend;
        use stwo_soroban_air::sha2::WORD_OFFSETS;

        const MODULUS: u64 = P as u64;
        let n = 1usize << LOG_ROWS;
        let trace_domain = CanonicCoset::new(LOG_ROWS).circle_domain();
        let commitment_domain = CanonicCoset::new(LOG_ROWS + 8).circle_domain();
        let step = CanonicCoset::new(LOG_ROWS).step();
        let channel = &mut ProofChannel::default();
        let sample = CirclePoint::<SecureField>::get_random_point(channel);
        // Sixteen query positions spread over the commitment domain (2^17 points).
        let queries: Vec<CirclePoint<SecureField>> = (0..MIN_QUERIES).map(|i| commitment_domain.at(1 + 8_191 * i).into_ef()).collect();

        // Rank over the base field of the matrix (values shown) x (free rows).
        let rank = |offsets: &[isize], rows: &mut dyn Iterator<Item = usize>| {
            let points: Vec<CirclePoint<SecureField>> = offsets.iter().map(|&o| sample + step.mul_signed(o).into_ef()).collect();
            let mut matrix: Vec<Vec<u64>> = vec![Vec::new(); queries.len() + 4 * points.len()];
            for row in rows {
                // The column that is 1 on this row and 0 elsewhere.
                let mut values = vec![BaseField::from(0); n];
                values[bit_reverse_index(coset_index_to_circle_domain_index(row, LOG_ROWS), LOG_ROWS)] = BaseField::from(1);
                let poly = CircleEvaluation::<CpuBackend, BaseField, BitReversedOrder>::new(trace_domain, values).interpolate();
                for (i, q) in queries.iter().enumerate() {
                    matrix[i].push(poly.eval_at_point(*q).to_m31_array()[0].0 as u64);
                }
                for (i, point) in points.iter().enumerate() {
                    for (k, coordinate) in poly.eval_at_point(*point).to_m31_array().into_iter().enumerate() {
                        matrix[queries.len() + 4 * i + k].push(coordinate.0 as u64);
                    }
                }
            }
            // Gaussian elimination.
            let power = |mut base: u64, mut e: u64| {
                let mut out = 1;
                while e > 0 {
                    if e & 1 == 1 {
                        out = out * base % MODULUS;
                    }
                    base = base * base % MODULUS;
                    e >>= 1;
                }
                out
            };
            let (shown, mut rank) = (matrix.len(), 0);
            for column in 0..matrix[0].len() {
                let Some(pivot) = (rank..shown).find(|&r| matrix[r][column] != 0) else { continue };
                matrix.swap(rank, pivot);
                let inverse = power(matrix[rank][column], MODULUS - 2);
                for r in rank + 1..shown {
                    let factor = matrix[r][column] * inverse % MODULUS;
                    if factor != 0 {
                        for c in column..matrix[0].len() {
                            matrix[r][c] = (matrix[r][c] + MODULUS - factor * matrix[rank][c] % MODULUS) % MODULUS;
                        }
                    }
                }
                rank += 1;
                if rank == shown {
                    break;
                }
            }
            (rank, shown)
        };
        let deep = SHA512.first_deep_row();
        assert_eq!(rank(&WORD_OFFSETS, &mut (deep..n)), (40, 40));
        assert_eq!(rank(&[0], &mut (0..deep)), (20, 20));
        // With fewer free rows than values shown the values cannot be independent: the count is
        // what the argument needs, not more.
        assert_eq!(rank(&WORD_OFFSETS, &mut (deep..deep + 20)), (20, 40));
    }

    #[test]
    fn the_prover_asks_for_enough_blinding_rows() {
        assert!(check_blinding(&FriConfig::new(24, 0, 8, 9, 3), 9).is_ok());
        assert!(check_blinding(&fri(), 9).is_ok());
        assert!(check_blinding(&FriConfig::new(24, 0, 8, 21, 3), 9).is_ok());
        // At the verifier's blowup and with this fold step, 2^9 rows hold up to 40 queries. The
        // taller trace that held more has had no pinned root since 23 December.
        assert!(check_blinding(&FriConfig::new(24, 0, 8, 40, 3), 9).is_ok());
        assert!(check_blinding(&FriConfig::new(24, 0, 8, 41, 3), 9).unwrap_err().contains("free columns"));
        // 45 queries show more besides the trace columns than the free columns of 2^9 rows hold;
        // those of 2^10 rows hold it.
        let many = FriConfig::new(24, 0, 2, 45, 3);
        assert!(check_blinding(&many, 9).unwrap_err().contains("free columns"));
        assert!(check_blinding(&many, 10).is_ok());
        // 230 queries ask for more blinding rows than 2^9 rows leave (242).
        assert!(check_blinding(&FriConfig::new(24, 0, 1, 230, 3), 9).unwrap_err().contains("blinding rows"));
    }
}

/// Second reading (24 December): honest proofs at the settings the verifier leaves to the sender.
#[cfg(test)]
#[path = "seed_second_reading.rs"]
mod second_reading;
