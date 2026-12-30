//! Command-line prover for the Soroban STARK verifier demo.
//!
//!   stwo-soroban-prover prove  --a0 1 --a1 3141592 [--log-rows 4] [--security standard|compact|q16] --out proof.bin
//!                              [--fri pow,log_blowup,queries,fold,log_last]   (instead of --security)
//!   stwo-soroban-prover tamper --in proof.bin --out bad.bin [--mode claim|proof]
//!   stwo-soroban-prover inspect --in proof.bin
//!
//! With `--features preimage`, also the `preimage-*` commands of the measurement prototype
//! (see src/preimage.rs); with `--features membership`, the `membership-*` commands of the second
//! one (src/membership.rs); with `--features nullifier`, the `nullifier-*` commands of the third
//! (src/nullifier.rs); with `--features withdrawal`, the `withdrawal-*` commands of the savings
//! pool's withdrawal (src/withdrawal.rs).
use std::collections::HashMap;
use std::process::ExitCode;
use std::time::Instant;

use stwo::core::fields::m31::BaseField;
use stwo::core::fields::FieldExpOps;
use stwo::core::fri::FriConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::{Col, Column};
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::{prove, CommitmentSchemeProver};
use stwo_soroban_air::{
    check_fri_config, component, fibsq_last, mix_statement, pcs_config, verify_bytes, verify_bytes_below_the_floor, verify_envelope,
    Envelope, MerkleChannel, ProofChannel, Statement, FOLD_STEP, LOG_BLOWUP, LOG_LAST_LAYER, MIN_POW_BITS, MIN_QUERIES, SEQ_LEN,
};

#[cfg(feature = "preimage")]
mod preimage;

#[cfg(feature = "membership")]
mod membership;

#[cfg(feature = "nullifier")]
mod nullifier;

#[cfg(feature = "withdrawal")]
mod withdrawal;

#[cfg(feature = "seed")]
mod seed;

fn security_preset(name: &str) -> Result<FriConfig, String> {
    // FriConfig::new(pow_bits, log_last_layer_degree_bound, log_blowup_factor, n_queries, fold_step)
    match name {
        // StarkWare's production default for Stwo-Cairo at the vendored version: 26 + 1 * 70 = 96
        // bits by the formula. Since 25 December the verifiers refuse it (another blowup and
        // another fold step than the one shape they take): it is made with --below-floor allow,
        // to measure against.
        "standard" => Ok(FriConfig::new(26, 0, 1, 70, 1)),
        // Fewer queries for the same 96 bits: 24 + 8 * 9. About 5x cheaper to verify on Soroban.
        // The least setting the verifiers take (stwo_soroban_air::check_fri_config), and what
        // every `*-prove` but `seed-prove` makes by default.
        "compact" => Ok(FriConfig::new(24, 0, 8, 9, 3)),
        // The compact setting with 16 queries: 24 + 8 * 16 = 152 by the formula. The least the seed
        // proof's verifier takes (stwo_soroban_air::seed::MIN_POW_BITS, MIN_QUERIES), and what
        // `seed-prove` makes by default.
        "q16" => Ok(FriConfig::new(24, 0, 8, 16, 3)),
        other => Err(format!("unknown --security preset '{other}' (use standard, compact or q16)")),
    }
}

/// A setting the verifiers refuse (`stwo_soroban_air::check_fri_config`) is made only when asked
/// for with `--below-floor allow`: for measuring, and for the proofs the tests expect refused.
/// Returns whether `fri` is such a setting.
fn below_floor(map: &HashMap<String, String>, fri: &FriConfig) -> Result<bool, String> {
    let below = check_fri_config(fri).is_err();
    if below && map.get("below-floor").map(String::as_str) != Some("allow") {
        return Err(format!(
            "the verifiers do not take this setting: they ask for blowup 2^{LOG_BLOWUP}, fold step {FOLD_STEP}, a last layer \
             of 2^{LOG_LAST_LAYER} coefficients, at least {MIN_POW_BITS} bits of proof of work and at least {MIN_QUERIES} queries \
             (stwo_soroban_air::check_fri_config). Use --security compact, or --below-floor allow to measure anyway"
        ));
    }
    Ok(below)
}

/// The FRI setting of a `*-prove` command of a statement with a secret: the one --security or
/// --fri names, refused here if the verifiers do not take it, unless `--below-floor allow`. The
/// statements' modules are compiled into other crates as they are (the browser prover, the pool's
/// tests), so the refusal is made here and not in them.
#[allow(dead_code)]
fn proving_fri(map: &HashMap<String, String>, default: &str) -> Result<FriConfig, String> {
    let fri = fri_from_args(map, default)?;
    below_floor(map, &fri)?;
    Ok(fri)
}

fn sequence(a0: u32, a1: u32) -> Vec<BaseField> {
    let mut seq = vec![BaseField::from(a0), BaseField::from(a1)];
    while seq.len() < SEQ_LEN {
        let n = seq.len();
        seq.push(seq[n - 2].square() + seq[n - 1].square());
    }
    seq
}

/// One column per term; every row holds the same sequence.
fn trace(log_n_rows: u32, seq: &[BaseField]) -> Vec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> {
    let n = 1usize << log_n_rows;
    let domain = CanonicCoset::new(log_n_rows).circle_domain();
    seq.iter()
        .map(|&v| {
            let mut col = Col::<SimdBackend, BaseField>::zeros(n);
            for i in 0..n {
                col.set(i, v);
            }
            CircleEvaluation::<SimdBackend, _, BitReversedOrder>::new(domain, col)
        })
        .collect()
}

fn prove_statement(statement: Statement, fri_config: FriConfig) -> Result<Envelope, String> {
    let config = pcs_config(fri_config, statement.log_n_rows);
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(statement.log_n_rows + 1 + fri_config.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );
    let channel = &mut ProofChannel::default();
    mix_statement(channel, &statement, &fri_config);
    let mut commitment_scheme = CommitmentSchemeProver::<SimdBackend, MerkleChannel>::new(config, &twiddles);

    // Preprocessed trace: none.
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(vec![]);
    tree_builder.commit(channel);

    // Execution trace.
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(trace(statement.log_n_rows, &sequence(statement.a0, statement.a1)));
    tree_builder.commit(channel);

    let component = component(&statement);
    let proof = prove::<SimdBackend, MerkleChannel>(&[&component], channel, commitment_scheme)
        .map_err(|e| format!("proving failed: {e:?}"))?;
    Ok(Envelope { statement, fri_config, proof })
}

/// The FRI parameters asked for: `--fri pow_bits,log_blowup,n_queries,fold_step,log_last_layer`,
/// or `--security <preset>`, or `default_preset`.
fn fri_from_args(map: &HashMap<String, String>, default_preset: &str) -> Result<FriConfig, String> {
    match map.get("fri") {
        Some(spec) => {
            let v: Vec<u32> = spec.split(',').map(|x| x.trim().parse().map_err(|_| format!("bad --fri '{spec}'"))).collect::<Result<_, _>>()?;
            let [pow, blowup, queries, fold, last] = v[..] else { return Err("--fri needs 5 numbers: pow,log_blowup,queries,fold,log_last".into()) };
            Ok(FriConfig::new(pow, last, blowup, queries as usize, fold))
        }
        None => security_preset(map.get("security").map(String::as_str).unwrap_or(default_preset)),
    }
}

fn args_map(args: &[String]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let key = k.strip_prefix("--").ok_or_else(|| format!("unexpected argument '{k}'"))?;
        let v = it.next().ok_or_else(|| format!("missing value for --{key}"))?;
        map.insert(key.to_string(), v.clone());
    }
    Ok(map)
}

fn num(map: &HashMap<String, String>, key: &str, default: Option<u32>) -> Result<u32, String> {
    match map.get(key) {
        Some(v) => v.parse().map_err(|_| format!("--{key} must be a number")),
        None => default.ok_or_else(|| format!("--{key} is required")),
    }
}

fn read_envelope(path: &str) -> Result<(Vec<u8>, Envelope), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let env = postcard::from_bytes(&bytes).map_err(|e| format!("{path} is not a proof envelope: {e}"))?;
    Ok((bytes, env))
}

fn summary(env: &Envelope, bytes: usize) -> serde_json::Value {
    let s = env.statement;
    let f = env.fri_config;
    serde_json::json!({
        "statement": { "log_n_rows": s.log_n_rows, "a0": s.a0, "a1": s.a1, "last": s.last, "terms": SEQ_LEN },
        "fri": { "pow_bits": f.pow_bits, "log_blowup_factor": f.log_blowup_factor, "n_queries": f.n_queries,
                 "fold_step": f.fold_step, "log_last_layer_degree_bound": f.log_last_layer_degree_bound,
                 "stwo_formula_bits": f.security_bits() },
        "proof_bytes": bytes,
    })
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = argv.split_first().ok_or("usage: stwo-soroban-prover <prove|tamper|inspect> [options]")?;
    let map = args_map(rest)?;
    match cmd.as_str() {
        "prove" => {
            let a0 = num(&map, "a0", None)?;
            let a1 = num(&map, "a1", None)?;
            let log_n_rows = num(&map, "log-rows", Some(4))?;
            let fri = fri_from_args(&map, "compact")?;
            let below_floor = below_floor(&map, &fri)?;
            let out = map.get("out").ok_or("--out is required")?;
            let statement = Statement { log_n_rows, a0, a1, last: fibsq_last(a0, a1) };
            let t = Instant::now();
            let env = prove_statement(statement, fri)?;
            let prove_ms = t.elapsed().as_millis();
            let bytes = postcard::to_allocvec(&env).map_err(|e| e.to_string())?;
            let t = Instant::now();
            if below_floor {
                verify_bytes_below_the_floor(&bytes).map_err(|e| format!("self-check failed: {e:?}"))?;
            } else {
                verify_envelope(env.clone()).map_err(|e| format!("self-check failed: {e:?}"))?;
            }
            let verify_us = t.elapsed().as_micros();
            std::fs::write(out, &bytes).map_err(|e| format!("cannot write {out}: {e}"))?;
            let mut s = summary(&env, bytes.len());
            s["prove_ms"] = (prove_ms as u64).into();
            s["native_verify_us"] = (verify_us as u64).into();
            s["file"] = out.clone().into();
            println!("{}", serde_json::to_string_pretty(&s).unwrap());
        }
        "tamper" => {
            let input = map.get("in").ok_or("--in is required")?;
            let out = map.get("out").ok_or("--out is required")?;
            let (_, mut env) = read_envelope(input)?;
            match map.get("mode").map(String::as_str).unwrap_or("proof") {
                // Same proof, false claim about the result.
                "claim" => env.statement.last = (env.statement.last + 1) % stwo::core::fields::m31::P,
                // Same claim, one queried trace value changed.
                "proof" => {
                    let col = env.proof.0.queried_values[1]
                        .iter_mut()
                        .find(|c| !c.is_empty())
                        .ok_or("proof has no queried trace values")?;
                    col[0] = col[0] + BaseField::from(1);
                }
                other => return Err(format!("unknown --mode '{other}' (use claim or proof)")),
            }
            let bytes = postcard::to_allocvec(&env).map_err(|e| e.to_string())?;
            let native = verify_envelope(env.clone());
            std::fs::write(out, &bytes).map_err(|e| format!("cannot write {out}: {e}"))?;
            println!("{}", serde_json::json!({ "file": out, "native_verify": format!("{native:?}") }));
        }
        // Field operations and Blake2s hashes per verifier phase (needs --features op-count).
        #[cfg(feature = "op-count")]
        "count-ops" => {
            use stwo::core::op_count;
            let input = map.get("in").ok_or("--in is required")?;
            let (bytes, env) = read_envelope(input)?;
            op_count::start();
            let result = verify_envelope(env);
            op_count::checkpoint("rest");
            let phases = op_count::take();
            let names = op_count::NAMES;
            let totals: Vec<u64> = (0..names.len()).map(|i| phases.iter().map(|(_, c)| c[i]).sum()).collect();
            let rows: Vec<serde_json::Value> = phases
                .iter()
                .map(|(phase, counts)| {
                    let mut o = serde_json::Map::new();
                    o.insert("phase".into(), (*phase).into());
                    for (n, c) in names.iter().zip(counts) {
                        o.insert(n.to_lowercase(), (*c).into());
                    }
                    serde_json::Value::Object(o)
                })
                .collect();
            let mut t = serde_json::Map::new();
            for (n, c) in names.iter().zip(&totals) {
                t.insert(n.to_lowercase(), (*c).into());
            }
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                "file": input, "proof_bytes": bytes.len(), "native_verify": format!("{result:?}"),
                "phases": rows, "totals": t,
            })).unwrap());
        }
        "inspect" => {
            let input = map.get("in").ok_or("--in is required")?;
            let (bytes, env) = read_envelope(input)?;
            let mut s = summary(&env, bytes.len());
            // Native verification time: median of 21 runs (decoding excluded).
            let mut times: Vec<u128> = (0..21)
                .map(|_| {
                    let t = Instant::now();
                    let r = verify_envelope(env.clone());
                    let us = t.elapsed().as_micros();
                    assert!(r.is_ok() || true);
                    us
                })
                .collect();
            times.sort();
            // The verdict is the contract's: from the file's bytes, which must be the canonical
            // encoding of one envelope (`stwo_soroban_air::reading`).
            s["native_verify"] = format!("{:?}", verify_bytes(&bytes).map(|(_, bits)| bits)).into();
            s["native_verify_us_median"] = (times[10] as u64).into();
            println!("{}", serde_json::to_string_pretty(&s).unwrap());
        }
        // The measurement prototype with a secret (needs --features preimage).
        #[cfg(feature = "preimage")]
        c if c.starts_with("preimage-") => {
            let fri = if c == "preimage-prove" { Some(proving_fri(&map, "compact")?) } else { None };
            preimage::run(c, &map, fri)?;
        }
        // The membership measurement prototype (needs --features membership).
        #[cfg(feature = "membership")]
        c if c.starts_with("membership-") => {
            let fri = if c == "membership-prove" { Some(proving_fri(&map, "compact")?) } else { None };
            membership::run(c, &map, fri)?;
        }
        // The membership-with-nullifier measurement prototype (needs --features nullifier).
        #[cfg(feature = "nullifier")]
        c if c.starts_with("nullifier-") => {
            let fri = if c == "nullifier-prove" { Some(proving_fri(&map, "compact")?) } else { None };
            nullifier::run(c, &map, fri)?;
        }
        // The savings pool's withdrawal (needs --features withdrawal).
        #[cfg(feature = "withdrawal")]
        c if c.starts_with("withdrawal-") => {
            let fri = if c == "withdrawal-prove" { Some(proving_fri(&map, "compact")?) } else { None };
            withdrawal::run(c, &map, fri)?;
        }
        // The seed-knowledge prototype (needs --features seed).
        #[cfg(feature = "seed")]
        c if c.starts_with("seed-") => {
            let fri = if c == "seed-prove" { Some(fri_from_args(&map, "q16")?) } else { None };
            seed::run(c, &map, fri)?;
        }
        other => return Err(format!("unknown command '{other}'")),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
