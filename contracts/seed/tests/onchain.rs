//! Runs the compiled prototype contract (WASM) inside the Soroban host, with the network's
//! metering: what the seed proof costs to verify, and that altered proofs are rejected.
//!
//! Build the contract first (the proofs are in proofs/seed):
//!   SEED=1 FAST=1 ./scripts/build-contract.sh
//!   cargo test -p stwo-soroban-seed --test onchain -- --nocapture --test-threads 1
use soroban_sdk::{Bytes, Env};
use stwo_soroban_air::seed::SeedEnvelope;

mod fast {
    soroban_sdk::contractimport!(file = "../../target/wasm32v1-none/contract-fast/stwo_soroban_seed.wasm");
}

const TX_MAX_INSTRUCTIONS: i64 = 400_000_000;
const TX_MAX_SIZE_BYTES: usize = 132_096;
const CONTRACT_MAX_SIZE_BYTES: usize = 131_072;
/// The scalar of the seed the committed proofs were made with: account m/44'/148'/0' of SEP-0005's
/// test 1, a published test vector. Its 32 bytes as RFC 8032 writes them.
const SCALAR: [u8; 32] = [
    0x40, 0x6f, 0x5c, 0x48, 0xcb, 0x41, 0xe1, 0xce, 0xc2, 0x3a, 0xa0, 0x06, 0xae, 0xa9, 0xed, 0xa7, 0xa1, 0xaa, 0x75, 0x36, 0xc8, 0x21,
    0x08, 0x7f, 0xa7, 0x62, 0xc4, 0x70, 0xfa, 0x3c, 0xd9, 0x46,
];
/// What they were bound to: the bytes 0, 1, .. 31, standing for the hash of a new key.
const BINDING: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
];

fn proof_bytes(name: &str) -> Vec<u8> {
    let path = format!("{}/../../proofs/seed/{name}.bin", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("missing {path}: {e}. Run the prover first."))
}

struct Outcome {
    /// Ok((scalar, binding, (pow_bits, n_queries))) or Err(contract error code).
    result: Result<([u8; 32], [u8; 32], (u32, u32)), u32>,
    instructions: i64,
}

fn run(label: &str, raw: &[u8]) -> Outcome {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let id = env.register(fast::WASM, ());
    let proof = Bytes::from_slice(&env, raw);
    let result = match fast::Client::new(&env, &id).try_verify(&proof) {
        Ok(Ok(v)) => Ok((v.scalar.to_array(), v.binding.to_array(), (v.pow_bits, v.n_queries))),
        Ok(Err(e)) => panic!("{label}: bad return value: {e:?}"),
        Err(Ok(e)) => Err(e as u32),
        Err(Err(e)) => panic!("{label}: host error: {e:?}"),
    };
    let res = env.cost_estimate().resources();
    let out = Outcome { result, instructions: res.instructions };
    println!(
        "{label:<28} {:<14} proof {:>6} B  instructions {:>12} ({:>4.1}% of tx limit)  memory {:>9} B",
        match &out.result {
            Ok((_, _, (pow, q))) => format!("OK pow {pow}, q {q}"),
            Err(c) => format!("rejected ({c})"),
        },
        raw.len(),
        out.instructions,
        100.0 * out.instructions as f64 / TX_MAX_INSTRUCTIONS as f64,
        res.mem_bytes,
    );
    out
}

#[test]
fn contract_fits_the_size_limit() {
    println!("fast build: {} B of {CONTRACT_MAX_SIZE_BYTES}", fast::WASM.len());
    assert!(fast::WASM.len() <= CONTRACT_MAX_SIZE_BYTES);
}

/// The measurement: the least setting the contract takes (24 bits of proof of work, 16 queries,
/// blowup 2^8: 152 bits by Stwo's formula), and 21 queries at the same blowup.
#[test]
fn proofs_verify_within_limits() {
    for (name, setting) in [("q16-9", (24, 16)), ("q21-9", (24, 21))] {
        let raw = proof_bytes(name);
        let out = run(name, &raw);
        assert_eq!(out.result, Ok((SCALAR, BINDING, setting)), "{name}");
        assert!(out.instructions < TX_MAX_INSTRUCTIONS, "{name} over the instruction limit");
        assert!(raw.len() < TX_MAX_SIZE_BYTES, "{name} over the transaction size limit");
    }
}

fn reencode(mutate: impl FnOnce(&mut SeedEnvelope)) -> Vec<u8> {
    let mut env: SeedEnvelope = postcard::from_bytes(&proof_bytes("q16-9")).expect("q16-9 decodes");
    mutate(&mut env);
    postcard::to_allocvec(&env).expect("re-encode")
}

#[test]
fn round_trip_is_stable() {
    assert_eq!(reencode(|_| {}), proof_bytes("q16-9"));
}

/// The floor on the setting and the one trace height (23 December). `compact-9` and `compact-10`
/// are honest proofs at the compact setting (24 bits of proof of work, 9 queries), of 2^9 and
/// 2^10 rows, which the contract took until then.
#[test]
fn proofs_below_the_floor_are_refused() {
    assert_eq!(run("compact-9", &proof_bytes("compact-9")).result.err(), Some(3));
    assert_eq!(run("compact-10", &proof_bytes("compact-10")).result.err(), Some(2));
    // Less proof of work or fewer queries than the floor, whatever Stwo's formula adds up to: 96
    // and 152 with no proof of work, one bit and one query short, and each at the most the other
    // can be. The answer comes once the bytes are read, before the proof is used.
    for (pow_bits, n_queries) in [(0, 12), (0, 19), (23, 16), (24, 15), (30, 15), (0, 256), (23, 256)] {
        let raw = reencode(|e| {
            e.fri_config.pow_bits = pow_bits;
            e.fri_config.n_queries = n_queries;
        });
        let out = run("below-the-floor", &raw);
        assert_eq!(out.result.err(), Some(3), "{pow_bits} bits of proof of work, {n_queries} queries");
        assert!(out.instructions < TX_MAX_INSTRUCTIONS / 40, "{pow_bits} bits of proof of work, {n_queries} queries");
    }
    // More of either is a setting the contract takes. This proof was not made for it.
    for (pow_bits, n_queries) in [(25, 16), (24, 17)] {
        let raw = reencode(|e| {
            e.fri_config.pow_bits = pow_bits;
            e.fri_config.n_queries = n_queries;
        });
        assert_eq!(run("above-the-floor", &raw).result.err(), Some(4), "{pow_bits} bits of proof of work, {n_queries} queries");
    }
}

#[test]
fn altered_proofs_are_rejected() {
    // The three the prover's `seed-tamper` writes: another scalar, another binding, another value.
    for name in ["q16-9-bad-scalar", "q16-9-bad-binding", "q16-9-bad-proof"] {
        assert_eq!(run(name, &proof_bytes(name)).result.err(), Some(4), "{name}");
    }
    // Every bit of the binding matters: the proof is for one new key only.
    for word in 0..8 {
        let raw = reencode(|e| e.statement.binding[word] ^= 1 << (word * 3));
        assert_eq!(run("other-binding", &raw).result.err(), Some(4));
    }
    // A scalar that clamping cannot produce is refused before the proof is read.
    let raw = reencode(|e| e.statement.scalar[0] |= 1 << 24);
    assert_eq!(run("scalar-not-clamped", &raw).result.err(), Some(2));
    let raw = reencode(|e| e.statement.scalar[7] ^= 0x40);
    assert_eq!(run("scalar-not-clamped", &raw).result.err(), Some(2));
    // One sampled value changed, on a bit column and on a preprocessed column.
    let raw = reencode(|e| {
        let v = e.proof.0.sampled_values.0[1][10][1];
        e.proof.0.sampled_values.0[1][10][1] = v + v;
    });
    assert_eq!(run("bad-sampled-value", &raw).result.err(), Some(4));
    let raw = reencode(|e| {
        let v = e.proof.0.sampled_values.0[0][5][0];
        e.proof.0.sampled_values.0[0][5][0] = v + stwo::core::fields::qm31::SecureField::from(stwo::core::fields::m31::BaseField::from(1));
    });
    assert_eq!(run("bad-selector-value", &raw).result.err(), Some(4));
    // Other preprocessed columns: the trace's commitment in the place of the pinned one.
    let raw = reencode(|e| e.proof.0.commitments.0[0] = e.proof.0.commitments.0[1]);
    assert_eq!(run("other-fixed-columns", &raw).result.err(), Some(4));
    // A tree's decommitment left out; a sampled value left out of a column read at three rows.
    let raw = reencode(|e| e.proof.0.decommitments.0.truncate(2));
    assert_eq!(run("drop-decommitment", &raw).result.err(), Some(4));
    let raw = reencode(|e| {
        e.proof.0.sampled_values.0[1][0].pop();
    });
    assert_eq!(run("drop-sampled-value", &raw).result.err(), Some(4));
    // A trace height with no pinned root, and FRI parameters below the accepted level.
    for log_n_rows in [8, 10, 11] {
        let raw = reencode(|e| e.statement.log_n_rows = log_n_rows);
        assert_eq!(run("unsupported-height", &raw).result.err(), Some(2));
    }
    let raw = reencode(|e| e.fri_config.n_queries = 8);
    assert_eq!(run("weak-fri", &raw).result.err(), Some(3));
    // Trailing bytes, and bytes that are not a proof.
    let mut raw = proof_bytes("q16-9");
    raw.extend_from_slice(b"trailing junk");
    assert_eq!(run("trailing-bytes", &raw).result.err(), Some(1));
    assert_eq!(run("garbage", b"not a proof").result.err(), Some(1));
}

/// As in the other verifiers: only the one way an honest prover writes a proof is read.
#[test]
fn only_the_canonical_bytes_are_read() {
    const P: u32 = 2147483647;
    let honest = proof_bytes("q16-9");
    let lengthened = |at: usize| {
        assert!(honest[at] < 0x80, "byte {at} does not end an integer");
        let mut out = honest[..at].to_vec();
        out.extend([honest[at] | 0x80, 0x00]);
        out.extend(&honest[at + 1..]);
        out
    };
    let mut wrong_size = honest.clone();
    *wrong_size.last_mut().unwrap() += 32;
    let cases: [(&str, Vec<u8>); 6] = [
        ("sampled-value-out-of-field", reencode(|e| e.proof.0.sampled_values.0[1][65][3].0 .0 .0 += P)),
        ("queried-value-out-of-field", reencode(|e| e.proof.0.queried_values.0[1][50][2].0 += P)),
        ("fri-witness-out-of-field", reencode(|e| e.proof.0.fri_proof.first_layer.fri_witness[1].1 .0 .0 += P)),
        ("first-integer-long", lengthened(0)),
        ("last-integer-long", lengthened(honest.len() - 1)),
        ("last-layer-size-plus-32", wrong_size),
    ];
    for (name, raw) in &cases {
        assert_eq!(run(name, raw).result.err(), Some(1), "{name}");
    }
}

/// The host's own breakdown of one verification (Wasm instructions against host functions):
///   cargo test -p stwo-soroban-seed --test onchain budget_breakdown -- --ignored --nocapture
#[test]
#[ignore]
fn budget_breakdown() {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let id = env.register(fast::WASM, ());
    let raw = proof_bytes("q16-9");
    fast::Client::new(&env, &id).verify(&Bytes::from_slice(&env, &raw));
    env.cost_estimate().budget().print();
}
