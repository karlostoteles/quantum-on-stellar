//! Second reading (24 December): the compiled contract (WASM, `fast` build) in the Soroban host,
//! with honest proofs at settings the floor of 23 December left to the sender. The proofs are
//! in proofs/seed (`second-reading-*.bin`, made with this repo's prover from a made-up seed, the
//! bytes 0 to 31; the commands are in their .json's neighbour, proofs/seed/second-reading.md).
//!
//!   SEED=1 FAST=1 ./scripts/build-contract.sh
//!   cargo test -p stwo-soroban-seed --test second_reading -- --nocapture --test-threads 1
//!
//! On the code of 23 December (27f5491) the contract took all three, and these two tests said
//! so. Since 24 December the setting is asked for whole (`seed::check_seed_setting`; the tests
//! that asked for it are in crates/air/tests/seed_setting.rs) and the contract refuses them for
//! their setting (error 3, `WeakSecurity`), before it reads the proof.
use soroban_sdk::{Bytes, Env};

mod fast {
    soroban_sdk::contractimport!(file = "../../target/wasm32v1-none/contract-fast/stwo_soroban_seed.wasm");
}

fn proof_bytes(name: &str) -> Vec<u8> {
    let path = format!("{}/../../proofs/seed/{name}.bin", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("missing {path}: {e}"))
}

/// Ok((pow_bits, n_queries)) or Err(contract error code), and the instructions the host counted.
fn run(label: &str, raw: &[u8]) -> (Result<(u32, u32), u32>, i64) {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    let id = env.register(fast::WASM, ());
    let proof = Bytes::from_slice(&env, raw);
    let result = match fast::Client::new(&env, &id).try_verify(&proof) {
        Ok(Ok(v)) => Ok((v.pow_bits, v.n_queries)),
        Ok(Err(e)) => panic!("{label}: bad return value: {e:?}"),
        Err(Ok(e)) => Err(e as u32),
        Err(Err(e)) => panic!("{label}: host error: {e:?}"),
    };
    let instructions = env.cost_estimate().resources().instructions;
    println!("{label:<24} {result:?}  proof {:>6} B  instructions {instructions:>12}", raw.len());
    (result, instructions)
}

/// What it costs to refuse a proof for its setting: the bytes are decoded and nothing else. The
/// same proofs cost 45 to 100 M to verify on the code of 23 December.
const REFUSAL_INSTRUCTIONS: i64 = 20_000_000;

/// The contract refuses honest proofs with fold step 1 and a last layer of 2^8 coefficients, and
/// with fold step 4 and a last layer of 2^5 (no inner layer at all in either): the fold step and
/// the last layer are part of what it asks for. It took both until 24 December (`Ok(152)`).
#[test]
fn the_contract_refuses_other_fold_steps_and_last_layers() {
    for name in ["second-reading-f1-l8", "second-reading-f4-l5"] {
        let (result, instructions) = run(name, &proof_bytes(name));
        assert_eq!(result, Err(3), "{name}");
        assert!(instructions < REFUSAL_INSTRUCTIONS, "{name}: {instructions} instructions to refuse");
    }
}

/// The contract refuses an honest proof with 41 queries at 2^9 rows, which the prover refuses to
/// make unless told `--thin-blinding allow`: the count of what hides the seed does not cover it,
/// and the taller trace that did has had no pinned root since 23 December. It took it until
/// 24 December (`Ok(352)`).
#[test]
fn the_contract_refuses_a_proof_the_prover_would_not_make() {
    let name = "second-reading-q41";
    let (result, instructions) = run(name, &proof_bytes(name));
    assert_eq!(result, Err(3), "{name}");
    assert!(instructions < REFUSAL_INSTRUCTIONS, "{name}: {instructions} instructions to refuse");
}
