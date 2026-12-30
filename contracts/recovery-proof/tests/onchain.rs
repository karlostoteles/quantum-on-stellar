//! Runs the two compiled contracts (the seed-proof verifier and the recovery that asks it) inside
//! the Soroban host, with the network's metering and real proofs: what a recovery in one
//! transaction costs, and that a proof copied, altered or made with another seed recovers nothing.
//! The contract's rules one by one are in src/test.rs. Test seeds only (SEP-0005's test 1).
//!
//! Build the contracts first (the proofs are in proofs/seed, made by scripts/recovery-proof-proofs.sh):
//!   SEED=1 FAST=1 ./scripts/build-contract.sh
//!   RECOVERY_PROOF=1 ./scripts/build-contract.sh
//!   cargo test -p stwo-soroban-recovery-proof --test onchain -- --nocapture --test-threads 1
use sha2::{Digest, Sha256};
use soroban_sdk::testutils::Ledger;
use soroban_sdk::xdr::{ContractId, Hash, Limits, ScAddress, ScBytes, ScVal, WriteXdr};
use soroban_sdk::{Address, Bytes, BytesN, Env, TryFromVal};

mod verifier {
    soroban_sdk::contractimport!(file = "../../target/wasm32v1-none/contract-fast/stwo_soroban_seed.wasm");
}
mod recovery {
    soroban_sdk::contractimport!(file = "../../target/wasm32v1-none/contract/stwo_soroban_recovery_proof.wasm");
}

const TX_MAX_INSTRUCTIONS: i64 = 400_000_000;
const TX_MAX_SIZE_BYTES: usize = 132_096;
const CONTRACT_MAX_SIZE_BYTES: usize = 131_072;
const ML_DSA_44_PUBLIC_KEY_BYTES: usize = 1312;
/// What the committed proofs were bound to: testnet's network id and a contract at 32 bytes 0x5e.
const NETWORK: &[u8] = b"Test SDF Network ; September 2015";
const RECOVERY_ID: [u8; 32] = [0x5e; 32];
const LEDGER: u32 = 1000;
/// What the recovery is built to ask of a proof: what the verifier's floor gives by Stwo's formula
/// (24 bits of proof of work, 16 queries, blowup 2^8). The verifier takes nothing below it anyway.
/// The queries the recovery asks for: the seed-proof verifier's own floor.
const MIN_QUERIES: u32 = 16;
/// Public keys of accounts m/44'/148'/0' and 1' of SEP-0005's test 1, published test vectors.
const ACCOUNT_0: [u8; 32] = [
    0xe3, 0x72, 0x68, 0x30, 0xa0, 0xb6, 0x0c, 0xb5, 0xf5, 0x2c, 0x84, 0x4c, 0xff, 0xcd, 0x4e, 0xed, 0x65, 0xeb, 0xa5, 0xc1, 0x55, 0xe8,
    0x9b, 0x26, 0x41, 0x15, 0x62, 0x72, 0x4e, 0x71, 0xe5, 0x44,
];
const ACCOUNT_1: [u8; 32] = [
    0x41, 0x6e, 0xdc, 0xd6, 0x74, 0x6d, 0x52, 0x93, 0x57, 0x9a, 0x70, 0x39, 0xac, 0x67, 0xbc, 0xf1, 0xa8, 0x69, 0x8e, 0xfe, 0xcf, 0x81,
    0x18, 0x3b, 0xbb, 0x0a, 0xc8, 0x77, 0xda, 0x86, 0xad, 0xa3,
];
/// The owner's new key and a thief's: 1,312 bytes, the size of an ML-DSA-44 public key.
const OWNER_KEY: [u8; ML_DSA_44_PUBLIC_KEY_BYTES] = [0xA5; ML_DSA_44_PUBLIC_KEY_BYTES];
const THIEF_KEY: [u8; ML_DSA_44_PUBLIC_KEY_BYTES] = [0x5A; ML_DSA_44_PUBLIC_KEY_BYTES];

fn proof_bytes(name: &str) -> Vec<u8> {
    let path = format!("{}/../../proofs/seed/{name}.bin", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("missing {path}: {e}. Run scripts/recovery-proof-proofs.sh."))
}

struct World {
    env: Env,
    verifier: verifier::Client<'static>,
    c: recovery::Client<'static>,
}

fn contract_at(env: &Env, id: [u8; 32]) -> Address {
    Address::try_from_val(env, &ScAddress::Contract(ContractId(Hash(id)))).unwrap()
}

/// Both contracts, with the recovery at `id` on `network`, at ledger LEDGER.
fn world_at(network: &[u8], id: [u8; 32], cutoff: u32, min_queries: u32) -> World {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();
    env.ledger().set_network_id(Sha256::digest(network).into());
    env.ledger().set_sequence_number(LEDGER);
    let verifier = env.register(verifier::WASM, ());
    let at = contract_at(&env, id);
    env.register_at(&at, recovery::WASM, (verifier.clone(), cutoff, min_queries));
    World { verifier: verifier::Client::new(&env, &verifier), c: recovery::Client::new(&env, &at), env }
}

/// As the committed proofs expect, with the cutoff passed.
fn world() -> World {
    world_at(NETWORK, RECOVERY_ID, 0, MIN_QUERIES)
}

/// What a wallet computes off chain, written out byte by byte.
fn wallet_binding(network: &[u8], id: [u8; 32], account: &[u8; 32], new_key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"stellar-seed-recovery-proof-v0");
    h.update(Sha256::digest(network));
    h.update([0, 0, 0, 18, 0, 0, 0, 1]);
    h.update(id);
    h.update(account);
    h.update(Sha256::digest(new_key));
    h.finalize().into()
}

fn n(env: &Env, bytes: &[u8; 32]) -> BytesN<32> {
    BytesN::from_array(env, bytes)
}

/// Ok(the hash recorded) or Err(contract error code); a trap panics unless `trap` is expected.
fn recover(w: &World, raw: &[u8], account: &[u8; 32], new_key: &[u8]) -> Result<[u8; 32], Option<u32>> {
    let r = w.c.try_recover(&Bytes::from_slice(&w.env, raw), &n(&w.env, account), &Bytes::from_slice(&w.env, new_key));
    match r {
        Ok(Ok(r)) => Ok(r.new_key_sha256.to_array()),
        Ok(Err(e)) => panic!("bad return value: {e:?}"),
        Err(Ok(e)) => Err(Some(e as u32)),
        // A trap: the key check, which fails inside the host's ed25519_verify.
        Err(Err(_)) => Err(None),
    }
}

const PROOF_REJECTED: Result<[u8; 32], Option<u32>> = Err(Some(1));
const WRONG_BINDING: Result<[u8; 32], Option<u32>> = Err(Some(2));
const ALREADY_RECOVERED: Result<[u8; 32], Option<u32>> = Err(Some(3));
const BEFORE_CUTOFF: Result<[u8; 32], Option<u32>> = Err(Some(4));
const WEAK_PROOF: Result<[u8; 32], Option<u32>> = Err(Some(5));
const TRAP: Result<[u8; 32], Option<u32>> = Err(None);

/// The resources of the last call, printed as one line, and its instructions.
fn cost(env: &Env, label: &str) -> i64 {
    let r = env.cost_estimate().resources();
    println!(
        "{label:<34} instructions {:>11} ({:>5.2}% of tx limit)  memory {:>9} B  entries read {} written {}  bytes written {:>4}  events {:>4} B",
        r.instructions,
        100.0 * r.instructions as f64 / TX_MAX_INSTRUCTIONS as f64,
        r.mem_bytes,
        r.disk_read_entries + r.memory_read_entries,
        r.write_entries,
        r.write_bytes,
        r.contract_events_size_bytes,
    );
    r.instructions
}

#[test]
fn contracts_fit_the_size_limit() {
    println!("verifier {} B, recovery {} B, of {CONTRACT_MAX_SIZE_BYTES} each", verifier::WASM.len(), recovery::WASM.len());
    assert!(verifier::WASM.len() <= CONTRACT_MAX_SIZE_BYTES);
    assert!(recovery::WASM.len() <= CONTRACT_MAX_SIZE_BYTES);
}

#[test]
fn the_test_proofs_are_bound_as_a_wallet_and_the_contract_bind() {
    let w = world();
    let stale = "made for other values: run scripts/recovery-proof-proofs.sh";
    for (name, key) in [("recovery-owner", &OWNER_KEY), ("recovery-other-seed", &THIEF_KEY)] {
        let wallet = wallet_binding(NETWORK, RECOVERY_ID, &ACCOUNT_0, key);
        let key_hash: [u8; 32] = Sha256::digest(key).into();
        assert_eq!(w.c.binding(&n(&w.env, &ACCOUNT_0), &n(&w.env, &key_hash)).to_array(), wallet, "{name}");
        let proven = w.verifier.verify(&Bytes::from_slice(&w.env, &proof_bytes(name)));
        assert_eq!(proven.binding.to_array(), wallet, "{name}: {stale}");
    }
}

/// The measurement: the whole recovery in one transaction, and how much of it is the proof.
#[test]
fn one_transaction_recovers() {
    let w = world();
    let raw = proof_bytes("recovery-owner");
    let recorded = recover(&w, &raw, &ACCOUNT_0, &OWNER_KEY);
    let whole = cost(&w.env, "recover (proof, account, new key)");
    let key_hash: [u8; 32] = Sha256::digest(OWNER_KEY).into();
    assert_eq!(recorded, Ok(key_hash));
    let record = w.c.recovered(&n(&w.env, &ACCOUNT_0)).unwrap();
    assert_eq!((record.new_key_sha256.to_array(), record.recovered_at), (key_hash, LEDGER));
    assert_eq!(w.c.recovered(&n(&w.env, &ACCOUNT_1)), None);

    w.verifier.verify(&Bytes::from_slice(&w.env, &raw));
    let proof_only = cost(&w.env, "the same proof, verifier alone");
    // What the transaction carries: the three arguments as XDR. The rest of the envelope (the
    // footprint of five entries, the resources, one signature) is about 0.7 KB, going by the
    // 1,972-byte reveal of contracts/recovery on testnet, which carried 1,376 bytes of arguments.
    let args: usize = [&raw[..], &ACCOUNT_0[..], &OWNER_KEY[..]]
        .iter()
        .map(|b| ScVal::Bytes(ScBytes(b.to_vec().try_into().unwrap())).to_xdr(Limits::none()).unwrap().len())
        .sum();
    println!(
        "proof {} B, arguments {args} B, about {} B of transaction; the recovery adds {} instructions to the verification",
        raw.len(),
        args + 700,
        whole - proof_only
    );
    assert!(whole < TX_MAX_INSTRUCTIONS);
    assert!(args + 700 < TX_MAX_SIZE_BYTES);
}

#[test]
fn a_copied_proof_cannot_be_given_another_key_account_network_or_contract() {
    let raw = proof_bytes("recovery-owner");
    // A thief reads the pending transaction and sends the proof with their own key.
    let w = world();
    assert_eq!(recover(&w, &raw, &ACCOUNT_0, &THIEF_KEY), WRONG_BINDING);
    // The proof claimed for another account.
    assert_eq!(recover(&w, &raw, &ACCOUNT_1, &OWNER_KEY), WRONG_BINDING);
    assert_eq!(w.c.recovered(&n(&w.env, &ACCOUNT_0)), None);
    // The same call on another network, and at another contract address.
    let other_network = world_at(b"Public Global Stellar Network ; September 2015", RECOVERY_ID, 0, MIN_QUERIES);
    assert_eq!(recover(&other_network, &raw, &ACCOUNT_0, &OWNER_KEY), WRONG_BINDING);
    let other_contract = world_at(NETWORK, [0x5f; 32], 0, MIN_QUERIES);
    assert_eq!(recover(&other_contract, &raw, &ACCOUNT_0, &OWNER_KEY), WRONG_BINDING);
    // A proof bound to something that is no recovery at all (stage 1's measurement proof).
    assert_eq!(recover(&w, &proof_bytes("q16-9"), &ACCOUNT_0, &OWNER_KEY), WRONG_BINDING);
}

#[test]
fn a_proof_of_another_seed_recovers_nothing() {
    // Someone who knows a seed, but not this account's, proves it and binds the proof to this
    // account and their own key. The proof is a good one; its scalar is not the account's key.
    let w = world();
    let raw = proof_bytes("recovery-other-seed");
    let proven = w.verifier.verify(&Bytes::from_slice(&w.env, &raw));
    assert_eq!(proven.binding.to_array(), wallet_binding(NETWORK, RECOVERY_ID, &ACCOUNT_0, &THIEF_KEY));
    assert_eq!(recover(&w, &raw, &ACCOUNT_0, &THIEF_KEY), TRAP);
    assert_eq!(w.c.recovered(&n(&w.env, &ACCOUNT_0)), None);
    // The owner is not locked out by the attempt.
    assert!(recover(&w, &proof_bytes("recovery-owner"), &ACCOUNT_0, &OWNER_KEY).is_ok());
}

#[test]
fn an_altered_proof_recovers_nothing() {
    let w = world();
    let honest = proof_bytes("recovery-owner");
    // One bit, in the statement, in the FRI parameters and across the proof.
    for at in [1, 40, 70, 100, 1000, 9000, 20000, honest.len() - 1] {
        let mut raw = honest.clone();
        raw[at] ^= 1;
        assert_eq!(recover(&w, &raw, &ACCOUNT_0, &OWNER_KEY), PROOF_REJECTED, "byte {at}");
    }
    assert_eq!(recover(&w, &honest[..honest.len() - 1], &ACCOUNT_0, &OWNER_KEY), PROOF_REJECTED);
    assert_eq!(recover(&w, b"not a proof", &ACCOUNT_0, &OWNER_KEY), PROOF_REJECTED);
    assert_eq!(w.c.recovered(&n(&w.env, &ACCOUNT_0)), None);
}

/// The floor on the setting (23 December): the owner's proof at the compact setting (24 bits of
/// proof of work, 9 queries), right in everything else, which recovered the account until then.
/// The verifier refuses it for its setting, whatever the recovery itself was built to ask.
#[test]
fn a_proof_below_the_floor_recovers_nothing() {
    for min_queries in [MIN_QUERIES, 9, 0] {
        let w = world_at(NETWORK, RECOVERY_ID, 0, min_queries);
        assert_eq!(recover(&w, &proof_bytes("recovery-owner-compact"), &ACCOUNT_0, &OWNER_KEY), PROOF_REJECTED);
        cost(&w.env, "a proof below the floor, refused");
        assert_eq!(w.c.recovered(&n(&w.env, &ACCOUNT_0)), None);
        // The same owner, with a proof at the floor.
        assert!(recover(&w, &proof_bytes("recovery-owner"), &ACCOUNT_0, &OWNER_KEY).is_ok());
    }
}

#[test]
fn not_before_the_cutoff_and_only_once() {
    let w = world_at(NETWORK, RECOVERY_ID, LEDGER + 1, MIN_QUERIES);
    let raw = proof_bytes("recovery-owner");
    assert_eq!(recover(&w, &raw, &ACCOUNT_0, &OWNER_KEY), BEFORE_CUTOFF);
    w.env.ledger().set_sequence_number(LEDGER + 1);
    assert!(recover(&w, &raw, &ACCOUNT_0, &OWNER_KEY).is_ok());
    assert_eq!(recover(&w, &raw, &ACCOUNT_0, &OWNER_KEY), ALREADY_RECOVERED);
    cost(&w.env, "a second recovery, refused");
}

#[test]
fn a_contract_that_asks_for_more_refuses_the_proof() {
    // The committed proof is at the verifier's floor: 16 queries.
    let w = world_at(NETWORK, RECOVERY_ID, 0, MIN_QUERIES + 1);
    assert_eq!(recover(&w, &proof_bytes("recovery-owner"), &ACCOUNT_0, &OWNER_KEY), WEAK_PROOF);
}
