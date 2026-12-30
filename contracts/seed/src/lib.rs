//! MEASUREMENT PROTOTYPE, not for deployment with anything at stake.
//!
//! Verifies inside a Soroban transaction a Stwo proof of the claim "I know the 32-byte seed whose
//! SHA-512, clamped, is the scalar `scalar`", bound to `binding` (see `stwo_soroban_air::seed`).
//! It exists to measure what that proof costs on chain: proof size, instructions and contract
//! size. It is NOT the recovery: it does not check that the scalar is the key of any account, it
//! does not compute `binding` from a new key, and it changes nothing. `contracts/recovery-proof`
//! does those, and asks this contract to verify the proof. The hiding of the seed has not been
//! reviewed: test seeds only.
#![no_std]

use soroban_sdk::{contract, contracterror, contractevent, contractimpl, contracttype, Bytes, BytesN, Env};
use stwo_soroban_air::seed::{read_seed_envelope, scalar_bytes, verify_seed_encoded};
use stwo_soroban_air::VerifyError;

#[cfg(target_family = "wasm")]
mod no_rng {
    fn unsupported(_: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }
    getrandom::register_custom_getrandom!(unsupported);
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// The bytes are not a proof envelope.
    MalformedProof = 1,
    /// A scalar that is not clamped, or a trace height and blowup with no pinned root.
    UnsupportedStatement = 2,
    /// Proof parameters below the accepted security level.
    WeakSecurity = 3,
    /// The proof does not verify.
    InvalidProof = 4,
}

/// What a successful call proved: whoever made the proof for `binding` knows a seed of `scalar`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Verified {
    pub log_n_rows: u32,
    /// The scalar's 32 bytes, as RFC 8032 writes them (little-endian).
    pub scalar: BytesN<32>,
    pub binding: BytesN<32>,
    /// The proof's FRI setting, at the one shape this verifier takes (blowup 2^8, fold step 3, a
    /// last layer of one coefficient): its bits of proof of work and its number of queries. They
    /// are not a count of bits of security: Stwo's formula for them (`pow_bits + 8 * n_queries`)
    /// is conjectured, and what is proven of a setting is less (README, "Caveats"). Until
    /// 25 December 2026 this was that formula's number, under the name `security_bits`.
    pub pow_bits: u32,
    pub n_queries: u32,
    pub proof_sha256: BytesN<32>,
}

#[contractevent(topics = ["seed_known"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeedKnown {
    pub scalar: BytesN<32>,
    pub binding: BytesN<32>,
    /// The proof's setting, as in `Verified`: not a count of bits of security.
    pub pow_bits: u32,
    pub n_queries: u32,
    pub proof_sha256: BytesN<32>,
}

/// Why the library refused a proof, as this contract's error.
fn refusal(e: VerifyError) -> Error {
    match e {
        VerifyError::Malformed => Error::MalformedProof,
        VerifyError::UnsupportedStatement => Error::UnsupportedStatement,
        VerifyError::WeakSecurity => Error::WeakSecurity,
        VerifyError::InvalidProof => Error::InvalidProof,
    }
}

#[contract]
pub struct SeedVerifier;

#[contractimpl]
impl SeedVerifier {
    /// Verifies a postcard-encoded envelope produced by `stwo-soroban-prover seed-prove`.
    pub fn verify(env: Env, proof: Bytes) -> Result<Verified, Error> {
        let proof_sha256: BytesN<32> = env.crypto().sha256(&proof).into();
        let raw = proof.to_alloc_vec();
        // Read by hand and whole, then checked to be the one way of writing this proof, as in the
        // other verifiers (`stwo_soroban_air::reading`).
        let envelope = read_seed_envelope(&raw).map_err(refusal)?;
        let encoded_len = raw.len();
        drop(raw);
        let s = envelope.statement;
        let (pow_bits, n_queries) = (envelope.fri_config.pow_bits, envelope.fri_config.n_queries as u32);
        verify_seed_encoded(envelope, encoded_len).map_err(refusal)?;
        let scalar = BytesN::from_array(&env, &scalar_bytes(&s.scalar));
        let mut bytes = [0u8; 32];
        for (chunk, word) in bytes.chunks_exact_mut(4).zip(s.binding) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        let binding = BytesN::from_array(&env, &bytes);
        SeedKnown { scalar: scalar.clone(), binding: binding.clone(), pow_bits, n_queries, proof_sha256: proof_sha256.clone() }.publish(&env);
        Ok(Verified { log_n_rows: s.log_n_rows, scalar, binding, pow_bits, n_queries, proof_sha256 })
    }
}
