//! PROTOTYPE, with test seeds only. Recovering an Ed25519 account in one transaction after
//! classical signatures stop being accepted, with a proof in the place of a reveal.
//!
//! `contracts/recovery` does it with hashes alone: commit, wait, reveal the seed. Here the owner
//! sends one transaction with a Stwo proof of "I know the seed k whose SHA-512, clamped, is the
//! scalar s" (`stwo_soroban_air::seed`), made for this account and this new key. The seed is not
//! shown, so a thief who reads the pending transaction has nothing to commit to, and there is no
//! delay to wait out or to lose.
//!
//! `recover(proof, A, new key)` records SHA-256(new key) for A when all of these hold:
//!   1. The cutoff has passed. Before it s is still a secret, and the proof carries it in the
//!      clear, so a wallet must not even simulate this call while Ed25519 is accepted.
//!   2. A has no recovery yet: the first one is final.
//!   3. The verifier contract (`contracts/seed`, fixed at construction) accepts the proof. It
//!      returns the scalar s and the 32 bytes the proof was bound to.
//!   4. Those bytes are SHA-256(tag || network id || this contract || A || SHA-256(new key)). The
//!      binding is mixed into the proof's transcript, so a proof copied from a pending transaction
//!      cannot be given another new key, another account, another network or another contract.
//!   5. The proof is at least as strong as this contract was built to ask.
//!   6. [s]B = A: the scalar whose seed the prover knows is this account's key.
//! The call asks for no signature: after the cutoff the account could not give one. Anyone can
//! carry the transaction, and all that sending a copy of it does is record the owner's key.
//!
//! Why 3 and 6 together mean "the owner": a quantum attacker gets s from A, but making the proof
//! takes a k with clamp(SHA-512(k)[0..32]) = s, which is a preimage of 251 bits of SHA-512. And
//! no other scalar will do: the verifier only takes clamped scalars, and two clamped scalars with
//! the same [s]B differ by a multiple of 8L, which is more than the clamped range is wide.
//!
//! The check [s]B = A is the one of `contracts/recovery` (see there for the argument), with s
//! taken from the proof instead of derived from a revealed seed: a signature with nonce point
//! R = B, S = 1 + h*s mod L, which the host's ed25519_verify accepts exactly when
//! [h]([s]B - A) = 0, and a one-byte counter ground until h is odd so that no torsion component of
//! A survives. It is a copy and not a shared file because that contract is on testnet and is
//! rebuilt byte for byte.
//!
//! What this is not. The hiding of the seed in the proof has not been reviewed, so only published
//! test seeds go near it. A contract cannot change the signers of a classic G... account: a real
//! recovery would be a protocol rule. And the new key is opaque bytes here; nothing checks that it
//! is a key of any scheme.
#![no_std]
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, vec, xdr::ToXdr, Address, Bytes, BytesN, Env, IntoVal, Symbol,
};

#[cfg(test)]
mod test;

/// Compressed Edwards Y coordinate of the Ed25519 base point B.
const BASEPOINT: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];
/// Domain separation for what a proof is bound to.
pub const TAG: &[u8; 30] = b"stellar-seed-recovery-proof-v0";

#[contracttype]
enum Key {
    Config,
    /// Account key A -> its recovery.
    Recovered(BytesN<32>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Config {
    /// The seed-proof verifier (`contracts/seed`).
    pub verifier: Address,
    /// First ledger in which a recovery is accepted.
    pub cutoff: u32,
    /// The least number of queries a proof must have been made with (the verifier reports them).
    /// The verifier has its own floor, 16 queries and 24 bits of proof of work; this can only ask
    /// for more. Until 25 December 2026 it was a number by Stwo's formula (`min_security_bits`),
    /// which is conjectured and not a count of proven bits.
    pub min_queries: u32,
}

/// What the verifier contract returns (`contracts/seed`, `Verified`), field for field.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Verified {
    pub log_n_rows: u32,
    /// The scalar's 32 bytes, as RFC 8032 writes them (little-endian).
    pub scalar: BytesN<32>,
    pub binding: BytesN<32>,
    /// The proof's setting: bits of proof of work and number of queries. Not bits of security.
    pub pow_bits: u32,
    pub n_queries: u32,
    pub proof_sha256: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Recovery {
    /// SHA-256 of the new key.
    pub new_key_sha256: BytesN<32>,
    /// Ledger of the recovery.
    pub recovered_at: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    /// The verifier contract did not accept the proof.
    ProofRejected = 1,
    /// The proof was made for another account, new key, network or contract.
    WrongBinding = 2,
    /// This account was already recovered.
    AlreadyRecovered = 3,
    /// Ed25519 is still accepted: the scalar in the proof is still a secret.
    BeforeCutoff = 4,
    /// The proof's parameters are below what this contract asks.
    WeakProof = 5,
}

#[contractevent(topics = ["recovered"])]
pub struct Recovered {
    #[topic]
    pub account: BytesN<32>,
    pub new_key_sha256: BytesN<32>,
}

#[contract]
pub struct ProofRecovery;

#[contractimpl]
impl ProofRecovery {
    pub fn __constructor(env: Env, verifier: Address, cutoff: u32, min_queries: u32) {
        env.storage().instance().set(&Key::Config, &Config { verifier, cutoff, min_queries });
    }

    pub fn config(env: Env) -> Config {
        env.storage().instance().get(&Key::Config).unwrap()
    }

    /// What a proof for (A, new key) has to be bound to, here.
    pub fn binding(env: Env, a: BytesN<32>, new_key_sha256: BytesN<32>) -> BytesN<32> {
        binding(&env, &a, &new_key_sha256)
    }

    /// Records the new key for A against a proof of knowing A's seed made for this call.
    pub fn recover(env: Env, proof: Bytes, a: BytesN<32>, new_key: Bytes) -> Result<Recovery, Error> {
        let config = Self::config(env.clone());
        let now = env.ledger().sequence();
        if now < config.cutoff {
            return Err(Error::BeforeCutoff);
        }
        let store = env.storage().persistent();
        let done = Key::Recovered(a.clone());
        if store.has(&done) {
            return Err(Error::AlreadyRecovered);
        }
        let args = vec![&env, proof.into_val(&env)];
        let verified = env.try_invoke_contract::<Verified, soroban_sdk::Error>(&config.verifier, &Symbol::new(&env, "verify"), args);
        let Ok(Ok(v)) = verified else {
            return Err(Error::ProofRejected);
        };
        let new_key_sha256: BytesN<32> = env.crypto().sha256(&new_key).into();
        if v.binding != binding(&env, &a, &new_key_sha256) {
            return Err(Error::WrongBinding);
        }
        if v.n_queries < config.min_queries {
            return Err(Error::WeakProof);
        }
        check_key(&env, &a, &v.scalar, &v.binding);
        let recovery = Recovery { new_key_sha256, recovered_at: now };
        store.set(&done, &recovery);
        Recovered { account: a, new_key_sha256: recovery.new_key_sha256.clone() }.publish(&env);
        Ok(recovery)
    }

    /// The recovery recorded for an account, if any.
    pub fn recovered(env: Env, a: BytesN<32>) -> Option<Recovery> {
        env.storage().persistent().get(&Key::Recovered(a))
    }
}

/// SHA-256(tag || network id || this contract's address as XDR || A || SHA-256(new key)).
/// Every part has a fixed length (30, 32, 40, 32 and 32 bytes).
fn binding(env: &Env, a: &BytesN<32>, new_key_sha256: &BytesN<32>) -> BytesN<32> {
    let mut buf = Bytes::from_array(env, TAG);
    buf.extend_from_array(&env.ledger().network_id().to_array());
    buf.append(&env.current_contract_address().to_xdr(env));
    buf.extend_from_array(&a.to_array());
    buf.extend_from_array(&new_key_sha256.to_array());
    env.crypto().sha256(&buf).into()
}

/// Traps unless [s]B = A, for `s` the 32 bytes RFC 8032 writes the scalar in. The message signed
/// is `m || ctr`, with ctr the one byte that makes h odd. Nothing rests on `m`: any message would
/// do, and it is here to keep this the check of `contracts/recovery`.
fn check_key(env: &Env, a: &BytesN<32>, s: &BytesN<32>, m: &BytesN<32>) {
    let a_bytes = a.to_array();
    let s = Scalar::from_bytes_mod_order(s.to_array());
    let mut msg = [0u8; 33];
    msg[..32].copy_from_slice(&m.to_array());
    let mut h = Scalar::ZERO;
    let mut found = false;
    for ctr in 0..=u8::MAX {
        msg[32] = ctr;
        let mut hasher = Sha512::new();
        hasher.update(BASEPOINT);
        hasher.update(a_bytes);
        hasher.update(msg);
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&hasher.finalize());
        h = Scalar::from_bytes_mod_order_wide(&wide);
        // An odd h (as an integer in [0, L)) cannot kill a nonzero 2/4/8-torsion component, so the
        // host's cofactor-free check then holds exactly when [s]B = A. Odd also excludes h = 0.
        if h.as_bytes()[0] & 1 == 1 {
            found = true;
            break;
        }
    }
    assert!(found);
    let big_s = Scalar::ONE + h * s;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&BASEPOINT);
    sig[32..].copy_from_slice(big_s.as_bytes());
    env.crypto().ed25519_verify(a, &Bytes::from_array(env, &msg), &BytesN::from_array(env, &sig));
}
