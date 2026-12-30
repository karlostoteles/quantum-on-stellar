//! The contract's own rules, one by one, against a stand-in for the verifier contract that answers
//! whatever the test tells it to. The real verifier with real proofs is in tests/onchain.rs.
//! Fake seeds only: every seed here is one byte repeated or the hash of a counter.
extern crate std;

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256, Sha512};
use soroban_sdk::testutils::{Events, Ledger};
use soroban_sdk::xdr::{ContractEventBody, ScAddress, ScBytes, ScVal};
use soroban_sdk::{contract, contracterror, contractimpl, contracttype, Address, Bytes, BytesN, Env};
use std::vec::Vec;

use crate::{Error, ProofRecovery, ProofRecoveryClient, Recovery, Verified, BASEPOINT, TAG};

const CUTOFF: u32 = 5000;
const MIN_QUERIES: u32 = 16;
const ML_DSA_44_PUBLIC_KEY_BYTES: usize = 1312;

#[contracttype]
enum StubKey {
    Answer,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum StubError {
    InvalidProof = 4,
}

/// Stands in for `contracts/seed`: `verify` returns what `answer` stored, or refuses.
#[contract]
struct StubVerifier;

#[contractimpl]
impl StubVerifier {
    pub fn answer(env: Env, v: Option<Verified>) {
        env.storage().instance().set(&StubKey::Answer, &v);
    }

    pub fn verify(env: Env, _proof: Bytes) -> Result<Verified, StubError> {
        env.storage().instance().get::<_, Option<Verified>>(&StubKey::Answer).flatten().ok_or(StubError::InvalidProof)
    }
}

struct World {
    env: Env,
    stub: StubVerifierClient<'static>,
    c: ProofRecoveryClient<'static>,
}

fn world() -> World {
    let env = Env::default();
    env.ledger().set_sequence_number(CUTOFF);
    let stub = env.register(StubVerifier, ());
    let id = env.register(ProofRecovery, (stub.clone(), CUTOFF, MIN_QUERIES));
    World { stub: StubVerifierClient::new(&env, &stub), c: ProofRecoveryClient::new(&env, &id), env }
}

/// The account key A and the scalar s of a fake seed, as a wallet derives them (RFC 8032).
fn account(seed: u8) -> ([u8; 32], [u8; 32]) {
    account_of([seed; 32])
}

fn account_of(k: [u8; 32]) -> ([u8; 32], [u8; 32]) {
    let a = SigningKey::from_bytes(&k).verifying_key().to_bytes();
    let mut s: [u8; 32] = Sha512::digest(k)[..32].try_into().unwrap();
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    (a, s)
}

fn new_key(fill: u8) -> [u8; ML_DSA_44_PUBLIC_KEY_BYTES] {
    [fill; ML_DSA_44_PUBLIC_KEY_BYTES]
}

/// What a wallet computes off chain, written out byte by byte:
/// SHA-256(tag || network id || contract address as XDR || A || SHA-256(new key)).
fn wallet_binding(env: &Env, contract: &Address, a: &[u8; 32], new_key: &[u8]) -> [u8; 32] {
    let ScAddress::Contract(id) = ScAddress::from(contract) else { panic!("not a contract address") };
    let mut h = Sha256::new();
    h.update(b"stellar-seed-recovery-proof-v0");
    h.update(env.ledger().network_id().to_array());
    // An ScVal of type address (18) holding a contract address (1), then its 32 bytes.
    h.update([0, 0, 0, 18, 0, 0, 0, 1]);
    h.update(id.0 .0);
    h.update(a);
    h.update(Sha256::digest(new_key));
    h.finalize().into()
}

fn n(env: &Env, bytes: &[u8; 32]) -> BytesN<32> {
    BytesN::from_array(env, bytes)
}

/// Tells the stand-in verifier to accept, with this scalar, binding and number of queries.
fn answer(w: &World, scalar: &[u8; 32], binding: &[u8; 32], n_queries: u32) {
    w.stub.answer(&Some(Verified {
        log_n_rows: 9,
        scalar: n(&w.env, scalar),
        binding: n(&w.env, binding),
        pow_bits: 24,
        n_queries,
        proof_sha256: n(&w.env, &[0; 32]),
    }));
}

/// A call as an honest wallet makes it: the verifier accepts a proof of `seed`'s scalar bound to
/// (this contract, A, new key).
fn honest(w: &World, seed: u8, key_fill: u8) -> ([u8; 32], Bytes) {
    let (a, s) = account(seed);
    let key = new_key(key_fill);
    answer(w, &s, &wallet_binding(&w.env, &w.c.address, &a, &key), MIN_QUERIES);
    (a, Bytes::from_slice(&w.env, &key))
}

fn proof(w: &World) -> Bytes {
    Bytes::from_slice(&w.env, b"the stand-in verifier does not read it")
}

fn refused<T, E: core::fmt::Debug>(r: Result<T, Result<Error, E>>) -> Error {
    match r {
        Err(Ok(e)) => e,
        Err(Err(e)) => panic!("not a contract error: {e:?}"),
        Ok(_) => panic!("expected the call to be refused"),
    }
}

/// The key check fails as a trap, as in `contracts/recovery`.
fn trapped<T, E>(r: Result<T, Result<Error, E>>) -> bool {
    matches!(r, Err(Err(_)))
}

#[test]
fn a_proof_for_this_account_and_this_key_recovers() {
    let w = world();
    let (a, key) = honest(&w, 7, 0xA5);
    let r = w.c.recover(&proof(&w), &n(&w.env, &a), &key);
    let events = w.env.events().all().filter_by_contract(&w.c.address);
    let key_hash: [u8; 32] = Sha256::digest(new_key(0xA5)).into();
    assert_eq!(r, Recovery { new_key_sha256: n(&w.env, &key_hash), recovered_at: CUTOFF });
    assert_eq!(w.c.recovered(&n(&w.env, &a)), Some(r));
    // One event from this contract, with the account as its second topic.
    let [event] = events.events() else { panic!("one event expected, got {}", events.events().len()) };
    let ContractEventBody::V0(body) = &event.body;
    assert_eq!(body.topics.len(), 2);
    assert_eq!(body.topics[1], ScVal::Bytes(ScBytes(a.to_vec().try_into().unwrap())));
    // Another account is another record.
    let (b, _) = account(8);
    assert_eq!(w.c.recovered(&n(&w.env, &b)), None);
}

#[test]
fn the_binding_is_what_a_wallet_computes() {
    let w = world();
    let (a, _) = account(9);
    let key = new_key(0xA5);
    let key_hash: [u8; 32] = Sha256::digest(key).into();
    let wallet = wallet_binding(&w.env, &w.c.address, &a, &key);
    assert_eq!(w.c.binding(&n(&w.env, &a), &n(&w.env, &key_hash)).to_array(), wallet);
    assert_eq!(TAG.as_slice(), b"stellar-seed-recovery-proof-v0");
}

#[test]
fn nothing_is_accepted_before_the_cutoff() {
    let w = world();
    let (a, key) = honest(&w, 10, 0xA5);
    w.env.ledger().set_sequence_number(CUTOFF - 1);
    assert_eq!(refused(w.c.try_recover(&proof(&w), &n(&w.env, &a), &key)), Error::BeforeCutoff);
    assert_eq!(w.c.recovered(&n(&w.env, &a)), None);
    w.env.ledger().set_sequence_number(CUTOFF);
    assert_eq!(w.c.recover(&proof(&w), &n(&w.env, &a), &key).recovered_at, CUTOFF);
}

#[test]
fn the_first_recovery_is_final() {
    let w = world();
    let (a, key) = honest(&w, 11, 0xA5);
    let first = w.c.recover(&proof(&w), &n(&w.env, &a), &key);
    w.env.ledger().set_sequence_number(CUTOFF + 10);
    // The same transaction again, and the owner's seed with another new key.
    assert_eq!(refused(w.c.try_recover(&proof(&w), &n(&w.env, &a), &key)), Error::AlreadyRecovered);
    let (_, other_key) = honest(&w, 11, 0x5A);
    assert_eq!(refused(w.c.try_recover(&proof(&w), &n(&w.env, &a), &other_key)), Error::AlreadyRecovered);
    assert_eq!(w.c.recovered(&n(&w.env, &a)), Some(first));
}

#[test]
fn a_proof_the_verifier_refuses_recovers_nothing() {
    let w = world();
    let (a, key) = honest(&w, 12, 0xA5);
    w.stub.answer(&None);
    assert_eq!(refused(w.c.try_recover(&proof(&w), &n(&w.env, &a), &key)), Error::ProofRejected);
    assert_eq!(w.c.recovered(&n(&w.env, &a)), None);
}

#[test]
fn a_proof_made_for_another_key_account_network_or_contract_is_refused() {
    let w = world();
    let (a, s) = account(13);
    let (other_a, _) = account(14);
    let key = new_key(0xA5);
    let thief_key = new_key(0x5A);
    let good = wallet_binding(&w.env, &w.c.address, &a, &key);
    let call = |account: &[u8; 32], key: &[u8]| w.c.try_recover(&proof(&w), &n(&w.env, account), &Bytes::from_slice(&w.env, key));

    // The owner's proof, copied from a pending transaction and sent with the thief's key.
    answer(&w, &s, &good, MIN_QUERIES);
    assert_eq!(refused(call(&a, &thief_key)), Error::WrongBinding);
    // The same proof claimed for another account.
    assert_eq!(refused(call(&other_a, &key)), Error::WrongBinding);
    // One bit of the binding.
    for bit in [0usize, 77, 255] {
        let mut flipped = good;
        flipped[bit / 8] ^= 1 << (bit % 8);
        answer(&w, &s, &flipped, MIN_QUERIES);
        assert_eq!(refused(call(&a, &key)), Error::WrongBinding, "bit {bit}");
    }
    // Made for the same contract address on another network.
    answer(&w, &s, &good, MIN_QUERIES);
    w.env.ledger().set_network_id([0x42; 32]);
    assert_eq!(refused(call(&a, &key)), Error::WrongBinding);
    w.env.ledger().set_network_id([0; 32]);
    // Made for another instance of this contract that asks the same verifier.
    let twin = w.env.register(ProofRecovery, (w.stub.address.clone(), CUTOFF, MIN_QUERIES));
    let twin = ProofRecoveryClient::new(&w.env, &twin);
    assert_eq!(refused(twin.try_recover(&proof(&w), &n(&w.env, &a), &Bytes::from_slice(&w.env, &key))), Error::WrongBinding);
    assert_eq!(twin.recovered(&n(&w.env, &a)), None);
    // And it is still good where it was made for.
    assert_eq!(w.env.ledger().network_id().to_array(), [0; 32]);
    assert!(call(&a, &key).is_ok());
}

#[test]
fn a_proof_weaker_than_the_contract_asks_is_refused() {
    let w = world();
    let (a, s) = account(15);
    let key = new_key(0xA5);
    let binding = wallet_binding(&w.env, &w.c.address, &a, &key);
    let key = Bytes::from_slice(&w.env, &key);
    answer(&w, &s, &binding, MIN_QUERIES - 1);
    assert_eq!(refused(w.c.try_recover(&proof(&w), &n(&w.env, &a), &key)), Error::WeakProof);
    assert_eq!(w.c.recovered(&n(&w.env, &a)), None);
    answer(&w, &s, &binding, MIN_QUERIES);
    assert!(w.c.try_recover(&proof(&w), &n(&w.env, &a), &key).is_ok());
}

#[test]
fn a_scalar_that_is_not_the_accounts_key_is_refused() {
    // A thief proves knowledge of a seed of their own and binds the proof to the victim's account
    // and their own new key: everything matches but [s]B = A.
    let w = world();
    let (a, s) = account(16);
    let (_, thief_s) = account(17);
    let key = new_key(0x5A);
    let binding = wallet_binding(&w.env, &w.c.address, &a, &key);
    let key = Bytes::from_slice(&w.env, &key);
    answer(&w, &thief_s, &binding, MIN_QUERIES);
    assert!(trapped(w.c.try_recover(&proof(&w), &n(&w.env, &a), &key)));
    // Neighbours of the right scalar that are still clamped.
    for bit in [3usize, 100, 253] {
        let mut near = s;
        near[bit / 8] ^= 1 << (bit % 8);
        answer(&w, &near, &binding, MIN_QUERIES);
        assert!(trapped(w.c.try_recover(&proof(&w), &n(&w.env, &a), &key)), "bit {bit}");
    }
    assert_eq!(w.c.recovered(&n(&w.env, &a)), None);
    answer(&w, &s, &binding, MIN_QUERIES);
    assert!(w.c.try_recover(&proof(&w), &n(&w.env, &a), &key).is_ok());
}

/// h of the key check for counter 0, as an integer below L: is it even?
fn first_h_is_even(a: &[u8; 32], binding: &[u8; 32]) -> bool {
    let mut hasher = Sha512::new();
    hasher.update(BASEPOINT);
    hasher.update(a);
    hasher.update(binding);
    hasher.update([0u8]);
    let wide: [u8; 64] = hasher.finalize().into();
    Scalar::from_bytes_mod_order_wide(&wide).as_bytes()[0] & 1 == 0
}

#[test]
fn an_account_key_with_a_torsion_part_is_refused() {
    // The host's verify_strict refuses a small-order A but not A + T for an 8-torsion T, and an
    // even h would wipe out a T of order 2 (h = 0 mod 8, any T). The counter that makes h odd is
    // what turns the host's check into exactly [s]B = A. Many bindings, so that the first h comes
    // out even for some of them: those are the cases that would pass without the counter.
    let w = world();
    let (a, s) = account(18);
    let a_point = CompressedEdwardsY(a).decompress().unwrap();
    let mut first_h_even = Vec::new();
    for t in 1..8 {
        let tainted = (a_point + EIGHT_TORSION[t]).compress().to_bytes();
        for fill in 0..24u8 {
            let key = new_key(fill);
            let binding = wallet_binding(&w.env, &w.c.address, &tainted, &key);
            answer(&w, &s, &binding, MIN_QUERIES);
            let r = w.c.try_recover(&proof(&w), &n(&w.env, &tainted), &Bytes::from_slice(&w.env, &key));
            assert!(trapped(r), "A + EIGHT_TORSION[{t}] with key {fill} must be refused");
            if first_h_is_even(&tainted, &binding) {
                first_h_even.push(t);
            }
        }
        assert_eq!(w.c.recovered(&n(&w.env, &tainted)), None);
    }
    // EIGHT_TORSION[4] is the point of order 2: any even h wipes it out.
    assert!(first_h_even.contains(&4), "no case with an even first h for the point of order 2");
    assert!(first_h_even.len() > 40, "{} of 168 cases start with an even h", first_h_even.len());
}

/// The key check against the real thing: [s]B computed with curve25519-dalek. One case in four is
/// an account with its own scalar; the others are another account's scalar, the account's key
/// plus a torsion point, and the account's scalar with one bit changed (still a clamped one).
///   KEY_CHECK_CASES=20000 cargo test -p stwo-soroban-recovery-proof --lib key_check
#[test]
fn the_key_check_agrees_with_curve_arithmetic() {
    let cases: u32 = std::env::var("KEY_CHECK_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(400);
    let seed_of = |i: u32| -> [u8; 32] { Sha256::digest([b"fake seed ".as_slice(), &i.to_le_bytes()].concat()).into() };
    let w = world();
    let mut accepted = 0;
    for i in 0..cases {
        let (a, s) = account_of(seed_of(i));
        let (claimed, scalar) = match i % 4 {
            0 => (a, s),
            1 => (a, account_of(seed_of(i + cases)).1),
            2 => {
                let t = EIGHT_TORSION[1 + (i as usize / 4) % 7];
                ((CompressedEdwardsY(a).decompress().unwrap() + t).compress().to_bytes(), s)
            }
            _ => {
                let bit = 3 + (i as usize / 4) % 251;
                let mut near = s;
                near[bit / 8] ^= 1 << (bit % 8);
                (a, near)
            }
        };
        let expected = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(scalar)).compress().to_bytes() == claimed;
        assert_eq!(expected, i % 4 == 0, "case {i}");
        let key = new_key(i as u8);
        answer(&w, &scalar, &wallet_binding(&w.env, &w.c.address, &claimed, &key), MIN_QUERIES);
        let r = w.c.try_recover(&proof(&w), &n(&w.env, &claimed), &Bytes::from_slice(&w.env, &key));
        assert_eq!(r.is_ok(), expected, "case {i}");
        if expected {
            accepted += 1;
        } else {
            assert!(trapped(r), "case {i}");
        }
    }
    assert_eq!(accepted, cases.div_ceil(4));
}
