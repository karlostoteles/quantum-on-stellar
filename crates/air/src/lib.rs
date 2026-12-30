//! What gets proven, and how a proof of it is checked.
//!
//! Statement: the FibonacciSq sequence (a_{n+2} = a_n^2 + a_{n+1}^2 over the Mersenne-31 field,
//! the recurrence of StarkWare's "STARK 101") that starts at `(a0, a1)` has `last` as its term
//! number `SEQ_LEN - 1`. Each trace row holds the whole sequence; the boundary constraints pin
//! every row to the public `a0`, `a1` and `last`, so a valid trace exists only if the claim holds.
//!
//! The same verification runs natively in the prover (`verify_envelope`, as a self-check) and
//! inside the Soroban contract (`verify_encoded`, compiled to wasm32v1-none): the same checks on
//! how the proof is written (`reading`), then Stwo's verifier.
#![no_std]
extern crate alloc;

use num_traits::Zero;
use serde::{Deserialize, Serialize};
use stwo::core::air::Component;
use stwo::core::channel::Channel;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fields::FieldExpOps;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::proof::StarkProof;
use stwo::core::verifier::verify;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval, TraceLocationAllocator};

/// Stwo's default Blake2s channel, the same hash StarkWare's examples use.
#[cfg(not(feature = "keccak"))]
pub type MerkleChannel = stwo::core::vcs_lifted::blake2_merkle::Blake2sM31MerkleChannel;
#[cfg(not(feature = "keccak"))]
pub type ProofChannel = stwo::core::channel::Blake2sM31Channel;
#[cfg(not(feature = "keccak"))]
pub type Hasher = stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;

/// Stwo's Keccak-256 channel; on Soroban the hashing runs in the host (`keccak256`).
#[cfg(feature = "keccak")]
pub type MerkleChannel = stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleChannel;
#[cfg(feature = "keccak")]
pub type ProofChannel = stwo::core::channel::Keccak256Channel;
#[cfg(feature = "keccak")]
pub type Hasher = stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleHasher;

/// Terms per sequence: a_0 .. a_{SEQ_LEN-1}.
pub const SEQ_LEN: usize = 100;
/// Accepted trace heights (rows = 2^log_n_rows).
pub const MIN_LOG_ROWS: u32 = 4;
pub const MAX_LOG_ROWS: u32 = 16;
/// Minimum security accepted on chain: pow_bits + log_blowup * n_queries (Stwo's own formula,
/// conjectured soundness).
pub const MIN_SECURITY_BITS: u32 = 96;
/// Domain separation for the Fiat-Shamir transcript: "STSB" (Stwo on Soroban), version 2.
/// Version 2 also binds the FRI config into the transcript (see `mix_statement`).
pub const TRANSCRIPT_TAG: u32 = 0x5354_5342;
pub const TRANSCRIPT_VERSION: u32 = 2;

/// The public claim. All values are M31 field elements (< 2^31 - 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    pub log_n_rows: u32,
    pub a0: u32,
    pub a1: u32,
    pub last: u32,
}

/// What travels on chain: the claim, the FRI parameters the prover used, and the proof.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub statement: Statement,
    pub fri_config: FriConfig,
    pub proof: StarkProof<Hasher>,
}

/// The AIR. Degree-2 transition constraints along each row, degree-1 boundary constraints.
#[derive(Clone)]
pub struct FibSqEval {
    pub log_n_rows: u32,
    pub a0: BaseField,
    pub a1: BaseField,
    pub last: BaseField,
}

impl FrameworkEval for FibSqEval {
    fn log_size(&self) -> u32 {
        self.log_n_rows
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_n_rows + 1
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let mut a = eval.next_trace_mask();
        let mut b = eval.next_trace_mask();
        eval.add_constraint(a.clone() - E::F::from(self.a0));
        eval.add_constraint(b.clone() - E::F::from(self.a1));
        for _ in 2..SEQ_LEN {
            let c = eval.next_trace_mask();
            eval.add_constraint(c.clone() - (a.square() + b.square()));
            a = b;
            b = c;
        }
        eval.add_constraint(b - E::F::from(self.last));
        eval
    }
}

pub type FibSqComponent = FrameworkComponent<FibSqEval>;

#[cfg(feature = "probe")]
pub mod probe;

/// How a proof is read: its shape, its field elements and its encoding, for every statement.
pub mod reading;

/// Measurement prototype: a statement with a secret (a Poseidon2 preimage). Not for deployment.
#[cfg(feature = "preimage")]
pub mod preimage;

/// Measurement prototype: membership in a list (a Merkle path of the same Poseidon2). Not for
/// deployment.
#[cfg(feature = "membership")]
pub mod membership;

/// Measurement prototype: membership that can be used once (the same Merkle path and a nullifier).
/// Not for deployment.
#[cfg(feature = "nullifier")]
pub mod nullifier;

/// Prototype: the withdrawal of the private savings pool (two trees, a scoped nullifier, and the
/// recipient, relayer and fee bound to the proof). Not for deployment.
#[cfg(feature = "withdrawal")]
pub mod withdrawal;

/// Prototype: SHA-2 compression (SHA-512 and SHA-256) as an AIR. Not for deployment.
#[cfg(feature = "sha2")]
pub mod sha2;

/// Prototype: knowing the seed of an Ed25519 key without showing it, bound to a new key (one
/// SHA-512 compression on `sha2`). Not for deployment.
#[cfg(feature = "seed")]
pub mod seed;

/// The same component as [`FibSqComponent`], written out by hand for the verifier (feature `fast`):
/// no constraint-framework "info" pass at run time, mask points without a point addition per
/// column, and the constraints evaluated directly. Same trace layout, same constraint order, same
/// values, so it accepts exactly the proofs the framework component accepts. The prover keeps using
/// [`FibSqComponent`].
#[cfg(feature = "fast")]
pub struct FibSqFastComponent(pub FibSqEval);

#[cfg(feature = "fast")]
impl Component for FibSqFastComponent {
    fn n_constraints(&self) -> usize {
        SEQ_LEN + 1
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.0.log_n_rows + 1
    }

    fn trace_log_degree_bounds(&self) -> stwo::core::pcs::TreeVec<stwo::core::ColumnVec<u32>> {
        stwo::core::pcs::TreeVec::new(alloc::vec![alloc::vec![], alloc::vec![self.0.log_n_rows; SEQ_LEN]])
    }

    fn mask_points(
        &self,
        point: stwo::core::circle::CirclePoint<SecureField>,
        _max_log_degree_bound: u32,
    ) -> stwo::core::pcs::TreeVec<stwo::core::ColumnVec<alloc::vec::Vec<stwo::core::circle::CirclePoint<SecureField>>>> {
        // Every column is read at offset 0: the framework adds the zero point to `point` here.
        stwo::core::pcs::TreeVec::new(alloc::vec![alloc::vec![], alloc::vec![alloc::vec![point]; SEQ_LEN]])
    }

    fn preprocessed_column_indices(&self) -> stwo::core::ColumnVec<usize> {
        alloc::vec![]
    }

    fn evaluate_constraint_quotients_at_point(
        &self,
        point: stwo::core::circle::CirclePoint<SecureField>,
        mask: &stwo::core::pcs::TreeVec<stwo::core::ColumnVec<alloc::vec::Vec<SecureField>>>,
        evaluation_accumulator: &mut stwo::core::air::accumulation::PointEvaluationAccumulator,
        max_log_degree_bound: u32,
    ) {
        use stwo::core::constraints::coset_vanishing;
        use stwo::core::poly::circle::CanonicCoset;
        let denom_inverse = coset_vanishing(CanonicCoset::new(max_log_degree_bound).coset, point).inverse();
        let m = &mask[1];
        // Same order as FibSqEval::evaluate: a - a0, b - a1, the transitions, then last.
        let mut acc = |c: SecureField| evaluation_accumulator.accumulate(denom_inverse * c);
        acc(m[0][0] - SecureField::from(self.0.a0));
        acc(m[1][0] - SecureField::from(self.0.a1));
        for i in 2..SEQ_LEN {
            acc(m[i][0] - (m[i - 2][0].square() + m[i - 1][0].square()));
        }
        acc(m[SEQ_LEN - 1][0] - SecureField::from(self.0.last));
    }
}

#[cfg(feature = "fast")]
pub fn fast_component(s: &Statement) -> FibSqFastComponent {
    FibSqFastComponent(FibSqEval {
        log_n_rows: s.log_n_rows,
        a0: BaseField::from(s.a0),
        a1: BaseField::from(s.a1),
        last: BaseField::from(s.last),
    })
}

/// Computes term `SEQ_LEN - 1` of the sequence starting at (a0, a1).
pub fn fibsq_last(a0: u32, a1: u32) -> u32 {
    let (mut a, mut b) = (BaseField::from(a0), BaseField::from(a1));
    for _ in 2..SEQ_LEN {
        let c = a.square() + b.square();
        a = b;
        b = c;
    }
    b.0
}

/// The commitment-scheme config for a statement: every tree but the (empty) preprocessed one is
/// lifted to the trace's extended domain. Derived from the statement, never read off the proof.
pub fn pcs_config(fri_config: FriConfig, log_n_rows: u32) -> PcsConfig {
    PcsConfig {
        fri_config,
        trace_lifting_log_size: log_n_rows + fri_config.log_blowup_factor,
        preprocessed_lifting_log_size: 0,
    }
}

/// Binds the public claim and the FRI parameters into the transcript before any commitment.
/// Mixing the FRI config matches upstream's `pcs/mod.rs` and removes a proof-malleability surface
/// (two configs that share a prefix of query positions would otherwise share a transcript).
pub fn mix_statement(channel: &mut ProofChannel, s: &Statement, fri: &FriConfig) {
    channel.mix_u32s(&[TRANSCRIPT_TAG, TRANSCRIPT_VERSION, s.log_n_rows, s.a0, s.a1, s.last]);
    fri.mix_into(channel);
}

pub fn component(s: &Statement) -> FibSqComponent {
    FrameworkComponent::new(
        &mut TraceLocationAllocator::default(),
        FibSqEval {
            log_n_rows: s.log_n_rows,
            a0: BaseField::from(s.a0),
            a1: BaseField::from(s.a1),
            last: BaseField::from(s.last),
        },
        SecureField::zero(),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// Values out of the field or a trace height outside the accepted range.
    UnsupportedStatement,
    /// A FRI setting the verifier does not take: outside Stwo's ranges, not the one shape, below
    /// the floor, or one at which the trace leaves fewer blinding rows than the count asks for.
    WeakSecurity,
    /// The proof's structure or a cryptographic check failed.
    InvalidProof,
    /// The bytes are not one envelope in its canonical encoding: they do not decode, some are left
    /// over, an integer is written in more bytes than it needs, or a value is out of the field.
    Malformed,
}

/// The ranges Stwo's own code works in, and its formula. Deserialization skips FriConfig::new's
/// asserts, so the ranges are checked here. Until 25 December 2026 this was all that was asked of
/// a setting (it was `check_fri_config`): a sum, `pow_bits + log_blowup × queries`, of at least
/// 96, which no proof of work and enough queries reach, at any blowup and any fold step. What is
/// proven of such a setting is less than of the ones this repository makes and gives figures for
/// (README, "The floor on the setting"). No verifier takes a setting on this alone any more: it
/// is what the `*_below_the_floor` entry points check, which no contract has.
pub fn check_fri_ranges(fri: &FriConfig) -> Result<u32, VerifyError> {
    let ok = (1..=8).contains(&fri.log_blowup_factor)
        && fri.log_last_layer_degree_bound <= 10
        && (1..=4).contains(&fri.fold_step)
        && (1..=256).contains(&fri.n_queries)
        // Cap at 30: the PoW hash is reduced mod M31 before its trailing zeros are counted, so 31
        // or 32 bits are worth only ~30.4 but would count fully toward MIN_SECURITY_BITS. For
        // the same reason a setting's bits are worth a little less than their number: a word
        // passes k bits with probability 2^-k + 2^-32, so 24 bits are worth 23.994 and 30 are
        // worth 29.68 (second reading, 24 December 2026).
        && fri.pow_bits <= 30;
    if !ok {
        return Err(VerifyError::WeakSecurity);
    }
    let bits = fri.security_bits();
    if bits < MIN_SECURITY_BITS {
        return Err(VerifyError::WeakSecurity);
    }
    Ok(bits)
}

/// The one shape of FRI setting every verifier takes since 25 December 2026 (second reading): the
/// compact one, which is what this repository's provers make and what its figures are of. Blowup
/// 2^8, folds of 2^3 and a last layer of one coefficient.
pub const LOG_BLOWUP: u32 = 8;
pub const FOLD_STEP: u32 = 3;
pub const LOG_LAST_LAYER: u32 = 0;
/// The floor every verifier asks for at that shape: the compact setting, 24 bits of proof of work
/// and 9 queries (96 by Stwo's formula). More of either is taken, up to what `check_fri_ranges`
/// takes; less of one is not made up for by more of the other, because of what is proven a query
/// at this blowup is worth about 3.8 bits and not the formula's 8. The seed proof's verifier asks
/// for more queries (`seed::MIN_QUERIES`).
pub const MIN_POW_BITS: u32 = 24;
pub const MIN_QUERIES: usize = 9;

/// What every verifier asks of a proof's FRI setting: Stwo's ranges (`check_fri_ranges`), the one
/// shape and the floor. Returns Stwo's formula for the setting, `pow_bits + 8 × queries`, which
/// is at least 96 and is not a count of proven bits.
pub fn check_fri_config(fri: &FriConfig) -> Result<u32, VerifyError> {
    let bits = check_fri_ranges(fri)?;
    let shape = fri.log_blowup_factor == LOG_BLOWUP && fri.fold_step == FOLD_STEP && fri.log_last_layer_degree_bound == LOG_LAST_LAYER;
    if !shape || fri.pow_bits < MIN_POW_BITS || fri.n_queries < MIN_QUERIES {
        return Err(VerifyError::WeakSecurity);
    }
    Ok(bits)
}

/// The count of what hides a secret, held by the verifier too (25 December 2026): a trace of
/// 2^`log_n_rows` rows, `real_rows` of them the computation's, must leave the `asked` blinding
/// rows that the statement's counting rule asks for with the proof's setting. Each prover refuses
/// to make a proof that falls short of it unless told to, for measuring; the verifiers took such
/// proofs. A verifier cannot see whether a proof hides its secret, but it can refuse the settings
/// at which the count says it does not. It is a count, not a proof, and has not been reviewed.
pub fn check_blinding_rows(log_n_rows: u32, real_rows: usize, asked: usize) -> Result<(), VerifyError> {
    match (1usize << log_n_rows).checked_sub(real_rows) {
        Some(have) if have >= asked => Ok(()),
        _ => Err(VerifyError::WeakSecurity),
    }
}

/// The columns of a proof of this statement, tree by tree: no preprocessed column, one trace
/// column per term and the eight of the composition polynomial. Each is read once at the sample
/// point.
pub const COLUMNS: [usize; 3] = [0, SEQ_LEN, 8];

/// Everything that is checked before the proof is used: the claim, the FRI parameters, and how the
/// proof is written (`reading::check_proof`). Returns the security level (bits) and the number of
/// bytes of the envelope's canonical encoding.
pub fn check_envelope(envelope: &Envelope) -> Result<(u32, usize), VerifyError> {
    check_envelope_with(envelope, check_fri_config)
}

/// `check_envelope`, with the check of the FRI setting given: the verifier's is `check_fri_config`.
fn check_envelope_with(envelope: &Envelope, setting: fn(&FriConfig) -> Result<u32, VerifyError>) -> Result<(u32, usize), VerifyError> {
    let Envelope { statement: s, fri_config, proof } = envelope;
    if !(MIN_LOG_ROWS..=MAX_LOG_ROWS).contains(&s.log_n_rows) || s.a0 >= P || s.a1 >= P || s.last >= P {
        return Err(VerifyError::UnsupportedStatement);
    }
    let bits = setting(fri_config)?;
    // Pin the proof's shape: exactly three trees (preprocessed, trace, composition), each with its
    // own sampled values, decommitment and queried values, and in each tree the columns this
    // statement has. The contract enforces this whatever the vendored verifier does, so a proof
    // that drops or duplicates a tree, or lists values under the empty preprocessed tree, is
    // rejected here.
    let proof_len = reading::check_proof(proof, &pcs_config(*fri_config, s.log_n_rows), COLUMNS, |_, _| 1)?;
    let statement_len: usize = [s.log_n_rows, s.a0, s.a1, s.last].iter().map(|&v| reading::varint_len(v as u64)).sum();
    Ok((bits, statement_len + reading::fri_config_len(fri_config) + proof_len))
}

/// Checks a proof of `envelope.statement`. Returns the security level (bits) it was proven at.
pub fn verify_envelope(envelope: Envelope) -> Result<u32, VerifyError> {
    let (bits, _) = check_envelope(&envelope)?;
    verify_checked(envelope)?;
    Ok(bits)
}

/// The envelope, read from its bytes by hand (`reading::Reader`): all of them, each integer in the
/// fewest bytes that hold it and each field element below P.
pub fn read_envelope(raw: &[u8]) -> Result<Envelope, VerifyError> {
    let mut r = reading::Reader::new(raw);
    let statement = Statement { log_n_rows: r.u32()?, a0: r.u32()?, a1: r.u32()?, last: r.u32()? };
    let fri_config = r.fri_config()?;
    let proof = r.proof()?;
    r.finish()?;
    Ok(Envelope { statement, fri_config, proof })
}

/// Checks a proof as it travels on chain: `raw` must be the canonical encoding of one envelope,
/// with nothing after it. Returns the claim and the security level (bits) it was proven at.
pub fn verify_bytes(raw: &[u8]) -> Result<(Statement, u32), VerifyError> {
    let envelope = read_envelope(raw)?;
    let statement = envelope.statement;
    Ok((statement, verify_encoded(envelope, raw.len())?))
}

/// Checks a proof that was decoded from `encoded_len` bytes, all of them read: those bytes must
/// have been the envelope's canonical encoding. The contract decodes the bytes itself and calls
/// this, so that the decoding is compiled as it was measured.
pub fn verify_encoded(envelope: Envelope, encoded_len: usize) -> Result<u32, VerifyError> {
    let (bits, len) = check_envelope(&envelope)?;
    if len != encoded_len {
        return Err(VerifyError::Malformed);
    }
    verify_checked(envelope)?;
    Ok(bits)
}

/// NOT THE VERIFIER: `verify_bytes` without the shape and the floor of the setting, so with any
/// setting `check_fri_ranges` takes. It is here for the tests of what comes after the setting is
/// checked and for measuring other settings (StarkWare's default of the time, blowup 2 and 70
/// queries, is one). The prover also checks with it the proofs it is asked to make below the
/// floor. No contract calls it: a contract's entry point is `verify_encoded`.
pub fn verify_bytes_below_the_floor(raw: &[u8]) -> Result<(Statement, u32), VerifyError> {
    let envelope = read_envelope(raw)?;
    let statement = envelope.statement;
    let (bits, len) = check_envelope_with(&envelope, check_fri_ranges)?;
    if len != raw.len() {
        return Err(VerifyError::Malformed);
    }
    verify_checked(envelope)?;
    Ok((statement, bits))
}

/// The proof itself, once `check_envelope` has passed.
fn verify_checked(envelope: Envelope) -> Result<(), VerifyError> {
    let Envelope { statement: s, fri_config, proof } = envelope;
    let config = pcs_config(fri_config, s.log_n_rows);

    #[cfg(not(feature = "fast"))]
    let component = component(&s);
    #[cfg(feature = "fast")]
    let component = fast_component(&s);
    let channel = &mut ProofChannel::default();
    mix_statement(channel, &s, &fri_config);
    let commitment_scheme = &mut CommitmentSchemeVerifier::<MerkleChannel>::new(config);
    let sizes = component.trace_log_degree_bounds();
    commitment_scheme.commit(proof.commitments[0], &sizes[0], channel);
    commitment_scheme.commit(proof.commitments[1], &sizes[1], channel);
    verify::<MerkleChannel>(&[&component], channel, commitment_scheme, proof)
        .map_err(|_| VerifyError::InvalidProof)
}
