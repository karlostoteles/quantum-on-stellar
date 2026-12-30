//! PROTOTYPE, with test seeds only. One-step recovery of an account after an Ed25519 cutoff.
//!
//! Claim: "I know 32 bytes `k` such that the first half of SHA-512(k), clamped as RFC 8032 does,
//! is the public scalar `s`", bound to `binding` (the new key and whatever else the contract
//! puts in it). This is the post-cutoff statement: once Ed25519 signatures are no longer
//! accepted, `s` can be public, since a quantum attacker gets it from the public key anyway, and
//! the contract checks [s]B = A outside the proof, as `contracts/recovery` does. What the
//! attacker does not get from `s` is `k`: that takes a SHA-512 preimage. The proof is meant to
//! show nothing of `k`, of the five digest bits that clamping overwrites, or of the other half of
//! the digest. Do not rely on that:
//!
//! * The hiding is not proven. It is the recipe of the other statements with a secret (blinding
//!   rows and a count), with the additions described in `sha2` ("Rows that only blind", "Free
//!   columns"). A cryptographer has to review it before any seed that matters goes near it.
//! * A contract cannot change the signers of a classic account. Recovering real accounts would be
//!   a protocol rule, which is SDF's to write.
//!
//! The binding is not a constraint: `binding` is mixed into the transcript before any commitment
//! (`mix_statement`), so a proof made for one value fails for any other. The trace is one SHA-512
//! compression of the padded seed (`sha2`, 2^9 rows); its preprocessed columns, which carry the
//! layout, the IV, K and the padding, are pinned by their Merkle root (`fixed_root`).
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use num_traits::Zero;
use serde::{Deserialize, Serialize};
use stwo::core::air::Component;
use stwo::core::channel::Channel;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::proof::StarkProof;
use stwo::core::verifier::verify;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval, TraceLocationAllocator, ORIGINAL_TRACE_IDX};

use crate::sha2::{self, Block, Outputs, Row, Rule, N_OUTPUTS, SHA512};
use crate::{check_fri_config, reading, Hasher, MerkleChannel, ProofChannel, VerifyError, TRANSCRIPT_TAG, TRANSCRIPT_VERSION};

#[cfg(feature = "keccak")]
compile_error!("the seed prototype pins Blake2s roots; build it without `keccak`");

/// Third word of the transcript header; keeps these transcripts apart from the other statements'.
pub const STATEMENT_ID: u32 = 6;
/// Trace heights with a pinned root (see `fixed_root`): 2^9 alone, the smallest that holds the 264
/// rows of the computation. Until 23 December 2^10 was taken too. It is the same proof on a domain
/// twice as large, where the round of FRI that batches the sampled values has twice the error (one
/// proven bit fewer with the bound of 2026, two with that of 2020; README, "Security settings"),
/// and with the fold step the prover uses, 3, a proof needs the taller trace only from 41 queries
/// on (`sha2::free_columns_cover`).
pub const MIN_LOG_ROWS: u32 = 9;
pub const MAX_LOG_ROWS: u32 = 9;
/// The least proof of work and the fewest queries the verifier takes (23 December), on top of
/// what `check_fri_config` asks of every statement. Until 25 December that check was a sum,
/// `pow_bits + log_blowup × queries`, of at least 96, so it let one be traded for the other, a formula bit for a formula
/// bit, and they are not worth the same. Of what is proven today a query at blowup 2^8 is worth
/// 3.78 bits, not 8 (README, "Security settings"). A proof with no proof of work and 12 queries,
/// 96 by the formula, has 48 proven bits at best where the compact setting (24 bits and 9 queries)
/// has about 58; one with 19 queries and none, 152 by the formula, 75 at best where 24 bits and
/// 16 queries have 84. Both were taken. So the setting is asked for whole: less of one is not
/// made up for by more of the other. With 24 bits of proof of work, 16 queries are the fewest at
/// which the queries stop being the weakest round at this blowup and this trace height: 24 + 16 ×
/// 3.78 = 84.4, against the 84.0 that the batching round leaves with the bound of 2026 (with that
/// of 2020 that round leaves 58.8 whatever the setting). Estimates of ours, not a cryptographer's
/// figures.
pub const MIN_POW_BITS: u32 = 24;
pub const MIN_QUERIES: usize = 16;
/// The rest of the setting, asked for whole since 24 December (second reading). Until then the
/// fold step (1 to 4), the size of the last layer (2^0 to 2^8 coefficients) and any number of
/// queries up to 256 were the sender's. None of that lowered what is proven: FRI tests closeness
/// to degree below 2^9 at rate 2^-8 whatever the fold step. But only fold step 3 with a last
/// layer of one coefficient was ever made, tested and measured, and past 40 queries at that fold
/// step the count of what hides the seed no longer holds at 2^9 rows (`sha2::blinding_rows`,
/// `sha2::free_columns_cover`): the prover refuses to make such a proof, and the verifier took
/// it. So the verifier takes the one shape the prover makes, with 16 to 40 queries.
/// `tests/seed_setting.rs` ties `MAX_QUERIES` to that count.
/// The same day every other statement's verifier took the same shape, with a floor of 9 queries
/// (`crate::check_fri_config`): these two are the crate's.
pub const FOLD_STEP: u32 = crate::FOLD_STEP;
pub const LOG_LAST_LAYER: u32 = crate::LOG_LAST_LAYER;
pub const MAX_QUERIES: usize = 40;
/// A seed is four 64-bit words of the block.
pub const SEED_WORDS: usize = 4;

pub const N_COLUMNS: usize = SHA512.n_columns();
pub const N_FIXED: usize = SHA512.n_fixed();
pub const N_CONSTRAINTS: usize = SHA512.n_constraints();

/// The digest bits that clamping overwrites, by digest word: the low three bits of byte 0 and the
/// top two of byte 31. The proof shows every other bit of the first four words.
pub const CLAMPED: [u64; N_OUTPUTS] = [7 << 56, 0, 0, 0xc0];

/// The public claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedStatement {
    pub log_n_rows: u32,
    /// The signing scalar `s`: the 32 bytes RFC 8032 derives from the seed (first half of the
    /// SHA-512, clamped), as eight big-endian words. `s` itself reads those bytes little-endian.
    pub scalar: [u32; 8],
    /// What the proof is bound to, as eight words: for the recovery, a hash of the network, the
    /// account and the new key. Only mixed into the transcript.
    pub binding: [u32; 8],
}

/// What travels on chain.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeedEnvelope {
    pub statement: SeedStatement,
    pub fri_config: FriConfig,
    pub proof: StarkProof<Hasher>,
}

/// The padded block of a seed: the seed as four big-endian words, then SHA-512's padding.
pub fn block() -> Block {
    SHA512.padded(SEED_WORDS)
}

pub fn block_of(seed: &[u8; 32]) -> [u64; 16] {
    let mut words = block().fixed;
    for (word, bytes) in words.iter_mut().zip(seed.chunks(8)) {
        *word = u64::from_be_bytes(bytes.try_into().unwrap());
    }
    words
}

/// The scalar of a digest: its first four words, clamped.
pub fn scalar_of(digest: &[u64; 8]) -> [u32; 8] {
    let mut words = [digest[0], digest[1], digest[2], digest[3]];
    words[0] &= !CLAMPED[0];
    words[3] = (words[3] & !CLAMPED[3]) | 0x40;
    core::array::from_fn(|i| (words[i / 2] >> (32 * (1 - i % 2))) as u32)
}

/// Whether `scalar` is what clamping produces: byte 0 has its low three bits clear, byte 31 has
/// bit 7 clear and bit 6 set.
pub fn is_clamped(scalar: &[u32; 8]) -> bool {
    (scalar[0] >> 24) & 7 == 0 && scalar[7] & 0xc0 == 0x40
}

/// The 32 bytes of the scalar, in the order RFC 8032 writes them.
pub fn scalar_bytes(scalar: &[u32; 8]) -> [u8; 32] {
    core::array::from_fn(|i| (scalar[i / 4] >> (8 * (3 - i % 4))) as u8)
}

#[derive(Clone)]
pub struct SeedEval {
    pub log_n_rows: u32,
    /// By output row (row j holds digest word 3 - j): the clamped bits, and the public limbs.
    hidden: [u64; N_OUTPUTS],
    public: Vec<BaseField>,
}

impl SeedEval {
    pub fn new(s: &SeedStatement) -> Self {
        let hidden: [u64; N_OUTPUTS] = core::array::from_fn(|j| CLAMPED[N_OUTPUTS - 1 - j]);
        let mut public = Vec::with_capacity(N_OUTPUTS * SHA512.n_limbs());
        for j in 0..N_OUTPUTS {
            let i = N_OUTPUTS - 1 - j;
            let word = ((s.scalar[2 * i] as u64) << 32 | s.scalar[2 * i + 1] as u64) & !hidden[j];
            public.extend(SHA512.limbs_of(word).into_iter().map(|limb| BaseField::from(limb as u32)));
        }
        Self { log_n_rows: s.log_n_rows, hidden, public }
    }

    pub fn outputs(&self) -> Outputs<'_> {
        Outputs { hidden: self.hidden, public: &self.public }
    }
}

/// The preprocessed columns, in the order `sha2::constraints` reads them.
pub fn fixed_id(index: usize) -> PreProcessedColumnId {
    PreProcessedColumnId { id: format!("seed_fixed_{index}") }
}

struct FrameworkRow<'a, E: EvalAtRow> {
    eval: &'a mut E,
    next_fixed: usize,
}

impl<E: EvalAtRow> Row for FrameworkRow<'_, E> {
    type F = E::F;
    fn next<const N: usize>(&mut self, offsets: [isize; N]) -> [E::F; N] {
        self.eval.next_interaction_mask(ORIGINAL_TRACE_IDX, offsets)
    }
    fn fixed(&mut self) -> E::F {
        self.next_fixed += 1;
        self.eval.get_preprocessed_column(fixed_id(self.next_fixed - 1))
    }
    fn constrain(&mut self, _rule: Rule, c: E::F) {
        self.eval.add_constraint(c);
    }
}

impl FrameworkEval for SeedEval {
    fn log_size(&self) -> u32 {
        self.log_n_rows
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_n_rows + 1
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        sha2::constraints(&SHA512, &mut FrameworkRow { eval: &mut eval, next_fixed: 0 }, &self.outputs());
        eval
    }
}

pub type SeedComponent = FrameworkComponent<SeedEval>;

pub fn component(s: &SeedStatement) -> SeedComponent {
    FrameworkComponent::new(&mut TraceLocationAllocator::default(), SeedEval::new(s), SecureField::zero())
}

/// The same component written out for the verifier (feature `fast`), as `PreimageFastComponent`:
/// same columns, same sample points, same constraints in the same order.
#[cfg(feature = "fast")]
pub struct SeedFastComponent(pub SeedEval);

#[cfg(feature = "fast")]
struct PointRow<'a> {
    fixed: &'a [Vec<SecureField>],
    columns: &'a [Vec<SecureField>],
    next_fixed: usize,
    next_column: usize,
    accumulator: &'a mut stwo::core::air::accumulation::PointEvaluationAccumulator,
    denom_inverse: SecureField,
}

/// One shared extension-field product, as in `preimage` (each inlined copy costs contract size).
#[cfg(feature = "fast")]
#[inline(never)]
fn secure_mul(a: SecureField, b: SecureField) -> SecureField {
    a * b
}

#[cfg(feature = "fast")]
impl Row for PointRow<'_> {
    type F = SecureField;
    fn next<const N: usize>(&mut self, _offsets: [isize; N]) -> [SecureField; N] {
        // `check_seed_envelope` has fixed how many values each column carries.
        let values = &self.columns[self.next_column];
        self.next_column += 1;
        core::array::from_fn(|i| values[i])
    }
    fn fixed(&mut self) -> SecureField {
        self.next_fixed += 1;
        self.fixed[self.next_fixed - 1][0]
    }
    fn constrain(&mut self, _rule: Rule, c: SecureField) {
        self.accumulator.accumulate(secure_mul(self.denom_inverse, c));
    }
    fn mul(a: SecureField, b: SecureField) -> SecureField {
        secure_mul(a, b)
    }
}

#[cfg(feature = "fast")]
impl Component for SeedFastComponent {
    fn n_constraints(&self) -> usize {
        N_CONSTRAINTS
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.0.log_n_rows + 1
    }

    fn trace_log_degree_bounds(&self) -> stwo::core::pcs::TreeVec<stwo::core::ColumnVec<u32>> {
        stwo::core::pcs::TreeVec::new(vec![vec![self.0.log_n_rows; N_FIXED], vec![self.0.log_n_rows; N_COLUMNS]])
    }

    fn mask_points(
        &self,
        point: stwo::core::circle::CirclePoint<SecureField>,
        max_log_degree_bound: u32,
    ) -> stwo::core::pcs::TreeVec<stwo::core::ColumnVec<Vec<stwo::core::circle::CirclePoint<SecureField>>>> {
        // As the framework computes it: an offset is that many steps of the coset of
        // `max_log_degree_bound`. Each distinct offset is computed once.
        let step = stwo::core::poly::circle::CanonicCoset::new(max_log_degree_bound).step();
        let mut known: Vec<(isize, stwo::core::circle::CirclePoint<SecureField>)> = vec![(0, point)];
        let mut at = |offset: isize| match known.iter().find(|(o, _)| *o == offset) {
            Some((_, p)) => *p,
            None => {
                let p = point + step.mul_signed(offset).into_ef();
                known.push((offset, p));
                p
            }
        };
        let (w, nl) = (SHA512.word_bits, SHA512.n_limbs());
        let trace = (0..N_COLUMNS)
            .map(|column| {
                let offsets: &[isize] = if column < w {
                    &sha2::BIT_OFFSETS
                } else if column < w + nl {
                    &sha2::WORD_OFFSETS
                } else if column < w + 5 * nl {
                    &sha2::AUX_OFFSETS[(column - w - nl) / nl]
                } else {
                    &[0]
                };
                offsets.iter().map(|&o| at(o)).collect()
            })
            .collect();
        // The verifier fills in the preprocessed tree's points from `preprocessed_column_indices`.
        stwo::core::pcs::TreeVec::new(vec![vec![], trace])
    }

    fn preprocessed_column_indices(&self) -> stwo::core::ColumnVec<usize> {
        (0..N_FIXED).collect()
    }

    fn evaluate_constraint_quotients_at_point(
        &self,
        point: stwo::core::circle::CirclePoint<SecureField>,
        mask: &stwo::core::pcs::TreeVec<stwo::core::ColumnVec<Vec<SecureField>>>,
        evaluation_accumulator: &mut stwo::core::air::accumulation::PointEvaluationAccumulator,
        max_log_degree_bound: u32,
    ) {
        use stwo::core::constraints::coset_vanishing;
        use stwo::core::fields::FieldExpOps;
        use stwo::core::poly::circle::CanonicCoset;
        let denom_inverse = coset_vanishing(CanonicCoset::new(max_log_degree_bound).coset, point).inverse();
        let mut row = PointRow {
            fixed: &mask[0],
            columns: &mask[1],
            next_fixed: 0,
            next_column: 0,
            accumulator: evaluation_accumulator,
            denom_inverse,
        };
        sha2::constraints(&SHA512, &mut row, &self.0.outputs());
    }
}

#[cfg(feature = "fast")]
pub fn fast_component(s: &SeedStatement) -> SeedFastComponent {
    SeedFastComponent(SeedEval::new(s))
}

/// Every tree, the preprocessed one included, is committed at the trace's extended domain.
pub fn pcs_config(fri_config: FriConfig, log_n_rows: u32) -> PcsConfig {
    PcsConfig::from_fri_and_trace_size(fri_config, log_n_rows)
}

/// Binds the claim and the FRI parameters into the transcript before any commitment. This is all
/// that ties a proof to `binding`.
pub fn mix_statement(channel: &mut ProofChannel, s: &SeedStatement, fri: &FriConfig) {
    let mut words = vec![TRANSCRIPT_TAG, TRANSCRIPT_VERSION, STATEMENT_ID, s.log_n_rows];
    words.extend_from_slice(&s.scalar);
    words.extend_from_slice(&s.binding);
    channel.mix_u32s(&words);
    fri.mix_into(channel);
}

/// Merkle root of the preprocessed columns for a trace height and a blowup: the verification key.
/// The prover's `seed-root` command prints these; the prover refuses to prove against any other.
pub fn fixed_root(log_n_rows: u32, log_blowup_factor: u32) -> Option<[u8; 32]> {
    FIXED_ROOTS
        .iter()
        .find(|(rows, blowup, _)| *rows == log_n_rows && *blowup == log_blowup_factor)
        .map(|(_, _, root)| *root)
}

/// (log_n_rows, log_blowup_factor, Blake2s root), as printed by the prover's `seed-root`.
/// Blowup 2^8 is the one the measurements use. The root of 2^10 rows was here until 23 December
/// (`MAX_LOG_ROWS`); `seed-root --log-rows 10 --log-blowup 8` prints it.
pub const FIXED_ROOTS: &[(u32, u32, [u8; 32])] = &[
    (9, 8, [204, 36, 102, 159, 9, 57, 179, 239, 241, 93, 0, 1, 196, 151, 13, 237, 55, 1, 219, 37, 131, 182, 175, 10, 130, 245, 198, 229, 86, 58, 197, 7]),
];

/// The columns of a proof of this statement, tree by tree.
pub const COLUMNS: [usize; 3] = [N_FIXED, N_COLUMNS, 8];

/// What is asked of a proof's FRI setting: `check_fri_config`; no less proof of work or fewer
/// queries than the floor (`MIN_POW_BITS`, `MIN_QUERIES`); and the one shape the prover makes
/// (`FOLD_STEP`, `LOG_LAST_LAYER`, no more than `MAX_QUERIES`). With the one blowup that has a
/// pinned root (`FIXED_ROOTS`), that leaves the sender the proof of work, 24 to 30 bits, and the
/// queries, 16 to 40. Returns Stwo's formula for the setting (`pow_bits + log_blowup × queries`),
/// which is not a count of proven bits.
pub fn check_seed_setting(fri: &FriConfig) -> Result<u32, VerifyError> {
    let bits = check_fri_config(fri)?;
    let floor = fri.pow_bits >= MIN_POW_BITS && fri.n_queries >= MIN_QUERIES;
    let shape = fri.fold_step == FOLD_STEP && fri.log_last_layer_degree_bound == LOG_LAST_LAYER && fri.n_queries <= MAX_QUERIES;
    if !(floor && shape) {
        return Err(VerifyError::WeakSecurity);
    }
    Ok(bits)
}

/// Everything that is checked before the proof is used, as `crate::check_envelope` does: the
/// claim, the FRI parameters, the verification key and how the proof is written. Returns the
/// security level (bits) and the number of bytes of the envelope's canonical encoding.
pub fn check_seed_envelope(envelope: &SeedEnvelope) -> Result<(u32, usize), VerifyError> {
    check_envelope(envelope, check_seed_setting)
}

/// `check_seed_envelope`, with the check of the FRI setting given: the verifier's is
/// `check_seed_setting`.
fn check_envelope(
    envelope: &SeedEnvelope,
    setting: impl Fn(&FriConfig) -> Result<u32, VerifyError>,
) -> Result<(u32, usize), VerifyError> {
    let SeedEnvelope { statement: s, fri_config, proof } = envelope;
    // A scalar that is not clamped is nobody's: no seed gives it.
    if !(MIN_LOG_ROWS..=MAX_LOG_ROWS).contains(&s.log_n_rows) || !is_clamped(&s.scalar) {
        return Err(VerifyError::UnsupportedStatement);
    }
    let bits = setting(fri_config)?;
    let Some(root) = fixed_root(s.log_n_rows, fri_config.log_blowup_factor) else {
        return Err(VerifyError::UnsupportedStatement);
    };
    // The proof's shape: three trees (preprocessed, trace, composition), the columns of each and,
    // for each trace column, one value per row it is read at.
    let samples = |tree: usize, column: usize| if tree == 1 { SHA512.samples(column) } else { 1 };
    let proof_len = reading::check_proof(proof, &pcs_config(*fri_config, s.log_n_rows), COLUMNS, samples)?;
    // The preprocessed columns must be the real ones: they are the layout and the constants.
    if proof.commitments[0].0 != root {
        return Err(VerifyError::InvalidProof);
    }
    let statement_len: usize =
        core::iter::once(&s.log_n_rows).chain(&s.scalar).chain(&s.binding).map(|&v| reading::varint_len(v as u64)).sum();
    Ok((bits, statement_len + reading::fri_config_len(fri_config) + proof_len))
}

/// Checks a proof of `envelope.statement`. Returns the security level (bits) it was proven at.
pub fn verify_seed_envelope(envelope: SeedEnvelope) -> Result<u32, VerifyError> {
    let (bits, _) = check_seed_envelope(&envelope)?;
    verify_checked(envelope)?;
    Ok(bits)
}

/// The envelope, read from its bytes by hand (`reading::Reader`): all of them, each integer in the
/// fewest bytes that hold it and each field element below P.
pub fn read_seed_envelope(raw: &[u8]) -> Result<SeedEnvelope, VerifyError> {
    let mut r = reading::Reader::new(raw);
    let statement = SeedStatement { log_n_rows: r.u32()?, scalar: r.words()?, binding: r.words()? };
    let fri_config = r.fri_config()?;
    let proof = r.proof()?;
    r.finish()?;
    Ok(SeedEnvelope { statement, fri_config, proof })
}

/// Checks a proof as it travels on chain: `raw` must be the canonical encoding of one envelope,
/// with nothing after it. Returns the claim and the security level (bits) it was proven at.
pub fn verify_seed_bytes(raw: &[u8]) -> Result<(SeedStatement, u32), VerifyError> {
    let envelope = read_seed_envelope(raw)?;
    let statement = envelope.statement;
    Ok((statement, verify_seed_encoded(envelope, raw.len())?))
}

/// Checks a proof that was decoded from `encoded_len` bytes, all of them read: those bytes must
/// have been the envelope's canonical encoding.
pub fn verify_seed_encoded(envelope: SeedEnvelope, encoded_len: usize) -> Result<u32, VerifyError> {
    let (bits, len) = check_seed_envelope(&envelope)?;
    if len != encoded_len {
        return Err(VerifyError::Malformed);
    }
    verify_checked(envelope)?;
    Ok(bits)
}

/// NOT THE VERIFIER: `verify_seed_bytes` without the floor on the setting, so with any setting
/// `check_fri_ranges` takes. It is here for the tests of what comes after the setting is checked.
/// Those need proofs with no proof of work, which the verifier refuses: only then does an altered
/// copy get past the proof-of-work check and as far as the trees, with other query positions (the
/// prover's `tampered_proofs_are_rejected`). The prover also checks with it the proofs it is asked
/// to make below the floor, for measuring. Compiled with `std` only, which no contract build has.
#[cfg(feature = "std")]
pub fn verify_seed_bytes_below_the_floor(raw: &[u8]) -> Result<(SeedStatement, u32), VerifyError> {
    let envelope = read_seed_envelope(raw)?;
    let statement = envelope.statement;
    let (bits, len) = check_envelope(&envelope, crate::check_fri_ranges)?;
    if len != raw.len() {
        return Err(VerifyError::Malformed);
    }
    verify_checked(envelope)?;
    Ok((statement, bits))
}

/// The proof itself, once `check_seed_envelope` has passed.
fn verify_checked(envelope: SeedEnvelope) -> Result<(), VerifyError> {
    let SeedEnvelope { statement: s, fri_config, proof } = envelope;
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
    verify::<MerkleChannel>(&[&component], channel, commitment_scheme, proof).map_err(|_| VerifyError::InvalidProof)
}
