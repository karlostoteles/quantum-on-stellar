//! How a proof is read, before anything is hashed or computed from it.
//!
//! The verifier takes its proof from bytes that anyone can write. Three things about those bytes
//! are checked here, for every statement, before anything else is done with them:
//!
//! * Shape. Every list in the proof has the length the statement fixes: three trees, the columns
//!   of each tree, the values of each column. Nothing is listed under a tree with no columns: no
//!   values and no Merkle witness.
//! * Field elements. Every field element of the proof is below P.
//! * One encoding. postcard reads integers written in more bytes than they need, and the last
//!   layer polynomial carries its own size next to its coefficients. Either way two different
//!   byte strings would read as the same proof, and the hash the contract reports would not name
//!   it. `check_proof` returns the length of the proof's canonical encoding; each statement adds
//!   that of its claim and compares the sum with the number of bytes the envelope was read from
//!   (`verify_encoded` and its like).
use alloc::vec::Vec;

use serde::Deserialize;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{FriConfig, FriLayerProof, FriProof};
use stwo::core::pcs::quotients::CommitmentSchemeProof;
use stwo::core::pcs::{PcsConfig, TreeVec};
use stwo::core::poly::line::LinePoly;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

use crate::{Hasher, VerifyError};

/// Bytes of a Merkle hash on the wire (Blake2s and Keccak-256 alike): postcard writes the array
/// as it is, with no length in front.
const HASH_LEN: usize = 32;
const _: () =
    assert!(core::mem::size_of::<<Hasher as stwo::core::vcs_lifted::hasher::Hasher>::Hash>() == HASH_LEN);

/// Bytes postcard writes for an unsigned integer: seven bits a byte, in the fewest bytes.
pub fn varint_len(value: u64) -> usize {
    ((70 - (value | 1).leading_zeros()) / 7) as usize
}

/// Bytes postcard writes for a `FriConfig`: five integers.
pub fn fri_config_len(fri: &FriConfig) -> usize {
    varint_len(fri.pow_bits as u64)
        + varint_len(fri.log_blowup_factor as u64)
        + varint_len(fri.log_last_layer_degree_bound as u64)
        + varint_len(fri.n_queries as u64)
        + varint_len(fri.fold_step as u64)
}

/// Adds up the canonical length of what it is shown, and notes any value out of the field.
///
/// This runs once over every field element of the proof, and in a contract a call costs as much
/// as some seventy instructions: the two loops are compiled in place, with the 32-bit form of
/// `varint_len`.
struct Walk {
    len: usize,
    out_of_field: bool,
}

impl Walk {
    #[inline(always)]
    fn felt(&mut self, value: BaseField) {
        self.out_of_field |= value.0 >= P;
        self.len += ((38 - (value.0 | 1).leading_zeros()) / 7) as usize;
    }

    /// A list of field elements behind its length.
    #[inline(always)]
    fn felts(&mut self, values: &[BaseField]) {
        self.len += varint_len(values.len() as u64);
        for &value in values {
            self.felt(value);
        }
    }

    /// A list of extension field elements, four coordinates each, behind its length.
    #[inline(always)]
    fn secure_felts(&mut self, values: &[SecureField]) {
        self.len += varint_len(values.len() as u64);
        for value in values {
            self.felt(value.0 .0);
            self.felt(value.0 .1);
            self.felt(value.1 .0);
            self.felt(value.1 .1);
        }
    }

    /// `n` hashes behind their count.
    fn hashes(&mut self, n: usize) {
        self.len += varint_len(n as u64) + n * HASH_LEN;
    }

    #[inline(never)]
    fn fri_layer(&mut self, layer: &FriLayerProof<Hasher>) {
        self.secure_felts(&layer.fri_witness);
        self.hashes(layer.decommitment.hash_witness.len());
        self.len += HASH_LEN;
    }
}

/// Checks how `proof` is written against what the statement fixes: `config` (the commitment
/// scheme's, derived from the statement and FRI parameters that `check_fri_config` accepted),
/// `columns` (those of the preprocessed tree, of the trace tree and of the composition tree) and
/// `samples` (the values the column `column` of the tree `tree` has at the sample point: one, or
/// two when the constraints also read it at the next row). Returns the number of bytes of the
/// proof's canonical encoding.
///
/// `VerifyError::InvalidProof` for a list of the wrong length, `VerifyError::Malformed` for a value
/// out of the field or a last layer polynomial whose stated size is not that of its coefficients.
pub fn check_proof(
    proof: &StarkProof<Hasher>,
    config: &PcsConfig,
    columns: [usize; 3],
    samples: impl Fn(usize, usize) -> usize,
) -> Result<usize, VerifyError> {
    let p = &proof.0;
    // Three trees (preprocessed, trace, composition), each with its own sampled values,
    // decommitment and queried values, under the config the statement fixes.
    if p.config != *config
        || p.commitments.len() != 3
        || p.sampled_values.len() != 3
        || p.decommitments.len() != 3
        || p.queried_values.len() != 3
    {
        return Err(VerifyError::InvalidProof);
    }
    let fri = &config.fri_config;
    // The config, the three commitments behind their count, the two proofs of work, and the
    // counts of the three lists that go by tree (sampled values, decommitments, queried values).
    let mut walk = Walk {
        len: fri_config_len(fri)
            + varint_len(config.trace_lifting_log_size as u64)
            + varint_len(config.preprocessed_lifting_log_size as u64)
            + (1 + 3 * HASH_LEN)
            + varint_len(p.oods_proof_of_work)
            + varint_len(p.proof_of_work)
            + 3,
        out_of_field: false,
    };

    // Every column of every tree is opened at the same query positions, one value each. How many
    // positions there are is only known once the transcript has been run (repeated draws count
    // once): between one and the number of queries.
    let mut n_positions = usize::MAX;
    for tree in 0..3 {
        let n_columns = columns[tree];
        let sampled: &[Vec<SecureField>] = &p.sampled_values[tree];
        let queried: &[Vec<BaseField>] = &p.queried_values[tree];
        let witness = &p.decommitments[tree].hash_witness;
        // Nothing may be listed under a tree with no columns: no sampled or queried values and
        // no Merkle witness.
        if sampled.len() != n_columns || queried.len() != n_columns || (n_columns == 0 && !witness.is_empty()) {
            return Err(VerifyError::InvalidProof);
        }
        walk.len += 2 * varint_len(n_columns as u64);
        walk.hashes(witness.len());
        for (column, (sampled, queried)) in sampled.iter().zip(queried).enumerate() {
            if n_positions == usize::MAX {
                n_positions = queried.len();
            }
            if sampled.len() != samples(tree, column) || queried.len() != n_positions {
                return Err(VerifyError::InvalidProof);
            }
            walk.secure_felts(sampled);
            walk.felts(queried);
        }
    }
    if n_positions == 0 || n_positions > fri.n_queries {
        return Err(VerifyError::InvalidProof);
    }

    let f = &p.fri_proof;
    walk.fri_layer(&f.first_layer);
    walk.len += varint_len(f.inner_layers.len() as u64);
    for layer in &f.inner_layers {
        walk.fri_layer(layer);
    }
    // The last layer polynomial: 2^k coefficients, no more than the config's bound, and a stated
    // size of exactly k.
    let coefficients: &[SecureField] = &f.last_layer_poly;
    if !coefficients.len().is_power_of_two() || coefficients.len() > 1 << fri.log_last_layer_degree_bound {
        return Err(VerifyError::InvalidProof);
    }
    if f.last_layer_poly != LinePoly::new(coefficients.to_vec()) {
        return Err(VerifyError::Malformed);
    }
    walk.secure_felts(coefficients);
    walk.len += varint_len(coefficients.len().ilog2() as u64);

    if walk.out_of_field {
        return Err(VerifyError::Malformed);
    }
    Ok(walk.len)
}

/// Reads exactly one `T` from `raw` through postcard and serde: `VerifyError::Malformed` if the
/// bytes are not a `T` or if any are left over. This is how the envelope was read until
/// 19 November and it is what the tests hold `Reader` against; no contract calls it any more.
pub fn decode<T: for<'de> Deserialize<'de>>(raw: &[u8]) -> Result<T, VerifyError> {
    match postcard::take_from_bytes::<T>(raw) {
        Ok((value, rest)) if rest.is_empty() => Ok(value),
        _ => Err(VerifyError::Malformed),
    }
}

// The bytes themselves.
//
// An envelope travels in postcard's encoding. An unsigned integer is written seven bits to a
// byte, low bits first, the top bit of a byte saying that another follows. A list is its length,
// as such an integer, and then its elements. A struct is its fields in the order it declares
// them, and a hash is its 32 bytes. `Reader` reads that by hand.
//
// `Reader` is stricter than postcard in the two ways `check_proof` already was, so that both say
// the same and either would do: an integer must be written in the fewest bytes that hold it, and
// a field element must be below P. `check_proof` still runs after it.
//
// Why by hand: read through serde, every element of a proof is a call or several, and Soroban
// charges 67 fuel for a call against 1 for most instructions. Refusing a 43 KB proof for a byte
// after its end, which decodes all of it first, cost 12.4 M instructions that way, and costs 7.9 M
// this way. Here a list is one loop, and its field elements are read five bytes at a time
// (`Fives`) while the bytes left allow it, with no loop over their bytes and no call; at the end of
// the bytes they are read one byte at a time. The two ways take and refuse the same bytes.

type Hash = <Hasher as stwo::core::vcs_lifted::hasher::Hasher>::Hash;

#[cfg(not(feature = "keccak"))]
#[inline(always)]
fn hash_from(bytes: [u8; HASH_LEN]) -> Hash {
    stwo::core::vcs::blake2_hash::Blake2sHash(bytes)
}

#[cfg(feature = "keccak")]
#[inline(always)]
fn hash_from(bytes: [u8; HASH_LEN]) -> Hash {
    stwo::core::vcs::keccak256_hash::Keccak256Hash(bytes)
}

/// What is left to read of an envelope's bytes.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// How many bytes are left to read.
    pub fn left(&self) -> usize {
        self.rest.len()
    }

    /// An unsigned integer of at most `max_bytes` bytes, written in the fewest bytes that hold it.
    /// When it takes all `max_bytes`, the last one is at most `last_max`: the bits the integer
    /// has left for it.
    #[inline(always)]
    fn integer_here(&mut self, max_bytes: u32, last_max: u8) -> Result<u64, VerifyError> {
        let mut rest = self.rest;
        let mut value = 0u64;
        for i in 0..max_bytes {
            let Some((&byte, after)) = rest.split_first() else {
                return Err(VerifyError::Malformed);
            };
            rest = after;
            value |= ((byte & 0x7f) as u64) << (7 * i);
            if byte < 0x80 {
                // When there are several bytes the last one is not zero, or one fewer would have
                // done.
                if (i + 1 == max_bytes && byte > last_max) || (i > 0 && byte == 0) {
                    return Err(VerifyError::Malformed);
                }
                self.rest = rest;
                return Ok(value);
            }
        }
        Err(VerifyError::Malformed)
    }

    /// `integer_here`, compiled once for the integers that are read once in a proof.
    #[inline(never)]
    fn integer(&mut self, max_bytes: u32, last_max: u8) -> Result<u64, VerifyError> {
        self.integer_here(max_bytes, last_max)
    }

    /// An unsigned integer of at most 32 bits, written in the fewest bytes that hold it.
    pub fn u32(&mut self) -> Result<u32, VerifyError> {
        Ok(self.integer(5, 0x0f)? as u32)
    }

    /// An unsigned integer of at most 64 bits, written in the fewest bytes that hold it.
    pub fn u64(&mut self) -> Result<u64, VerifyError> {
        self.integer(10, 0x01)
    }

    /// `N` integers one after another: an array has no length in front.
    pub fn words<const N: usize>(&mut self) -> Result<[u32; N], VerifyError> {
        let mut words = [0u32; N];
        for word in &mut words {
            *word = self.u32()?;
        }
        Ok(words)
    }

    /// The length of a list whose elements take at least `min_size` bytes each. It cannot be more
    /// than the bytes left can hold, so no memory is reserved on a length's word alone.
    fn len(&mut self, min_size: u32) -> Result<usize, VerifyError> {
        let len = self.integer_here(5, 0x0f)?;
        if len * min_size as u64 > self.rest.len() as u64 {
            return Err(VerifyError::Malformed);
        }
        Ok(len as usize)
    }

    /// A field element, an integer below P, read one byte at a time.
    #[inline(never)]
    fn felt(&mut self) -> Result<BaseField, VerifyError> {
        let value = self.u32()?;
        if value >= P {
            return Err(VerifyError::Malformed);
        }
        Ok(BaseField::from_u32_unchecked(value))
    }

    /// A list of field elements.
    pub fn felts(&mut self) -> Result<Vec<BaseField>, VerifyError> {
        let n = self.len(1)?;
        if n > self.rest.len() / 5 {
            // The last bytes of an envelope: one at a time.
            let mut list = Vec::with_capacity(n);
            for _ in 0..n {
                list.push(self.felt()?);
            }
            return Ok(list);
        }
        let mut fives = Fives { rest: self.rest, good: true };
        let list = (0..n).map(|_| fives.felt()).collect();
        self.rest = fives.end()?;
        Ok(list)
    }

    /// A list of elements of the extension field: four field elements each.
    pub fn secure_felts(&mut self) -> Result<Vec<SecureField>, VerifyError> {
        let n = self.len(4)?;
        if n > self.rest.len() / 20 {
            // The last bytes of an envelope: one at a time.
            let mut list = Vec::with_capacity(n);
            for _ in 0..n {
                let (a, b, c, d) = (self.felt()?, self.felt()?, self.felt()?, self.felt()?);
                list.push(SecureField::from_m31(a, b, c, d));
            }
            return Ok(list);
        }
        let mut fives = Fives { rest: self.rest, good: true };
        let list = (0..n)
            .map(|_| {
                let (a, b, c, d) = (fives.felt(), fives.felt(), fives.felt(), fives.felt());
                SecureField::from_m31(a, b, c, d)
            })
            .collect();
        self.rest = fives.end()?;
        Ok(list)
    }

    fn hash(&mut self) -> Result<Hash, VerifyError> {
        let Some((bytes, rest)) = self.rest.split_first_chunk::<HASH_LEN>() else {
            return Err(VerifyError::Malformed);
        };
        self.rest = rest;
        Ok(hash_from(*bytes))
    }

    /// A list of hashes.
    pub fn hashes(&mut self) -> Result<Vec<Hash>, VerifyError> {
        let n = self.len(HASH_LEN as u32)?;
        // `len` saw that so many bytes are left.
        let Some((bytes, rest)) = self.rest.split_at_checked(n * HASH_LEN) else {
            return Err(VerifyError::Malformed);
        };
        self.rest = rest;
        Ok(bytes.as_chunks::<HASH_LEN>().0.iter().map(|hash| hash_from(*hash)).collect())
    }

    /// A list of lists, each read by `read`.
    fn lists<T>(&mut self, read: impl Fn(&mut Self) -> Result<Vec<T>, VerifyError>) -> Result<Vec<Vec<T>>, VerifyError> {
        let n = self.len(1)?;
        let mut lists = Vec::new();
        lists.resize_with(n, Vec::new);
        for list in lists.iter_mut() {
            *list = read(self)?;
        }
        Ok(lists)
    }

    fn fri_layer(&mut self) -> Result<FriLayerProof<Hasher>, VerifyError> {
        Ok(FriLayerProof {
            fri_witness: self.secure_felts()?,
            decommitment: MerkleDecommitmentLifted { hash_witness: self.hashes()? },
            commitment: self.hash()?,
        })
    }

    /// The FRI parameters, as they stand in the envelope and again inside the proof.
    pub fn fri_config(&mut self) -> Result<FriConfig, VerifyError> {
        Ok(FriConfig {
            pow_bits: self.u32()?,
            log_blowup_factor: self.u32()?,
            log_last_layer_degree_bound: self.u32()?,
            n_queries: self.u32()? as usize,
            fold_step: self.u32()?,
        })
    }

    /// The proof, field by field in the order Stwo's types declare them (`StarkProof`,
    /// `CommitmentSchemeProof`, `FriProof`, `FriLayerProof`, `LinePoly`).
    pub fn proof(&mut self) -> Result<StarkProof<Hasher>, VerifyError> {
        let config = PcsConfig {
            fri_config: self.fri_config()?,
            trace_lifting_log_size: self.u32()?,
            preprocessed_lifting_log_size: self.u32()?,
        };
        let commitments = TreeVec(self.hashes()?);
        let oods_proof_of_work = self.u64()?;

        let n_trees = self.len(1)?;
        let mut sampled_values = Vec::with_capacity(n_trees);
        for _ in 0..n_trees {
            sampled_values.push(self.lists(Self::secure_felts)?);
        }

        let n_trees = self.len(1)?;
        let mut decommitments = Vec::with_capacity(n_trees);
        for _ in 0..n_trees {
            decommitments.push(MerkleDecommitmentLifted { hash_witness: self.hashes()? });
        }

        let n_trees = self.len(1)?;
        let mut queried_values = Vec::with_capacity(n_trees);
        for _ in 0..n_trees {
            queried_values.push(self.lists(Self::felts)?);
        }

        let proof_of_work = self.u64()?;
        let first_layer = self.fri_layer()?;
        // A layer is two lists and a hash: at least their two lengths and the hash's bytes.
        let n_layers = self.len(HASH_LEN as u32 + 2)?;
        let mut inner_layers = Vec::with_capacity(n_layers);
        for _ in 0..n_layers {
            inner_layers.push(self.fri_layer()?);
        }

        // The last layer states its size next to its coefficients. Its type keeps the two apart
        // and can only be built from the coefficients, a power of two of them, so the stated size
        // has to be theirs: the same two checks `check_proof` makes, with the same errors.
        let coefficients = self.secure_felts()?;
        let log_size = self.u32()?;
        if !coefficients.len().is_power_of_two() {
            return Err(VerifyError::InvalidProof);
        }
        if log_size != coefficients.len().ilog2() {
            return Err(VerifyError::Malformed);
        }
        let last_layer_poly = LinePoly::new(coefficients);

        Ok(StarkProof(CommitmentSchemeProof {
            config,
            commitments,
            oods_proof_of_work,
            sampled_values: TreeVec(sampled_values),
            decommitments: TreeVec(decommitments),
            queried_values: TreeVec(queried_values),
            proof_of_work,
            fri_proof: FriProof { first_layer, inner_layers, last_layer_poly },
        }))
    }

    /// Nothing may follow the envelope.
    pub fn finish(self) -> Result<(), VerifyError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(VerifyError::Malformed)
        }
    }
}

/// Field elements read where five bytes are left for each one still to come. No integer of 32
/// bits takes more than five, so each is read from the five bytes in front of it, at once and
/// without a loop.
///
/// An element that is not written as it must be does not stop the reading: `good` turns false,
/// and the list is thrown away when `end` is asked for the bytes left. Nothing is read past the
/// bytes meanwhile: an element moves on by five bytes at most, whatever it holds.
struct Fives<'a> {
    rest: &'a [u8],
    good: bool,
}

impl<'a> Fives<'a> {
    #[inline(always)]
    fn felt(&mut self) -> BaseField {
        let Some((low, &top)) = self.rest.split_first_chunk::<4>().and_then(|(low, after)| Some((low, after.first()?))) else {
            self.good = false;
            return BaseField::from_u32_unchecked(0);
        };
        // The five bytes as one number, the first byte lowest.
        let five = u32::from_le_bytes(*low) as u64 | (top as u64) << 32;
        // A byte's top bit says that another follows: the last byte is the first without it.
        let stop = !five & 0x80_8080_8080;
        let last = stop.trailing_zeros() >> 3;
        // Seven bits from each byte, low bits first; of those, the bits of the integer's own bytes.
        let all = (five & 0x7f)
            | ((five >> 1) & 0x3f80)
            | ((five >> 2) & 0x1f_c000)
            | ((five >> 3) & 0x0fe0_0000)
            | ((five >> 4) & 0x7_f000_0000);
        let value = all & ((0x80u64 << (7 * last)) - 1);
        // Written as it must be: one of the five bytes is the last; that byte is not zero unless
        // it is the only one, or one byte fewer would have done; and the value is below P, which
        // also says that a fifth byte holds no more than the bits a field element has left.
        let ended = stop != 0;
        let shortest = (last == 0) | (value >> (7 * last) != 0);
        self.good &= ended & shortest & (value < P as u64);
        // When none of the five bytes is the last, the element is not written as it must be and
        // what follows is not read as anything; five bytes on is as good a place as any.
        match self.rest.get(last.min(4) as usize + 1..) {
            Some(rest) => self.rest = rest,
            None => self.good = false,
        }
        BaseField::from_u32_unchecked(value as u32)
    }

    /// The bytes left, if every element read was written as it must be.
    fn end(self) -> Result<&'a [u8], VerifyError> {
        if self.good {
            Ok(self.rest)
        } else {
            Err(VerifyError::Malformed)
        }
    }
}
