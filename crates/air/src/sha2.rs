//! SHA-2 compression as an AIR over M31, written once for SHA-512 and SHA-256 (`Sha2`).
//!
//! PROTOTYPE. One compression of one padded block, starting from the IV. Used by `seed` (a
//! statement about the SHA-512 of a secret); the SHA-256 parameters are here so that the same
//! rules can later replace Poseidon2 in the other statements. Nobody has reviewed this AIR.
//!
//! Layout: ONE WORD PER ROW, its bits in columns, three rows per round ("step"):
//!
//!   row 3s      W(s): the message word W_{s-4}                     (steps 4 ..)
//!   row 3s + 1  E(s): the working variable e after round s - 4     (steps 0 .. 3 hold h, g, f, e of the IV)
//!   row 3s + 2  A(s): the working variable a after round s - 4     (steps 0 .. 3 hold d, c, b, a of the IV)
//!
//! With that, b, c, d are the `a` of one, two and three steps back and f, g, h the `e` of one, two
//! and three steps back, so a round is two additions:
//!
//!   E(s) = A(s-4) + E(s-4) + Σ1(E(s-1)) + Ch(E(s-1), E(s-2), E(s-3)) + K_{s-4} + W_{s-4}
//!   A(s) = E(s) - A(s-4) + Σ0(A(s-1)) + Maj(A(s-1), A(s-2), A(s-3))
//!   W_t  = σ1(W_{t-2}) + W_{t-7} + σ0(W_{t-15}) + W_{t-16}                      (t >= 16)
//!
//! After the last step come four output rows O(j): the digest word 3 - j, that is, IV + A.
//! Only the first four digest words are computed; the `seed` statement uses no other.
//!
//! Every row carries its word twice, as bits and as limbs (22 + 21 + 21 bits for SHA-512,
//! 16 + 16 for SHA-256: sums of a few limbs stay far below the field size), and four more words
//! as limbs, which EVERY row computes from its own bits and those of the rows three and six back:
//! Σ0 + Maj, Σ1 + Ch, σ0 and σ1. Each addition reads the ones it needs at a fixed distance. So
//! the bit columns are read at three rows only, and the far-away terms (d, h, W_{t-7}, W_{t-16})
//! travel through the three limb columns. That keeps down what the verifier pays for most: values
//! sampled at the out-of-domain point.
//!
//! Degree: Stwo's lifted protocol takes constraints of degree 3 at most. XOR of three bits and
//! Maj are already degree 3, so the rules that define the four computed words cannot be switched
//! off with a selector. Every other rule is linear or a bit check and is switched on only where
//! it applies. See "Rows that only blind" below for what that means for hiding.
//!
//! The constants (IV, K, the block's fixed words) never appear in a constraint: they sit in the
//! preprocessed columns, whose Merkle root the verifier pins. The constraint code only knows the
//! rotation amounts.
//!
//! Rows that only blind. Rows past the output rows hold no computation: every rule that can be
//! switched off is off there, and the prover fills them with random field elements (not bits).
//! The four computed words cannot be switched off, so each has a companion column `mask` and its
//! rule reads `word = f(bits) + deep * mask`, where `deep` is 1 on the blinding rows that read no
//! row of the computation. On those rows the computed word is therefore random too, and the mask
//! is whatever makes the rule hold; on every other row the mask is free and random. So on a deep
//! row every column but the masks holds its own random value, and a mask column has its own on
//! every other row.
//!
//! Free columns. Eight more columns are random on every row. Each has one rule, which holds
//! whatever the column holds: `bits_on * deep * free = 0`, two selectors that are never both on.
//! Divided by the vanishing polynomial of the trace domain it is a fixed polynomial times the
//! free column, so the composition polynomial carries a random polynomial of its own; so does
//! the polynomial FRI folds, which takes in every column; and every leaf of the trace tree
//! hashes eight values nobody else knows. In the composition polynomial that random polynomial
//! is there to hide how it splits into the two halves that are committed. It does not hide its
//! value at a query, where the free columns are opened too.
//!
//! The composition polynomial at a query. A proof opens it there, and its value depends on the
//! columns at the query moved by the offsets the rules read, which are not opened. What hides
//! it is the bit columns three rows back. `aux_words` reads them in Maj and Ch only, and both
//! are affine in them: a bit three rows back enters each once, times a factor that the bits of
//! the other two rows fix. The six rules they enter take six consecutive powers of the random
//! coefficient. So those 64 values, random and opened nowhere, mask the four field elements a
//! proof shows per query: the map from the 64 to the four is affine and onto, but for a
//! negligible set of the opened values and of the random coefficient. That is for a query with
//! no other query exactly three rows away, forward or back. For one that has, the limb columns
//! must hide the five more values each is read at, and the rows with no word (260 of the 2^9:
//! the deep rows and 18 more, which `witness` fills at random too) have room for that with up
//! to 39 queries, and with 40 unless every query has another three rows away. Written down on
//! 31 December 2026; before that, these comments gave the free columns as what hides that
//! value.
//!
//! How many blinding rows and free columns are enough is a count (`blinding_rows`,
//! `free_columns_cover`), as in the other statements with a secret. A count is not a proof,
//! and neither is the argument above: no cryptographer has reviewed it.
use alloc::vec;
use alloc::vec::Vec;
use core::ops::{Add, Mul, Sub};

use stwo::core::fields::m31::BaseField;
use stwo::core::fri::FriConfig;

/// The parameters of a SHA-2 function with one block of sixteen words.
pub struct Sha2 {
    pub word_bits: usize,
    pub rounds: usize,
    /// Widths of the limbs a word is split into, lowest first. They add up to `word_bits`.
    pub limbs: &'static [usize],
    /// Rotations of Σ0 and Σ1.
    pub big_sigma0: [usize; 3],
    pub big_sigma1: [usize; 3],
    /// Two rotations and a shift, for σ0 and σ1.
    pub small_sigma0: [usize; 3],
    pub small_sigma1: [usize; 3],
    pub k: &'static [u64],
    pub iv: [u64; 8],
}

pub const SHA512: Sha2 = Sha2 {
    word_bits: 64,
    rounds: 80,
    limbs: &[22, 21, 21],
    big_sigma0: [28, 34, 39],
    big_sigma1: [14, 18, 41],
    small_sigma0: [1, 8, 7],
    small_sigma1: [19, 61, 6],
    k: &K512,
    iv: IV512,
};

pub const SHA256: Sha2 = Sha2 {
    word_bits: 32,
    rounds: 64,
    limbs: &[16, 16],
    big_sigma0: [2, 13, 22],
    big_sigma1: [6, 11, 25],
    small_sigma0: [7, 18, 3],
    small_sigma1: [17, 19, 10],
    k: &K256,
    iv: IV256,
};

// The constants, from their definition (FIPS 180-4): the first bits of the fractional parts of
// the cube roots (K) and square roots (IV) of the first primes. `tests/sha2.rs` holds the whole
// function against the `sha2` crate.
pub const K512: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

pub const K256: [u64; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub const IV512: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

pub const IV256: [u64; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// What the rules are computed over: field elements when generating the trace, row values on the
/// evaluation domain when proving, extension-field values at the verifier's sample point.
pub trait Val:
    Clone + Add<Output = Self> + Sub<Output = Self> + Mul<Output = Self> + Mul<BaseField, Output = Self> + From<BaseField>
{
}
impl<T> Val for T where
    T: Clone + Add<Output = T> + Sub<Output = T> + Mul<Output = T> + Mul<BaseField, Output = T> + From<BaseField>
{
}

/// The rules, by name: what `Row::constrain` is told, so that a test can say which one a bad trace
/// breaks. The verifier ignores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// A bit column holds 0 or 1.
    Bit,
    /// A carry column holds 0 or 1.
    CarryBit,
    /// The limbs of a row are its bits.
    Limb,
    /// Σ0 + Maj, Σ1 + Ch, σ0 and σ1 of a row's bits.
    AuxA,
    AuxE,
    Sigma0,
    Sigma1,
    /// The two additions of a round and the one of the message schedule.
    UpdateE,
    UpdateA,
    Schedule,
    /// A word that the statement fixes: the IV and the public words of the block.
    Fixed,
    /// A digest word is the IV plus the final state.
    OutputAdd,
    /// The public bits of a digest word.
    OutputPublic,
    /// A free column times two selectors that are never both on. It holds on every row whatever
    /// the column holds; it is there for what it adds to the composition polynomial.
    Blind,
}

/// One trace row as the rules read it. `constraints` runs over every implementation (the prover's
/// framework, the verifier's sample point and the plain checker of the tests), so they cannot
/// drift apart.
pub trait Row {
    type F: Val;
    /// The next trace column, at this row plus each of `offsets`.
    fn next<const N: usize>(&mut self, offsets: [isize; N]) -> [Self::F; N];
    /// The next preprocessed column, at this row.
    fn fixed(&mut self) -> Self::F;
    /// `c` must be zero on every row.
    fn constrain(&mut self, rule: Rule, c: Self::F);
    /// A product of two row values (the verifier sends these through one shared function).
    fn mul(a: Self::F, b: Self::F) -> Self::F {
        a * b
    }
}

/// Rows per step: W, E, A.
pub const STRIDE: usize = 3;
/// The rows a column is read at, relative to the row a rule is on. One step back is three rows.
/// Bits: this word and, for Maj and Ch, the same variable one and two steps back.
pub const BIT_OFFSETS: [isize; 3] = [0, -3, -6];
/// Limbs of the row's word: itself; the row before (W for an E row, E for an A row); A and E four
/// steps back as an E row sees them (-11, -12; an A row and an output row find A at -12); and the
/// message words 7 and 16 steps back.
pub const WORD_OFFSETS: [isize; 6] = [0, -1, -11, -12, -21, -48];
/// The four computed words, in column order: where each is defined and where it is used.
pub const AUX_OFFSETS: [[isize; 2]; 4] = [[0, -3], [0, -3], [0, -45], [0, -6]];
pub const AUX_RULES: [Rule; 4] = [Rule::AuxA, Rule::AuxE, Rule::Sigma0, Rule::Sigma1];
/// Carry bits per limb: an E row adds six terms, so its carries go up to 5.
pub const CARRY_BITS: usize = 3;
/// Columns that are random on every row; the only rule on them holds for any value.
pub const N_FREE: usize = 8;
/// Selectors among the preprocessed columns; the limbs of the row's constant follow them.
pub const N_SELECTORS: usize = 10;
/// Output rows: the first four words of the digest.
pub const N_OUTPUTS: usize = 4;

/// The padded block: its first `free` words are private, the rest are public and fixed.
#[derive(Clone, Copy, Debug)]
pub struct Block {
    pub free: usize,
    pub fixed: [u64; 16],
}

/// What a statement makes public of the digest. Output row `j` holds digest word `3 - j`.
pub struct Outputs<'a> {
    /// By output row: the bits of its word that stay private.
    pub hidden: [u64; N_OUTPUTS],
    /// By output row, then by limb: the word's limbs, with zeros at its private bits.
    pub public: &'a [BaseField],
}

impl Sha2 {
    pub const fn n_limbs(&self) -> usize {
        self.limbs.len()
    }

    /// Four steps for the IV, then one per round.
    pub const fn steps(&self) -> usize {
        4 + self.rounds
    }

    pub const fn row_w(&self, step: usize) -> usize {
        STRIDE * step
    }

    pub const fn row_e(&self, step: usize) -> usize {
        STRIDE * step + 1
    }

    pub const fn row_a(&self, step: usize) -> usize {
        STRIDE * step + 2
    }

    /// Output row `j`: where A would be `j` steps after the last one.
    pub const fn row_out(&self, j: usize) -> usize {
        self.row_a(self.steps() + j)
    }

    /// The first row that reads no row of the computation: six past the last output row.
    pub const fn first_deep_row(&self) -> usize {
        self.row_out(N_OUTPUTS - 1) + 1 + 6
    }

    /// Blinding rows of a trace of 2^`log_n_rows` rows.
    pub const fn deep_rows(&self, log_n_rows: u32) -> usize {
        (1usize << log_n_rows).saturating_sub(self.first_deep_row())
    }

    /// Trace columns: the bits; the word, the four computed words and their four masks as limbs;
    /// the carry bits; the free columns.
    pub const fn n_columns(&self) -> usize {
        self.word_bits + (9 + CARRY_BITS) * self.n_limbs() + N_FREE
    }

    /// Preprocessed columns: the selectors and the limbs of the row's constant.
    pub const fn n_fixed(&self) -> usize {
        N_SELECTORS + self.n_limbs()
    }

    /// One per bit, per carry bit, per limb of the word, of the four computed words, of the three
    /// additions, of the fixed words and of the two output rules, and per free column.
    pub const fn n_constraints(&self) -> usize {
        self.word_bits + (11 + CARRY_BITS) * self.n_limbs() + N_FREE
    }

    /// Rows a trace column is read at: what a proof carries of it at the sample point.
    pub const fn samples(&self, column: usize) -> usize {
        let (w, nl) = (self.word_bits, self.n_limbs());
        if column < w {
            BIT_OFFSETS.len()
        } else if column < w + nl {
            WORD_OFFSETS.len()
        } else if column < w + 5 * nl {
            2
        } else {
            1
        }
    }

    pub const fn word_mask(&self) -> u64 {
        if self.word_bits == 64 {
            u64::MAX
        } else {
            (1 << self.word_bits) - 1
        }
    }

    fn rotr(&self, x: u64, n: usize) -> u64 {
        ((x >> n) | (x << (self.word_bits - n))) & self.word_mask()
    }

    pub fn big_sigma(&self, r: &[usize; 3], x: u64) -> u64 {
        self.rotr(x, r[0]) ^ self.rotr(x, r[1]) ^ self.rotr(x, r[2])
    }

    pub fn small_sigma(&self, r: &[usize; 3], x: u64) -> u64 {
        self.rotr(x, r[0]) ^ self.rotr(x, r[1]) ^ (x >> r[2])
    }

    /// The limbs of a word, lowest first.
    pub fn limbs_of(&self, x: u64) -> Vec<u64> {
        let mut at = 0;
        self.limbs
            .iter()
            .map(|&width| {
                let limb = (x >> at) & ((1 << width) - 1);
                at += width;
                limb
            })
            .collect()
    }

    /// The block of a message of `words` whole words (13 at most): the message, a one bit, zeros
    /// and the length in bits.
    pub fn padded(&self, words: usize) -> Block {
        assert!(words <= 13);
        let mut fixed = [0u64; 16];
        fixed[words] = 1 << (self.word_bits - 1);
        fixed[15] = (words * self.word_bits) as u64;
        Block { free: words, fixed }
    }
}

fn zero<F: Val>() -> F {
    F::from(BaseField::from(0))
}

fn double<F: Val>(v: F) -> F {
    v.clone() + v
}

/// For each limb, the sum of 2^i times bit i of the limb: the limbs of a word given by its bits.
pub fn limb_sums<F: Val>(p: &Sha2, bits: &[F]) -> Vec<F> {
    let mut at = 0;
    p.limbs
        .iter()
        .map(|&width| {
            let mut sum = zero::<F>();
            for i in 0..width {
                sum = sum + bits[at + i].clone() * BaseField::from(1u32 << i);
            }
            at += width;
            sum
        })
        .collect()
}

/// The four words every row computes, as limbs, from its bits `x` and the bits `y` and `z` of the
/// rows three and six back: Σ0(x) + Maj(x, y, z), Σ1(x) + Ch(x, y, z), σ0(x) and σ1(x). Bit j of
/// a rotation by n is bit j + n of the word. Degree 3 in the bits; on bits, the usual functions.
pub fn aux_words<F: Val>(p: &Sha2, mul: fn(F, F) -> F, x: &[F], y: &[F], z: &[F]) -> [Vec<F>; 4] {
    let w = p.word_bits;
    // a xor b = a + b - 2ab.
    let xor = |a: F, b: F| {
        let ab = mul(a.clone(), b.clone());
        a + b - double(ab)
    };
    let rot3 = |r: &[usize; 3], j: usize| xor(xor(x[(j + r[0]) % w].clone(), x[(j + r[1]) % w].clone()), x[(j + r[2]) % w].clone());
    let shifted = |r: &[usize; 3], j: usize| {
        let two = xor(x[(j + r[0]) % w].clone(), x[(j + r[1]) % w].clone());
        if j + r[2] < w {
            xor(two, x[j + r[2]].clone())
        } else {
            two
        }
    };
    let mut bits: [Vec<F>; 4] = core::array::from_fn(|_| Vec::with_capacity(w));
    for j in 0..w {
        // Maj(x, y, z) = xy + z(x + y - 2xy); Ch(x, y, z) = z + x(y - z).
        let xy = mul(x[j].clone(), y[j].clone());
        let maj = xy.clone() + mul(z[j].clone(), x[j].clone() + y[j].clone() - double(xy));
        let ch = z[j].clone() + mul(x[j].clone(), y[j].clone() - z[j].clone());
        bits[0].push(rot3(&p.big_sigma0, j) + maj);
        bits[1].push(rot3(&p.big_sigma1, j) + ch);
        bits[2].push(shifted(&p.small_sigma0, j));
        bits[3].push(shifted(&p.small_sigma1, j));
    }
    bits.map(|b| limb_sums(p, &b))
}

/// Reads one row and states every rule on it. Column order: the bits, the word's limbs, the four
/// computed words, their masks, the carry bits (three per limb), the free columns.
pub fn constraints<R: Row>(p: &Sha2, row: &mut R, out: &Outputs) {
    let (w, nl) = (p.word_bits, p.n_limbs());
    // Selectors. `bits_on`: rows that hold a word. `upd_e`, `upd_a`, `upd_w`: rows that are the
    // result of an addition. `fix`: rows whose word is the row's constant. `deep`: blinding rows
    // that read no row of the computation. `outs`: one per output row.
    let bits_on = row.fixed();
    let upd_e = row.fixed();
    let upd_a = row.fixed();
    let upd_w = row.fixed();
    let fix = row.fixed();
    let deep = row.fixed();
    let outs: [R::F; N_OUTPUTS] = core::array::from_fn(|_| row.fixed());
    // The row's constant: the IV on the first steps and on the output rows, K on the later E rows,
    // the public words of the block on their W rows.
    let constant: Vec<R::F> = (0..nl).map(|_| row.fixed()).collect();

    let bits: Vec<[R::F; 3]> = (0..w).map(|_| row.next(BIT_OFFSETS)).collect();
    let word: Vec<[R::F; 6]> = (0..nl).map(|_| row.next(WORD_OFFSETS)).collect();
    let aux: [Vec<[R::F; 2]>; 4] = AUX_OFFSETS.map(|offsets| (0..nl).map(|_| row.next(offsets)).collect());
    let masks: Vec<R::F> = (0..4 * nl).map(|_| row.next([0])[0].clone()).collect();
    let carries: Vec<[R::F; CARRY_BITS]> = (0..nl).map(|_| core::array::from_fn(|_| row.next([0])[0].clone())).collect();
    let free: Vec<R::F> = (0..N_FREE).map(|_| row.next([0])[0].clone()).collect();

    let one = || R::F::from(BaseField::from(1));
    let is_bit = |row: &mut R, rule: Rule, on: &R::F, v: &R::F| {
        row.constrain(rule, R::mul(on.clone(), R::mul(v.clone(), v.clone()) - v.clone()));
    };
    for b in &bits {
        is_bit(row, Rule::Bit, &bits_on, &b[0]);
    }
    for k in carries.iter().flatten() {
        is_bit(row, Rule::CarryBit, &bits_on, k);
    }

    let x: Vec<R::F> = bits.iter().map(|b| b[0].clone()).collect();
    let y: Vec<R::F> = bits.iter().map(|b| b[1].clone()).collect();
    let z: Vec<R::F> = bits.iter().map(|b| b[2].clone()).collect();
    for (l, limb) in limb_sums(p, &x).into_iter().enumerate() {
        row.constrain(Rule::Limb, R::mul(bits_on.clone(), word[l][0].clone() - limb));
    }

    // The computed words, on every row; on a deep row, plus the mask.
    for (k, computed) in aux_words(p, R::mul, &x, &y, &z).into_iter().enumerate() {
        for (l, limb) in computed.into_iter().enumerate() {
            row.constrain(AUX_RULES[k], aux[k][l][0].clone() - limb - R::mul(deep.clone(), masks[k * nl + l].clone()));
        }
    }

    // Carries as numbers: 0..7 where six terms are added, 0..3 otherwise. An addition is checked
    // limb by limb: result + 2^width * carry = terms + carry of the limb below. Every term is
    // below 2^23, so the equation holds in the field only if it holds over the integers.
    let carry3: Vec<R::F> = carries.iter().map(|k| k[0].clone() + double(k[1].clone()) + double(double(k[2].clone()))).collect();
    let carry2: Vec<R::F> = carries.iter().map(|k| k[0].clone() + double(k[1].clone())).collect();
    let radix = |l: usize| BaseField::from(1u32 << p.limbs[l]);

    // E(s) = A(s-4) + E(s-4) + (Σ1 + Ch)(E(s-1)) + K + W.
    for l in 0..nl {
        let mut c = word[l][0].clone() + carry3[l].clone() * radix(l)
            - word[l][2].clone()
            - word[l][3].clone()
            - aux[1][l][1].clone()
            - constant[l].clone()
            - word[l][1].clone();
        if l > 0 {
            c = c - carry3[l - 1].clone();
        }
        row.constrain(Rule::UpdateE, R::mul(upd_e.clone(), c));
    }
    // A(s) + A(s-4) = E(s) + (Σ0 + Maj)(A(s-1)), with a carry from -1 to 2 (stored plus one).
    for l in 0..nl {
        let mut c = word[l][0].clone() + word[l][3].clone() + (carry2[l].clone() - one()) * radix(l)
            - word[l][1].clone()
            - aux[0][l][1].clone();
        if l > 0 {
            c = c - (carry2[l - 1].clone() - one());
        }
        row.constrain(Rule::UpdateA, R::mul(upd_a.clone(), c));
    }
    // W_t = σ1(W_{t-2}) + W_{t-7} + σ0(W_{t-15}) + W_{t-16}.
    for l in 0..nl {
        let mut c = word[l][0].clone() + carry2[l].clone() * radix(l)
            - aux[3][l][1].clone()
            - word[l][4].clone()
            - aux[2][l][1].clone()
            - word[l][5].clone();
        if l > 0 {
            c = c - carry2[l - 1].clone();
        }
        row.constrain(Rule::Schedule, R::mul(upd_w.clone(), c));
    }
    for l in 0..nl {
        row.constrain(Rule::Fixed, R::mul(fix.clone(), word[l][0].clone() - constant[l].clone()));
    }

    // Output row j: its word is A four steps back plus the IV (the row's constant), and it shows
    // the statement's public limbs once its private bits are taken out.
    let is_out = outs.iter().skip(1).fold(outs[0].clone(), |sum, o| sum + o.clone());
    for l in 0..nl {
        let mut c = word[l][0].clone() + carries[l][0].clone() * radix(l) - word[l][3].clone() - constant[l].clone();
        if l > 0 {
            c = c - carries[l - 1][0].clone();
        }
        row.constrain(Rule::OutputAdd, R::mul(is_out.clone(), c));
    }
    let mut at = 0;
    for l in 0..nl {
        let mut c = R::mul(is_out.clone(), word[l][0].clone());
        for j in 0..N_OUTPUTS {
            let mut shown = R::F::from(out.public[j * nl + l]);
            for i in 0..p.limbs[l] {
                if out.hidden[j] >> (at + i) & 1 == 1 {
                    shown = shown + bits[at + i][0].clone() * BaseField::from(1u32 << i);
                }
            }
            c = c - R::mul(outs[j].clone(), shown);
        }
        row.constrain(Rule::OutputPublic, c);
        at += p.limbs[l];
    }

    // No row holds a word and is deep, so this product is zero on every row for any `free`.
    let never = R::mul(bits_on, deep);
    for f in free {
        row.constrain(Rule::Blind, R::mul(never.clone(), f));
    }
}

/// The preprocessed columns, by row, in the order `constraints` reads them. Their Merkle root is
/// the verification key: it fixes the layout, the IV, K and the public words of `block`.
pub fn fixed_columns(p: &Sha2, log_n_rows: u32, block: &Block) -> Vec<Vec<BaseField>> {
    let n = 1usize << log_n_rows;
    assert!(p.first_deep_row() <= n && block.free <= 16);
    let nl = p.n_limbs();
    let mut columns = vec![vec![BaseField::from(0); n]; p.n_fixed()];
    let one = BaseField::from(1);
    let (bits_on, upd_e, upd_a, upd_w, fix, deep, outs, constant) = (0, 1, 2, 3, 4, 5, 6, N_SELECTORS);
    let set_constant = |columns: &mut Vec<Vec<BaseField>>, row: usize, value: u64| {
        for (l, limb) in p.limbs_of(value).into_iter().enumerate() {
            columns[constant + l][row] = BaseField::from(limb as u32);
        }
    };
    debug_assert_eq!(constant + nl, p.n_fixed());
    for s in 0..p.steps() {
        let (w, e, a) = (p.row_w(s), p.row_e(s), p.row_a(s));
        columns[bits_on][e] = one;
        columns[bits_on][a] = one;
        if s < 4 {
            // h, g, f, e and d, c, b, a of the IV.
            columns[fix][e] = one;
            columns[fix][a] = one;
            set_constant(&mut columns, e, p.iv[7 - s]);
            set_constant(&mut columns, a, p.iv[3 - s]);
            continue;
        }
        let t = s - 4;
        columns[bits_on][w] = one;
        columns[upd_e][e] = one;
        columns[upd_a][a] = one;
        set_constant(&mut columns, e, p.k[t]);
        if t >= 16 {
            columns[upd_w][w] = one;
        } else if t >= block.free {
            columns[fix][w] = one;
            set_constant(&mut columns, w, block.fixed[t]);
        }
    }
    for j in 0..N_OUTPUTS {
        let row = p.row_out(j);
        columns[bits_on][row] = one;
        columns[outs + j][row] = one;
        set_constant(&mut columns, row, p.iv[N_OUTPUTS - 1 - j]);
    }
    for row in p.first_deep_row()..n {
        columns[deep][row] = one;
    }
    columns
}

/// A trace, row by row (`cells[row * n_columns + column]`), and the digest it computes.
pub struct Witness {
    pub cells: Vec<BaseField>,
    pub digest: [u64; 8],
}

/// The trace of one compression of `block` from the IV, in 2^`log_n_rows` rows. `random` gives a
/// uniform field element: it fills every cell that no rule fixes.
pub fn witness<E>(
    p: &Sha2,
    log_n_rows: u32,
    block: &[u64; 16],
    random: &mut impl FnMut() -> Result<BaseField, E>,
) -> Result<Witness, E> {
    let n = 1usize << log_n_rows;
    assert!(p.first_deep_row() <= n);
    let (w, nl, nc, mask, steps) = (p.word_bits, p.n_limbs(), p.n_columns(), p.word_mask(), p.steps());
    let add = |terms: &[u64]| terms.iter().fold(0u64, |sum, t| sum.wrapping_add(*t)) & mask;

    // The computation, on integers.
    let mut a = vec![0u64; steps];
    let mut e = vec![0u64; steps];
    let mut m = vec![0u64; p.rounds];
    for s in 0..4 {
        a[s] = p.iv[3 - s];
        e[s] = p.iv[7 - s];
    }
    m[..16].copy_from_slice(block);
    for t in 16..p.rounds {
        m[t] = add(&[p.small_sigma(&p.small_sigma1, m[t - 2]), m[t - 7], p.small_sigma(&p.small_sigma0, m[t - 15]), m[t - 16]]);
    }
    let ch = |x: u64, y: u64, z: u64| (x & y) ^ (!x & z & mask);
    let maj = |x: u64, y: u64, z: u64| (x & y) ^ (x & z) ^ (y & z);
    for s in 4..steps {
        e[s] = add(&[a[s - 4], e[s - 4], p.big_sigma(&p.big_sigma1, e[s - 1]), ch(e[s - 1], e[s - 2], e[s - 3]), p.k[s - 4], m[s - 4]]);
        a[s] = add(&[e[s], a[s - 4].wrapping_neg(), p.big_sigma(&p.big_sigma0, a[s - 1]), maj(a[s - 1], a[s - 2], a[s - 3])]);
    }
    let digest: [u64; 8] = core::array::from_fn(|i| {
        if i < 4 {
            add(&[p.iv[i], a[steps - 1 - i]])
        } else {
            add(&[p.iv[i], e[steps + 3 - i]])
        }
    });

    // The rows that hold a word: its bits, its limbs and the carries of the addition it results
    // from. A carry is what is left of (terms + carry below - result) / 2^width, limb by limb;
    // `base` is added before it is stored (1 on A rows, whose carries start at -1).
    let mut cells = vec![BaseField::from(0); n * nc];
    let mut holds_word = vec![false; n];
    let mut put = |row: usize, value: u64, plus: &[u64], minus: &[u64], base: i64| {
        holds_word[row] = true;
        let at = row * nc;
        for j in 0..w {
            cells[at + j] = BaseField::from((value >> j & 1) as u32);
        }
        let limbs = |x: &u64| p.limbs_of(*x);
        let (result, plus, minus): (_, Vec<_>, Vec<_>) = (p.limbs_of(value), plus.iter().map(limbs).collect(), minus.iter().map(limbs).collect());
        let mut carry = 0i64;
        for l in 0..nl {
            cells[at + w + l] = BaseField::from(result[l] as u32);
            if plus.is_empty() {
                continue;
            }
            let sum = plus.iter().map(|t| t[l] as i64).sum::<i64>() - minus.iter().map(|t| t[l] as i64).sum::<i64>() + carry - result[l] as i64;
            assert_eq!(sum & ((1 << p.limbs[l]) - 1), 0, "the addition on row {row} does not hold");
            carry = sum >> p.limbs[l];
            let stored = carry + base;
            assert!((0..1 << CARRY_BITS).contains(&stored));
            for i in 0..CARRY_BITS {
                cells[at + w + 9 * nl + CARRY_BITS * l + i] = BaseField::from((stored >> i & 1) as u32);
            }
        }
    };
    for s in 0..steps {
        if s < 4 {
            put(p.row_e(s), e[s], &[], &[], 0);
            put(p.row_a(s), a[s], &[], &[], 0);
            continue;
        }
        let t = s - 4;
        if t < 16 {
            put(p.row_w(s), m[t], &[], &[], 0);
        } else {
            put(p.row_w(s), m[t], &[p.small_sigma(&p.small_sigma1, m[t - 2]), m[t - 7], p.small_sigma(&p.small_sigma0, m[t - 15]), m[t - 16]], &[], 0);
        }
        put(p.row_e(s), e[s], &[a[s - 4], e[s - 4], p.big_sigma(&p.big_sigma1, e[s - 1]), ch(e[s - 1], e[s - 2], e[s - 3]), p.k[t], m[t]], &[], 0);
        put(p.row_a(s), a[s], &[e[s], p.big_sigma(&p.big_sigma0, a[s - 1]), maj(a[s - 1], a[s - 2], a[s - 3])], &[a[s - 4]], 1);
    }
    for j in 0..N_OUTPUTS {
        put(p.row_out(j), digest[N_OUTPUTS - 1 - j], &[a[steps - 4 + j], p.iv[N_OUTPUTS - 1 - j]], &[], 0);
    }

    // Everything no rule fixes is random: bits, limbs and carries on the rows that hold no word,
    // masks and free columns on every row.
    let first_mask = w + 5 * nl;
    for row in 0..n {
        let at = row * nc;
        for column in 0..nc {
            let word_part = column < w + nl || (w + 9 * nl..w + (9 + CARRY_BITS) * nl).contains(&column);
            let mask_or_free = (first_mask..w + 9 * nl).contains(&column) || column >= w + (9 + CARRY_BITS) * nl;
            if (word_part && !holds_word[row]) || mask_or_free {
                cells[at + column] = random()?;
            }
        }
    }

    // The four computed words, on every row; on a deep row, plus the mask.
    let bits_of = |cells: &[BaseField], row: usize| cells[row * nc..row * nc + w].to_vec();
    for row in 0..n {
        let computed = aux_words(p, |a, b| a * b, &bits_of(&cells, row), &bits_of(&cells, (row + n - 3) % n), &bits_of(&cells, (row + n - 6) % n));
        for (k, limbs) in computed.into_iter().enumerate() {
            for (l, limb) in limbs.into_iter().enumerate() {
                let masked = if row >= p.first_deep_row() { cells[row * nc + first_mask + k * nl + l] } else { BaseField::from(0) };
                cells[row * nc + w + nl + k * nl + l] = limb + masked;
            }
        }
    }
    Ok(Witness { cells, digest })
}

/// A row of a trace given as plain cells, for `violations`.
struct PlainRow<'a> {
    cells: &'a [BaseField],
    fixed: &'a [Vec<BaseField>],
    n_columns: usize,
    row: usize,
    next_column: usize,
    next_fixed: usize,
    broken: Vec<Rule>,
}

impl Row for PlainRow<'_> {
    type F = BaseField;
    fn next<const N: usize>(&mut self, offsets: [isize; N]) -> [BaseField; N] {
        let n = (self.cells.len() / self.n_columns) as isize;
        let column = self.next_column;
        self.next_column += 1;
        offsets.map(|o| self.cells[(self.row as isize + o).rem_euclid(n) as usize * self.n_columns + column])
    }
    fn fixed(&mut self) -> BaseField {
        self.next_fixed += 1;
        self.fixed[self.next_fixed - 1][self.row]
    }
    fn constrain(&mut self, rule: Rule, c: BaseField) {
        if c != BaseField::from(0) {
            self.broken.push(rule);
        }
    }
}

/// The rules a trace breaks, row by row: `(row, rule)` for each. Empty for a valid trace. This is
/// the same `constraints` the prover and the verifier run, on the trace's own rows.
pub fn violations(p: &Sha2, cells: &[BaseField], fixed: &[Vec<BaseField>], out: &Outputs) -> Vec<(usize, Rule)> {
    violations_on(p, cells, fixed, out, 0..cells.len() / p.n_columns())
}

/// `violations`, looking at `rows` only.
pub fn violations_on(
    p: &Sha2,
    cells: &[BaseField],
    fixed: &[Vec<BaseField>],
    out: &Outputs,
    rows: impl IntoIterator<Item = usize>,
) -> Vec<(usize, Rule)> {
    let n_columns = p.n_columns();
    let mut found = Vec::new();
    for row in rows {
        let mut plain = PlainRow { cells, fixed, n_columns, row, next_column: 0, next_fixed: 0, broken: Vec::new() };
        constraints(p, &mut plain, out);
        debug_assert!(plain.next_column == n_columns && plain.next_fixed == p.n_fixed());
        found.extend(plain.broken.into_iter().map(|rule| (row, rule)));
    }
    found
}

/// What a proof shows besides the trace columns, in base-field elements: the eight columns of the
/// composition polynomial at every query and at the sample point, and, inside FRI, the values
/// that complete each fold and the last layer. An upper bound, as in `preimage::values_shown`.
pub fn other_values_shown(fri: &FriConfig, log_n_rows: u32) -> usize {
    const EXT: usize = 4;
    let composition = 8 * fri.n_queries + EXT * 8;
    let folds = log_n_rows.saturating_sub(fri.log_last_layer_degree_bound).div_ceil(fri.fold_step) as usize;
    let in_fri = fri.n_queries * folds * ((1usize << fri.fold_step) - 1) + (1usize << fri.log_last_layer_degree_bound);
    composition + EXT * in_fri
}

/// Blinding rows asked of a proof made with `fri`: a count, not a proof. A proof opens of a column
/// one base-field value per query and four per row it is sampled at; the limb columns of the
/// word, sampled at six rows, are read the most. On a deep row every column but the masks holds
/// its own random value, so a column needs as many deep rows as values are opened of it. One more
/// row is asked for: with exactly as many, the values can fail to be independent. (A mask column
/// has its own random value on the rows that are not deep, of which there are always more.)
/// This counts what is opened. A proof also shows the composition polynomial at each query,
/// which depends on the columns at the query moved by their offsets: what hides that is in the
/// module comment ("The composition polynomial at a query"), and where it falls to the limb
/// columns it asks five rows more for each query that has another exactly three rows away.
pub fn blinding_rows(fri: &FriConfig) -> usize {
    fri.n_queries + 4 * WORD_OFFSETS.len() + 1
}

/// Whether the free columns cover what a proof shows besides the trace columns: the second count.
/// They hold 2^`log_n_rows` random values each. A proof shows `n_queries + 4` values of each, and
/// the rest must be at least what it shows of the composition polynomial and inside FRI
/// (`other_values_shown`). It is a count of dimensions, and it counts more than falls to them: of
/// the composition polynomial what falls to them is the split into its two halves, not its value
/// at a query (module comment, "The composition polynomial at a query").
pub fn free_columns_cover(fri: &FriConfig, log_n_rows: u32) -> bool {
    let random = N_FREE * ((1usize << log_n_rows) - (fri.n_queries + 4));
    random > other_values_shown(fri, log_n_rows)
}
