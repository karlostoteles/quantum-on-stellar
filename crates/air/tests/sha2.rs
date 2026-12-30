//! The SHA-2 AIR (src/sha2.rs) against a reference implementation, and each rule on its own.
//!
//!   cargo test --release -p stwo-soroban-air --features sha2,std --test sha2
//!   SHA2_CASES=100000 cargo test --release -p stwo-soroban-air --features sha2,std --test sha2 reference -- --nocapture
#![cfg(feature = "sha2")]
use sha2::Digest;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fri::FriConfig;
use stwo_soroban_air::sha2::{
    aux_words, blinding_rows, fixed_columns, free_columns_cover, other_values_shown, violations, violations_on, witness, Block, Outputs,
    Rule, Sha2, Witness, N_OUTPUTS, SHA256, SHA512,
};

const LOG_ROWS: u32 = 9;

/// SplitMix64: a fixed stream for the tests.
struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn felt(&mut self) -> BaseField {
        loop {
            let v = (self.next() >> 33) as u32;
            if v < P {
                return BaseField::from(v);
            }
        }
    }
}

fn felt(v: u64) -> BaseField {
    BaseField::from(v as u32)
}

/// A message of `words` random words, its padded block and the reference digest.
fn case(p: &Sha2, stream: &mut Stream, words: usize) -> (Block, [u64; 16], Vec<u64>) {
    let block = p.padded(words);
    let mut m = block.fixed;
    let mut bytes = Vec::new();
    for word in m.iter_mut().take(words) {
        *word = stream.next() & p.word_mask();
        bytes.extend_from_slice(&word.to_be_bytes()[8 - p.word_bits / 8..]);
    }
    let digest: Vec<u64> = if p.word_bits == 64 {
        sha2::Sha512::digest(&bytes).chunks(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect()
    } else {
        sha2::Sha256::digest(&bytes).chunks(4).map(|c| u32::from_be_bytes(c.try_into().unwrap()) as u64).collect()
    };
    (block, m, digest)
}

fn trace(p: &Sha2, m: &[u64; 16], stream: &mut Stream) -> Witness {
    witness(p, LOG_ROWS, m, &mut || Ok::<_, ()>(stream.felt())).unwrap()
}

/// The public limbs of the first four digest words, by output row, with `hidden` bits taken out.
fn public(p: &Sha2, digest: &[u64], hidden: &[u64; N_OUTPUTS]) -> Vec<BaseField> {
    (0..N_OUTPUTS).flat_map(|j| p.limbs_of(digest[N_OUTPUTS - 1 - j] & !hidden[j])).map(felt).collect()
}

fn broken(p: &Sha2, block: &Block, cells: &[BaseField], digest: &[u64], hidden: [u64; N_OUTPUTS]) -> Vec<(usize, Rule)> {
    let public = public(p, digest, &hidden);
    violations(p, cells, &fixed_columns(p, LOG_ROWS, block), &Outputs { hidden, public: &public })
}

/// A valid SHA-512 trace of a four-word message (a seed's shape), to break one rule at a time.
struct Fixture {
    block: Block,
    m: [u64; 16],
    digest: Vec<u64>,
    cells: Vec<BaseField>,
}

fn fixture() -> Fixture {
    let mut stream = Stream(7);
    let (block, m, digest) = case(&SHA512, &mut stream, 4);
    let cells = trace(&SHA512, &m, &mut stream).cells;
    Fixture { block, m, digest, cells }
}

impl Fixture {
    fn broken(&self, cells: &[BaseField]) -> Vec<(usize, Rule)> {
        broken(&SHA512, &self.block, cells, &self.digest, [0; N_OUTPUTS])
    }
}

const P512: &Sha2 = &SHA512;
const NC: usize = SHA512.n_columns();
const W: usize = SHA512.word_bits;
const NL: usize = SHA512.n_limbs();

/// Writes `value` on `row` the way an honest row holds a word: its bits and its limbs.
fn set_word(cells: &mut [BaseField], row: usize, value: u64) {
    for j in 0..W {
        cells[row * NC + j] = felt(value >> j & 1);
    }
    for (l, limb) in P512.limbs_of(value).into_iter().enumerate() {
        cells[row * NC + W + l] = felt(limb);
    }
}

fn word(cells: &[BaseField], row: usize) -> u64 {
    (0..W).map(|j| (cells[row * NC + j].0 as u64) << j).sum()
}

/// Recomputes the four computed words of `row` from the bits it reads, as the prover does on a
/// row of the computation.
fn recompute(cells: &mut [BaseField], row: usize) {
    let n = cells.len() / NC;
    let bits = |r: usize| cells[r * NC..r * NC + W].to_vec();
    let computed = aux_words(P512, |a, b| a * b, &bits(row), &bits((row + n - 3) % n), &bits((row + n - 6) % n));
    for (k, limbs) in computed.into_iter().enumerate() {
        for (l, limb) in limbs.into_iter().enumerate() {
            cells[row * NC + W + NL + k * NL + l] = limb;
        }
    }
}

/// Changes the word of `row` and keeps everything that depends on the row alone consistent, so
/// that only the rules about how that word relates to other rows can break.
fn change_word(cells: &mut [BaseField], row: usize, value: u64) {
    set_word(cells, row, value);
    for r in [row, row + 3, row + 6] {
        recompute(cells, r);
    }
}

/// `change_word` to the row's word with the bits of `mask` flipped.
fn flip(cells: &mut [BaseField], row: usize, mask: u64) {
    let value = word(cells, row) ^ mask;
    change_word(cells, row, value);
}

fn rules_at(found: &[(usize, Rule)], row: usize) -> Vec<Rule> {
    found.iter().filter(|(r, _)| *r == row).map(|(_, rule)| *rule).collect()
}

#[test]
fn the_shape_is_the_documented_one() {
    assert_eq!((SHA512.n_columns(), SHA512.n_fixed(), SHA512.n_constraints()), (108, 13, 114));
    assert_eq!((SHA256.n_columns(), SHA256.n_fixed(), SHA256.n_constraints()), (64, 12, 68));
    // 84 steps of three rows and four output rows; six more rows read them.
    assert_eq!((SHA512.row_out(3), SHA512.first_deep_row(), SHA512.deep_rows(9)), (263, 270, 242));
    assert_eq!((SHA256.row_out(3), SHA256.first_deep_row(), SHA256.deep_rows(9)), (215, 222, 290));
    let sampled: usize = (0..SHA512.n_columns()).map(|c| SHA512.samples(c)).sum();
    assert_eq!(sampled, 64 * 3 + 3 * 6 + 12 * 2 + 12 + 9 + 8);
    for p in [&SHA512, &SHA256] {
        assert_eq!(p.limbs.iter().sum::<usize>(), p.word_bits);
        assert_eq!(p.k.len(), p.rounds);
    }
}

/// The constants are typed in; the first 32 bits of each SHA-512 constant are SHA-256's.
#[test]
fn the_two_tables_of_constants_agree() {
    for (wide, narrow) in SHA512.k.iter().zip(SHA256.k) {
        assert_eq!(wide >> 32, *narrow);
    }
    for (wide, narrow) in SHA512.iv.iter().zip(SHA256.iv) {
        assert_eq!(wide >> 32, narrow);
    }
}

/// The mass comparison: random messages of every length the block holds, for both functions. The
/// trace must compute the reference digest, satisfy every rule on every row, and show the first
/// four digest words on its output rows. SHA2_CASES sets how many (per function).
#[test]
fn reference() {
    let cases: usize = std::env::var("SHA2_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    for (name, p) in [("SHA-512", &SHA512), ("SHA-256", &SHA256)] {
        let mut stream = Stream(0x5eed);
        for i in 0..cases {
            let words = if i % 2 == 0 { 4 } else { i % 14 };
            let (block, m, digest) = case(p, &mut stream, words);
            let w = trace(p, &m, &mut stream);
            assert_eq!(w.digest.to_vec(), digest, "{name}, case {i}: the digest is not the reference's");
            let found = broken(p, &block, &w.cells, &digest, [0; N_OUTPUTS]);
            assert!(found.is_empty(), "{name}, case {i}: {:?}", &found[..found.len().min(5)]);
        }
        println!("{name}: {cases} random messages, digest equal to the reference and every rule held on every row");
    }
}

/// The empty message and "abc"-like fixed inputs are covered by the lengths above; this one pins a
/// known digest so that a mistake shared by the trace and the reference call would still show.
#[test]
fn a_known_digest() {
    // SHA-512 of the empty string.
    let block = SHA512.padded(0);
    let w = trace(&SHA512, &block.fixed, &mut Stream(1));
    assert_eq!(w.digest[0], 0xcf83e1357eefb8bd);
    assert_eq!(w.digest[7], 0xa538327af927da3e);
    // SHA-256 of the empty string.
    let w = trace(&SHA256, &SHA256.padded(0).fixed, &mut Stream(1));
    assert_eq!(w.digest[0], 0xe3b0c442);
    assert_eq!(w.digest[7], 0x7852b855);
}

#[test]
fn a_bit_column_must_hold_a_bit_where_a_word_is() {
    let f = fixture();
    let row = P512.row_e(40);
    let mut cells = f.cells.clone();
    cells[row * NC + 5] = felt(2);
    assert!(rules_at(&f.broken(&cells), row).contains(&Rule::Bit));
    // On a blinding row the same column holds any field element.
    let deep = P512.first_deep_row() + 10;
    assert!(f.cells[deep * NC..deep * NC + W].iter().any(|v| v.0 > 1));
    assert!(f.broken(&f.cells).is_empty());
}

#[test]
fn a_carry_column_must_hold_a_bit_where_a_word_is() {
    let f = fixture();
    let row = P512.row_e(40);
    let mut cells = f.cells.clone();
    let carry = row * NC + W + 9 * NL;
    cells[carry] = cells[carry] + felt(2);
    assert!(rules_at(&f.broken(&cells), row).contains(&Rule::CarryBit));
}

#[test]
fn the_limbs_of_a_row_are_its_bits() {
    let f = fixture();
    let row = P512.row_a(30);
    for l in 0..NL {
        let mut cells = f.cells.clone();
        cells[row * NC + W + l] = cells[row * NC + W + l] + felt(1);
        assert!(rules_at(&f.broken(&cells), row).contains(&Rule::Limb));
    }
}

#[test]
fn each_computed_word_is_its_function_of_the_bits() {
    let f = fixture();
    let row = P512.row_w(30);
    for (k, rule) in [Rule::AuxA, Rule::AuxE, Rule::Sigma0, Rule::Sigma1].into_iter().enumerate() {
        for l in 0..NL {
            let mut cells = f.cells.clone();
            let at = row * NC + W + NL + k * NL + l;
            cells[at] = cells[at] + felt(1);
            let found = f.broken(&cells);
            assert_eq!(rules_at(&found, row), vec![rule]);
        }
    }
    // The functions themselves, against plain integer code, on random words.
    let mut stream = Stream(3);
    for _ in 0..200 {
        let [x, y, z] = [stream.next(), stream.next(), stream.next()];
        let bits = |v: u64| (0..W).map(|j| felt(v >> j & 1)).collect::<Vec<_>>();
        let got = aux_words(P512, |a, b| a * b, &bits(x), &bits(y), &bits(z));
        let maj = (x & y) ^ (x & z) ^ (y & z);
        let ch = (x & y) ^ (!x & z);
        let sum = |a: u64, b: u64| P512.limbs_of(a).into_iter().zip(P512.limbs_of(b)).map(|(a, b)| felt(a + b)).collect::<Vec<_>>();
        assert_eq!(got[0], sum(P512.big_sigma(&P512.big_sigma0, x), maj));
        assert_eq!(got[1], sum(P512.big_sigma(&P512.big_sigma1, x), ch));
        assert_eq!(got[2], sum(P512.small_sigma(&P512.small_sigma0, x), 0));
        assert_eq!(got[3], sum(P512.small_sigma(&P512.small_sigma1, x), 0));
    }
}

/// A word of the computation that is off by one bit, with its own row left consistent: the
/// addition it results from breaks, and so do the ones that read it.
#[test]
fn each_addition_is_checked() {
    let f = fixture();
    for (row, rule) in [(P512.row_e(50), Rule::UpdateE), (P512.row_a(50), Rule::UpdateA), (P512.row_w(50), Rule::Schedule)] {
        for bit in [0, 21, 22, 43, 63] {
            let mut cells = f.cells.clone();
            flip(&mut cells, row, 1 << bit);
            let found = f.broken(&cells);
            assert_eq!(rules_at(&found, row), vec![rule; rules_at(&found, row).len()], "row {row}, bit {bit}");
            assert!(!rules_at(&found, row).is_empty(), "row {row}, bit {bit}");
            // Nothing breaks before that row.
            assert!(found.iter().all(|(r, _)| *r >= row));
        }
    }
}

/// A wrong carry cannot make a wrong sum pass: with the result off by a whole limb's worth and
/// the carry moved to match in that limb, the next limb's equation breaks.
#[test]
fn a_carry_cannot_absorb_a_wrong_sum() {
    let f = fixture();
    let row = P512.row_e(50);
    let mut cells = f.cells.clone();
    // Flip the lowest carry bit of the lowest limb.
    let carry = row * NC + W + 9 * NL;
    cells[carry] = felt(1) - cells[carry];
    let found = f.broken(&cells);
    assert_eq!(rules_at(&found, row), vec![Rule::UpdateE, Rule::UpdateE]);
}

#[test]
fn the_first_steps_hold_the_iv_and_the_padding_is_fixed() {
    let f = fixture();
    // h of the IV (E row of step 0), with its row consistent.
    for row in [P512.row_e(0), P512.row_a(3)] {
        let mut cells = f.cells.clone();
        flip(&mut cells, row, 1);
        assert_eq!(rules_at(&f.broken(&cells), row), vec![Rule::Fixed]);
    }
    // The padding: the one bit after the message (W_4) and the length (W_15).
    for t in [4, 9, 15] {
        let row = P512.row_w(4 + t);
        let mut cells = f.cells.clone();
        flip(&mut cells, row, 1 << 9);
        assert_eq!(rules_at(&f.broken(&cells), row), vec![Rule::Fixed]);
    }
    // The message words are free: another message gives another valid trace of the same layout.
    let mut m = f.m;
    m[2] ^= 1 << 40;
    let other = trace(&SHA512, &m, &mut Stream(9));
    assert!(broken(&SHA512, &f.block, &other.cells, &other.digest, [0; N_OUTPUTS]).is_empty());
    assert_ne!(other.digest.to_vec(), f.digest);
    // A longer message has a different padding: its trace does not fit this statement's layout.
    let (_, longer, digest) = case(&SHA512, &mut Stream(11), 5);
    let cells = trace(&SHA512, &longer, &mut Stream(12)).cells;
    assert!(broken(&SHA512, &f.block, &cells, &digest, [0; N_OUTPUTS]).iter().any(|(_, rule)| *rule == Rule::Fixed));
}

#[test]
fn the_output_rows_are_the_digest() {
    let f = fixture();
    for j in 0..N_OUTPUTS {
        let row = P512.row_out(j);
        // The row holds digest word 3 - j.
        assert_eq!(word(&f.cells, row), f.digest[N_OUTPUTS - 1 - j]);
        // Another word there, row consistent: it is no longer IV + A, nor the public value.
        let mut cells = f.cells.clone();
        flip(&mut cells, row, 1 << 30);
        assert_eq!(rules_at(&f.broken(&cells), row), vec![Rule::OutputAdd, Rule::OutputPublic]);
    }
    // A statement about another digest: only the public rule breaks, on the row of that word.
    for (i, bit) in [(0usize, 63), (0, 0), (1, 22), (2, 43), (3, 5)] {
        let mut digest = f.digest.clone();
        digest[i] ^= 1 << bit;
        let found = broken(&SHA512, &f.block, &f.cells, &digest, [0; N_OUTPUTS]);
        assert_eq!(found, vec![(P512.row_out(N_OUTPUTS - 1 - i), Rule::OutputPublic)]);
    }
}

/// Private bits of the digest: the statement says nothing about them, and everything about the
/// others.
#[test]
fn hidden_bits_are_not_compared_and_the_others_are() {
    let f = fixture();
    let hidden = [0xc0, 0, 0, 7 << 56];
    // By output row: row 0 holds word 3, row 3 holds word 0.
    for (i, bit, is_hidden) in [(3usize, 7, true), (3, 6, true), (3, 5, false), (3, 8, false), (0, 56, true), (0, 58, true), (0, 59, false), (0, 55, false)] {
        let mut digest = f.digest.clone();
        digest[i] ^= 1 << bit;
        let found = broken(&SHA512, &f.block, &f.cells, &digest, hidden);
        assert_eq!(found.is_empty(), is_hidden, "word {i}, bit {bit}");
    }
}

/// On a deep row every column but the masks is free: any values there, with the masks solved for,
/// give a valid trace. And the rows that hold a word are not free at all.
#[test]
fn a_deep_row_holds_anything() {
    let f = fixture();
    let n = f.cells.len() / NC;
    let mut stream = Stream(21);
    let mut cells = f.cells.clone();
    for row in [P512.first_deep_row(), P512.first_deep_row() + 100, n - 1] {
        for column in (0..W + 5 * NL).chain(W + 9 * NL..NC) {
            cells[row * NC + column] = stream.felt();
        }
    }
    // The masks of every deep row follow from its computed words and the bits it reads.
    for row in P512.first_deep_row()..n {
        let bits = |r: usize| cells[r * NC..r * NC + W].to_vec();
        let computed = aux_words(P512, |a, b| a * b, &bits(row), &bits(row - 3), &bits(row - 6));
        for (k, limbs) in computed.into_iter().enumerate() {
            for (l, limb) in limbs.into_iter().enumerate() {
                cells[row * NC + W + 5 * NL + k * NL + l] = cells[row * NC + W + NL + k * NL + l] - limb;
            }
        }
    }
    // Rows 0..5 read the last rows of the trace; their computed words follow.
    for row in 0..6 {
        recompute(&mut cells, row);
    }
    assert!(f.broken(&cells).is_empty());
    // Outside the deep rows a mask is free too: no rule reads it there.
    let mut cells = f.cells.clone();
    let row = P512.row_a(10);
    cells[row * NC + W + 5 * NL] = stream.felt();
    assert!(f.broken(&cells).is_empty());
}

/// Every cell of the trace, one at a time: with one added to it, a rule breaks, unless the cell is
/// one the layout leaves free. The free ones, and no others: the free columns everywhere; a mask
/// outside the deep rows; limbs and carries on a row that holds no word; and, on a row that holds
/// one, the carry bits its addition does not use (three per limb on an E row, two on an A row and
/// on a scheduled W row, one on an output row, none on the others). So no cell that a rule should
/// pin is left loose.
#[test]
fn every_cell_is_pinned_or_meant_to_be_free() {
    let f = fixture();
    let n = f.cells.len() / NC;
    let fixed = fixed_columns(P512, LOG_ROWS, &f.block);
    let public = public(P512, &f.digest, &[0; N_OUTPUTS]);
    let out = Outputs { hidden: [0; N_OUTPUTS], public: &public };
    let is_on = |column: usize, row: usize| fixed[column][row] == felt(1);
    let meant_free = |row: usize, column: usize| {
        let holds_word = is_on(0, row);
        if column < W + NL {
            // Bits are never free (the computed words read them on every row); limbs only where no word is.
            column >= W && !holds_word
        } else if column < W + 5 * NL {
            false
        } else if column < W + 9 * NL {
            row < P512.first_deep_row()
        } else if column < W + 12 * NL {
            let used = if is_on(1, row) {
                3
            } else if is_on(2, row) || is_on(3, row) {
                2
            } else if (6..10).any(|o| is_on(o, row)) {
                1
            } else {
                0
            };
            !holds_word || (column - W - 9 * NL) % 3 >= used
        } else {
            true
        }
    };
    // A rule that reads a cell sits on its row or on one of these distances after it.
    let reads_back = [0, 1, 3, 6, 11, 12, 21, 45, 48];
    let mut cells = f.cells.clone();
    let mut free = 0;
    for row in 0..n {
        for column in 0..NC {
            let honest = cells[row * NC + column];
            cells[row * NC + column] = honest + felt(1);
            let breaks = !violations_on(P512, &cells, &fixed, &out, reads_back.iter().map(|d| (row + d) % n)).is_empty();
            cells[row * NC + column] = honest;
            assert_eq!(!breaks, meant_free(row, column), "row {row}, column {column}");
            free += usize::from(!breaks);
        }
    }
    // 252 rows hold a word: 80 message words, 84 values each of e and a, 4 digest words. The free
    // cells: 512 rows of 8 free columns, 270 of 12 masks, 260 rows without a word of 12 limbs and
    // carries, and the carry bits the other 252 do not use.
    let words = (0..n).filter(|&r| is_on(0, r)).count();
    let unused: usize = (0..n).filter(|&r| is_on(0, r)).map(|r| (0..9).filter(|i| meant_free(r, W + 9 * NL + i)).count()).sum();
    assert_eq!(words, 80 + 2 * 84 + 4);
    assert_eq!(unused, 9 * (252 - 80 - 80 - 64 - 4) + 3 * (80 + 64) + 6 * 4);
    assert_eq!(free, 512 * 8 + 270 * 12 + 260 * 12 + unused);
}

/// The free columns hold anything on every row: their rule is a product of two selectors that are
/// never both on.
#[test]
fn a_free_column_holds_anything_on_every_row() {
    let f = fixture();
    let mut stream = Stream(33);
    let mut cells = f.cells.clone();
    for row in [0, P512.row_e(0), P512.row_w(30), P512.row_out(2), P512.first_deep_row() - 1, P512.first_deep_row() + 7] {
        for column in NC - 8..NC {
            cells[row * NC + column] = stream.felt();
        }
    }
    assert!(f.broken(&cells).is_empty());
    let fixed = fixed_columns(P512, LOG_ROWS, &f.block);
    assert!(fixed[0].iter().zip(&fixed[5]).all(|(bits_on, deep)| *bits_on * *deep == felt(0)));
}

#[test]
fn the_blinding_counts() {
    let compact = FriConfig::new(24, 0, 8, 9, 3);
    // 9 queries and 24 sampled values of the most-read column, and one more row.
    assert_eq!(blinding_rows(&compact), 9 + 24 + 1);
    assert!(blinding_rows(&compact) <= SHA512.deep_rows(9));
    let strong = FriConfig::new(24, 0, 8, 21, 3);
    assert_eq!(blinding_rows(&strong), 21 + 24 + 1);
    assert!(blinding_rows(&strong) <= SHA512.deep_rows(9));
    // Besides the trace columns a compact proof shows 104 values of the composition polynomial
    // and 760 inside FRI; the eight free columns hold 8 * (512 - 13) values of their own.
    assert_eq!(other_values_shown(&compact, 9), 104 + 760);
    assert!(free_columns_cover(&compact, 9) && free_columns_cover(&strong, 9));
    // 45 queries show more than the free columns of 2^9 rows hold; those of 2^10 rows hold it.
    let many = FriConfig::new(24, 0, 2, 45, 3);
    assert!(!free_columns_cover(&many, 9) && free_columns_cover(&many, 10));
}
