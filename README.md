# The seed proof on Soroban (prototype)

A STARK proof of knowing the seed of an Ed25519 key, verified by a Soroban contract in one
transaction, and a contract that records a new key against it: a way to recover an account after
a cutoff, once Ed25519 signatures can no longer be trusted.

**A prototype, with the published test seeds of SEP-0005 only. It recovers no real account. How
the proof hides the seed has not been reviewed, and nothing here is audited. Do not type a seed
that guards anything.**

- What it is for, next to the other route (a commitment, a wait and a reveal), with figures and
  links to testnet: the page
  [Recovery after the cutoff](https://claude.ai/artifact/P8axyK8yQZT4QKuMdomCo6).
- SDF's design discussion on this approach:
  [Recovering unmigrated accounts by proof of seed](https://github.com/orgs/stellar/discussions/2088)
  (17 December 2026).
- The community page that lists it among the post-quantum work on Stellar:
  [Quantum on Stellar](https://quantumonstellar.aircade.xyz), which is the `main` branch of this
  repository.

This branch is a part of a larger private repository: a STARK verifier for Soroban built on
[Stwo](https://github.com/starkware-libs/proving), StarkWare's Circle STARK prover, and
prototypes on top of it. What is here is the seed proof: its statement, its prover, its verifier
contract, the recovery contract, their tests, the proofs the tests read and the record of what
is on testnet. ["What is here and what is not"](#what-is-here-and-what-is-not) lists it.

This is an independent prototype: it is not sponsored or endorsed by the Stellar Development
Foundation or by StarkWare.

## The claim

"I know 32 bytes k such that the first half of SHA-512(k), clamped as RFC 8032 does, is the public
scalar s", bound to 32 bytes that stand for the new key (`crates/air/src/seed.rs`).

It is narrower than "knows the seed behind the account", and it is a statement for after the
cutoff: the scalar s travels in the clear with the proof. Once Ed25519 is broken that is what an
attacker has anyway, but until then s is the signing key, so the recovery contract refuses to
run before a cutoff ledger and a wallet should not even simulate the call before it. That s is
the key of the account is checked by the contract, outside the proof, so the curve arithmetic
stays out of it. The proof covers the one SHA-512 compression; the binding is only mixed into
the transcript before the commitments.

**The AIR** (`crates/air/src/sha2.rs`, written once for SHA-512 and SHA-256). One word per row with
its bits in columns, three rows per round (the message word, then e, then a), so that b, c, d and
f, g, h are earlier rows and a round is two additions. Every row also computes Σ0 + Maj, Σ1 + Ch,
σ0 and σ1 of its bits as limbs, and each addition reads the ones it needs. For SHA-512: 108 trace
columns (64 bits, 3 limbs of the word, 12 of the computed words and 12 masks, 9 carry bits, 8
free), 13 preprocessed (selectors and the row's constant: IV, K, padding; their Merkle root is
the verification key), 114 constraints of degree 3 at most, 2^9 rows of which the computation
takes the first 264. A proof carries 284 values sampled at the out-of-domain point, which is what
verification pays for most: the bit columns are read at three rows only, and no lookup or extra
commitment is used.

## The recovery in one transaction

`contracts/recovery-proof` is the contract that uses the proof. `recover(proof, A, new key)`
records SHA-256(new key) for the account key A when all of these hold:

1. The cutoff has passed. Before it the scalar s is still a secret and the proof carries it in
   the clear, so a wallet must not even simulate this call while Ed25519 is accepted.
2. A has no recovery yet: the first one is final.
3. The verifier (`contracts/seed`, fixed at construction) accepts the proof. It returns s and the
   32 bytes the proof was bound to.
4. Those bytes are SHA-256("stellar-seed-recovery-proof-v0" ‖ network id ‖ the contract's address
   as XDR ‖ A ‖ SHA-256(new key)).
5. The proof has at least as many queries as the contract was built to ask (`WeakProof`
   otherwise). The verifier itself takes nothing below its own floor, whatever this contract
   asks.
6. [s]B = A, checked with the host's `ed25519_verify` with R = B and an odd h. Only one clamped
   scalar has that key (two would differ by a multiple of 8L, more than the clamped range is
   wide), so the prover knows a seed of this account.

The call asks for no signature: after the cutoff the account could not give one, so anyone can
carry the transaction. Whoever reads it while it is pending holds a proof that works for one
account, one new key, one network and one contract; sent again as it is, it records the owner's
key. So there is no commitment, no delay and no race to lose. What takes their place is that the
proof hides the seed, which is the part that has not been reviewed.

**Two contracts, not one.** With this logic inside the verifier the contract is over Soroban's
limit of 131,072 bytes (it was built once to see, and not kept). The verifier is 121,696 bytes
and the recovery contract 26,513, both without the spec entries they do not use.

**Not together with the two-step route, as they are** (a limit of the design, written down and
not built). The reveal of a commit-and-reveal recovery makes the seed public, and what protects
the owner there is the delay: whoever copies the seed from a pending reveal has to commit and
wait. This contract has no delay, and needs none on its own, because a proof shows nothing of
the seed. But with the seed of a pending reveal anyone can make a proof bound to a key of their
own and have it recorded here at once. So if both records counted for the same account, the
delay would protect nothing: a rule that offered both routes would have to say which record
counts, for instance that an account with a commitment in the two-step route cannot be recovered
by this one.

## On testnet

Both contracts as this tree builds them, since 27 December 2026
(`deployments/testnet-recovery-proof.json`). Their code was read back from the ledger after
deploying and has the recorded hashes, and `scripts/check-deployed.sh` holds the tree to them.

| Contract | Address | Size |
|---|---|---|
| the verifier (`contracts/seed`, `fast`, without unused spec entries) | [`CBZWW564…7GN5`](https://stellar.expert/explorer/testnet/contract/CBZWW564K6DIXTH47IQHSZUQEG2QKJFO3LMPBYVXKMAR5ZW3RQ2Q7GN5) | 121,696 B |
| the recovery (`contracts/recovery-proof`, without unused spec entries) | [`CB5CUTPB…HHCV`](https://stellar.expert/explorer/testnet/contract/CB5CUTPBHEAYQECUPV3DX54AIEHCCIVXGDFDLOR6KLNEACU4CA4YHHCV) | 26,513 B |

The recovery contract's cutoff is ledger 6,467,725, and it asks for 16 queries, which is the
verifier's own floor. One recovery was sent: account 0 of SEP-0005's test 1, a published test
seed, is recorded a 1,312-byte filler key (the size of an ML-DSA-44 public key), against a proof
of 51,087 bytes at the least setting the verifier takes (24 bits of proof of work, 16 queries),
made offline and bound to this contract on that network. The calls that must fail were simulated
before and after it, with nothing sent:

| Step | Declared by simulation | Metered on chain | Transaction size | Fee charged | Transaction |
|---|---|---|---|---|---|
| the proof with a thief's key | refused: `WrongBinding` (#2) | — | — | — | simulation |
| the proof for another account | refused: `WrongBinding` (#2) | — | — | — | simulation |
| the proof with one bit changed | refused: `ProofRejected` (#1) | — | — | — | simulation |
| the owner's recovery | 56,925,375, 14.2 % of a transaction | 54,731,533 | 53,000 B | 0.0160 XLM | [214c1376…](https://stellar.expert/explorer/testnet/tx/214c13769a5bbc84af90a62ce733782da06ea1e625da15d4138ff90e47b44bcf) |
| the same recovery again | refused: `AlreadyRecovered` (#3) | — | — | — | simulation |

- **What the verifier on testnet takes**, asked of the network with the committed proofs of
  `proofs/seed` (`verify` simulated, nothing sent), and the verifier of 9 December beside it:

  | Proof | The verifier of 27 December | The verifier of 9 December |
  |---|---|---|
  | `q16-9`, 16 queries | accepted: 24 bits of proof of work, 16 queries; 55,899,340 declared | accepted |
  | `q21-9`, 21 queries | accepted: 24 bits, 21 queries; 66,357,021 declared | accepted |
  | `compact-9`, 9 queries | refused: `WeakSecurity` (#3) | accepted |
  | `compact-10`, 9 queries and 2^10 rows | refused: `UnsupportedStatement` (#2) | accepted |
  | `second-reading-f1-l8`, fold step 1 | refused: `WeakSecurity` (#3) | accepted |
  | `second-reading-f4-l5`, fold step 4 | refused: `WeakSecurity` (#3) | accepted |
  | `second-reading-q41`, 41 queries | refused: `WeakSecurity` (#3) | accepted |

- **The first deployment, of 9 December, is still on testnet** until its life runs out
  (`deployments/testnet-recovery-proof-2026-12-09.json`): verifier
  [`CCAHCG2H…46OO`](https://stellar.expert/explorer/testnet/contract/CCAHCG2HBSJDALVZ5B3WHR5RHTPP44BNIW37XE32RFPQC442HXQX46OO),
  recovery
  [`CBRXV4QV…TMY4`](https://stellar.expert/explorer/testnet/contract/CBRXV4QVGPPKSQ4N6PCV2L4F7KMQZ37Q6UXK3VTANBFL7GUSEUHCTMY4),
  and one recovery,
  [a7f4fe7c…](https://stellar.expert/explorer/testnet/tx/a7f4fe7c38d8f9ae8a0134bddebb5525a8d2b28110b3e5377c3e0ff63748ab1a),
  whose proof had 9 queries: 33,517 bytes in a transaction of 35,432, and 41,476,237
  instructions declared. Those are builds of before: that verifier takes the weaker settings of
  ["The floor on the setting"](#the-floor-on-the-setting). This tree does not build them.
- **Simulation declared 4.0 % over the metered use.** A ledger holds 10 such recoveries one after
  another and 16 in parallel, where the byte limit binds (580 M instructions and 864,000 bytes a
  ledger).
- **The fee** was 159,939 stroops at testnet's prices of that day, which are not mainnet's.
- **What it does not show.** The seed is a published test vector and the new key is filler; the
  hiding is not reviewed; nothing here changes the signers of an account. The verifier's event
  carries the scalar s, as the statement says: after a cutoff it could be public, today it is
  the account's signing key, which is why only a published test account was used.

## Security settings

The verifier takes one layout of proof: blowup 2^8, fold step 3, a last layer of one coefficient,
a trace of 2^9 rows, **24 to 30 bits of proof of work and 16 to 40 queries** (`check_seed_setting`
in `crates/air/src/seed.rs`). A proof with another setting is refused for its setting, before it
is read. The prover makes the least of those by default (`--security q16`).

What that setting is worth, by a count of ours and not a cryptographer's:

- **Proven, against a classical attacker:** 83 to 84 bits with a bound from
  [a preprint of September 2026](https://eprint.iacr.org/2026/2056), and 58 to 59 with
  [the bound published in 2020](https://eprint.iacr.org/2020/654).
- **Against a quantum attacker** the general rule gives half: 29 to 42.
- **Stwo's formula** (`pow_bits + log_blowup × queries`) gives 152. It is conjectured, and it is
  a yardstick for comparing settings, not a level of security (["Caveats"](#caveats)). By our
  estimate the best published attack would cost about 118, or about 59 for a quantum attacker.
- Going further needs changes in Stwo itself: proof of work before the round that batches the
  sampled values, or a larger extension field.

How the count goes:

- *The queries.* At the Johnson bound with the usual slack (m = 3) a query catches a far word
  with probability 1 − √ρ·(1 + 1/6), and ρ = 2^-8: a query is worth 3.78 bits, not the formula's
  8. With 24 bits of proof of work, 16 queries give 24 + 16 × 3.78 = 84.4.
- *The field caps it.* The round of FRI that batches the sampled values into one function has an
  error term that queries and proof of work do not lower: it grows with the size of the
  evaluation domain (2^17 here) and with the number of values batched (296 in this proof: the
  284 sampled, and one term more for each of the 12 columns sampled at two points), against a
  field of about 2^124. With the bound of 2020 that leaves 58.7 bits; with the one of the 2026
  preprint, which is linear in the size of the domain, 84.0. So with the bound of 2026, 16
  queries are the fewest at which the queries stop being the weakest round (with that of 2020,
  some 10), and from there on more queries add formula bits and no proven ones. At 2^10 rows the
  domain is twice as large: one proven bit fewer with the bound of 2026, two with that of 2020.
  The verifier takes 2^9 rows only.
- *Two things the count leaves out* (both read in the vendored code, the arithmetic ours).
  The challenges are not drawn quite uniformly: the channel is Stwo's `Blake2sM31Channel` of the
  vendored version, whose hash is reduced word by word modulo 2^31 − 1 before the rejection
  step, so in each coordinate of a challenge the values 0 and 1 come up with probability 3/2^32
  and every other with 2/2^32. At worst that is 1.2 bits off the figures above that are not the
  queries' own: no less than 82.7 and 57.5. It is a bound, not an attack, and StarkWare's
  repository of 20 December 2026 draws from the unreduced hash, so it goes when the vendored
  copy is brought up to date, which changes the format of the proofs. And a bit of proof of work
  is worth a little less than a bit, for the same reduction: 24 bits are worth 23.994.

### The floor on the setting

**A correction.** Until 23 December 2026 this verifier asked only that a proof's setting reach a
sum: `pow_bits + log_blowup × queries` of at least 96, or what the recovery contract asked for.
A sum lets proof of work be traded for queries, a formula bit for a formula bit, and of what is
proven the two are not worth the same. So the least the verifier took was worth less than the
settings its figures were given for:

| Setting (blowup 2^8, 2^9 rows) | By the formula | Proven, bound of 2026 | Proven, bound of 2020 |
|---|---|---|---|
| no proof of work, 12 queries: the least the sum let through | 96 | 48.0 | 47.2 |
| compact: 24 bits, 9 queries (the setting of the proof of 9 December) | 96 | 60.0 | 58.0 |
| no proof of work, 19 queries: the least a recovery built to ask for 152 would have taken | 152 | 75.4 | 58.7 |
| **24 bits, 16 queries: the least taken now** | 152 | 84.0 | 58.7 |
| the same at 2^10 rows (no longer taken) | 152 | 83.0 | 56.7 |

(Against a classical attacker; about half of each against a quantum one. Estimates of ours, not
a cryptographer's figures.) Honest proofs at the first and third settings were made with the
prover and were taken, by the verifier and by the recovery contract in the local host. That is
all that was done: nothing was attacked, and no proof of a false statement was made or tried.

Since 23 December the verifier asks for a floor on each: at least 24 bits of proof of work and
at least 16 queries, at the one trace height. More of either is taken; less of one is not made
up for by more of the other. Since 24 December it also asks for the rest of the setting, which
that floor still left to the sender: the fold step, the size of the last layer and any number of
queries up to 256. None of that lowered what is proven, but only fold step 3 with a last layer
of one coefficient was ever tested and measured here, and past 40 queries at that fold step the
count of what hides the seed no longer holds at 2^9 rows; a verifier that cannot see whether a
proof hides the seed should at least refuse the settings at which the count says it does not.
The contracts of 9 December on testnet are the builds of before both changes; those of
27 December have them.

- **The tests**, which failed on the code of before: honest proofs made in the test at five
  settings below the floor are refused for their setting, and are good proofs by the same steps
  without the floor (`the_verifier_refuses_settings_below_the_floor` in
  `crates/prover/src/seed.rs`); `the_setting_is_asked_for_whole` and
  `no_setting_is_taken_that_the_blinding_count_does_not_cover` in
  `crates/air/tests/seed_setting.rs`. Honest proofs with other fold steps and last layers, and
  with 41 queries, are refused by the verifier (`crates/prover/src/seed_second_reading.rs`);
  three of them are committed (`proofs/seed/second-reading-*.bin`) and the compiled contract
  refuses them in the Soroban host (`contracts/seed/tests/second_reading.rs`). The committed
  proofs of before, `compact-9`, `compact-10` and `recovery-owner-compact`, are kept as proofs to
  refuse.
- **What a verifier answers.** `verify` returns the proof's bits of proof of work and its number
  of queries (`pow_bits`, `n_queries`). They are not a count of bits of security.

### Caveats

- **The formula.** Stwo's formula assumes up-to-capacity proximity gaps for Reed–Solomon codes,
  shown false in November 2025 ([Crites and Stewart](https://eprint.iacr.org/2025/2046);
  [Ben-Sasson et al.](https://eprint.iacr.org/2025/2055)). What is proven today reaches only the
  Johnson bound. A quantum attacker can grind for a lucky proof quadratically faster, which
  roughly halves each figure.
- **The count is ours.** Every figure of proven bits here is an estimate by who wrote the code,
  not a cryptographer's figure, and one of the two bounds it uses is a preprint.
- **Who wrote it and who has read it.** The code was written with Claude, Anthropic's AI model,
  at the direction of Carlos de la Figuera, and its reviews so far are Claude's too: the "second
  reading" that comments and file names mention is one of 24 December 2026, by Claude with a
  fleet of readers. It is not an audit and not a cryptographer's review, and nobody outside has
  reviewed this code.
- **Zero knowledge is applied, not proven.** The proof blinds what it shows with this
  prototype's own construction, not StarkWare's, and nobody outside has reviewed it; until a
  cryptographer signs it off, a proof has to be assumed to leak. See the next section.
- **Vendored Stwo.** StarkWare's crates are vendored at a commit of 4 October 2026, with changes
  (`PATCHES.md`). The verifier contract is built with the `fast` feature, which is one of them.
  Stwo has moved since: its proofs no longer have this format.
- **Not audited.** Nothing here should secure funds.

## What hides the seed, and what is not proven

Rows that only blind, and a count, applied so that each thing a proof shows has a named source
of randomness:

1. *The trace columns at the queries and at the sample point.* Rows 270 to 511 hold no computation
   and read none ("deep" rows). Every rule that can be switched off is off there, so bits, limbs
   and carries are random field elements; the four computed words, whose degree-3 rules cannot be
   switched off, get a mask column each (`word = f(bits) + deep * mask`), so they are random there
   too. A proof opens of a column one value per query and four per row it is sampled at, 40 at
   most with the 16 queries of the least setting; there are 242 deep rows, and on the real
   domains those 40 values are 40 independent combinations of them (a rank check among the
   prover's tests).
2. *The composition polynomial at a query.* A proof opens it there too, and its value depends on
   the columns at the query moved by the rows the rules read, which are not opened. What hides it
   is the bit columns three rows back: two of the computed words read them, in Maj and Ch, and
   both are affine in them, so 64 values that are random and opened nowhere mask the four field
   elements shown per query (the map from the 64 to the four is onto, but for a negligible set of
   challenges and opened values). That is for a query with no other query exactly three rows
   away. For one that has, the limb columns must hide five more values each, and the rows that
   hold no word (the 242 deep rows and 18 more, random too) have room for it; the count is in
   the comment at the top of `crates/air/src/sha2.rs`, "The composition polynomial at a query".
3. *The split of the composition polynomial.* Eight free columns, random on every row, each with
   the rule `bits_on * deep * free = 0`, which holds for any value because the two selectors are
   never both on. Divided by the vanishing polynomial it puts a random polynomial into the
   composition, there to hide how it splits into the two halves that are committed. It does not
   hide the value of 2: the free columns are opened at the query too.
4. *FRI and the Merkle leaves.* The same eight columns are in the polynomial FRI folds and in
   every leaf of the trace tree.

Corrected on 31 December 2026, on writing the argument down end to end (it is not in this
repository, and no cryptographer has reviewed it). The list had three items and gave the free
columns as what hides the composition polynomial. That is so for its split and not for its value
at a query: 2 is what was missing. The count the code asks for did not change.

For a reviewer, in this order: (a) whether 1 is the standard argument it looks like (each column
a low-degree polynomial with at least as many free values as are opened of it), including the
mask columns, which are free only outside the deep rows; (b) whether 2 holds, and the count for
the queries it does not reach; (c) whether 3 and 4 do what they say: they are this prototype's
own, the count behind them (`free_columns_cover`) is a dimension count and nothing more, and the
eight columns serve both; (d) the margin of one row; (e) that the five digest bits clamping
overwrites and the other half of the digest stay out of the statement (`seed::CLAMPED`,
`sha2::Outputs`); (f) the randomness (`random_felt` in `crates/prover/src/seed.rs`: the system's
generator, by rejection); (g) the binding, which is transcript-only. Not looked at: side channels
of the prover, and whether Stwo's lifted commitment itself leaks anything beyond the above.

## Measured

In the local Soroban host, with the `fast` build. Proofs differ by a few percent with their
queries, so these are means of 10 and 8 proofs:

| FRI setting | Proof | Instructions to verify | Share of a transaction |
|---|---|---|---|
| **16 queries: the least setting taken, and the prover's default** | 50.9 KB (49.1 to 52.5) | 51.2 M (50.2 to 52.1) | 12.8 % |
| 21 queries | 63.7 KB (62.1 to 65.0) | 61.6 M (60.4 to 62.4) | 15.4 % |

- **The whole recovery**, with the proof of the tests (49,554 bytes): 51,617,492 instructions in
  the local host, 50,360,149 of them to verify the proof and 1,257,343 for the rest. On testnet a
  recovery declared 56,925,375 and metered 54,731,533, in 53,000 bytes (above).
- **Generating the proof** took 2.2 s at the median on two cores of a cloud machine, proof of
  work included; its memory, 117 MB, was measured with 9 queries.
- **A refusal** for the setting costs the contract 5 to 7 M instructions: the bytes are read and
  nothing else is done. A second recovery of the same account is refused in 0.4 M.
- **What the hiding costs:** the 20 columns that only blind (12 masks, 8 free) are about 2 M of
  the instructions and 1.3 KB of the proof (estimated from the last four that were added, which
  cost 0.4 M). The blinding rows are free here: the computation already needs 2^9 rows.

## How it was checked

- Each rule of the AIR has a test that breaks it and nothing else (`crates/air/tests/sha2.rs`),
  and through the real prover a trace that breaks it cannot be proven
  (`crates/prover/src/seed.rs`). A sweep over every cell of the trace, one at a time, finds each
  either pinned by a rule or one of the cells the layout means to leave free.
- Against a reference: 50,000 random messages of every length a block holds for SHA-512 and
  50,000 for SHA-256, the same rules with other parameters. The digest is the `sha2` crate's and
  every rule holds on every row (`SHA2_CASES=50000`, about six minutes).
- The scalar a proof shows for four SEP-0005 test accounts is RFC 8032's by a reference SHA-512,
  and [s]B is the account's published key.
- Tampered proofs: a copy of a proof for each of its bytes with a bit flipped, copies cut short
  or with a byte added, and copies with another proof-of-work nonce. None verifies, on either
  verifier build. The check is done twice: on a proof as the verifier takes it, through the
  verifier, and on one with no proof of work, through the same steps without the floor, which
  is the one whose copies get as far as the trees with other query positions. Of those, some
  have two positions that coincide: the `fast` build, the contracts' one, refuses them with an
  error like the rest, and the vendored verifier as it came stops at a failed assertion there
  (`PATCHES.md`, change 6; `crates/prover/tests/merkle_order.rs`), which the test counts as a
  refusal on that build only.
- The verifier contract refuses another scalar, another binding, changed values and every
  non-canonical encoding it is given (`contracts/seed/tests/onchain.rs`).
- The hand-written verifier component gives the same value as the framework's on arbitrary
  inputs (`crates/air/tests/seed.rs`, feature `fast`).
- Each rule of the recovery contract has a test (`contracts/recovery-proof/src/test.rs`, against
  a stand-in for the verifier that answers what the test says): the cutoff, the first recovery
  being final, a refused proof, the binding (another key, another account, another network,
  another instance of the contract, one bit), the strength, the key, and the counter that makes
  h odd, for every torsion point. Each rule was taken out in turn and its test failed.
- The key check against the real thing: [s]B computed with curve25519-dalek, over 20,000 cases
  (the account's own scalar, another account's, the key plus a torsion point, the scalar with one
  bit changed). Same answer in all (`KEY_CHECK_CASES=20000`).
- The two compiled contracts in the host, with real proofs
  (`contracts/recovery-proof/tests/onchain.rs`). Account 0 of SEP-0005's test 1 is recorded a new
  key against a proof of its seed. The same proof with another key, for another account, on
  another network or at another contract address is refused. A proof of account 1's seed bound to
  account 0 is a valid proof and recovers nothing. Altered proofs are refused.

## Limits

A prototype with test seeds: do not type a seed that guards anything. It recovers no real
account: for classic accounts recovery would be a protocol rule, which is Stellar's to write. The
new key is opaque bytes (nothing checks it is a key of any scheme); the record is kept by a
contract, which cannot change the signers of a classic account. It does nothing for keys without
a seed, such as MPC or threshold keys. No coverage-guided fuzzing of this statement or of the
recovery contract yet. Nobody outside has reviewed it.

## Build, check and test

Rust nightly as `rust-toolchain.toml` pins it, with `rust-src`
(`rustup component add rust-src`), Python 3 and, for the scripts, Node.

```
# The two contracts, as they are on testnet, and the check that they are those bytes
./scripts/check-deployed.sh

# The statement: the SHA-2 rules against a reference, the seed proof and the setting it takes
cargo test --release -p stwo-soroban-air --test sha2 --features sha2,std
cargo test -p stwo-soroban-air --test seed --features seed
cargo test -p stwo-soroban-air --test seed --features seed,fast
cargo test -p stwo-soroban-air --test seed_setting --features seed
cargo test -p stwo-soroban-air --test seed_setting --features seed,fast

# The prover: proofs made and broken
cargo test --release -p stwo-soroban-prover --features seed seed
cargo test --release -p stwo-soroban-prover --features seed,fast seed
cargo test --release -p stwo-soroban-prover --test merkle_order
cargo test --release -p stwo-soroban-prover --test merkle_order --features fast

# The compiled contracts in the Soroban host (after check-deployed.sh, which builds them)
cargo test -p stwo-soroban-seed --test onchain -- --test-threads 1
cargo test -p stwo-soroban-seed --test second_reading -- --test-threads 1
cargo test -p stwo-soroban-recovery-proof --lib
cargo test -p stwo-soroban-recovery-proof --test onchain -- --test-threads 1

# The binding as a wallet computes it, and what the deployment script reads of a record
npm ci --prefix scripts
node --test scripts/recovery-binding.test.mjs scripts/deployments.test.mjs
```

A proof of a test seed (account 0 of SEP-0005's test 1), and what it holds:

```
cargo run --release -p stwo-soroban-prover --features seed -- seed-prove \
  --seed 4d691bc19b44a1383b1a0a130aaca3e05c3c1a371dbe45930ef9b761f7a74691 --out proof.bin
cargo run --release -p stwo-soroban-prover --features seed -- seed-inspect --in proof.bin
```

The blinding is random, so a proof made again differs. `scripts/recovery-proof-proofs.sh` makes
the proofs the recovery contract's tests read, and `scripts/recovery-proof.mjs` is what deployed
both contracts on testnet and sent the recovery (`node scripts/recovery-proof.mjs testnet plan`
reads the network and prints what a deployment would send; it sends nothing and needs no key).

## What is here and what is not

| Path | What |
|---|---|
| `crates/air/src/seed.rs`, `sha2.rs` | the statement and its AIR; what the verifier takes of a setting |
| `crates/air/src/reading.rs`, `lib.rs` | how a proof is read from its bytes, and what every statement of the private tree shares (`lib.rs` also holds that tree's first statement, a demo sequence) |
| `crates/prover` | the prover: the `seed-*` commands (feature `seed`) |
| `contracts/seed` | the verifier contract |
| `contracts/recovery-proof` | the recovery in one transaction |
| `crates/shake` | removes from a contract's Wasm the spec entries it does not use, as `stellar contract build` does |
| `proofs/seed` | the proofs the tests read; all of test seeds |
| `deployments/` | what is on testnet: contracts, transactions and results; no account address and no seed |
| `scripts/` | the builds, the check against testnet, and the testnet deployment |
| `vendor/`, `PATCHES.md` | StarkWare's Stwo at `150a06b` (4 October 2026) and every change made to it |

- **The files are those of the private tree, unchanged**, with these exceptions: this README,
  `NOTICE`, `Cargo.toml` and `Cargo.lock` (the same versions, with the members that are here),
  `scripts/build-contract.sh` and `scripts/check-deployed.sh` (the same builds, for these two
  contracts only), the CI workflow, and three comments of `crates/air/src/reading.rs`, which
  here say what the reader asks of a proof and no more. No line of code differs, and the two
  contracts build to the bytes that are on testnet.
- **Not here:** the rest of that tree. The first verifier (a demo sequence) and its builds, the
  two-step recovery contract, prototypes of other statements, and the measurement tooling. So
  the features `probe`, `preimage`, `membership`, `nullifier` and `withdrawal` of `crates/air`
  and `crates/prover` name modules that are not in this branch, and `keccak` and `op-count` are
  for the first verifier: do not enable them. `PATCHES.md` and some comments name files and
  folders of that tree (`hostfn/`, `profiling/`, `hardening/`, other tests) and sections of its
  README. The tests of the reader that run on other statements' proofs are not here either:
  here it is tested through the seed proof (`crates/air/tests/seed_setting.rs`,
  `contracts/seed/tests/onchain.rs`).
- Dates in comments without a year are of 2026.

## License

Apache License 2.0 (`LICENSE`). `vendor/` holds StarkWare's Stwo under the same license
(`vendor/LICENSE-stwo`, `NOTICE`); the changes made to it are listed in `PATCHES.md`.
