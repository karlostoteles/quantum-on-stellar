# proofs/seed/second-reading-*.bin (second reading, 24 December)

Honest proofs made with this repo's prover (commit 27f5491 plus the second reading's tests) from a
made-up seed, the bytes 0 to 31, at settings the verifier's floor of 23 December left to the
sender. The verifier took all three then. Since 24 December it asks for the setting whole (fold
step 3, a last layer of one coefficient, 16 to 40 queries) and refuses them for their setting:
`contracts/seed/tests/second_reading.rs` checks that the compiled contract does. The blinding rows
are random: a proof made again differs. The .json files are `seed-inspect`'s, with the verifier of
24 December.

    S=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
    P="cargo run --release -p stwo-soroban-prover --features seed -- seed-prove --seed $S --below-floor allow"
    $P --fri 24,8,16,1,8 --out proofs/seed/second-reading-f1-l8.bin    # fold step 1, last layer 2^8
    $P --fri 24,8,16,4,5 --out proofs/seed/second-reading-f4-l5.bin    # fold step 4, last layer 2^5
    $P --fri 24,8,41,3,0 --thin-blinding allow --out proofs/seed/second-reading-q41.bin   # 41 queries
