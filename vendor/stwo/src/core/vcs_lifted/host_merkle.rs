//! stwo-soroban patch: the Blake2s Merkle decommitment check through the prototype host functions
//! of `hostfn/` (a fork of soroban-env-host). Measurement only: no network has these functions.
//!
//! [`MerkleVerifierLifted::verify_ref`](super::verifier::MerkleVerifierLifted::verify_ref) calls
//! [`verify`] after its structure checks, with its own inputs, and returns its result.
//!
//! - `host-merkle` (row D of `profiling/`): the whole check runs in the host, which runs this
//!   same `verify_ref` natively. The inputs travel in one buffer.
//! - `host-blake2s` (row E'): the check runs here, with `verify_ref`'s steps and order, but the
//!   leaves of the tree and then each layer of nodes are hashed in one call of a generic batch
//!   hash function.

use std_shims::Vec;

use crate::core::fields::m31::BaseField;
use crate::core::vcs::blake2_hash::Blake2sHash;
use crate::core::vcs_lifted::verifier::MerkleVerificationError;

#[cfg(feature = "host-merkle")]
unsafe extern "Rust" {
    /// Defined by the final binary: the contract calls the host's `stwo_merkle_verify_blake2s`
    /// on the buffer and returns its status (0 ok, 1 witness too short, 2 witness too long,
    /// 3 root mismatch).
    fn stwo_host_merkle_verify_blake2s(data: *const u8, len: usize) -> u32;
}

/// `host-merkle`: one buffer, little-endian u32s unless noted:
/// root (32 bytes) · height · n_cols · n_queries · n_witness · column log sizes (n_cols) ·
/// query positions (n_queries) · queried values, column by column (n_cols × n_queries) ·
/// hash witness (n_witness × 32 bytes).
#[cfg(feature = "host-merkle")]
pub fn verify(
    root: &Blake2sHash,
    column_log_sizes: &[u32],
    height: u32,
    query_positions: &[usize],
    queried_values: &[Vec<BaseField>],
    hash_witness: &[Blake2sHash],
) -> Result<(), MerkleVerificationError> {
    let (n_cols, n_queries, n_witness) =
        (column_log_sizes.len(), query_positions.len(), hash_witness.len());
    // Whole slices are copied at once where the memory layout already is the wire format
    // (little-endian u32s and 32-byte hashes on wasm32): Soroban charges 67 fuel per Wasm call,
    // so a copy per value would cost more than the copying itself.
    let mut buf: Vec<u8> =
        Vec::with_capacity(48 + 4 * (n_cols + n_queries + n_cols * n_queries) + 32 * n_witness);
    buf.extend_from_slice(&root.0);
    let header = [height, n_cols as u32, n_queries as u32, n_witness as u32];
    buf.extend_from_slice(bytemuck::cast_slice(&header));
    buf.extend_from_slice(bytemuck::cast_slice(column_log_sizes));
    let positions: Vec<u32> = query_positions.iter().map(|&p| p as u32).collect();
    buf.extend_from_slice(bytemuck::cast_slice(&positions));
    for column in queried_values {
        buf.extend_from_slice(bytemuck::cast_slice(column));
    }
    buf.extend_from_slice(bytemuck::cast_slice(hash_witness));
    match unsafe { stwo_host_merkle_verify_blake2s(buf.as_ptr(), buf.len()) } {
        0 => Ok(()),
        1 => Err(MerkleVerificationError::WitnessTooShort),
        2 => Err(MerkleVerificationError::WitnessTooLong),
        _ => Err(MerkleVerificationError::RootMismatch),
    }
}

/// `host-blake2s`: `verify_ref`'s check (same column order, query order, duplicate check,
/// sibling pairing and witness order), with the hashing batched: the leaves in one call, then one
/// call per layer.
#[cfg(all(feature = "host-blake2s", not(feature = "host-merkle")))]
pub fn verify(
    root: &Blake2sHash,
    column_log_sizes: &[u32],
    height: u32,
    query_positions: &[usize],
    queried_values: &[Vec<BaseField>],
    hash_witness: &[Blake2sHash],
) -> Result<(), MerkleVerificationError> {
    use crate::core::vcs::blake2_hash::host_blake2s_batch;
    use crate::core::vcs_lifted::verifier::sort_indices_by_key;

    let n_cols = queried_values.len();
    // Column order: ascending log size, stable.
    let mut order: Vec<usize> = (0..n_cols).collect();
    if !column_log_sizes.windows(2).all(|w| w[0] <= w[1]) {
        sort_indices_by_key(&mut order, |c| column_log_sizes[c]);
    }
    // Query order: ascending position, duplicates checked for equal values and dropped.
    let mut query_idx: Vec<usize> = (0..query_positions.len()).collect();
    if !query_positions.windows(2).all(|w| w[0] < w[1]) {
        sort_indices_by_key(&mut query_idx, |i| query_positions[i]);
        let mut deduped: Vec<usize> = Vec::with_capacity(query_idx.len());
        for &i in &query_idx {
            if let Some(&j) = deduped.last() {
                if query_positions[j] == query_positions[i] {
                    // An error, as `verify_ref` answers since 3 December, not a failed assertion
                    // (25 December; PATCHES.md, change 8).
                    for col in queried_values {
                        if col[j] != col[i] {
                            return Err(MerkleVerificationError::RootMismatch);
                        }
                    }
                    continue;
                }
            }
            deduped.push(i);
        }
        query_idx = deduped;
    }

    // Leaves: each row's values, the u32s whose little-endian bytes `update_leaf` hashes. Written
    // by index into buffers sized up front (Soroban charges 67 fuel per Wasm call).
    let n_leaves = query_idx.len();
    let mut rows: Vec<u32> = std_shims::vec![0; n_leaves * n_cols];
    let mut k = 0;
    for &i in &query_idx {
        for &c in &order {
            rows[k] = queried_values[c][i].0;
            k += 1;
        }
    }
    let mut digests: Vec<[u8; 32]> = std_shims::vec![[0u8; 32]; n_leaves];
    host_blake2s_batch(bytemuck::cast_slice(&rows), 4 * n_cols, &mut digests);
    let mut prev_layer: Vec<(usize, Blake2sHash)> = query_idx
        .iter()
        .zip(&digests)
        .map(|(&i, digest)| (query_positions[i], Blake2sHash(*digest)))
        .collect();

    let mut hash_witness = hash_witness.iter().copied();
    // A layer never has more nodes than the leaves: room for every node's two children.
    let mut children: Vec<Blake2sHash> = std_shims::vec![Blake2sHash::default(); 2 * n_leaves];
    let mut parents: Vec<usize> = std_shims::vec![0; n_leaves];
    for _ in 0..height {
        // Each node with its sibling, from the layer or from the witness, in `verify_ref`'s order.
        let mut n = 0;
        let mut k = 0;
        while k < prev_layer.len() {
            let (idx_0, hash_0) = prev_layer[k];
            let (left, right) = if k + 1 < prev_layer.len() && prev_layer[k + 1].0 == idx_0 ^ 1 {
                k += 2;
                (hash_0, prev_layer[k - 1].1)
            } else {
                k += 1;
                let witness =
                    hash_witness.next().ok_or(MerkleVerificationError::WitnessTooShort)?;
                if idx_0 & 1 == 0 { (hash_0, witness) } else { (witness, hash_0) }
            };
            children[2 * n] = left;
            children[2 * n + 1] = right;
            parents[n] = idx_0 >> 1;
            n += 1;
        }
        let layer = &mut digests[..n];
        host_blake2s_batch(bytemuck::cast_slice(&children[..2 * n]), 64, layer);
        prev_layer.clear();
        prev_layer.extend(parents[..n].iter().zip(layer.iter()).map(|(&p, d)| (p, Blake2sHash(*d))));
    }
    if hash_witness.next().is_some() {
        return Err(MerkleVerificationError::WitnessTooLong);
    }
    if prev_layer.len() != 1 || prev_layer[0].1 != *root {
        return Err(MerkleVerificationError::RootMismatch);
    }
    Ok(())
}
