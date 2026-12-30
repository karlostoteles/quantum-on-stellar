use core::fmt::Debug;

use crate::core::fields::m31::BaseField;
use crate::core::vcs_lifted::hasher::Hasher;

/// An interface for a hasher that only operates on types `Self::Hash` or
/// `BaseField`, as opposed to the underlying hasher's data format (e.g. bytes in the case of
/// Blake2s or elements of other fields in the case of Poseidon252).
pub trait MerkleHasherLifted: Hasher + Debug + Default + Clone {
    /// Hashes an inner Merkle node.
    fn hash_children(children_hashes: (Self::Hash, Self::Hash)) -> Self::Hash;

    /// Converts each `BaseField` elements into the underlying hasher's data format,
    /// and updates the hasher's state.
    fn update_leaf(&mut self, column_values: &[BaseField]);

    /// Finalizes the underlying hasher.
    fn finalize(self) -> Self::Hash;

    /// stwo-soroban patch (`host-merkle`, `host-blake2s`): verifies a whole decommitment another
    /// way (the prototype host functions). `None` means not handled, and
    /// [`MerkleVerifierLifted::verify_ref`](crate::core::vcs_lifted::verifier::MerkleVerifierLifted::verify_ref)
    /// carries on as usual; it calls this after its structure checks, with its own inputs.
    #[cfg(any(feature = "host-merkle", feature = "host-blake2s"))]
    fn verify_decommitment_externally(
        _root: &Self::Hash,
        _column_log_sizes: &[u32],
        _height: u32,
        _query_positions: &[usize],
        _queried_values: &[std_shims::Vec<BaseField>],
        _hash_witness: &[Self::Hash],
    ) -> Option<Result<(), crate::core::vcs_lifted::verifier::MerkleVerificationError>> {
        None
    }
}
