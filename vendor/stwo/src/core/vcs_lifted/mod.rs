pub mod blake2_merkle;
pub mod hasher;
// stwo-soroban patch: the Blake2s Merkle check through the prototype host functions.
#[cfg(any(feature = "host-merkle", feature = "host-blake2s"))]
pub mod host_merkle;
pub mod keccak256_merkle;
pub mod merkle_hasher;
#[cfg(not(target_arch = "wasm32"))]
pub mod poseidon252_merkle;
#[cfg(feature = "prover")]
pub mod test_utils;
pub mod verifier;

pub use hasher::Hasher;
pub use merkle_hasher::MerkleHasherLifted;
