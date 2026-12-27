// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! NEAR Merkle path verification, matching nearcore `near-primitives` `merkle.rs`.
//!
//! `Direction::Left` means the sibling is on the left: `combine_hash(sibling, current)`.
//! `Direction::Right` means the sibling is on the right: `combine_hash(current, sibling)`.
//! Borsh encodes `Direction::Left` as 0 and `Direction::Right` as 1, and a path item as
//! `hash || direction`.
//!
//! Light-client execution proof (`EXPERIMENTAL_light_client_proof`), as documented in
//! nearcore `docs/ChainSpec/LightClient.md`:
//!
//! ```text
//! leaf               = outcome.leaf_hash()
//! shard_outcome_root = compute_root_from_path(outcome_proof, leaf)
//! block_outcome_root = compute_root_from_path(outcome_root_proof, SHA-256(shard_outcome_root))
//! block_outcome_root == inclusion_header.inner_lite.outcome_root
//! block_merkle_root  = compute_root_from_path(block_proof, inclusion_block_hash)
//! block_merkle_root  == light_client_head.inner_lite.block_merkle_root
//! ```
//!
//! The block proof places the inclusion block in the block Merkle tree of a later
//! light-client head, not in the inclusion block's own `block_merkle_root`.

use crate::borsh::{BorshReader, Hash32};
use crate::error::LampNearError;
use crate::header::{sha256, NearBlockHeader};
use crate::outcome::ExecutionOutcomeWithId;

/// Largest Merkle path length accepted.
pub const MAX_MERKLE_PATH_LEN: usize = 64;

/// Side of the sibling hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Sibling is on the left.
    Left,
    /// Sibling is on the right.
    Right,
}

/// One step of a Merkle path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerklePathItem {
    /// Sibling hash.
    pub hash: Hash32,
    /// Side of the sibling.
    pub direction: Direction,
}

/// NEAR `combine_hash(a, b) = SHA-256(a || b)`.
pub fn combine_hash(a: &Hash32, b: &Hash32) -> Hash32 {
    crate::header::combine_hash(a, b)
}

/// Recomputes the root from an item hash and a path, as nearcore `compute_root_from_path`.
pub fn compute_root_from_path(path: &[MerklePathItem], item_hash: Hash32) -> Hash32 {
    let mut res = item_hash;
    for item in path {
        res = match item.direction {
            Direction::Left => combine_hash(&item.hash, &res),
            Direction::Right => combine_hash(&res, &item.hash),
        };
    }
    res
}

/// True if the path leads from `item_hash` to `root`. Paths longer than
/// [MAX_MERKLE_PATH_LEN] never verify.
pub fn verify_merkle_path(root: &Hash32, path: &[MerklePathItem], item_hash: Hash32) -> bool {
    path.len() <= MAX_MERKLE_PATH_LEN && compute_root_from_path(path, item_hash) == *root
}

/// Checks a path length and that it reaches `root`.
pub fn verify_merkle_path_strict(
    root: &Hash32,
    path: &[MerklePathItem],
    item_hash: Hash32,
) -> Result<(), LampNearError> {
    if path.len() > MAX_MERKLE_PATH_LEN {
        return Err(LampNearError::MerklePathTooLong { got: path.len() });
    }
    if compute_root_from_path(path, item_hash) != *root {
        return Err(LampNearError::MerkleRootMismatch);
    }
    Ok(())
}

/// Borsh encoding of a Merkle path: u32 length, then `hash || direction` per item.
pub fn encode_merkle_path(path: &[MerklePathItem]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 33 * path.len());
    crate::borsh::write_vec_len(&mut out, path.len());
    for item in path {
        out.extend_from_slice(&item.hash);
        out.push(match item.direction {
            Direction::Left => 0,
            Direction::Right => 1,
        });
    }
    out
}

/// Reads a Merkle path from a reader.
pub fn read_merkle_path(r: &mut BorshReader<'_>) -> Result<Vec<MerklePathItem>, LampNearError> {
    r.read_vec(MAX_MERKLE_PATH_LEN, |r| {
        let hash = r.read_array32()?;
        let direction = match r.read_u8()? {
            0 => Direction::Left,
            1 => Direction::Right,
            got => return Err(LampNearError::BorshInvalidEnum { got }),
        };
        Ok(MerklePathItem { hash, direction })
    })
}

/// Strictly decodes a Borsh Merkle path, rejecting trailing bytes.
pub fn decode_merkle_path(bytes: &[u8]) -> Result<Vec<MerklePathItem>, LampNearError> {
    let mut r = BorshReader::new(bytes);
    let p = read_merkle_path(&mut r)?;
    r.finish()?;
    Ok(p)
}

/// A NEAR light-client execution outcome proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeProof {
    /// Block hash of the block whose outcome_root commits the outcome.
    pub block_hash: Hash32,
    /// Outcome with its id.
    pub outcome: ExecutionOutcomeWithId,
    /// Path from the outcome leaf to the shard outcome root.
    pub outcome_proof: Vec<MerklePathItem>,
    /// Path from SHA-256(shard_outcome_root) to the block outcome_root.
    pub outcome_root_proof: Vec<MerklePathItem>,
    /// Optional path from the inclusion block hash to a light-client head's block_merkle_root.
    pub block_proof: Option<Vec<MerklePathItem>>,
}

/// Result of verifying an outcome proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutcomeInclusion {
    /// Outcome leaf hash.
    pub leaf_hash: Hash32,
    /// Shard outcome root.
    pub shard_outcome_root: Hash32,
    /// Inclusion block hash.
    pub block_hash: Hash32,
}

/// Verifies that `proof.outcome` is committed by `inclusion_header.inner_lite.outcome_root`.
/// The inclusion header's block hash must equal `proof.block_hash`.
pub fn verify_outcome_in_block(
    inclusion_header: &NearBlockHeader,
    proof: &OutcomeProof,
) -> Result<OutcomeInclusion, LampNearError> {
    let block_hash = inclusion_header.block_hash();
    if block_hash != proof.block_hash {
        return Err(LampNearError::OutcomeBlockMismatch);
    }
    let leaf_hash = proof.outcome.leaf_hash();
    if proof.outcome_proof.len() > MAX_MERKLE_PATH_LEN {
        return Err(LampNearError::MerklePathTooLong {
            got: proof.outcome_proof.len(),
        });
    }
    let shard_outcome_root = compute_root_from_path(&proof.outcome_proof, leaf_hash);
    verify_merkle_path_strict(
        &inclusion_header.inner_lite.outcome_root,
        &proof.outcome_root_proof,
        sha256(&shard_outcome_root),
    )?;
    Ok(OutcomeInclusion {
        leaf_hash,
        shard_outcome_root,
        block_hash,
    })
}

/// Verifies that `block_hash` is included in `head.inner_lite.block_merkle_root`.
pub fn verify_block_in_head(
    head: &NearBlockHeader,
    block_hash: &Hash32,
    block_proof: &[MerklePathItem],
) -> Result<(), LampNearError> {
    verify_merkle_path_strict(&head.inner_lite.block_merkle_root, block_proof, *block_hash)
}
// יְהֹוָה יִרְאֶה
