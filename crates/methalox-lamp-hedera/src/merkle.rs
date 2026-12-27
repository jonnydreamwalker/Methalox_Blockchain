// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! SHA-384 Merkle tree over the record stream items of one record file.
//!
//! Hedera record files do not carry a Merkle root: the nodes sign the SHA-384 of the whole
//! file. This tree is the lamp's inclusion structure. Its leaves are the record stream items
//! in file order, and the verifier recomputes the root from the record file whose hash the
//! nodes signed, which binds every included item to the signed file hash.
//!
//! Domain separation: leaf = SHA-384(0x00 || item), node = SHA-384(0x01 || left || right).
//! A level with an odd number of nodes promotes its last node unchanged. An empty file has
//! root SHA-384(0x02).

use crate::error::LampHederaError;
use crate::hash::{sha384, sha384_parts, Hash48};

/// Maximum Merkle path length.
pub const MAX_PATH_LEN: usize = 64;

/// One step of a Merkle path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerkleStep {
    /// Sibling hash.
    pub sibling: Hash48,
    /// True if the sibling is on the left of the current node.
    pub sibling_is_left: bool,
}

/// Merkle inclusion proof of one record stream item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    /// Index of the item in the record file.
    pub index: usize,
    /// Number of items in the record file.
    pub item_count: usize,
    /// Path from the leaf to the root.
    pub path: Vec<MerkleStep>,
}

/// Leaf hash of a record stream item.
pub fn leaf_hash(item: &[u8]) -> Hash48 {
    sha384_parts(&[&[0x00], item])
}

fn node_hash(left: &Hash48, right: &Hash48) -> Hash48 {
    sha384_parts(&[&[0x01], left, right])
}

fn levels(items: &[Vec<u8>]) -> Vec<Vec<Hash48>> {
    let mut level: Vec<Hash48> = items.iter().map(|i| leaf_hash(i)).collect();
    let mut all = Vec::new();
    if level.is_empty() {
        all.push(vec![sha384(&[0x02])]);
        return all;
    }
    all.push(level.clone());
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(node_hash(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        all.push(next.clone());
        level = next;
    }
    all
}

/// Merkle root of the record stream items.
pub fn merkle_root(items: &[Vec<u8>]) -> Hash48 {
    let all = levels(items);
    all.last()
        .and_then(|l| l.first())
        .copied()
        .unwrap_or([0u8; 48])
}

/// Builds the inclusion proof of item `index`.
pub fn build_proof(items: &[Vec<u8>], index: usize) -> Result<MerkleProof, LampHederaError> {
    if index >= items.len() {
        return Err(LampHederaError::ItemIndexOutOfRange);
    }
    let all = levels(items);
    let mut path = Vec::new();
    let mut idx = index;
    for level in &all {
        if level.len() <= 1 {
            break;
        }
        if idx % 2 == 1 {
            path.push(MerkleStep {
                sibling: level[idx - 1],
                sibling_is_left: true,
            });
        } else if idx + 1 < level.len() {
            path.push(MerkleStep {
                sibling: level[idx + 1],
                sibling_is_left: false,
            });
        }
        idx /= 2;
    }
    Ok(MerkleProof {
        index,
        item_count: items.len(),
        path,
    })
}

/// Recomputes the root from an item and its proof, checking the path directions against
/// the index and the item count.
pub fn root_from_proof(item: &[u8], proof: &MerkleProof) -> Result<Hash48, LampHederaError> {
    if proof.path.len() > MAX_PATH_LEN {
        return Err(LampHederaError::MerklePathTooLong {
            got: proof.path.len(),
        });
    }
    if proof.index >= proof.item_count {
        return Err(LampHederaError::ItemIndexOutOfRange);
    }
    let mut cur = leaf_hash(item);
    let mut idx = proof.index;
    let mut width = proof.item_count;
    let mut steps = proof.path.iter();
    while width > 1 {
        if idx % 2 == 1 {
            let s = steps.next().ok_or(LampHederaError::MerkleRootMismatch)?;
            if !s.sibling_is_left {
                return Err(LampHederaError::MerkleRootMismatch);
            }
            cur = node_hash(&s.sibling, &cur);
        } else if idx + 1 < width {
            let s = steps.next().ok_or(LampHederaError::MerkleRootMismatch)?;
            if s.sibling_is_left {
                return Err(LampHederaError::MerkleRootMismatch);
            }
            cur = node_hash(&cur, &s.sibling);
        }
        idx /= 2;
        width = width.div_ceil(2);
    }
    if steps.next().is_some() {
        return Err(LampHederaError::MerkleRootMismatch);
    }
    Ok(cur)
}

/// Verifies that `item` is the record stream item at `proof.index` of `items`, and that the
/// proof reaches the Merkle root of `items`.
pub fn verify_item_inclusion(
    items: &[Vec<u8>],
    item: &[u8],
    proof: &MerkleProof,
) -> Result<Hash48, LampHederaError> {
    if proof.item_count != items.len() {
        return Err(LampHederaError::ItemMismatch);
    }
    let stored = items
        .get(proof.index)
        .ok_or(LampHederaError::ItemIndexOutOfRange)?;
    if stored.as_slice() != item {
        return Err(LampHederaError::ItemMismatch);
    }
    let root = root_from_proof(item, proof)?;
    if root != merkle_root(items) {
        return Err(LampHederaError::MerkleRootMismatch);
    }
    Ok(root)
}
// יְהֹוָה יִרְאֶה
