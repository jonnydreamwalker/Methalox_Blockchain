// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict XRPL SHAMap (16-way radix trie) transaction inclusion proof verifier.
//!
//! A transaction leaf holds `vl(tx_blob) || vl(meta_blob) || tx_id` and is hashed as
//! `SHA-512-Half(SND\0 || ...)`, where `tx_id = SHA-512-Half(TXN\0 || tx_blob)`. An inner node
//! is 16 child hashes of 32 bytes each (the zero hash marks an empty slot) and is hashed as
//! `SHA-512-Half(MIN\0 || slot_0 || ... || slot_15)`. At depth `d` the branch is nibble `d` of
//! the transaction ID, high nibble first.
//!
//! Canonical SHAMap shape, checked against real mainnet ledgers:
//! - The root of a non-empty transaction SHAMap is always an inner node. A ledger with one
//!   transaction has a root inner node with exactly one child, the leaf.
//! - A branch that holds a single leaf holds the leaf directly, so a non-root inner node
//!   never has exactly one child that is a leaf. A non-root inner node can have exactly one
//!   child when that child is an inner node on a shared prefix (seen on mainnet ledger
//!   109263282).
//!
//! A proof is therefore the list of inner nodes from the root down to the inner node whose
//! slot holds the leaf, each encoded as its 512 hash bytes. An empty proof is rejected.

use crate::error::LampXrpError;
use crate::hash::{sha512_half, tx_id, tx_leaf_hash, Hash32, HASH_PREFIX_INNER_NODE};

/// Encoded size of a full SHAMap inner node: 16 child hashes.
pub const INNER_NODE_LEN: usize = 512;
/// Number of nibbles in a 256-bit key.
pub const MAX_DEPTH: usize = 64;

/// Nibble `depth` of a key, high nibble first.
pub fn nibble_at(key: &Hash32, depth: usize) -> Option<u8> {
    let byte = *key.get(depth / 2)?;
    Some(if depth % 2 == 0 {
        byte >> 4
    } else {
        byte & 0x0f
    })
}

/// Hash of a full inner node given its 512 encoded bytes.
pub fn inner_node_hash(node: &[u8]) -> Hash32 {
    sha512_half(HASH_PREFIX_INNER_NODE, node)
}

fn is_zero(h: &[u8]) -> bool {
    h.iter().all(|b| *b == 0)
}

/// Result of a successful inclusion proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShamapInclusion {
    /// Transaction ID of the leaf.
    pub tx_id: Hash32,
    /// Leaf hash.
    pub leaf_hash: Hash32,
    /// Number of inner nodes on the path from the root to the leaf.
    pub depth: usize,
}

/// Verifies that `(tx_blob, meta_blob)` is included in the transaction SHAMap with root
/// `tx_hash`. `proof` holds the inner nodes from the root down, 512 bytes each.
pub fn verify_shamap_proof(
    tx_hash: &Hash32,
    tx_blob: &[u8],
    meta_blob: &[u8],
    proof: &[Vec<u8>],
) -> Result<ShamapInclusion, LampXrpError> {
    if tx_blob.is_empty() {
        return Err(LampXrpError::EmptyTxBlob);
    }
    if meta_blob.is_empty() {
        return Err(LampXrpError::EmptyMetaBlob);
    }
    if proof.is_empty() {
        return Err(LampXrpError::ShamapProofEmpty);
    }
    if proof.len() > MAX_DEPTH {
        return Err(LampXrpError::ShamapProofTooDeep { got: proof.len() });
    }
    let id = tx_id(tx_blob);
    let leaf = tx_leaf_hash(tx_blob, meta_blob, &id)?;

    let mut expected = *tx_hash;
    let last = proof.len() - 1;
    for (depth, node) in proof.iter().enumerate() {
        if node.len() != INNER_NODE_LEN {
            return Err(LampXrpError::ShamapNodeLength { got: node.len() });
        }
        if inner_node_hash(node) != expected {
            return Err(LampXrpError::ShamapHashMismatch);
        }
        let children = node.chunks_exact(32).filter(|slot| !is_zero(slot)).count();
        if children == 0 {
            return Err(LampXrpError::ShamapEmptyInnerNode);
        }
        // A non-root inner node with one child is canonical only when that child is itself
        // an inner node (a shared-prefix chain). If the proof ends here, the single child
        // would be the leaf, which SHAMap stores directly in the parent slot instead.
        if children == 1 && depth != 0 && depth == last {
            return Err(LampXrpError::ShamapSingleChildInnerNode);
        }
        let slot = nibble_at(&id, depth).ok_or(LampXrpError::ShamapProofTooDeep { got: depth })?;
        let start = (slot as usize) * 32;
        let child = &node[start..start + 32];
        if is_zero(child) {
            return Err(LampXrpError::ShamapEmptyBranch);
        }
        if depth == last {
            if child != leaf.as_slice() {
                return Err(LampXrpError::ShamapLeafMismatch);
            }
        } else {
            expected.copy_from_slice(child);
        }
    }
    Ok(ShamapInclusion {
        tx_id: id,
        leaf_hash: leaf,
        depth: proof.len(),
    })
}
// יְהֹוָה יִרְאֶה
