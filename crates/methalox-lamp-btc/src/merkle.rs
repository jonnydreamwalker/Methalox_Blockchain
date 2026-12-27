// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Bitcoin Merkle inclusion proof verifier (double SHA-256), with odd-node duplication and
//! CVE-2012-2459 duplicate-subtree hardening.

use crate::error::LampBtcError;
use crate::header::{sha256d, Hash32};

/// Largest Merkle branch length accepted (2^32 transactions would be needed to exceed it;
/// real blocks are far smaller).
pub const MAX_MERKLE_DEPTH: usize = 32;

/// A Bitcoin Merkle inclusion proof.
///
/// siblings are in internal byte order, leaf to root. index is the transaction's position
/// in the block (0 = coinbase). tx_count is the number of transactions in the block; it fixes
/// the tree shape, so odd-node duplication can be told apart from a duplicated subtree
/// (CVE-2012-2459).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    /// Transaction id, internal byte order.
    pub txid: Hash32,
    /// Sibling hashes, internal byte order, from the leaf level upward.
    pub siblings: Vec<Hash32>,
    /// Position of the transaction in the block.
    pub index: u32,
    /// Number of transactions in the block.
    pub tx_count: u32,
}

/// Hashes two child nodes: SHA256d(left || right).
pub fn merkle_parent(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    sha256d(&buf)
}

/// Computes the Bitcoin Merkle root of a list of transaction ids (internal byte order),
/// duplicating the last node on odd levels.
pub fn merkle_root(txids: &[Hash32]) -> Option<Hash32> {
    if txids.is_empty() {
        return None;
    }
    let mut level = txids.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            if let Some(last) = level.last().copied() {
                level.push(last);
            }
        }
        level = level
            .chunks(2)
            .map(|c| merkle_parent(&c[0], &c[1]))
            .collect();
    }
    level.first().copied()
}

/// Number of levels above the leaves for a tree of n leaves.
fn depth_for(n: u32) -> usize {
    let mut depth = 0usize;
    let mut width = n;
    while width > 1 {
        width = width.div_ceil(2);
        depth += 1;
    }
    depth
}

/// Verifies that proof.txid is included at proof.index in a block of proof.tx_count
/// transactions whose Merkle root is root.
///
/// Rules:
/// - tx_count >= 1, index < tx_count, and the branch length equals the tree depth.
/// - At a level with an odd width where the node is the last one, Bitcoin duplicates it, so
///   the sibling must equal the node itself.
/// - At any other position, a sibling equal to the node means a duplicated subtree, which is
///   how CVE-2012-2459 mutations reach the same root; such proofs are rejected.
pub fn verify_merkle_proof(proof: &MerkleProof, root: &Hash32) -> Result<(), LampBtcError> {
    if proof.tx_count == 0 {
        return Err(LampBtcError::MerkleProofInvalid("tx_count is zero"));
    }
    if proof.index >= proof.tx_count {
        return Err(LampBtcError::MerkleProofInvalid(
            "index is outside the block",
        ));
    }
    if proof.siblings.len() > MAX_MERKLE_DEPTH {
        return Err(LampBtcError::MerkleProofInvalid("branch too long"));
    }
    if proof.siblings.len() != depth_for(proof.tx_count) {
        return Err(LampBtcError::MerkleProofInvalid(
            "branch length does not match the tree depth",
        ));
    }
    let mut cur = proof.txid;
    let mut index = proof.index;
    let mut width = proof.tx_count;
    for sib in &proof.siblings {
        let odd_last = width % 2 == 1 && index == width - 1;
        if odd_last {
            if sib != &cur {
                return Err(LampBtcError::MerkleProofInvalid(
                    "odd last node must be paired with itself",
                ));
            }
        } else if sib == &cur {
            return Err(LampBtcError::MerkleProofInvalid(
                "duplicate sibling (CVE-2012-2459)",
            ));
        }
        cur = if index % 2 == 1 {
            merkle_parent(sib, &cur)
        } else {
            merkle_parent(&cur, sib)
        };
        index /= 2;
        width = width.div_ceil(2);
    }
    if &cur != root {
        return Err(LampBtcError::MerkleProofInvalid(
            "branch does not reach the Merkle root",
        ));
    }
    Ok(())
}

/// Builds the Merkle branch for the leaf at index (internal byte order siblings).
pub fn merkle_branch(txids: &[Hash32], index: u32) -> Option<Vec<Hash32>> {
    if txids.is_empty() || index as usize >= txids.len() {
        return None;
    }
    let mut level = txids.to_vec();
    let mut pos = index as usize;
    let mut out = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            if let Some(last) = level.last().copied() {
                level.push(last);
            }
        }
        out.push(level[pos ^ 1]);
        level = level
            .chunks(2)
            .map(|c| merkle_parent(&c[0], &c[1]))
            .collect();
        pos /= 2;
    }
    Some(out)
}
// יְהֹוָה יִרְאֶה
