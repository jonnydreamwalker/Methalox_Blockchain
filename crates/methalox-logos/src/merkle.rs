// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Domain-separated SHA-256 Merkle tree over a Demiurge's Avatars (spec 6.1).
//!
//! An Avatar enters as its canonical bytes (the frozen bincode encoding of the `Transaction`,
//! supplied by the caller; this crate never re-encodes or reorders Transaction fields).
//!
//! - avatar leaf value: `SHA-256(AVATAR_DOMAIN || u64le(len) || bytes)`
//! - tree leaf: `SHA-256(0x00 || avatar)`
//! - tree node: `SHA-256(0x01 || left || right)`
//! - a level with an odd count promotes its last node unchanged (no duplication, so a
//!   duplicated last leaf cannot produce the same root)
//! - empty tree: `SHA-256(EMPTY_DOMAIN)`
//!
//! The tree shape is fixed by the leaf count, so the root is a deterministic function of the
//! ordered Avatar list on every node.

use crate::{sha256, Hash32};

/// Domain of an Avatar leaf value.
pub const AVATAR_DOMAIN: &[u8] = b"METHALOX-AVATAR-V1";
/// Domain of the empty tree.
pub const EMPTY_DOMAIN: &[u8] = b"METHALOX-DEMIURGE-EMPTY-V1";

/// Hash of one Avatar's canonical bytes.
pub fn avatar_hash(bytes: &[u8]) -> Hash32 {
    sha256(&[AVATAR_DOMAIN, &(bytes.len() as u64).to_le_bytes(), bytes])
}

fn leaf(a: &Hash32) -> Hash32 {
    sha256(&[&[0x00], a])
}

fn node(l: &Hash32, r: &Hash32) -> Hash32 {
    sha256(&[&[0x01], l, r])
}

/// Merkle root of already-hashed Avatars, in order.
pub fn root_of_avatar_hashes(avatars: &[Hash32]) -> Hash32 {
    if avatars.is_empty() {
        return sha256(&[EMPTY_DOMAIN]);
    }
    let mut level: Vec<Hash32> = avatars.iter().map(leaf).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(node(&level[i], &level[i + 1]));
            i += 2;
        }
        if i < level.len() {
            next.push(level[i]);
        }
        level = next;
    }
    level[0]
}

/// Merkle root R of Avatars given as canonical bytes, in order.
pub fn demiurge_root(avatars: &[Vec<u8>]) -> Hash32 {
    let hashes: Vec<Hash32> = avatars.iter().map(|a| avatar_hash(a)).collect();
    root_of_avatar_hashes(&hashes)
}

/// One step of an inclusion path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathStep {
    /// Sibling hash.
    pub sibling: Hash32,
    /// True if the sibling is on the left.
    pub sibling_on_left: bool,
}

/// Inclusion path for the Avatar at `index`, or `None` if out of range.
pub fn inclusion_path(avatars: &[Hash32], index: usize) -> Option<Vec<PathStep>> {
    if index >= avatars.len() {
        return None;
    }
    let mut path = Vec::new();
    let mut level: Vec<Hash32> = avatars.iter().map(leaf).collect();
    let mut idx = index;
    while level.len() > 1 {
        let sibling = idx ^ 1;
        if sibling < level.len() {
            path.push(PathStep {
                sibling: level[sibling],
                sibling_on_left: sibling < idx,
            });
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i + 1 < level.len() {
            next.push(node(&level[i], &level[i + 1]));
            i += 2;
        }
        if i < level.len() {
            next.push(level[i]);
        }
        level = next;
        idx /= 2;
    }
    Some(path)
}

/// Verify an inclusion path for `avatar` at `index` in a tree of `leaf_count` leaves.
/// The path length must match the tree shape exactly.
pub fn verify_inclusion(
    root: &Hash32,
    avatar: &Hash32,
    index: usize,
    leaf_count: usize,
    path: &[PathStep],
) -> bool {
    if index >= leaf_count {
        return false;
    }
    let mut h = leaf(avatar);
    let mut idx = index;
    let mut width = leaf_count;
    let mut step = 0;
    while width > 1 {
        let sibling = idx ^ 1;
        if sibling < width {
            let Some(s) = path.get(step) else {
                return false;
            };
            if s.sibling_on_left != (sibling < idx) {
                return false;
            }
            h = if s.sibling_on_left {
                node(&s.sibling, &h)
            } else {
                node(&h, &s.sibling)
            };
            step += 1;
        }
        width = width.div_ceil(2);
        idx /= 2;
    }
    step == path.len() && h == *root
}
// יְהֹוָה יִרְאֶה
