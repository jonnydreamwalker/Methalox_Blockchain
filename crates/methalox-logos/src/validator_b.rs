// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! A second Demiurge-record validator (spec 6.4: at least two separately written
//! implementations that must agree on golden vectors and a differential fuzz run).
//!
//! This validator shares no parsing or hashing code with [`crate::record`], [`crate::merkle`] or
//! [`crate::silver_cord`]: it walks the bytes with its own cursor and builds the Merkle tree
//! recursively, pairing neighbours and promoting an odd last node ([`root_b`]).
//!
//! Note on ownership: the plan asks for two validators by different owners. Both were written in
//! this branch, so a review by a second owner is still needed before the gate
//! two_independent_validators_agree_on_golden_records can count as met in full.

use sha2::{Digest, Sha256};

/// Result of the second validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerdictB {
    /// Valid.
    Accept,
    /// Invalid, with a short reason.
    Reject(&'static str),
}

/// Fields read by the second validator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordB {
    /// Index.
    pub index: u64,
    /// First block.
    pub first_block: u64,
    /// Last block.
    pub last_block: u64,
    /// Root.
    pub root: [u8; 32],
    /// Commit certificate hash.
    pub commit_cert_hash: [u8; 32],
    /// Silver cord.
    pub silver_cord: [u8; 32],
    /// Record hash as computed by this validator.
    pub record_hash: [u8; 32],
}

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    fn u64le(&mut self) -> Option<u64> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Some(u64::from_le_bytes(a))
    }
    fn h32(&mut self) -> Option<[u8; 32]> {
        let s = self.take(32)?;
        let mut a = [0u8; 32];
        a.copy_from_slice(s);
        Some(a)
    }
}

/// Parse and structurally check a record encoding.
pub fn parse_b(bytes: &[u8]) -> Result<RecordB, &'static str> {
    if bytes.len() != 255 {
        return Err("length");
    }
    let mut c = Cursor { b: bytes, at: 0 };
    if c.take(4) != Some(&b"MXDR"[..]) {
        return Err("magic");
    }
    if c.take(1) != Some(&[1u8][..]) {
        return Err("version");
    }
    let index = c.u64le().ok_or("index")?;
    let first_block = c.u64le().ok_or("first")?;
    let last_block = c.u64le().ok_or("last")?;
    let root = c.h32().ok_or("root")?;
    let commit_cert_hash = c.h32().ok_or("cert")?;
    let silver_cord = c.h32().ok_or("cord")?;
    for _ in 0..4 {
        c.h32().ok_or("commitment")?;
    }
    c.take(2).ok_or("suite")?;
    if c.at != bytes.len() {
        return Err("trailing");
    }
    if first_block > last_block {
        return Err("range");
    }
    let cord_zero = silver_cord.iter().all(|x| *x == 0);
    if (index == 0) != cord_zero {
        return Err("cord shape");
    }
    Ok(RecordB {
        index,
        first_block,
        last_block,
        root,
        commit_cert_hash,
        silver_cord,
        record_hash: h(&[b"METHALOX-DEMIURGE-RECORD-V1", bytes]),
    })
}

fn avatar_b(bytes: &[u8]) -> [u8; 32] {
    h(&[
        b"METHALOX-AVATAR-V1",
        &(bytes.len() as u64).to_le_bytes(),
        bytes,
    ])
}

/// Merkle root, computed recursively: pair neighbours (0,1), (2,3), ... and promote an odd last
/// node unchanged, the same shape as `merkle`.
pub fn root_b(avatars: &[Vec<u8>]) -> [u8; 32] {
    if avatars.is_empty() {
        return h(&[b"METHALOX-DEMIURGE-EMPTY-V1"]);
    }
    let leaves: Vec<[u8; 32]> = avatars
        .iter()
        .map(|a| h(&[&[0x00][..], &avatar_b(a)]))
        .collect();
    level_b(&leaves)
}

fn level_b(level: &[[u8; 32]]) -> [u8; 32] {
    if level.len() == 1 {
        return level[0];
    }
    let mut next = Vec::new();
    let pairs = level.len() / 2;
    for p in 0..pairs {
        next.push(h(&[&[0x01][..], &level[2 * p], &level[2 * p + 1]]));
    }
    if level.len() % 2 == 1 {
        next.push(level[level.len() - 1]);
    }
    level_b(&next)
}

/// Full validation by the second validator.
pub fn validate_b(
    bytes: &[u8],
    avatars: &[Vec<u8>],
    previous: Option<&[u8]>,
    expected_size: u64,
) -> VerdictB {
    let r = match parse_b(bytes) {
        Ok(r) => r,
        Err(e) => return VerdictB::Reject(e),
    };
    if avatars.len() as u64 != expected_size {
        return VerdictB::Reject("avatar count");
    }
    if root_b(avatars) != r.root {
        return VerdictB::Reject("root");
    }
    match (r.index, previous) {
        (0, None) => {}
        (0, Some(_)) => return VerdictB::Reject("previous for genesis"),
        (_, None) => return VerdictB::Reject("missing previous"),
        (i, Some(p)) => {
            let pr = match parse_b(p) {
                Ok(x) => x,
                Err(_) => return VerdictB::Reject("previous invalid"),
            };
            if pr.index.checked_add(1) != Some(i) {
                return VerdictB::Reject("previous index");
            }
            if h(&[b"METHALOX-SILVER-CORD-V1", &pr.record_hash]) != r.silver_cord {
                return VerdictB::Reject("cord");
            }
        }
    }
    VerdictB::Accept
}
// יְהֹוָה יִרְאֶה
