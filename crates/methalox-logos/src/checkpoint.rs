// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Rolling checkpoints of a partial Demiurge (spec 6.6, PROPOSED).
//!
//! Rebuilt from the Methalox_Witness checkpoint draft: a chained checkpoint whose
//! `prev_checkpoint_hash` is the hash of the one before, with sequence numbers increasing by one.
//! Here a checkpoint commits the partial root of the Demiurge being filled and is bound to a
//! Methalox BFT commit-certificate hash, not to paid outside anchors (spec O10).
//!
//! Canonical encoding, all integers little-endian:
//! ```text
//! "MXRC" || 0x01 || u64 demiurge_index || u64 checkpoint || u64 height
//! || u64 avatar_count || [32] partial_root || [32] bft_cert_hash || [32] prev_checkpoint_hash
//! ```

use crate::{sha256, Hash32, Position, ZERO_HASH};

/// Magic.
pub const CHECKPOINT_MAGIC: &[u8; 4] = b"MXRC";
/// Version.
pub const CHECKPOINT_VERSION: u8 = 1;
/// Encoded length.
pub const CHECKPOINT_ENCODED_LEN: usize = 4 + 1 + 8 * 4 + 32 * 3;
/// Hash domain.
pub const CHECKPOINT_HASH_DOMAIN: &[u8] = b"METHALOX-ROLLING-CHECKPOINT-V1";

/// A rolling checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollingCheckpoint {
    /// Demiurge index i.
    pub demiurge_index: u64,
    /// Checkpoint number k, starting at 1 within a Demiurge.
    pub checkpoint: u64,
    /// Block height of the checkpoint.
    pub height: u64,
    /// Avatars staged so far.
    pub avatar_count: u64,
    /// Partial Merkle root.
    pub partial_root: Hash32,
    /// BFT commit-certificate hash of the block at `height`.
    pub bft_cert_hash: Hash32,
    /// Hash of the previous checkpoint of this Demiurge (zero for the first).
    pub prev_checkpoint_hash: Hash32,
}

/// Why a checkpoint is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointError {
    /// Wrong encoded length.
    BadLength,
    /// Wrong magic.
    BadMagic,
    /// Wrong version.
    BadVersion,
    /// Checkpoint number 0 is reserved for the Demiurge record itself.
    ZeroCheckpoint,
    /// First checkpoint must link to zero; later ones must not.
    LinkShape,
    /// Sequence does not follow the previous checkpoint.
    Sequence,
    /// Height or avatar count did not increase.
    NotIncreasing,
    /// Previous hash does not match.
    BrokenLink,
    /// Different Demiurge.
    WrongDemiurge,
}

impl RollingCheckpoint {
    /// Crown Lock position of this checkpoint.
    pub fn position(&self) -> Position {
        Position {
            demiurge_index: self.demiurge_index,
            checkpoint: self.checkpoint,
        }
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(CHECKPOINT_ENCODED_LEN);
        o.extend_from_slice(CHECKPOINT_MAGIC);
        o.push(CHECKPOINT_VERSION);
        o.extend_from_slice(&self.demiurge_index.to_le_bytes());
        o.extend_from_slice(&self.checkpoint.to_le_bytes());
        o.extend_from_slice(&self.height.to_le_bytes());
        o.extend_from_slice(&self.avatar_count.to_le_bytes());
        o.extend_from_slice(&self.partial_root);
        o.extend_from_slice(&self.bft_cert_hash);
        o.extend_from_slice(&self.prev_checkpoint_hash);
        o
    }

    /// Strict decoding.
    pub fn decode(b: &[u8]) -> Result<Self, CheckpointError> {
        if b.len() != CHECKPOINT_ENCODED_LEN {
            return Err(CheckpointError::BadLength);
        }
        if &b[0..4] != CHECKPOINT_MAGIC {
            return Err(CheckpointError::BadMagic);
        }
        if b[4] != CHECKPOINT_VERSION {
            return Err(CheckpointError::BadVersion);
        }
        let u = |o: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[o..o + 8]);
            u64::from_le_bytes(x)
        };
        let h = |o: usize| {
            let mut x = [0u8; 32];
            x.copy_from_slice(&b[o..o + 32]);
            x
        };
        let c = RollingCheckpoint {
            demiurge_index: u(5),
            checkpoint: u(13),
            height: u(21),
            avatar_count: u(29),
            partial_root: h(37),
            bft_cert_hash: h(69),
            prev_checkpoint_hash: h(101),
        };
        c.check_shape()?;
        Ok(c)
    }

    fn check_shape(&self) -> Result<(), CheckpointError> {
        if self.checkpoint == 0 {
            return Err(CheckpointError::ZeroCheckpoint);
        }
        if (self.checkpoint == 1) != (self.prev_checkpoint_hash == ZERO_HASH) {
            return Err(CheckpointError::LinkShape);
        }
        Ok(())
    }

    /// Checkpoint hash.
    pub fn hash(&self) -> Hash32 {
        sha256(&[CHECKPOINT_HASH_DOMAIN, &self.encode()])
    }

    /// Build the checkpoint after `prev` (or the first if `None`).
    pub fn next(
        prev: Option<&RollingCheckpoint>,
        demiurge_index: u64,
        height: u64,
        avatar_count: u64,
        partial_root: Hash32,
        bft_cert_hash: Hash32,
    ) -> Result<Self, CheckpointError> {
        let c = match prev {
            None => RollingCheckpoint {
                demiurge_index,
                checkpoint: 1,
                height,
                avatar_count,
                partial_root,
                bft_cert_hash,
                prev_checkpoint_hash: ZERO_HASH,
            },
            Some(p) => RollingCheckpoint {
                demiurge_index,
                checkpoint: p.checkpoint.saturating_add(1),
                height,
                avatar_count,
                partial_root,
                bft_cert_hash,
                prev_checkpoint_hash: p.hash(),
            },
        };
        if let Some(p) = prev {
            c.follows(p)?;
        }
        c.check_shape()?;
        Ok(c)
    }

    /// Check that `self` follows `prev`.
    pub fn follows(&self, prev: &RollingCheckpoint) -> Result<(), CheckpointError> {
        if self.demiurge_index != prev.demiurge_index {
            return Err(CheckpointError::WrongDemiurge);
        }
        if prev.checkpoint.checked_add(1) != Some(self.checkpoint) {
            return Err(CheckpointError::Sequence);
        }
        if self.height <= prev.height || self.avatar_count <= prev.avatar_count {
            return Err(CheckpointError::NotIncreasing);
        }
        if self.prev_checkpoint_hash != prev.hash() {
            return Err(CheckpointError::BrokenLink);
        }
        Ok(())
    }
}

/// Verify a chain of checkpoints of one Demiurge.
pub fn verify_chain(chain: &[RollingCheckpoint]) -> Result<(), CheckpointError> {
    for (n, c) in chain.iter().enumerate() {
        c.check_shape()?;
        if n == 0 {
            if c.checkpoint != 1 {
                return Err(CheckpointError::Sequence);
            }
        } else {
            c.follows(&chain[n - 1])?;
        }
    }
    Ok(())
}
// יְהֹוָה יִרְאֶה
