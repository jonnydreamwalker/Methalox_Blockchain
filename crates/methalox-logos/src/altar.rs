// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The Altar: a staging buffer under the chain (spec O11).
//!
//! The Altar gathers a Demiurge's Avatars as their blocks finalize. It is not a chain. When the
//! buffer holds exactly the Demiurge size it is full, and the caller takes the filled Demiurge
//! out; Avatars beyond that go into the next Demiurge. A block that straddles the boundary is
//! split, so each Demiurge holds exactly its size.

use crate::merkle::{avatar_hash, root_of_avatar_hashes};
use crate::Hash32;

/// One Avatar waiting in the Altar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedAvatar {
    /// Hash of the Avatar's canonical bytes.
    pub hash: Hash32,
    /// Height of the finalized block that carried it.
    pub block_height: u64,
}

/// A Demiurge's Avatars taken out of the Altar when it filled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilledDemiurge {
    /// Demiurge index.
    pub index: u64,
    /// Avatar hashes, in order.
    pub avatars: Vec<Hash32>,
    /// First covered block height.
    pub first_block: u64,
    /// Last covered block height.
    pub last_block: u64,
    /// Merkle root R_i.
    pub root: Hash32,
}

/// Why the Altar refused input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltarError {
    /// Demiurge size is zero.
    ZeroSize,
    /// A finalized block arrived with a height below the last one staged.
    BlockHeightWentBackwards {
        /// Last staged height.
        last: u64,
        /// Height offered.
        offered: u64,
    },
}

/// The Altar buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Altar {
    size: u64,
    next_index: u64,
    staged: Vec<StagedAvatar>,
    last_height: Option<u64>,
}

impl Altar {
    /// New Altar for Demiurges of `size` Avatars, starting at index `first_index`.
    pub fn new(size: u64, first_index: u64) -> Result<Self, AltarError> {
        if size == 0 {
            return Err(AltarError::ZeroSize);
        }
        Ok(Altar {
            size,
            next_index: first_index,
            staged: Vec::new(),
            last_height: None,
        })
    }

    /// Demiurge size.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Index of the Demiurge now being filled.
    pub fn current_index(&self) -> u64 {
        self.next_index
    }

    /// Avatars staged for the current Demiurge.
    pub fn staged(&self) -> &[StagedAvatar] {
        &self.staged
    }

    /// Number of Avatars staged.
    pub fn staged_count(&self) -> u64 {
        self.staged.len() as u64
    }

    /// Whether the current Demiurge is full.
    pub fn is_full(&self) -> bool {
        self.staged_count() == self.size
    }

    /// Root of the partial record staged so far (for rolling checkpoints).
    pub fn partial_root(&self) -> Hash32 {
        let h: Vec<Hash32> = self.staged.iter().map(|a| a.hash).collect();
        root_of_avatar_hashes(&h)
    }

    /// Stage the Avatars of one finalized block, given as canonical bytes, in block order.
    /// Returns every Demiurge that filled while staging this block, in index order.
    pub fn stage_finalized_block(
        &mut self,
        block_height: u64,
        avatars: &[Vec<u8>],
    ) -> Result<Vec<FilledDemiurge>, AltarError> {
        if let Some(last) = self.last_height {
            if block_height < last {
                return Err(AltarError::BlockHeightWentBackwards {
                    last,
                    offered: block_height,
                });
            }
        }
        let mut filled = Vec::new();
        for a in avatars {
            self.staged.push(StagedAvatar {
                hash: avatar_hash(a),
                block_height,
            });
            if self.is_full() {
                filled.push(self.take_filled());
            }
        }
        self.last_height = Some(block_height);
        Ok(filled)
    }

    fn take_filled(&mut self) -> FilledDemiurge {
        let taken = std::mem::take(&mut self.staged);
        let avatars: Vec<Hash32> = taken.iter().map(|a| a.hash).collect();
        let first_block = taken.first().map(|a| a.block_height).unwrap_or(0);
        let last_block = taken.last().map(|a| a.block_height).unwrap_or(0);
        let root = root_of_avatar_hashes(&avatars);
        let index = self.next_index;
        self.next_index = self.next_index.saturating_add(1);
        FilledDemiurge {
            index,
            avatars,
            first_block,
            last_block,
            root,
        }
    }
}
// יְהֹוָה יִרְאֶה
