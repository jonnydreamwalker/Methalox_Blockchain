// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! NEAR header chain tracker: linkage (prev_hash equals the parent's block hash, and
//! height strictly greater than the parent's height), optional timestamp monotonicity,
//! fork choice by highest height with a deterministic tie-break on the smallest block hash,
//! confirmation depth against a parameterized min_confirmations (W_near), and detection of
//! orphaned and rolled-back headers.
//!
//! NEAR skips heights when a block producer misses its slot, so a child can have
//! height = parent height + 2 or more. Linkage therefore only requires
//! `height > parent.height`.
//!
//! **Confirmation depth** is the number of active-chain blocks from the header up to and
//! including the best tip (`confirming_blocks`). The header itself counts as 1. This is
//! safer than the height delta `tip.height - height + 1`, which counts skipped heights as
//! if blocks existed there and would overstate depth. The height delta is available
//! separately as [NearHeaderChain::height_depth].
//!
//! This tracker follows header linkage only. It does not check block producer signatures,
//! approvals, or finality gadgets (Doomslug). Those checks belong to later integration work.

use std::collections::{BTreeMap, BTreeSet};

use crate::borsh::Hash32;
use crate::error::LampNearError;
use crate::header::NearBlockHeader;

/// Configuration of a [NearHeaderChain]. Every bound is a parameter; nothing here is final.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearChainConfig {
    /// Trusted anchor header (a checkpoint the operator trusts).
    pub anchor: NearBlockHeader,
    /// Confirmations required before a stamp counts as confirmed (W_near). At least 1.
    pub min_confirmations: u64,
    /// Require each header's timestamp to be greater than its parent's timestamp.
    pub require_increasing_timestamp: bool,
    /// Largest number of stored headers, anchor included.
    pub max_headers: usize,
}

impl NearChainConfig {
    /// Configuration anchored at `anchor` with `min_confirmations` and the timestamp check on.
    pub fn new(anchor: NearBlockHeader, min_confirmations: u64) -> NearChainConfig {
        NearChainConfig {
            anchor,
            min_confirmations,
            require_increasing_timestamp: true,
            max_headers: 1_000_000,
        }
    }
}

/// Where a stored header sits relative to the active chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderStatus {
    /// On the active chain.
    Active,
    /// Stored, but on a branch that never became the active chain.
    Orphaned,
    /// Was on the active chain and was later rolled back by a reorg.
    RolledBack,
    /// Not stored.
    Unknown,
}

/// Result of adding a header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertOutcome {
    /// Block hash of the added header.
    pub hash: Hash32,
    /// Height of the added header.
    pub height: u64,
    /// True if the added header is the new best tip.
    pub new_best: bool,
    /// True if the active chain changed to a branch that does not extend the previous best tip.
    pub reorg: bool,
    /// Headers that were on the active chain before this insertion and are not on it now.
    pub rolled_back: Vec<Hash32>,
}

#[derive(Clone, Debug)]
struct Node {
    header: NearBlockHeader,
    parent: Option<Hash32>,
}

/// A tree of linked NEAR block headers with highest-height fork choice.
#[derive(Clone, Debug)]
pub struct NearHeaderChain {
    config: NearChainConfig,
    nodes: BTreeMap<Hash32, Node>,
    best: Hash32,
    ever_active: BTreeSet<Hash32>,
}

impl NearHeaderChain {
    /// Creates a chain from its anchor. min_confirmations must be at least 1.
    pub fn new(config: NearChainConfig) -> Result<NearHeaderChain, LampNearError> {
        if config.min_confirmations == 0 {
            return Err(LampNearError::InvalidConfig(
                "min_confirmations must be at least 1",
            ));
        }
        if config.max_headers == 0 {
            return Err(LampNearError::InvalidConfig(
                "max_headers must be at least 1",
            ));
        }
        config.anchor.check_inner_rest_bytes()?;
        let hash = config.anchor.block_hash();
        let mut nodes = BTreeMap::new();
        nodes.insert(
            hash,
            Node {
                header: config.anchor.clone(),
                parent: None,
            },
        );
        let mut ever_active = BTreeSet::new();
        ever_active.insert(hash);
        Ok(NearHeaderChain {
            config,
            nodes,
            best: hash,
            ever_active,
        })
    }

    /// Chain configuration.
    pub fn config(&self) -> &NearChainConfig {
        &self.config
    }

    /// Required confirmations (W_near).
    pub fn min_confirmations(&self) -> u64 {
        self.config.min_confirmations
    }

    /// Number of stored headers.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Always false: the anchor is always stored.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Block hash of the best tip.
    pub fn best_tip(&self) -> Hash32 {
        self.best
    }

    /// Height of the best tip.
    pub fn best_height(&self) -> u64 {
        self.nodes
            .get(&self.best)
            .map(|n| n.header.height())
            .unwrap_or(0)
    }

    /// True if the header is stored.
    pub fn contains(&self, hash: &Hash32) -> bool {
        self.nodes.contains_key(hash)
    }

    /// Stored header by block hash.
    pub fn header(&self, hash: &Hash32) -> Option<&NearBlockHeader> {
        self.nodes.get(hash).map(|n| &n.header)
    }

    /// Validates and stores a header. Its parent must be stored, its height must be greater
    /// than the parent's height (skipped heights are allowed), its timestamp must increase
    /// when configured, and it must not already be stored.
    ///
    /// Fork choice: the tip with the highest height wins. At equal height the tip with the
    /// smaller block hash wins, so the result does not depend on arrival order.
    pub fn insert_header(
        &mut self,
        header: NearBlockHeader,
    ) -> Result<InsertOutcome, LampNearError> {
        header.check_inner_rest_bytes()?;
        let hash = header.block_hash();
        if self.nodes.contains_key(&hash) {
            return Err(LampNearError::DuplicateHeader);
        }
        if self.nodes.len() >= self.config.max_headers {
            return Err(LampNearError::InvalidConfig("header store is full"));
        }
        let parent = self
            .nodes
            .get(&header.prev_hash)
            .ok_or(LampNearError::UnknownParent)?;
        if header.height() <= parent.header.height() {
            return Err(LampNearError::BadHeight);
        }
        if self.config.require_increasing_timestamp
            && header.timestamp() <= parent.header.timestamp()
        {
            return Err(LampNearError::TimestampNotIncreasing);
        }
        let parent_hash = header.prev_hash;
        let height = header.height();
        self.nodes.insert(
            hash,
            Node {
                header,
                parent: Some(parent_hash),
            },
        );

        let old_best = self.best;
        let best_height = self.best_height();
        let better = height > best_height || (height == best_height && hash < old_best);
        let mut rolled_back = Vec::new();
        let mut reorg = false;
        if better {
            let old_active = self.active_set_from(old_best);
            self.best = hash;
            let new_active = self.active_set_from(hash);
            for h in &old_active {
                if !new_active.contains(h) {
                    rolled_back.push(*h);
                }
            }
            reorg = !rolled_back.is_empty();
            for h in new_active {
                self.ever_active.insert(h);
            }
        }
        Ok(InsertOutcome {
            hash,
            height,
            new_best: better,
            reorg,
            rolled_back,
        })
    }

    /// Decodes and stores a header in the canonical encoding.
    pub fn insert_bytes(&mut self, bytes: &[u8]) -> Result<InsertOutcome, LampNearError> {
        self.insert_header(NearBlockHeader::decode(bytes)?)
    }

    fn active_set_from(&self, tip: Hash32) -> BTreeSet<Hash32> {
        let mut set = BTreeSet::new();
        let mut cur = Some(tip);
        while let Some(h) = cur {
            if !set.insert(h) {
                break;
            }
            cur = self.nodes.get(&h).and_then(|n| n.parent);
        }
        set
    }

    /// True if the stored header is on the active chain.
    pub fn is_active(&self, hash: &Hash32) -> bool {
        if !self.nodes.contains_key(hash) {
            return false;
        }
        let mut cur = Some(self.best);
        while let Some(h) = cur {
            if h == *hash {
                return true;
            }
            cur = self.nodes.get(&h).and_then(|n| n.parent);
        }
        false
    }

    /// Status of a header relative to the active chain.
    pub fn status(&self, hash: &Hash32) -> HeaderStatus {
        if !self.nodes.contains_key(hash) {
            return HeaderStatus::Unknown;
        }
        if self.is_active(hash) {
            HeaderStatus::Active
        } else if self.ever_active.contains(hash) {
            HeaderStatus::RolledBack
        } else {
            HeaderStatus::Orphaned
        }
    }

    /// Active-chain block hashes from the anchor to the best tip.
    pub fn active_chain(&self) -> Vec<Hash32> {
        let mut v = Vec::new();
        let mut cur = Some(self.best);
        while let Some(h) = cur {
            v.push(h);
            cur = self.nodes.get(&h).and_then(|n| n.parent);
        }
        v.reverse();
        v
    }

    /// Confirmations of a header: the number of active-chain blocks from the header up to and
    /// including the best tip. Only defined for headers on the active chain.
    pub fn confirmations(&self, hash: &Hash32) -> Result<u64, LampNearError> {
        if !self.nodes.contains_key(hash) {
            return Err(LampNearError::UnknownHeader);
        }
        let mut count: u64 = 0;
        let mut cur = Some(self.best);
        while let Some(h) = cur {
            count = count.saturating_add(1);
            if h == *hash {
                return Ok(count);
            }
            cur = self.nodes.get(&h).and_then(|n| n.parent);
        }
        Err(LampNearError::HeaderNotActive)
    }

    /// Height delta from the header to the best tip plus one. Counts skipped heights, so it
    /// can exceed [NearHeaderChain::confirmations]. Only for active headers.
    pub fn height_depth(&self, hash: &Hash32) -> Result<u64, LampNearError> {
        let node = self.nodes.get(hash).ok_or(LampNearError::UnknownHeader)?;
        if !self.is_active(hash) {
            return Err(LampNearError::HeaderNotActive);
        }
        Ok(self
            .best_height()
            .saturating_sub(node.header.height())
            .saturating_add(1))
    }

    /// True if the header is on the active chain with at least min_confirmations (W_near).
    pub fn is_confirmed(&self, hash: &Hash32) -> bool {
        matches!(self.confirmations(hash), Ok(c) if c >= self.config.min_confirmations)
    }
}
// יְהֹוָה יִרְאֶה
