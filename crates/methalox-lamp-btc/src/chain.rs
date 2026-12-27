// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Bitcoin header-chain tracker: linkage, proof of work, cumulative chainwork, most-work tip
//! selection with a deterministic tie-break, confirmation depth against a parameterized
//! min_confirmations (W_btc), and detection of orphaned and rolled-back headers.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::LampBtcError;
use crate::header::{BtcHeader, Hash32};
use crate::u256::U256;

/// Configuration of a [BtcHeaderChain]. Every bound is a parameter; nothing here is final.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcChainConfig {
    /// Trusted anchor header (the genesis header, or a later checkpoint header).
    pub anchor: BtcHeader,
    /// Height of the anchor header.
    pub anchor_height: u32,
    /// Confirmations required before a stamp counts as confirmed (W_btc). Must be at least 1.
    pub min_confirmations: u32,
    /// Optional proof-of-work limit: every header's target must be at most this value
    /// (for example [crate::header::mainnet_pow_limit]).
    pub pow_limit: Option<U256>,
    /// Largest number of stored headers, anchor included.
    pub max_headers: usize,
}

impl BtcChainConfig {
    /// Configuration anchored at anchor (height anchor_height) with min_confirmations.
    pub fn new(anchor: BtcHeader, anchor_height: u32, min_confirmations: u32) -> BtcChainConfig {
        BtcChainConfig {
            anchor,
            anchor_height,
            min_confirmations,
            pow_limit: None,
            max_headers: 1_000_000,
        }
    }
}

/// Where a stored header sits relative to the active chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderStatus {
    /// On the active (most-work) chain.
    Active,
    /// Stored, but on a branch that lost to the active chain (orphaned).
    Orphaned,
    /// Was on the active chain at some point and was later rolled back by a reorg.
    RolledBack,
    /// Not stored.
    Unknown,
}

/// Result of adding a header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertOutcome {
    /// Hash of the added header.
    pub hash: Hash32,
    /// Height of the added header.
    pub height: u32,
    /// True if the added header is the new best tip.
    pub new_best: bool,
    /// True if the active chain changed to a branch that does not extend the previous best tip.
    pub reorg: bool,
    /// Headers that were on the active chain before this insertion and are not on it now.
    pub rolled_back: Vec<Hash32>,
}

#[derive(Clone, Debug)]
struct Node {
    header: BtcHeader,
    height: u32,
    parent: Option<Hash32>,
    chainwork: U256,
}

/// A tree of validated Bitcoin headers with most-work fork choice.
#[derive(Clone, Debug)]
pub struct BtcHeaderChain {
    config: BtcChainConfig,
    nodes: BTreeMap<Hash32, Node>,
    best: Hash32,
    /// Every header that has ever been on the active chain.
    ever_active: BTreeSet<Hash32>,
}

impl BtcHeaderChain {
    /// Creates a chain from its anchor. The anchor must have valid proof of work (within the
    /// configured limit) and min_confirmations must be at least 1.
    pub fn new(config: BtcChainConfig) -> Result<BtcHeaderChain, LampBtcError> {
        if config.min_confirmations == 0 {
            return Err(LampBtcError::InvalidConfig(
                "min_confirmations must be at least 1",
            ));
        }
        if config.max_headers == 0 {
            return Err(LampBtcError::InvalidConfig(
                "max_headers must be at least 1",
            ));
        }
        let target = config.anchor.check_pow(config.pow_limit.as_ref())?;
        let hash = config.anchor.block_hash();
        let mut nodes = BTreeMap::new();
        nodes.insert(
            hash,
            Node {
                header: config.anchor,
                height: config.anchor_height,
                parent: None,
                chainwork: crate::u256::block_work(&target),
            },
        );
        let mut ever_active = BTreeSet::new();
        ever_active.insert(hash);
        Ok(BtcHeaderChain {
            config,
            nodes,
            best: hash,
            ever_active,
        })
    }

    /// Chain configuration.
    pub fn config(&self) -> &BtcChainConfig {
        &self.config
    }

    /// Required confirmations (W_btc).
    pub fn min_confirmations(&self) -> u32 {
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

    /// Hash of the best (most-work) tip.
    pub fn best_tip(&self) -> Hash32 {
        self.best
    }

    /// Height of the best tip.
    pub fn best_height(&self) -> u32 {
        self.nodes.get(&self.best).map(|n| n.height).unwrap_or(0)
    }

    /// True if the header is stored.
    pub fn contains(&self, hash: &Hash32) -> bool {
        self.nodes.contains_key(hash)
    }

    /// Stored header by hash.
    pub fn header(&self, hash: &Hash32) -> Option<&BtcHeader> {
        self.nodes.get(hash).map(|n| &n.header)
    }

    /// Height of a stored header.
    pub fn height_of(&self, hash: &Hash32) -> Option<u32> {
        self.nodes.get(hash).map(|n| n.height)
    }

    /// Cumulative chainwork of a stored header (anchor through that header).
    pub fn chainwork_of(&self, hash: &Hash32) -> Option<U256> {
        self.nodes.get(hash).map(|n| n.chainwork)
    }

    /// Validates and stores a header: its parent must be stored, its proof of work must be
    /// valid (within the configured limit), and it must not already be stored.
    ///
    /// Fork choice: the tip with the most cumulative chainwork wins. On equal chainwork the
    /// tip with the smaller block hash (internal byte order) wins, so the result does not
    /// depend on the order in which competing tips arrived.
    pub fn insert_header(&mut self, header: BtcHeader) -> Result<InsertOutcome, LampBtcError> {
        let hash = header.block_hash();
        if self.nodes.contains_key(&hash) {
            return Err(LampBtcError::DuplicateHeader);
        }
        if self.nodes.len() >= self.config.max_headers {
            return Err(LampBtcError::InvalidConfig("header store is full"));
        }
        let parent = self
            .nodes
            .get(&header.prev_block)
            .ok_or(LampBtcError::UnknownParent)?;
        let height = parent
            .height
            .checked_add(1)
            .ok_or(LampBtcError::HeightOverflow)?;
        let parent_work = parent.chainwork;
        let target = header.check_pow(self.config.pow_limit.as_ref())?;
        let chainwork = parent_work
            .checked_add(&crate::u256::block_work(&target))
            .ok_or(LampBtcError::WorkOverflow)?;
        let parent_hash = header.prev_block;
        self.nodes.insert(
            hash,
            Node {
                header,
                height,
                parent: Some(parent_hash),
                chainwork,
            },
        );

        let old_best = self.best;
        let best_work = self
            .nodes
            .get(&old_best)
            .map(|n| n.chainwork)
            .unwrap_or(U256::ZERO);
        let better = chainwork > best_work || (chainwork == best_work && hash < old_best);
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

    /// Active-chain hashes from the anchor to the best tip.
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

    /// Active-chain hash at height, if that height is on the active chain.
    pub fn active_at_height(&self, height: u32) -> Option<Hash32> {
        let anchor_height = self.config.anchor_height;
        if height < anchor_height || height > self.best_height() {
            return None;
        }
        let mut cur = Some(self.best);
        while let Some(h) = cur {
            let n = self.nodes.get(&h)?;
            if n.height == height {
                return Some(h);
            }
            cur = n.parent;
        }
        None
    }

    /// Confirmations of a header: best_height - height + 1, only if the header is on the
    /// active chain. An orphaned or rolled-back header has no confirmations.
    pub fn confirmations(&self, hash: &Hash32) -> Result<u32, LampBtcError> {
        let node = self.nodes.get(hash).ok_or(LampBtcError::UnknownHeader)?;
        if !self.is_active(hash) {
            return Err(LampBtcError::HeaderNotActive);
        }
        Ok(self.best_height().saturating_sub(node.height) + 1)
    }

    /// True if the header is on the active chain with at least min_confirmations (W_btc).
    pub fn is_confirmed(&self, hash: &Hash32) -> bool {
        matches!(self.confirmations(hash), Ok(c) if c >= self.config.min_confirmations)
    }
}
// יְהֹוָה יִרְאֶה
