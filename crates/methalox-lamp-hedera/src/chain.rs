// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Hedera record file chain tracker.
//!
//! A block is identified by the end running hash of its v6 record file (the mirror node
//! `hash`). Its parent is the block whose end running hash equals this file's start running
//! hash (the mirror node `previous_hash`). Hedera block numbers do not skip, so a child must
//! have block number = parent block number + 1.
//!
//! Fork choice is the tip with the highest block number. At equal block number the tip with
//! the smallest end running hash wins, so the result does not depend on arrival order.
//!
//! **Confirmation depth** is the number of active-chain blocks from the block up to and
//! including the best tip. The block itself counts as 1. This matches the XRP and NEAR lamps.
//!
//! The tracker follows running-hash linkage only. Node signatures are checked separately by
//! [crate::sig::attest_record_file].

use std::collections::{BTreeMap, BTreeSet};

use crate::error::LampHederaError;
use crate::hash::Hash48;
use crate::record::RecordFile;

/// Header fields of one record file used for chain tracking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// Block number.
    pub block_number: u64,
    /// Start running hash (mirror node `previous_hash`).
    pub start_running_hash: Hash48,
    /// End running hash (mirror node `hash`), the block identity.
    pub end_running_hash: Hash48,
}

impl BlockHeader {
    /// Header of a parsed record file.
    pub fn from_record_file(file: &RecordFile) -> BlockHeader {
        BlockHeader {
            block_number: file.block_number,
            start_running_hash: file.start_running_hash,
            end_running_hash: file.end_running_hash,
        }
    }
}

/// Configuration of a [HederaBlockChain].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HederaChainConfig {
    /// Trusted anchor block.
    pub anchor: BlockHeader,
    /// Confirmations required before a stamp counts as confirmed (W_hedera). At least 1.
    pub min_confirmations: u64,
    /// Largest number of stored blocks, anchor included.
    pub max_blocks: usize,
}

impl HederaChainConfig {
    /// Configuration anchored at `anchor` with `min_confirmations`.
    pub fn new(anchor: BlockHeader, min_confirmations: u64) -> HederaChainConfig {
        HederaChainConfig {
            anchor,
            min_confirmations,
            max_blocks: 1_000_000,
        }
    }
}

/// Where a stored block sits relative to the active chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockStatus {
    /// On the active chain.
    Active,
    /// Stored, but on a branch that never became the active chain.
    Orphaned,
    /// Was on the active chain and was later rolled back by a reorg.
    RolledBack,
    /// Not stored.
    Unknown,
}

/// Result of adding a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertOutcome {
    /// End running hash of the added block.
    pub hash: Hash48,
    /// Block number of the added block.
    pub block_number: u64,
    /// True if the added block is the new best tip.
    pub new_best: bool,
    /// True if the active chain changed to a branch that does not extend the previous best tip.
    pub reorg: bool,
    /// Blocks that were on the active chain before this insertion and are not on it now.
    pub rolled_back: Vec<Hash48>,
}

#[derive(Clone, Debug)]
struct Node {
    header: BlockHeader,
    parent: Option<Hash48>,
}

/// A tree of linked Hedera record file headers with highest-block-number fork choice.
#[derive(Clone, Debug)]
pub struct HederaBlockChain {
    config: HederaChainConfig,
    nodes: BTreeMap<Hash48, Node>,
    best: Hash48,
    ever_active: BTreeSet<Hash48>,
}

impl HederaBlockChain {
    /// Creates a chain from its anchor. min_confirmations must be at least 1.
    pub fn new(config: HederaChainConfig) -> Result<HederaBlockChain, LampHederaError> {
        if config.min_confirmations == 0 {
            return Err(LampHederaError::InvalidConfig(
                "min_confirmations must be at least 1",
            ));
        }
        if config.max_blocks == 0 {
            return Err(LampHederaError::InvalidConfig(
                "max_blocks must be at least 1",
            ));
        }
        let hash = config.anchor.end_running_hash;
        let mut nodes = BTreeMap::new();
        nodes.insert(
            hash,
            Node {
                header: config.anchor,
                parent: None,
            },
        );
        let mut ever_active = BTreeSet::new();
        ever_active.insert(hash);
        Ok(HederaBlockChain {
            config,
            nodes,
            best: hash,
            ever_active,
        })
    }

    /// Chain configuration.
    pub fn config(&self) -> &HederaChainConfig {
        &self.config
    }

    /// Required confirmations (W_hedera).
    pub fn min_confirmations(&self) -> u64 {
        self.config.min_confirmations
    }

    /// Number of stored blocks.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Always false: the anchor is always stored.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// End running hash of the best tip.
    pub fn best_tip(&self) -> Hash48 {
        self.best
    }

    /// Block number of the best tip.
    pub fn best_block_number(&self) -> u64 {
        self.nodes
            .get(&self.best)
            .map(|n| n.header.block_number)
            .unwrap_or(0)
    }

    /// True if the block is stored.
    pub fn contains(&self, hash: &Hash48) -> bool {
        self.nodes.contains_key(hash)
    }

    /// Stored header by end running hash.
    pub fn header(&self, hash: &Hash48) -> Option<&BlockHeader> {
        self.nodes.get(hash).map(|n| &n.header)
    }

    /// Validates and stores a block. Its parent must be stored, its start running hash must
    /// equal the parent's end running hash, its block number must be the parent's plus one,
    /// and it must not already be stored.
    pub fn insert_block(&mut self, header: BlockHeader) -> Result<InsertOutcome, LampHederaError> {
        let hash = header.end_running_hash;
        if self.nodes.contains_key(&hash) {
            return Err(LampHederaError::DuplicateBlock);
        }
        if self.nodes.len() >= self.config.max_blocks {
            return Err(LampHederaError::InvalidConfig("block store is full"));
        }
        let parent_hash = header.start_running_hash;
        let parent = self
            .nodes
            .get(&parent_hash)
            .ok_or(LampHederaError::UnknownParent)?;
        if header.block_number != parent.header.block_number.saturating_add(1) {
            return Err(LampHederaError::BadBlockNumber);
        }
        let previous_active = self.active_set();
        let previous_best = self.best;
        self.nodes.insert(
            hash,
            Node {
                header,
                parent: Some(parent_hash),
            },
        );
        self.best = self.choose_best();
        let active = self.active_set();
        let mut rolled_back = Vec::new();
        for h in &previous_active {
            if !active.contains(h) {
                rolled_back.push(*h);
            }
        }
        for h in &active {
            self.ever_active.insert(*h);
        }
        let new_best = self.best == hash;
        let reorg = self.best != previous_best && !rolled_back.is_empty();
        Ok(InsertOutcome {
            hash,
            block_number: header.block_number,
            new_best,
            reorg,
            rolled_back,
        })
    }

    fn choose_best(&self) -> Hash48 {
        let mut best = self.best;
        let mut best_number = self
            .nodes
            .get(&best)
            .map(|n| n.header.block_number)
            .unwrap_or(0);
        // A node is a tip if no stored child names it as parent.
        let mut parents = BTreeSet::new();
        for n in self.nodes.values() {
            if let Some(p) = n.parent {
                parents.insert(p);
            }
        }
        for (h, n) in &self.nodes {
            if parents.contains(h) {
                continue;
            }
            let number = n.header.block_number;
            if number > best_number || (number == best_number && *h < best) {
                best = *h;
                best_number = number;
            }
        }
        best
    }

    fn active_set(&self) -> BTreeSet<Hash48> {
        self.active_chain().into_iter().collect()
    }

    /// True if the block is on the active chain.
    pub fn is_active(&self, hash: &Hash48) -> bool {
        let mut cur = Some(self.best);
        while let Some(h) = cur {
            if h == *hash {
                return true;
            }
            cur = self.nodes.get(&h).and_then(|n| n.parent);
        }
        false
    }

    /// Status of a block relative to the active chain.
    pub fn status(&self, hash: &Hash48) -> BlockStatus {
        if !self.nodes.contains_key(hash) {
            return BlockStatus::Unknown;
        }
        if self.is_active(hash) {
            BlockStatus::Active
        } else if self.ever_active.contains(hash) {
            BlockStatus::RolledBack
        } else {
            BlockStatus::Orphaned
        }
    }

    /// Active-chain block hashes from the anchor to the best tip.
    pub fn active_chain(&self) -> Vec<Hash48> {
        let mut v = Vec::new();
        let mut cur = Some(self.best);
        while let Some(h) = cur {
            v.push(h);
            cur = self.nodes.get(&h).and_then(|n| n.parent);
        }
        v.reverse();
        v
    }

    /// Confirmations of a block: active-chain blocks from the block up to and including the
    /// best tip. Only defined for blocks on the active chain.
    pub fn confirmations(&self, hash: &Hash48) -> Result<u64, LampHederaError> {
        if !self.nodes.contains_key(hash) {
            return Err(LampHederaError::UnknownBlock);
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
        Err(LampHederaError::BlockNotActive)
    }

    /// True if the block is on the active chain with at least min_confirmations (W_hedera).
    pub fn is_confirmed(&self, hash: &Hash48) -> bool {
        matches!(self.confirmations(hash), Ok(c) if c >= self.config.min_confirmations)
    }
}
// יְהֹוָה יִרְאֶה
