// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Ethereum header-chain tracker: linkage (parent hash, strictly increasing number),
//! optional timestamp monotonicity, highest-block fork choice with a deterministic tie-break
//! on the smallest block hash, confirmation depth against a parameterized min_confirmations
//! (W_eth), and detection of orphaned and rolled-back headers.
//!
//! This tracker follows header linkage only. It does not verify proof of work or the
//! post-Merge beacon-chain sync-committee finality; a finalized-checkpoint light client is
//! later integration work (phased plan 4b).

use std::collections::{BTreeMap, BTreeSet};

use crate::error::LampEthError;
use crate::header::{EthHeader, Hash32};

/// Configuration of an [EthHeaderChain]. Every bound is a parameter; nothing here is final.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthChainConfig {
    /// Trusted anchor header (the genesis header, or a later checkpoint header).
    pub anchor: EthHeader,
    /// Confirmations required before a stamp counts as confirmed (W_eth). Must be at least 1.
    pub min_confirmations: u64,
    /// Require every header's timestamp to be strictly greater than its parent's.
    pub require_increasing_timestamp: bool,
    /// Largest number of stored headers, anchor included.
    pub max_headers: usize,
}

impl EthChainConfig {
    /// Configuration anchored at anchor with min_confirmations and increasing timestamps.
    pub fn new(anchor: EthHeader, min_confirmations: u64) -> EthChainConfig {
        EthChainConfig {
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
    /// Stored, but on a branch that never became the active chain (orphaned).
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
    /// Number of the added header.
    pub number: u64,
    /// True if the added header is the new best tip.
    pub new_best: bool,
    /// True if the active chain changed to a branch that does not extend the previous best tip.
    pub reorg: bool,
    /// Headers that were on the active chain before this insertion and are not on it now.
    pub rolled_back: Vec<Hash32>,
}

#[derive(Clone, Debug)]
struct Node {
    header: EthHeader,
    parent: Option<Hash32>,
}

/// A tree of linked Ethereum headers with highest-block fork choice.
#[derive(Clone, Debug)]
pub struct EthHeaderChain {
    config: EthChainConfig,
    nodes: BTreeMap<Hash32, Node>,
    best: Hash32,
    ever_active: BTreeSet<Hash32>,
}

impl EthHeaderChain {
    /// Creates a chain from its anchor. min_confirmations must be at least 1.
    pub fn new(config: EthChainConfig) -> Result<EthHeaderChain, LampEthError> {
        if config.min_confirmations == 0 {
            return Err(LampEthError::InvalidConfig(
                "min_confirmations must be at least 1",
            ));
        }
        if config.max_headers == 0 {
            return Err(LampEthError::InvalidConfig(
                "max_headers must be at least 1",
            ));
        }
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
        Ok(EthHeaderChain {
            config,
            nodes,
            best: hash,
            ever_active,
        })
    }

    /// Chain configuration.
    pub fn config(&self) -> &EthChainConfig {
        &self.config
    }

    /// Required confirmations (W_eth).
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

    /// Hash of the best tip.
    pub fn best_tip(&self) -> Hash32 {
        self.best
    }

    /// Number of the best tip.
    pub fn best_number(&self) -> u64 {
        self.nodes
            .get(&self.best)
            .map(|n| n.header.number)
            .unwrap_or(0)
    }

    /// True if the header is stored.
    pub fn contains(&self, hash: &Hash32) -> bool {
        self.nodes.contains_key(hash)
    }

    /// Stored header by hash.
    pub fn header(&self, hash: &Hash32) -> Option<&EthHeader> {
        self.nodes.get(hash).map(|n| &n.header)
    }

    /// Validates and stores a header: its parent must be stored, its number must be the
    /// parent number + 1, its timestamp must increase when configured, and it must not
    /// already be stored.
    ///
    /// Fork choice: the tip with the highest block number wins. At equal height the tip with
    /// the smaller block hash wins, so the result does not depend on arrival order.
    pub fn insert_header(&mut self, header: EthHeader) -> Result<InsertOutcome, LampEthError> {
        let hash = header.block_hash();
        if self.nodes.contains_key(&hash) {
            return Err(LampEthError::DuplicateHeader);
        }
        if self.nodes.len() >= self.config.max_headers {
            return Err(LampEthError::InvalidConfig("header store is full"));
        }
        let parent = self
            .nodes
            .get(&header.parent_hash)
            .ok_or(LampEthError::UnknownParent)?;
        if parent.header.number.checked_add(1) != Some(header.number) {
            return Err(LampEthError::BadBlockNumber);
        }
        if self.config.require_increasing_timestamp && header.timestamp <= parent.header.timestamp {
            return Err(LampEthError::TimestampNotIncreasing);
        }
        let parent_hash = header.parent_hash;
        let number = header.number;
        self.nodes.insert(
            hash,
            Node {
                header,
                parent: Some(parent_hash),
            },
        );

        let old_best = self.best;
        let best_number = self.best_number();
        let better = number > best_number || (number == best_number && hash < old_best);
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
        } else if self.is_active(&hash) {
            self.ever_active.insert(hash);
        }
        Ok(InsertOutcome {
            hash,
            number,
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

    /// Confirmations of a header: best_number - number + 1, only if the header is on the
    /// active chain. An orphaned or rolled-back header has no confirmations.
    pub fn confirmations(&self, hash: &Hash32) -> Result<u64, LampEthError> {
        let node = self.nodes.get(hash).ok_or(LampEthError::UnknownHeader)?;
        if !self.is_active(hash) {
            return Err(LampEthError::HeaderNotActive);
        }
        Ok(self.best_number().saturating_sub(node.header.number) + 1)
    }

    /// True if the header is on the active chain with at least min_confirmations (W_eth).
    pub fn is_confirmed(&self, hash: &Hash32) -> bool {
        matches!(self.confirmations(hash), Ok(c) if c >= self.config.min_confirmations)
    }
}
// יְהֹוָה יִרְאֶה
