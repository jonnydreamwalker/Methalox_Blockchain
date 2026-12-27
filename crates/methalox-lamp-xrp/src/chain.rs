// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! XRPL validated-ledger chain tracker: linkage (parent hash, sequence = parent + 1),
//! optional parent close-time consistency, highest-sequence fork choice with a deterministic
//! tie-break on the smallest ledger hash, confirmation depth against a parameterized
//! min_confirmations (W_xrp), and detection of orphaned and rolled-back ledgers.
//!
//! XRPL ledgers are final once validated by consensus. This tracker follows header linkage
//! and counts confirmation depth from the best tip; it does not check validator signatures or
//! validation quorums. That check belongs to later integration work.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::LampXrpError;
use crate::hash::Hash32;
use crate::header::XrpLedgerHeader;

/// Configuration of an [XrpLedgerChain]. Every bound is a parameter; nothing here is final.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrpChainConfig {
    /// Trusted anchor ledger header (ledger 32570, or a later checkpoint ledger).
    pub anchor: XrpLedgerHeader,
    /// Confirmations required before a stamp counts as confirmed (W_xrp). Must be at least 1.
    pub min_confirmations: u32,
    /// Require each ledger's parent_close_time to equal its parent's close_time.
    pub require_parent_close_time: bool,
    /// Largest number of stored ledgers, anchor included.
    pub max_ledgers: usize,
}

impl XrpChainConfig {
    /// Configuration anchored at `anchor` with `min_confirmations` and the close-time check on.
    pub fn new(anchor: XrpLedgerHeader, min_confirmations: u32) -> XrpChainConfig {
        XrpChainConfig {
            anchor,
            min_confirmations,
            require_parent_close_time: true,
            max_ledgers: 1_000_000,
        }
    }
}

/// Where a stored ledger sits relative to the active chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerStatus {
    /// On the active chain.
    Active,
    /// Stored, but on a branch that never became the active chain (orphaned).
    Orphaned,
    /// Was on the active chain at some point and was later rolled back by a reorg.
    RolledBack,
    /// Not stored.
    Unknown,
}

/// Result of adding a ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertOutcome {
    /// Hash of the added ledger.
    pub hash: Hash32,
    /// Sequence of the added ledger.
    pub ledger_seq: u32,
    /// True if the added ledger is the new best tip.
    pub new_best: bool,
    /// True if the active chain changed to a branch that does not extend the previous best tip.
    pub reorg: bool,
    /// Ledgers that were on the active chain before this insertion and are not on it now.
    pub rolled_back: Vec<Hash32>,
}

#[derive(Clone, Debug)]
struct Node {
    header: XrpLedgerHeader,
    parent: Option<Hash32>,
}

/// A tree of linked XRPL ledger headers with highest-sequence fork choice.
#[derive(Clone, Debug)]
pub struct XrpLedgerChain {
    config: XrpChainConfig,
    nodes: BTreeMap<Hash32, Node>,
    best: Hash32,
    ever_active: BTreeSet<Hash32>,
}

impl XrpLedgerChain {
    /// Creates a chain from its anchor. min_confirmations must be at least 1.
    pub fn new(config: XrpChainConfig) -> Result<XrpLedgerChain, LampXrpError> {
        if config.min_confirmations == 0 {
            return Err(LampXrpError::InvalidConfig(
                "min_confirmations must be at least 1",
            ));
        }
        if config.max_ledgers == 0 {
            return Err(LampXrpError::InvalidConfig(
                "max_ledgers must be at least 1",
            ));
        }
        let hash = config.anchor.ledger_hash();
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
        Ok(XrpLedgerChain {
            config,
            nodes,
            best: hash,
            ever_active,
        })
    }

    /// Chain configuration.
    pub fn config(&self) -> &XrpChainConfig {
        &self.config
    }

    /// Required confirmations (W_xrp).
    pub fn min_confirmations(&self) -> u32 {
        self.config.min_confirmations
    }

    /// Number of stored ledgers.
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

    /// Sequence of the best tip.
    pub fn best_seq(&self) -> u32 {
        self.nodes
            .get(&self.best)
            .map(|n| n.header.ledger_seq)
            .unwrap_or(0)
    }

    /// True if the ledger is stored.
    pub fn contains(&self, hash: &Hash32) -> bool {
        self.nodes.contains_key(hash)
    }

    /// Stored ledger header by hash.
    pub fn header(&self, hash: &Hash32) -> Option<&XrpLedgerHeader> {
        self.nodes.get(hash).map(|n| &n.header)
    }

    /// Validates and stores a ledger header: its parent must be stored, its sequence must be
    /// the parent sequence + 1, its parent_close_time must match when configured, and it must
    /// not already be stored.
    ///
    /// Fork choice: the tip with the highest ledger sequence wins. At equal sequence the tip
    /// with the smaller ledger hash wins, so the result does not depend on arrival order.
    pub fn insert_header(
        &mut self,
        header: XrpLedgerHeader,
    ) -> Result<InsertOutcome, LampXrpError> {
        let hash = header.ledger_hash();
        if self.nodes.contains_key(&hash) {
            return Err(LampXrpError::DuplicateLedger);
        }
        if self.nodes.len() >= self.config.max_ledgers {
            return Err(LampXrpError::InvalidConfig("ledger store is full"));
        }
        let parent = self
            .nodes
            .get(&header.parent_hash)
            .ok_or(LampXrpError::UnknownParent)?;
        if parent.header.ledger_seq.checked_add(1) != Some(header.ledger_seq) {
            return Err(LampXrpError::BadLedgerSequence);
        }
        if self.config.require_parent_close_time
            && header.parent_close_time != parent.header.close_time
        {
            return Err(LampXrpError::ParentCloseTimeMismatch);
        }
        let parent_hash = header.parent_hash;
        let ledger_seq = header.ledger_seq;
        self.nodes.insert(
            hash,
            Node {
                header,
                parent: Some(parent_hash),
            },
        );

        let old_best = self.best;
        let best_seq = self.best_seq();
        let better = ledger_seq > best_seq || (ledger_seq == best_seq && hash < old_best);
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
            ledger_seq,
            new_best: better,
            reorg,
            rolled_back,
        })
    }

    /// Decodes and stores a 118-byte ledger header.
    pub fn insert_bytes(&mut self, bytes: &[u8]) -> Result<InsertOutcome, LampXrpError> {
        self.insert_header(XrpLedgerHeader::decode(bytes)?)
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

    /// True if the stored ledger is on the active chain.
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

    /// Status of a ledger relative to the active chain.
    pub fn status(&self, hash: &Hash32) -> LedgerStatus {
        if !self.nodes.contains_key(hash) {
            return LedgerStatus::Unknown;
        }
        if self.is_active(hash) {
            LedgerStatus::Active
        } else if self.ever_active.contains(hash) {
            LedgerStatus::RolledBack
        } else {
            LedgerStatus::Orphaned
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

    /// Confirmations of a ledger: best_seq - ledger_seq + 1, only if the ledger is on the
    /// active chain. An orphaned or rolled-back ledger has no confirmations.
    pub fn confirmations(&self, hash: &Hash32) -> Result<u32, LampXrpError> {
        let node = self.nodes.get(hash).ok_or(LampXrpError::UnknownLedger)?;
        if !self.is_active(hash) {
            return Err(LampXrpError::LedgerNotActive);
        }
        Ok(self
            .best_seq()
            .saturating_sub(node.header.ledger_seq)
            .saturating_add(1))
    }

    /// True if the ledger is on the active chain with at least min_confirmations (W_xrp).
    pub fn is_confirmed(&self, hash: &Hash32) -> bool {
        matches!(self.confirmations(hash), Ok(c) if c >= self.config.min_confirmations)
    }
}
// יְהֹוָה יִרְאֶה
