// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Stamp verification and equivocation tracking.
//!
//! A stamp is accepted only if its OP_RETURN decodes strictly, the transaction id is included
//! in the named header's Merkle root, that header is on the active chain (not orphaned or
//! rolled back), the header has at least min_confirmations (W_btc) confirmations, and the
//! stamp states VALID (spec 6.4). Accepted stamps are tracked by Demiurge position; a second
//! accepted stamp at the same position naming a different root is equivocation.

use std::collections::BTreeMap;

use crate::chain::BtcHeaderChain;
use crate::error::LampBtcError;
use crate::header::Hash32;
use crate::merkle::{verify_merkle_proof, MerkleProof};
use crate::op_return::{stamp_from_tx, DemiurgeStamp, Position, StampVerdict};
use crate::tx::parse_tx;

/// Evidence that a stamp transaction is included in a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampProof {
    /// Raw transaction bytes (legacy or segwit serialization).
    pub raw_tx: Vec<u8>,
    /// Hash of the block that includes the transaction, internal byte order.
    pub block_hash: Hash32,
    /// Merkle branch, internal byte order, leaf to root.
    pub siblings: Vec<Hash32>,
    /// Position of the transaction in the block.
    pub tx_index: u32,
    /// Number of transactions in the block.
    pub tx_count: u32,
}

/// A stamp that passed every check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedStamp {
    /// Decoded stamp.
    pub stamp: DemiurgeStamp,
    /// Transaction id, internal byte order.
    pub txid: Hash32,
    /// Inclusion block hash, internal byte order.
    pub block_hash: Hash32,
    /// Inclusion block height.
    pub block_height: u32,
    /// Confirmations of the inclusion block when checked.
    pub confirmations: u32,
}

/// Verifies a stamp proof against the header chain without recording it.
pub fn verify_stamp(
    chain: &BtcHeaderChain,
    proof: &StampProof,
) -> Result<VerifiedStamp, LampBtcError> {
    let tx = parse_tx(&proof.raw_tx)?;
    let (_, stamp) = stamp_from_tx(&tx)?;
    match stamp.verdict {
        StampVerdict::Valid => {}
        StampVerdict::Seen => return Err(LampBtcError::StampSaysSeen),
    }
    let header = chain
        .header(&proof.block_hash)
        .ok_or(LampBtcError::UnknownHeader)?;
    verify_merkle_proof(
        &MerkleProof {
            txid: tx.txid,
            siblings: proof.siblings.clone(),
            index: proof.tx_index,
            tx_count: proof.tx_count,
        },
        &header.merkle_root,
    )?;
    let confirmations = chain.confirmations(&proof.block_hash)?;
    let need = chain.min_confirmations();
    if confirmations < need {
        return Err(LampBtcError::InsufficientConfirmations {
            have: confirmations,
            need,
        });
    }
    Ok(VerifiedStamp {
        stamp,
        txid: tx.txid,
        block_hash: proof.block_hash,
        block_height: chain.height_of(&proof.block_hash).unwrap_or(0),
        confirmations,
    })
}

/// Outcome of recording a verified stamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    /// First accepted stamp at this position.
    Accepted,
    /// The same root was already accepted at this position.
    Duplicate,
    /// A different root was already accepted at this position: equivocation.
    Equivocation {
        /// Position where the conflict was found.
        position: Position,
        /// Roots now recorded at this position, in the order first seen.
        roots: Vec<Hash32>,
    },
}

/// Tracks accepted stamps by Demiurge position and flags equivocation.
#[derive(Clone, Debug, Default)]
pub struct StampLog {
    by_position: BTreeMap<Position, Vec<VerifiedStamp>>,
    equivocations: BTreeMap<Position, Vec<Hash32>>,
}

impl StampLog {
    /// Empty log.
    pub fn new() -> StampLog {
        StampLog::default()
    }

    /// Verifies the proof and, if it passes, records the stamp. A stamp that fails
    /// verification is never recorded.
    pub fn verify_and_record(
        &mut self,
        chain: &BtcHeaderChain,
        proof: &StampProof,
    ) -> Result<(VerifiedStamp, RecordOutcome), LampBtcError> {
        let v = verify_stamp(chain, proof)?;
        let outcome = self.record(v);
        Ok((v, outcome))
    }

    /// Records an already verified stamp.
    pub fn record(&mut self, v: VerifiedStamp) -> RecordOutcome {
        let pos = v.stamp.position;
        let entries = self.by_position.entry(pos).or_default();
        if entries.iter().any(|e| e.stamp.root == v.stamp.root) {
            entries.push(v);
            return RecordOutcome::Duplicate;
        }
        entries.push(v);
        if entries.len() == 1 {
            return RecordOutcome::Accepted;
        }
        let mut roots: Vec<Hash32> = Vec::new();
        for e in entries.iter() {
            if !roots.contains(&e.stamp.root) {
                roots.push(e.stamp.root);
            }
        }
        self.equivocations.insert(pos, roots.clone());
        RecordOutcome::Equivocation {
            position: pos,
            roots,
        }
    }

    /// Accepted stamps at a position, in record order.
    pub fn stamps_at(&self, position: &Position) -> &[VerifiedStamp] {
        self.by_position
            .get(position)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// True if two different roots were accepted at this position.
    pub fn is_equivocated(&self, position: &Position) -> bool {
        self.equivocations.contains_key(position)
    }

    /// Positions with equivocation, in position order.
    pub fn equivocated_positions(&self) -> Vec<Position> {
        self.equivocations.keys().copied().collect()
    }

    /// Distinct roots recorded at an equivocated position.
    pub fn conflicting_roots(&self, position: &Position) -> Option<&[Hash32]> {
        self.equivocations.get(position).map(|v| v.as_slice())
    }

    /// Stamps whose inclusion block is no longer on the active chain (orphaned or rolled
    /// back by a reorg), in position order.
    pub fn stamps_invalidated_by_reorg(&self, chain: &BtcHeaderChain) -> Vec<VerifiedStamp> {
        let mut out = Vec::new();
        for entries in self.by_position.values() {
            for e in entries {
                if !chain.is_active(&e.block_hash) {
                    out.push(*e);
                }
            }
        }
        out
    }

    /// True if the stamp is still on the active chain with at least W_btc confirmations.
    pub fn still_confirmed(chain: &BtcHeaderChain, v: &VerifiedStamp) -> bool {
        chain.is_confirmed(&v.block_hash)
    }
}
// יְהֹוָה יִרְאֶה
