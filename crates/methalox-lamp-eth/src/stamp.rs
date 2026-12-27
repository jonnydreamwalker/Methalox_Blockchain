// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict Ethereum Log Demiurge stamp extractor and verifier.
//!
//! ## Stamp encoding (Phase 4b, version 1)
//!
//! A stamp is one receipt log from the configured emitter contract whose topic0 is the
//! configured stamp topic. The log has exactly one topic, and its data is the same 54-byte
//! payload the Bitcoin lamp reads from OP_RETURN (Phase 4a), so both lamps carry one layout:
//!
//! data = "MTHX" (4 bytes)
//!     || version (1 byte, 0x01)
//!     || verdict (1 byte, 0x01 = VALID, 0x00 = SEEN)
//!     || demiurge_index (8 bytes, u64 little-endian)
//!     || checkpoint (8 bytes, u64 little-endian, 0 for the record itself)
//!     || root (32 bytes, R_i)
//!
//! The spec 6.4 stamp fingerprint SHA-256("METHALOX-STAMP-V1" || lp(chain_id) || u64 i || R_i
//! || commit_cert_hash) can be recomputed by the integrator from the stamped index and root.
//! The exact log layout is reconciled against spec 6.7 at integration.
//!
//! Verification: the receipt is proven in the receipts trie of the named header, the header
//! is on the active chain (not orphaned or rolled back) with at least min_confirmations
//! (W_eth), the receipt did not fail, and the stamp states VALID. Accepted stamps are tracked
//! by Demiurge position; a second accepted stamp at the same position naming a different root
//! is equivocation.

use std::collections::BTreeMap;

use crate::chain::EthHeaderChain;
use crate::error::LampEthError;
use crate::header::Hash32;
use crate::mpt::verify_receipt_proof;
use crate::receipt::{decode_receipt, Log};

/// Stamp tag.
pub const ANCHOR_TAG: &[u8; 4] = b"MTHX";
/// Stamp encoding version.
pub const STAMP_VERSION: u8 = 0x01;
/// Verdict byte: VALID.
pub const VERDICT_VALID: u8 = 0x01;
/// Verdict byte: SEEN.
pub const VERDICT_SEEN: u8 = 0x00;
/// Length of the stamp payload.
pub const STAMP_PAYLOAD_LEN: usize = 4 + 1 + 1 + 8 + 8 + 32;

/// A Crown Lock position: Demiurge index i and rolling-checkpoint number k (spec 6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// Demiurge index.
    pub demiurge_index: u64,
    /// Rolling-checkpoint number; 0 for the Demiurge record itself.
    pub checkpoint: u64,
}

impl Position {
    /// The position of Demiurge record i.
    pub const fn record(i: u64) -> Position {
        Position {
            demiurge_index: i,
            checkpoint: 0,
        }
    }
}

/// What the anchor states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampVerdict {
    /// The lamp checked the record and found it VALID.
    Valid,
    /// The anchor only shows the record was seen, not checked.
    Seen,
}

/// A decoded Demiurge stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DemiurgeStamp {
    /// Encoding version (always 1 for this decoder).
    pub version: u8,
    /// Verdict stated by the anchor.
    pub verdict: StampVerdict,
    /// Position the stamp is for.
    pub position: Position,
    /// Root R_i the stamp names.
    pub root: Hash32,
}

/// Which logs count as stamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StampConfig {
    /// Registered emitter contract address.
    pub emitter_contract: [u8; 20],
    /// Expected topic0 of the stamp event.
    pub stamp_topic0: Hash32,
}

/// Encodes the 54-byte stamp payload.
pub fn encode_stamp_payload(stamp: &DemiurgeStamp) -> Vec<u8> {
    let mut p = Vec::with_capacity(STAMP_PAYLOAD_LEN);
    p.extend_from_slice(ANCHOR_TAG);
    p.push(stamp.version);
    p.push(match stamp.verdict {
        StampVerdict::Valid => VERDICT_VALID,
        StampVerdict::Seen => VERDICT_SEEN,
    });
    p.extend_from_slice(&stamp.position.demiurge_index.to_le_bytes());
    p.extend_from_slice(&stamp.position.checkpoint.to_le_bytes());
    p.extend_from_slice(&stamp.root);
    p
}

/// Decodes a stamp payload.
pub fn decode_stamp_payload(payload: &[u8]) -> Result<DemiurgeStamp, LampEthError> {
    if payload.len() > STAMP_PAYLOAD_LEN {
        return Err(LampEthError::StampMalformed("stamp data over 54 bytes"));
    }
    if payload.len() < STAMP_PAYLOAD_LEN {
        return Err(LampEthError::StampMalformed("stamp data under 54 bytes"));
    }
    if &payload[0..4] != ANCHOR_TAG {
        return Err(LampEthError::StampMalformed("wrong stamp tag"));
    }
    if payload[4] != STAMP_VERSION {
        return Err(LampEthError::StampMalformed("unsupported stamp version"));
    }
    let verdict = match payload[5] {
        VERDICT_VALID => StampVerdict::Valid,
        VERDICT_SEEN => StampVerdict::Seen,
        _ => return Err(LampEthError::StampMalformed("unknown verdict")),
    };
    let mut idx = [0u8; 8];
    idx.copy_from_slice(&payload[6..14]);
    let mut ck = [0u8; 8];
    ck.copy_from_slice(&payload[14..22]);
    let mut root = [0u8; 32];
    root.copy_from_slice(&payload[22..54]);
    Ok(DemiurgeStamp {
        version: payload[4],
        verdict,
        position: Position {
            demiurge_index: u64::from_le_bytes(idx),
            checkpoint: u64::from_le_bytes(ck),
        },
        root,
    })
}

/// True if the log comes from the configured emitter and has the configured topic0.
pub fn is_stamp_log(log: &Log, config: &StampConfig) -> bool {
    log.address == config.emitter_contract && log.topics.first() == Some(&config.stamp_topic0)
}

/// Decodes a log that is already known to match the configuration.
pub fn decode_stamp_log(log: &Log, config: &StampConfig) -> Result<DemiurgeStamp, LampEthError> {
    if log.address != config.emitter_contract {
        return Err(LampEthError::StampMalformed("wrong emitter contract"));
    }
    if log.topics.len() != 1 {
        return Err(LampEthError::StampMalformed(
            "stamp log must have one topic",
        ));
    }
    if log.topics[0] != config.stamp_topic0 {
        return Err(LampEthError::StampMalformed("wrong topic0"));
    }
    decode_stamp_payload(&log.data)
}

/// Finds the stamp in a receipt's logs. Logs from other contracts or with another topic0 are
/// ignored. Several matching logs are allowed only if they decode to the same stamp.
pub fn stamp_from_logs(
    logs: &[Log],
    config: &StampConfig,
) -> Result<(usize, DemiurgeStamp), LampEthError> {
    let mut found: Option<(usize, DemiurgeStamp)> = None;
    for (i, log) in logs.iter().enumerate() {
        if !is_stamp_log(log, config) {
            continue;
        }
        let s = decode_stamp_log(log, config)?;
        match found {
            None => found = Some((i, s)),
            Some((_, prev)) if prev == s => {}
            Some(_) => return Err(LampEthError::StampLogsConflict),
        }
    }
    found.ok_or(LampEthError::StampLogNotFound)
}

/// Evidence that a receipt is included in a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampProof {
    /// Hash of the block that includes the receipt.
    pub block_hash: Hash32,
    /// Transaction index of the receipt in the block.
    pub tx_index: u64,
    /// Receipt trie nodes from the root down, including inline nodes.
    pub proof: Vec<Vec<u8>>,
}

/// A stamp that passed every check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedStamp {
    /// Decoded stamp.
    pub stamp: DemiurgeStamp,
    /// Inclusion block hash.
    pub block_hash: Hash32,
    /// Inclusion block number.
    pub block_number: u64,
    /// Transaction index of the receipt.
    pub tx_index: u64,
    /// Index of the stamp log within the receipt.
    pub log_index: usize,
    /// Confirmations of the inclusion block when checked.
    pub confirmations: u64,
}

/// Verifies a stamp proof against the header chain without recording it.
pub fn verify_stamp(
    chain: &EthHeaderChain,
    config: &StampConfig,
    proof: &StampProof,
) -> Result<VerifiedStamp, LampEthError> {
    let header = chain
        .header(&proof.block_hash)
        .ok_or(LampEthError::UnknownHeader)?;
    let encoded = verify_receipt_proof(&header.receipts_root, proof.tx_index, &proof.proof)?;
    let receipt = decode_receipt(&encoded)?;
    if !receipt.succeeded() {
        return Err(LampEthError::StampMalformed("receipt status is failed"));
    }
    let (log_index, stamp) = stamp_from_logs(&receipt.logs, config)?;
    if stamp.verdict == StampVerdict::Seen {
        return Err(LampEthError::StampSaysSeen);
    }
    let confirmations = chain.confirmations(&proof.block_hash)?;
    let need = chain.min_confirmations();
    if confirmations < need {
        return Err(LampEthError::InsufficientConfirmations {
            have: confirmations,
            need,
        });
    }
    Ok(VerifiedStamp {
        stamp,
        block_hash: proof.block_hash,
        block_number: header.number,
        tx_index: proof.tx_index,
        log_index,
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
        chain: &EthHeaderChain,
        config: &StampConfig,
        proof: &StampProof,
    ) -> Result<(VerifiedStamp, RecordOutcome), LampEthError> {
        let v = verify_stamp(chain, config, proof)?;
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
    pub fn stamps_invalidated_by_reorg(&self, chain: &EthHeaderChain) -> Vec<VerifiedStamp> {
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

    /// True if the stamp is still on the active chain with at least W_eth confirmations.
    pub fn still_confirmed(chain: &EthHeaderChain, v: &VerifiedStamp) -> bool {
        chain.is_confirmed(&v.block_hash)
    }
}
// יְהֹוָה יִרְאֶה
