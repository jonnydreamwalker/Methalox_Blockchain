// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict NEAR execution outcome log Demiurge stamp extractor and verifier.
//!
//! ## Stamp encoding (Phase 4d, version 1)
//!
//! A stamp is one log line of a successful execution outcome whose executor is the configured
//! emitter account. The log line is the configured prefix (default `"MTHX:"`) followed by the
//! lowercase hex of the same 54-byte payload the Bitcoin lamp reads from OP_RETURN
//! (Phase 4a), the Ethereum lamp reads from a log (Phase 4b) and the XRPL lamp reads from a
//! Memo (Phase 4c):
//!
//! payload = "MTHX" (4 bytes)
//!     || version (1 byte, 0x01)
//!     || verdict (1 byte, 0x01 = VALID, 0x00 = SEEN)
//!     || demiurge_index (8 bytes, u64 little-endian)
//!     || checkpoint (8 bytes, u64 little-endian, 0 for the record itself)
//!     || root (32 bytes, R_i)
//!
//! Verification: the outcome proof commits the outcome to the inclusion header's
//! outcome_root, the optional block proof places the inclusion block in a stored head's
//! block_merkle_root, the status is SuccessValue or SuccessReceiptId, the executor is the
//! emitter, the inclusion header is on the active chain with at least min_confirmations
//! (W_near, counted in active-chain blocks), and the stamp states VALID. Accepted stamps are
//! tracked by Demiurge position; a second accepted stamp at the same position naming a
//! different root is equivocation.
//!
//! Not checked here: the registered operator key (spec 6.4 point 2). On NEAR the executor of
//! a receipt is the receiver contract, so the emitter account binds the stamp to the contract
//! that wrote the log; binding it to the operator's signing key belongs to the lamp registry.

use std::collections::BTreeMap;

use crate::borsh::Hash32;
use crate::chain::NearHeaderChain;
use crate::error::LampNearError;
use crate::header::NearBlockHeader;
use crate::merkle::{verify_block_in_head, verify_outcome_in_block, MerklePathItem, OutcomeProof};
use crate::outcome::MAX_LOG_LEN;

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
/// Default log prefix before the hex payload.
pub const DEFAULT_LOG_PREFIX: &str = "MTHX:";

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampConfig {
    /// Emitter account: the executor of the outcome that wrote the log.
    pub emitter_account: String,
    /// Log prefix before the 108-character lowercase hex payload.
    pub log_prefix: String,
}

impl StampConfig {
    /// Configuration for `emitter_account` with the default prefix `"MTHX:"`.
    pub fn new(emitter_account: &str) -> StampConfig {
        StampConfig {
            emitter_account: emitter_account.to_owned(),
            log_prefix: DEFAULT_LOG_PREFIX.to_owned(),
        }
    }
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
pub fn decode_stamp_payload(payload: &[u8]) -> Result<DemiurgeStamp, LampNearError> {
    if payload.len() > STAMP_PAYLOAD_LEN {
        return Err(LampNearError::StampMalformed("stamp data over 54 bytes"));
    }
    if payload.len() < STAMP_PAYLOAD_LEN {
        return Err(LampNearError::StampMalformed("stamp data under 54 bytes"));
    }
    if &payload[0..4] != ANCHOR_TAG {
        return Err(LampNearError::StampMalformed("wrong stamp tag"));
    }
    if payload[4] != STAMP_VERSION {
        return Err(LampNearError::StampMalformed("unsupported stamp version"));
    }
    let verdict = match payload[5] {
        VERDICT_VALID => StampVerdict::Valid,
        VERDICT_SEEN => StampVerdict::Seen,
        _ => return Err(LampNearError::StampMalformed("unknown verdict")),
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

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Encodes a stamp as a log line: prefix followed by lowercase hex of the payload.
pub fn encode_stamp_log(prefix: &str, stamp: &DemiurgeStamp) -> String {
    let mut s = prefix.to_owned();
    s.push_str(&crate::borsh::hex_lower(&encode_stamp_payload(stamp)));
    s
}

/// Decodes a stamp log line. The line must be exactly prefix + 108 lowercase hex characters.
pub fn decode_stamp_log(prefix: &str, log: &str) -> Result<DemiurgeStamp, LampNearError> {
    if log.len() > MAX_LOG_LEN {
        return Err(LampNearError::StampMalformed("log line too long"));
    }
    let rest = log
        .strip_prefix(prefix)
        .ok_or(LampNearError::StampMalformed("log prefix mismatch"))?;
    if rest.len() != STAMP_PAYLOAD_LEN * 2 {
        return Err(LampNearError::StampMalformed(
            "stamp hex is not 108 characters",
        ));
    }
    let bytes = rest.as_bytes();
    let mut payload = [0u8; STAMP_PAYLOAD_LEN];
    for (i, slot) in payload.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[2 * i]).ok_or(LampNearError::StampMalformed(
            "stamp hex is not lowercase hex",
        ))?;
        let lo = hex_nibble(bytes[2 * i + 1]).ok_or(LampNearError::StampMalformed(
            "stamp hex is not lowercase hex",
        ))?;
        *slot = (hi << 4) | lo;
    }
    decode_stamp_payload(&payload)
}

/// Extracts the stamp from an outcome: the executor must be the emitter, the status must be
/// successful, and exactly one stamp must be carried (several stamp logs are allowed only if
/// they decode to the same stamp). Returns the log index and the stamp.
pub fn stamp_from_outcome(
    outcome: &crate::outcome::ExecutionOutcomeWithId,
    config: &StampConfig,
) -> Result<(usize, DemiurgeStamp), LampNearError> {
    if outcome.executor_id != config.emitter_account {
        return Err(LampNearError::WrongEmitter);
    }
    if !outcome.status.is_success() {
        return Err(LampNearError::ExecutionNotSuccessful);
    }
    let mut found: Option<(usize, DemiurgeStamp)> = None;
    for (i, log) in outcome.logs.iter().enumerate() {
        if !log.starts_with(&config.log_prefix) {
            continue;
        }
        let s = decode_stamp_log(&config.log_prefix, log)?;
        match found {
            None => found = Some((i, s)),
            Some((_, prev)) if prev == s => {}
            Some(_) => return Err(LampNearError::StampLogsConflict),
        }
    }
    found.ok_or(LampNearError::StampLogNotFound)
}

/// Evidence that an outcome carrying a stamp is included in a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampProof {
    /// Outcome proof and the inclusion block hash.
    pub outcome_proof: OutcomeProof,
    /// Optional head whose block_merkle_root the block proof must reach.
    pub head_hash: Option<Hash32>,
}

/// A stamp that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedStamp {
    /// Decoded stamp.
    pub stamp: DemiurgeStamp,
    /// Inclusion block hash.
    pub block_hash: Hash32,
    /// Inclusion block height.
    pub height: u64,
    /// Outcome id (transaction hash or receipt id).
    pub outcome_id: Hash32,
    /// Index of the stamp log within the outcome logs.
    pub log_index: usize,
    /// Confirmations of the inclusion header when checked (active-chain blocks).
    pub confirmations: u64,
}

/// Verifies a stamp proof against the header chain without recording it.
pub fn verify_stamp(
    chain: &NearHeaderChain,
    config: &StampConfig,
    proof: &StampProof,
) -> Result<VerifiedStamp, LampNearError> {
    let block_hash = proof.outcome_proof.block_hash;
    let header: &NearBlockHeader = chain
        .header(&block_hash)
        .ok_or(LampNearError::UnknownHeader)?;
    verify_outcome_in_block(header, &proof.outcome_proof)?;
    if let Some(block_proof) = &proof.outcome_proof.block_proof {
        let head_hash = proof.head_hash.ok_or(LampNearError::InvalidConfig(
            "block proof given without a head hash",
        ))?;
        let head = chain
            .header(&head_hash)
            .ok_or(LampNearError::UnknownHeader)?;
        if !chain.is_active(&head_hash) {
            return Err(LampNearError::HeaderNotActive);
        }
        verify_block_in_head(head, &block_hash, block_proof)?;
    }
    let (log_index, stamp) = stamp_from_outcome(&proof.outcome_proof.outcome, config)?;
    if stamp.verdict == StampVerdict::Seen {
        return Err(LampNearError::StampSaysSeen);
    }
    let confirmations = chain.confirmations(&block_hash)?;
    let need = chain.min_confirmations();
    if confirmations < need {
        return Err(LampNearError::InsufficientConfirmations {
            have: confirmations,
            need,
        });
    }
    Ok(VerifiedStamp {
        stamp,
        block_hash,
        height: header.height(),
        outcome_id: proof.outcome_proof.outcome.id,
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
        chain: &NearHeaderChain,
        config: &StampConfig,
        proof: &StampProof,
    ) -> Result<(VerifiedStamp, RecordOutcome), LampNearError> {
        let v = verify_stamp(chain, config, proof)?;
        let outcome = self.record(v.clone());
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
    /// back by a reorg).
    pub fn stamps_invalidated_by_reorg(&self, chain: &NearHeaderChain) -> Vec<VerifiedStamp> {
        let mut out = Vec::new();
        for entries in self.by_position.values() {
            for e in entries {
                if !chain.is_active(&e.block_hash) {
                    out.push(e.clone());
                }
            }
        }
        out
    }

    /// True if the stamp's inclusion block is still on the active chain with at least W_near.
    pub fn still_confirmed(chain: &NearHeaderChain, v: &VerifiedStamp) -> bool {
        chain.is_confirmed(&v.block_hash)
    }
}

/// Builds a Merkle path item list from (hash, is_left) pairs; helper for callers.
pub fn path_from_pairs(items: &[(Hash32, bool)]) -> Vec<MerklePathItem> {
    items
        .iter()
        .map(|(hash, left)| MerklePathItem {
            hash: *hash,
            direction: if *left {
                crate::merkle::Direction::Left
            } else {
                crate::merkle::Direction::Right
            },
        })
        .collect()
}
// יְהֹוָה יִרְאֶה
