// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict XRPL Memo Demiurge stamp extractor and verifier.
//!
//! ## Stamp encoding (Phase 4c, version 1)
//!
//! A stamp is one Memo of a transaction sent by the configured emitter account (when one is
//! configured) whose MemoType equals the configured MemoType. MemoData is the same 54-byte
//! payload the Bitcoin lamp reads from OP_RETURN (Phase 4a) and the Ethereum lamp reads from
//! a log (Phase 4b):
//!
//! MemoData = "MTHX" (4 bytes)
//!     || version (1 byte, 0x01)
//!     || verdict (1 byte, 0x01 = VALID, 0x00 = SEEN)
//!     || demiurge_index (8 bytes, u64 little-endian)
//!     || checkpoint (8 bytes, u64 little-endian, 0 for the record itself)
//!     || root (32 bytes, R_i)
//!
//! Verification: the transaction and its metadata are proven in the transaction SHAMap of the
//! named ledger, the metadata TransactionResult is tesSUCCESS, the ledger is on the active
//! chain (not orphaned or rolled back) with at least min_confirmations (W_xrp), and the stamp
//! states VALID. Accepted stamps are tracked by Demiurge position; a second accepted stamp at
//! the same position naming a different root is equivocation.

use std::collections::BTreeMap;

use crate::chain::XrpLedgerChain;
use crate::error::LampXrpError;
use crate::hash::Hash32;
use crate::memo::{metadata_transaction_result, parse_transaction, TES_SUCCESS};
use crate::shamap::verify_shamap_proof;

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

/// Which memos count as stamps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampConfig {
    /// Registered emitter AccountID. `None` accepts a stamp from any sender (the operator
    /// registry check then belongs to the integrator).
    pub emitter_account: Option<[u8; 20]>,
    /// Expected MemoType bytes.
    pub memo_type: Vec<u8>,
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
pub fn decode_stamp_payload(payload: &[u8]) -> Result<DemiurgeStamp, LampXrpError> {
    if payload.len() > STAMP_PAYLOAD_LEN {
        return Err(LampXrpError::StampMalformed("stamp data over 54 bytes"));
    }
    if payload.len() < STAMP_PAYLOAD_LEN {
        return Err(LampXrpError::StampMalformed("stamp data under 54 bytes"));
    }
    if &payload[0..4] != ANCHOR_TAG {
        return Err(LampXrpError::StampMalformed("wrong stamp tag"));
    }
    if payload[4] != STAMP_VERSION {
        return Err(LampXrpError::StampMalformed("unsupported stamp version"));
    }
    let verdict = match payload[5] {
        VERDICT_VALID => StampVerdict::Valid,
        VERDICT_SEEN => StampVerdict::Seen,
        _ => return Err(LampXrpError::StampMalformed("unknown verdict")),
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

/// Extracts the stamp from a transaction blob: checks the emitter when configured, requires
/// tesSUCCESS in the metadata, and decodes the memo whose MemoType matches the configuration.
/// Several matching memos are allowed only if they decode to the same stamp.
pub fn stamp_from_transaction(
    tx_blob: &[u8],
    meta_blob: &[u8],
    config: &StampConfig,
) -> Result<(usize, DemiurgeStamp), LampXrpError> {
    let tx = parse_transaction(tx_blob)?;
    if let Some(emitter) = config.emitter_account {
        if tx.account != emitter {
            return Err(LampXrpError::WrongEmitter);
        }
    }
    let result = metadata_transaction_result(meta_blob)?;
    if result != TES_SUCCESS {
        return Err(LampXrpError::TransactionNotSuccessful { code: result });
    }
    let mut found: Option<(usize, DemiurgeStamp)> = None;
    for (i, memo) in tx.memos.iter().enumerate() {
        if memo.memo_type.as_deref() != Some(config.memo_type.as_slice()) {
            continue;
        }
        let data = memo
            .memo_data
            .as_deref()
            .ok_or(LampXrpError::StampMalformed("stamp memo has no MemoData"))?;
        let s = decode_stamp_payload(data)?;
        match found {
            None => found = Some((i, s)),
            Some((_, prev)) if prev == s => {}
            Some(_) => return Err(LampXrpError::MemosConflict),
        }
    }
    found.ok_or(LampXrpError::MemoNotFound)
}

/// Evidence that a transaction is included in a ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampProof {
    /// Hash of the ledger that includes the transaction.
    pub ledger_hash: Hash32,
    /// Serialized transaction.
    pub tx_blob: Vec<u8>,
    /// Serialized metadata.
    pub meta_blob: Vec<u8>,
    /// SHAMap inner nodes from the transaction root down, 512 bytes each.
    pub proof: Vec<Vec<u8>>,
}

/// A stamp that passed every check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedStamp {
    /// Decoded stamp.
    pub stamp: DemiurgeStamp,
    /// Inclusion ledger hash.
    pub ledger_hash: Hash32,
    /// Inclusion ledger sequence.
    pub ledger_seq: u32,
    /// Transaction ID.
    pub tx_id: Hash32,
    /// Index of the stamp memo within the transaction's Memos.
    pub memo_index: usize,
    /// Confirmations of the inclusion ledger when checked.
    pub confirmations: u32,
}

/// Verifies a stamp proof against the ledger chain without recording it.
pub fn verify_stamp(
    chain: &XrpLedgerChain,
    config: &StampConfig,
    proof: &StampProof,
) -> Result<VerifiedStamp, LampXrpError> {
    let header = chain
        .header(&proof.ledger_hash)
        .ok_or(LampXrpError::UnknownLedger)?;
    let inclusion = verify_shamap_proof(
        &header.tx_hash,
        &proof.tx_blob,
        &proof.meta_blob,
        &proof.proof,
    )?;
    let (memo_index, stamp) = stamp_from_transaction(&proof.tx_blob, &proof.meta_blob, config)?;
    if stamp.verdict == StampVerdict::Seen {
        return Err(LampXrpError::StampSaysSeen);
    }
    let confirmations = chain.confirmations(&proof.ledger_hash)?;
    let need = chain.min_confirmations();
    if confirmations < need {
        return Err(LampXrpError::InsufficientConfirmations {
            have: confirmations,
            need,
        });
    }
    Ok(VerifiedStamp {
        stamp,
        ledger_hash: proof.ledger_hash,
        ledger_seq: header.ledger_seq,
        tx_id: inclusion.tx_id,
        memo_index,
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
        chain: &XrpLedgerChain,
        config: &StampConfig,
        proof: &StampProof,
    ) -> Result<(VerifiedStamp, RecordOutcome), LampXrpError> {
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

    /// Stamps whose inclusion ledger is no longer on the active chain (orphaned or rolled
    /// back by a reorg), in position order.
    pub fn stamps_invalidated_by_reorg(&self, chain: &XrpLedgerChain) -> Vec<VerifiedStamp> {
        let mut out = Vec::new();
        for entries in self.by_position.values() {
            for e in entries {
                if !chain.is_active(&e.ledger_hash) {
                    out.push(*e);
                }
            }
        }
        out
    }

    /// True if the stamp is still on the active chain with at least W_xrp confirmations.
    pub fn still_confirmed(chain: &XrpLedgerChain, v: &VerifiedStamp) -> bool {
        chain.is_confirmed(&v.ledger_hash)
    }
}
// יְהֹוָה יִרְאֶה
