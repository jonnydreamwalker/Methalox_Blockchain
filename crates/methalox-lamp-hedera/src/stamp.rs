// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! HCS topic message Demiurge stamp extractor and verifier.
//!
//! ## Stamp encoding (version 1)
//!
//! The HCS message is either the raw 54-byte payload, or the configured prefix (default
//! `"MTHX:"`) followed by the lowercase hex of that payload. The payload is the same one the
//! Bitcoin, Ethereum, XRPL and NEAR lamps read:
//!
//! payload = "MTHX" (4 bytes)
//!     || version (1 byte, 0x01)
//!     || verdict (1 byte, 0x01 = VALID, 0x00 = SEEN)
//!     || demiurge_index (8 bytes, u64 little-endian)
//!     || checkpoint (8 bytes, u64 little-endian, 0 for the record itself)
//!     || root (32 bytes, R_i)
//!
//! Verification binds the message to a record file the consensus nodes signed: the record
//! file hash and metadata hash are attested by a stake threshold of node signatures, the
//! item is included under the SHA-384 Merkle root recomputed from that file, the submit is
//! on the configured emitter topic, the optional memo matches, the receipt is SUCCESS, the
//! inclusion block is on the active chain with at least W_hedera confirmations, and the
//! stamp states VALID.
//!
//! Accepted stamps are tracked by Demiurge position. A second accepted stamp at the same
//! position with a different root or a different verdict is equivocation.

use std::collections::BTreeMap;

use crate::chain::HederaBlockChain;
use crate::error::LampHederaError;
use crate::hash::Hash48;
use crate::merkle::{verify_item_inclusion, MerkleProof};
use crate::record::{
    parse_body, parse_record, parse_record_file, split_item, transaction_body_bytes, EntityId,
    STATUS_SUCCESS,
};
use crate::sig::{attest_record_file, AddressBook, NodeSignature, StakeThreshold};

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
/// Default prefix before the hex payload.
pub const DEFAULT_PREFIX: &str = "MTHX:";

/// A Crown Lock position: Demiurge index i and rolling-checkpoint number k.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// Demiurge index.
    pub demiurge_index: u64,
    /// Rolling-checkpoint number; 0 for the Demiurge record itself.
    pub checkpoint: u64,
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
    pub root: [u8; 32],
}

/// Which HCS messages count as stamps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampConfig {
    /// Emitter topic that must carry the stamp.
    pub emitter_topic: EntityId,
    /// Prefix before the 108-character lowercase hex payload.
    pub prefix: String,
    /// If set, the transaction memo must equal this value.
    pub required_memo: Option<String>,
}

impl StampConfig {
    /// Configuration for `emitter_topic` with the default prefix `"MTHX:"` and no memo check.
    pub fn new(emitter_topic: EntityId) -> StampConfig {
        StampConfig {
            emitter_topic,
            prefix: DEFAULT_PREFIX.to_owned(),
            required_memo: None,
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

/// Decodes a 54-byte stamp payload.
pub fn decode_stamp_payload(payload: &[u8]) -> Result<DemiurgeStamp, LampHederaError> {
    if payload.len() > STAMP_PAYLOAD_LEN {
        return Err(LampHederaError::StampMalformed("stamp data over 54 bytes"));
    }
    if payload.len() < STAMP_PAYLOAD_LEN {
        return Err(LampHederaError::StampMalformed("stamp data under 54 bytes"));
    }
    if &payload[0..4] != ANCHOR_TAG {
        return Err(LampHederaError::StampMalformed("wrong stamp tag"));
    }
    if payload[4] != STAMP_VERSION {
        return Err(LampHederaError::StampMalformed("unsupported stamp version"));
    }
    let verdict = match payload[5] {
        VERDICT_VALID => StampVerdict::Valid,
        VERDICT_SEEN => StampVerdict::Seen,
        _ => return Err(LampHederaError::StampMalformed("unknown verdict")),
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

/// Encodes a stamp as prefix plus lowercase hex of the payload.
pub fn encode_stamp_text(prefix: &str, stamp: &DemiurgeStamp) -> String {
    let mut s = prefix.to_owned();
    s.push_str(&crate::hash::hex_lower(&encode_stamp_payload(stamp)));
    s
}

fn decode_stamp_text(prefix: &str, text: &str) -> Result<DemiurgeStamp, LampHederaError> {
    let rest = text
        .strip_prefix(prefix)
        .ok_or(LampHederaError::StampMalformed("stamp prefix mismatch"))?;
    if rest.len() != STAMP_PAYLOAD_LEN * 2 {
        return Err(LampHederaError::StampMalformed(
            "stamp hex is not 108 characters",
        ));
    }
    let bytes = rest.as_bytes();
    let mut payload = [0u8; STAMP_PAYLOAD_LEN];
    for (i, slot) in payload.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[2 * i]).ok_or(LampHederaError::StampMalformed(
            "stamp hex is not lowercase hex",
        ))?;
        let lo = hex_nibble(bytes[2 * i + 1]).ok_or(LampHederaError::StampMalformed(
            "stamp hex is not lowercase hex",
        ))?;
        *slot = (hi << 4) | lo;
    }
    decode_stamp_payload(&payload)
}

/// Decodes an HCS message as a stamp: raw 54-byte payload, or prefix plus lowercase hex.
pub fn decode_stamp_message(
    prefix: &str,
    message: &[u8],
) -> Result<DemiurgeStamp, LampHederaError> {
    if message.len() == STAMP_PAYLOAD_LEN {
        return decode_stamp_payload(message);
    }
    let text = core::str::from_utf8(message)
        .map_err(|_| LampHederaError::StampMalformed("stamp message is not a payload or text"))?;
    decode_stamp_text(prefix, text)
}

/// Evidence that an HCS message carrying a stamp is inside a signed record file.
#[derive(Clone, Debug)]
pub struct StampEvidence<'a> {
    /// Uncompressed v6 record file bytes.
    pub record_file: &'a [u8],
    /// Node signature files for that record file.
    pub signatures: &'a [NodeSignature],
    /// Index of the record stream item.
    pub item_index: usize,
    /// Merkle inclusion proof of that item.
    pub merkle_proof: &'a MerkleProof,
}

/// A stamp that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedStamp {
    /// Decoded stamp.
    pub stamp: DemiurgeStamp,
    /// End running hash of the inclusion block.
    pub block_hash: Hash48,
    /// Inclusion block number.
    pub block_number: u64,
    /// Topic sequence number of the HCS message.
    pub sequence_number: u64,
    /// Confirmations of the inclusion block when checked.
    pub confirmations: u64,
}

/// Verifies stamp evidence against the block chain without recording it.
pub fn verify_stamp(
    chain: &HederaBlockChain,
    config: &StampConfig,
    book: &AddressBook,
    threshold: StakeThreshold,
    evidence: &StampEvidence<'_>,
) -> Result<VerifiedStamp, LampHederaError> {
    attest_record_file(evidence.record_file, evidence.signatures, book, threshold)?;
    let file = parse_record_file(evidence.record_file)?;
    let block_hash = file.end_running_hash;
    let stored = chain
        .header(&block_hash)
        .ok_or(LampHederaError::UnknownBlock)?;
    if stored.block_number != file.block_number
        || stored.start_running_hash != file.start_running_hash
    {
        return Err(LampHederaError::RunningHashMismatch);
    }
    let item = file
        .items
        .get(evidence.item_index)
        .ok_or(LampHederaError::ItemIndexOutOfRange)?;
    verify_item_inclusion(&file.items, item, evidence.merkle_proof)?;
    if evidence.merkle_proof.index != evidence.item_index {
        return Err(LampHederaError::ItemIndexOutOfRange);
    }
    let parts = split_item(item)?;
    let body = parse_body(transaction_body_bytes(parts.transaction)?)?;
    let submit = body
        .submit
        .ok_or(LampHederaError::StampMalformed("item is not an HCS submit"))?;
    if submit.chunked {
        return Err(LampHederaError::StampMalformed(
            "chunked HCS message cannot carry a stamp",
        ));
    }
    if submit.topic != config.emitter_topic {
        return Err(LampHederaError::WrongTopic);
    }
    if let Some(memo) = &config.required_memo {
        if &body.memo != memo {
            return Err(LampHederaError::WrongMemo);
        }
    }
    let record = parse_record(parts.record)?;
    if record.receipt.status != STATUS_SUCCESS {
        return Err(LampHederaError::StampMalformed(
            "HCS submit did not succeed",
        ));
    }
    let stamp = decode_stamp_message(&config.prefix, &submit.message)?;
    if stamp.verdict == StampVerdict::Seen {
        return Err(LampHederaError::StampSaysSeen);
    }
    let confirmations = chain.confirmations(&block_hash)?;
    let need = chain.min_confirmations();
    if confirmations < need {
        return Err(LampHederaError::InsufficientConfirmations {
            have: confirmations,
            need,
        });
    }
    Ok(VerifiedStamp {
        stamp,
        block_hash,
        block_number: file.block_number,
        sequence_number: record.receipt.topic_sequence_number,
        confirmations,
    })
}

/// Outcome of recording a verified stamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    /// First accepted stamp at this position.
    Accepted,
    /// The same root and verdict were already accepted at this position.
    Duplicate,
    /// A different root or verdict was already accepted at this position.
    Equivocation {
        /// Position where the conflict was found.
        position: Position,
        /// Roots now recorded at this position, in the order first seen.
        roots: Vec<[u8; 32]>,
    },
}

/// Tracks accepted stamps by Demiurge position and flags equivocation.
#[derive(Clone, Debug, Default)]
pub struct StampLog {
    by_position: BTreeMap<Position, Vec<VerifiedStamp>>,
    equivocations: BTreeMap<Position, Vec<[u8; 32]>>,
}

impl StampLog {
    /// Empty log.
    pub fn new() -> StampLog {
        StampLog::default()
    }

    /// Verifies the evidence and, if it passes, records the stamp.
    pub fn verify_and_record(
        &mut self,
        chain: &HederaBlockChain,
        config: &StampConfig,
        book: &AddressBook,
        threshold: StakeThreshold,
        evidence: &StampEvidence<'_>,
    ) -> Result<(VerifiedStamp, RecordOutcome), LampHederaError> {
        let v = verify_stamp(chain, config, book, threshold, evidence)?;
        let outcome = self.record(v.clone());
        Ok((v, outcome))
    }

    /// Records an already verified stamp.
    pub fn record(&mut self, v: VerifiedStamp) -> RecordOutcome {
        let pos = v.stamp.position;
        let entries = self.by_position.entry(pos).or_default();
        let same = entries
            .iter()
            .any(|e| e.stamp.root == v.stamp.root && e.stamp.verdict == v.stamp.verdict);
        if same {
            entries.push(v);
            return RecordOutcome::Duplicate;
        }
        let conflict = !entries.is_empty();
        entries.push(v);
        if !conflict {
            return RecordOutcome::Accepted;
        }
        let mut roots: Vec<[u8; 32]> = Vec::new();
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

    /// True if a conflicting root or verdict was accepted at this position.
    pub fn is_equivocated(&self, position: &Position) -> bool {
        self.equivocations.contains_key(position)
    }

    /// Positions with equivocation, in position order.
    pub fn equivocated_positions(&self) -> Vec<Position> {
        self.equivocations.keys().copied().collect()
    }

    /// Stamps whose inclusion block is no longer on the active chain.
    pub fn stamps_invalidated_by_reorg(&self, chain: &HederaBlockChain) -> Vec<VerifiedStamp> {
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
}
// יְהֹוָה יִרְאֶה
