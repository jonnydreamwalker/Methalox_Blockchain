// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Append-only, hash-chained event log (spec 6.1).
//!
//! Every transition, stamp, dispute and Guardian note goes into the log. Nothing is deleted:
//! the log has no remove, replace or truncate operation.
//!
//! Entry hash: `SHA-256(EVENT_DOMAIN || u64le seq || u64le height || u8 kind || u64le len ||
//! payload || prev_hash)`. Entry 0 links to the zero hash.

use crate::{sha256, Hash32, ZERO_HASH};

/// Domain of an event-log entry hash.
pub const EVENT_DOMAIN: &[u8] = b"METHALOX-LOGOS-EVENT-V1";

/// Kind of event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EventKind {
    /// A Demiurge started BUILDING.
    BuildingStarted = 1,
    /// An Avatar was added.
    AvatarAdded = 2,
    /// The Demiurge became FILLED.
    Filled = 3,
    /// A lamp stamp was accepted.
    StampAccepted = 4,
    /// The Methalox commit was recorded.
    MethaloxCommitted = 5,
    /// The record was SEALED.
    Sealed = 6,
    /// The record was CROWNED.
    Crowned = 7,
    /// The record was WITNESSED.
    Witnessed = 8,
    /// A dispute was raised (flag plus this entry).
    Dispute = 9,
    /// A correction was appended; the record itself is not rewritten.
    Correction = 10,
    /// A lamp equivocated.
    Equivocation = 11,
    /// A Guardian note.
    GuardianNote = 12,
    /// A lamp switch change was scheduled or activated.
    LampSwitch = 13,
    /// A rolling checkpoint was recorded.
    RollingCheckpoint = 14,
}

impl EventKind {
    /// Decode a kind byte.
    pub const fn from_byte(b: u8) -> Option<EventKind> {
        Some(match b {
            1 => EventKind::BuildingStarted,
            2 => EventKind::AvatarAdded,
            3 => EventKind::Filled,
            4 => EventKind::StampAccepted,
            5 => EventKind::MethaloxCommitted,
            6 => EventKind::Sealed,
            7 => EventKind::Crowned,
            8 => EventKind::Witnessed,
            9 => EventKind::Dispute,
            10 => EventKind::Correction,
            11 => EventKind::Equivocation,
            12 => EventKind::GuardianNote,
            13 => EventKind::LampSwitch,
            14 => EventKind::RollingCheckpoint,
            _ => return None,
        })
    }
}

/// One log entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventEntry {
    /// Sequence number, starting at 0.
    pub seq: u64,
    /// Methalox block height at which the event was recorded.
    pub height: u64,
    /// Kind.
    pub kind: EventKind,
    /// Payload.
    pub payload: Vec<u8>,
    /// Hash of the previous entry (zero for seq 0).
    pub prev_hash: Hash32,
    /// Hash of this entry.
    pub hash: Hash32,
}

/// Compute an entry hash.
pub fn entry_hash(
    seq: u64,
    height: u64,
    kind: EventKind,
    payload: &[u8],
    prev_hash: &Hash32,
) -> Hash32 {
    sha256(&[
        EVENT_DOMAIN,
        &seq.to_le_bytes(),
        &height.to_le_bytes(),
        &[kind as u8],
        &(payload.len() as u64).to_le_bytes(),
        payload,
        prev_hash,
    ])
}

/// The append-only log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventLog {
    entries: Vec<EventEntry>,
}

/// Why a log failed verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// Sequence number is not its position.
    BadSequence {
        /// Position in the log.
        position: usize,
    },
    /// prev_hash does not link to the previous entry.
    BrokenLink {
        /// Position in the log.
        position: usize,
    },
    /// Stored hash does not match the entry content.
    BadHash {
        /// Position in the log.
        position: usize,
    },
    /// Heights went backwards.
    HeightWentBackwards {
        /// Position in the log.
        position: usize,
    },
    /// The head or length does not match the expected anchor.
    AnchorMismatch,
}

impl EventLog {
    /// Empty log.
    pub fn new() -> Self {
        EventLog {
            entries: Vec::new(),
        }
    }

    /// Append an event and return its hash.
    pub fn append(&mut self, height: u64, kind: EventKind, payload: Vec<u8>) -> Hash32 {
        let seq = self.entries.len() as u64;
        let prev_hash = self.head();
        let hash = entry_hash(seq, height, kind, &payload, &prev_hash);
        self.entries.push(EventEntry {
            seq,
            height,
            kind,
            payload,
            prev_hash,
            hash,
        });
        hash
    }

    /// Hash of the last entry, or zero if empty.
    pub fn head(&self) -> Hash32 {
        self.entries.last().map(|e| e.hash).unwrap_or(ZERO_HASH)
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the log is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Read-only view of the entries.
    pub fn entries(&self) -> &[EventEntry] {
        &self.entries
    }

    /// Verify the chain.
    pub fn verify(&self) -> Result<(), LogError> {
        verify_entries(&self.entries)
    }

    /// Verify the chain and that it still matches an anchor (head and length) recorded earlier.
    /// This catches truncation of the tail, which a chain check alone cannot see.
    pub fn verify_against_anchor(&self, head: &Hash32, len: usize) -> Result<(), LogError> {
        self.verify()?;
        if self.len() != len || self.head() != *head {
            return Err(LogError::AnchorMismatch);
        }
        Ok(())
    }
}

/// Verify a list of entries as a chain.
pub fn verify_entries(entries: &[EventEntry]) -> Result<(), LogError> {
    let mut prev = ZERO_HASH;
    let mut last_height = 0u64;
    for (position, e) in entries.iter().enumerate() {
        if e.seq != position as u64 {
            return Err(LogError::BadSequence { position });
        }
        if e.prev_hash != prev {
            return Err(LogError::BrokenLink { position });
        }
        if entry_hash(e.seq, e.height, e.kind, &e.payload, &e.prev_hash) != e.hash {
            return Err(LogError::BadHash { position });
        }
        if position > 0 && e.height < last_height {
            return Err(LogError::HeightWentBackwards { position });
        }
        last_height = e.height;
        prev = e.hash;
    }
    Ok(())
}
// יְהֹוָה יִרְאֶה
