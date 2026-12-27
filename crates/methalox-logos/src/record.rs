// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The Demiurge record format (spec 6.1).
//!
//! A Demiurge is one record of exactly [`DEMIURGE_SIZE`] (144,000) Avatars. Its id never changes.
//! The record is a block-level object, not a Transaction field.
//!
//! Canonical encoding (all integers little-endian), version 1:
//! ```text
//! "MXDR" || 0x01
//! || u64 index
//! || u64 first_block || u64 last_block
//! || [32] root
//! || [32] commit_cert_hash
//! || [32] silver_cord
//! || [32] witness_half_enoch || [32] witness_half_elijah
//! || [32] image_commitment || [32] sound_commitment
//! || u16 alg_suite_id
//! ```
//! The encoding holds only the immutable content fixed when the record is FILLED, so the record
//! hash does not change as the record moves through its states. State, flags and stamps live in
//! the Crown Lock and the event log.
//!
//! The witness half-commitments, image and sound commitments and AlgSuiteId are carried as
//! opaque fields here; their contents are defined in later phases (spec 7 and Phase 2c).

use crate::silver_cord;
use crate::{sha256, Hash32, ZERO_HASH};

/// Avatars in one Demiurge (spec 6.1, DECIDED).
pub const DEMIURGE_SIZE: u64 = 144_000;

/// Magic of the record encoding.
pub const RECORD_MAGIC: &[u8; 4] = b"MXDR";
/// Version of the record encoding.
pub const RECORD_VERSION: u8 = 1;
/// Length of the canonical record encoding in bytes.
pub const RECORD_ENCODED_LEN: usize = 4 + 1 + 8 + 8 + 8 + 32 * 7 + 2;

/// Domain of the record hash.
pub const RECORD_HASH_DOMAIN: &[u8] = b"METHALOX-DEMIURGE-RECORD-V1";

/// Placeholder AlgSuiteId for records written before Phase 2c defines the suite ids.
pub const ALG_SUITE_UNASSIGNED: u16 = 0;

/// Immutable content of a Demiurge record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemiurgeRecord {
    /// Demiurge index i.
    pub index: u64,
    /// First covered block height.
    pub first_block: u64,
    /// Last covered block height.
    pub last_block: u64,
    /// SHA-256 Merkle root R_i of the Avatars.
    pub root: Hash32,
    /// BFT commit-certificate hash of the last covered block.
    pub commit_cert_hash: Hash32,
    /// Silver Cord: hash of record i-1 (zero for record 0).
    pub silver_cord: Hash32,
    /// Witness half-commitment (Enoch), opaque until Phase 3.
    pub witness_half_enoch: Hash32,
    /// Witness half-commitment (Elijah), opaque until Phase 3.
    pub witness_half_elijah: Hash32,
    /// Image commitment, opaque until Phase 3.
    pub image_commitment: Hash32,
    /// Sound commitment, opaque until Phase 3.
    pub sound_commitment: Hash32,
    /// AlgSuiteId, opaque until Phase 2c.
    pub alg_suite_id: u16,
}

/// Why a record or its encoding is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// Encoding is shorter or longer than [`RECORD_ENCODED_LEN`].
    BadLength,
    /// Magic is not "MXDR".
    BadMagic,
    /// Version is not 1.
    BadVersion,
    /// First block is after the last block.
    BlockRangeReversed,
    /// Record 0 must carry the zero Silver Cord; later records must not.
    SilverCordShape,
    /// The Merkle root does not match the Avatars.
    RootMismatch,
    /// The Silver Cord does not match the previous record.
    SilverCordBroken,
    /// The record does not hold exactly the expected number of Avatars.
    WrongAvatarCount {
        /// Avatars found.
        found: u64,
        /// Avatars required.
        expected: u64,
    },
}

impl DemiurgeRecord {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_ENCODED_LEN);
        out.extend_from_slice(RECORD_MAGIC);
        out.push(RECORD_VERSION);
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&self.first_block.to_le_bytes());
        out.extend_from_slice(&self.last_block.to_le_bytes());
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.commit_cert_hash);
        out.extend_from_slice(&self.silver_cord);
        out.extend_from_slice(&self.witness_half_enoch);
        out.extend_from_slice(&self.witness_half_elijah);
        out.extend_from_slice(&self.image_commitment);
        out.extend_from_slice(&self.sound_commitment);
        out.extend_from_slice(&self.alg_suite_id.to_le_bytes());
        out
    }

    /// Strict decoding: exact length, magic and version, and the structural checks of
    /// [`DemiurgeRecord::check_structure`].
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() != RECORD_ENCODED_LEN {
            return Err(RecordError::BadLength);
        }
        if &bytes[0..4] != RECORD_MAGIC {
            return Err(RecordError::BadMagic);
        }
        if bytes[4] != RECORD_VERSION {
            return Err(RecordError::BadVersion);
        }
        let u64_at = |o: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[o..o + 8]);
            u64::from_le_bytes(b)
        };
        let h_at = |o: usize| -> Hash32 {
            let mut b = [0u8; 32];
            b.copy_from_slice(&bytes[o..o + 32]);
            b
        };
        let rec = DemiurgeRecord {
            index: u64_at(5),
            first_block: u64_at(13),
            last_block: u64_at(21),
            root: h_at(29),
            commit_cert_hash: h_at(61),
            silver_cord: h_at(93),
            witness_half_enoch: h_at(125),
            witness_half_elijah: h_at(157),
            image_commitment: h_at(189),
            sound_commitment: h_at(221),
            alg_suite_id: u16::from_le_bytes([bytes[253], bytes[254]]),
        };
        rec.check_structure()?;
        Ok(rec)
    }

    /// Structural checks that do not need the Avatars.
    pub fn check_structure(&self) -> Result<(), RecordError> {
        if self.first_block > self.last_block {
            return Err(RecordError::BlockRangeReversed);
        }
        if (self.index == 0) != (self.silver_cord == ZERO_HASH) {
            return Err(RecordError::SilverCordShape);
        }
        Ok(())
    }

    /// Record hash: SHA-256(RECORD_HASH_DOMAIN || canonical encoding).
    pub fn record_hash(&self) -> Hash32 {
        sha256(&[RECORD_HASH_DOMAIN, &self.encode()])
    }

    /// Full validation against the Avatars and the previous record.
    ///
    /// `expected_size` is [`DEMIURGE_SIZE`] in production, or a small size in tests.
    pub fn validate(
        &self,
        avatar_hashes: &[Hash32],
        previous: Option<&DemiurgeRecord>,
        expected_size: u64,
    ) -> Result<(), RecordError> {
        self.check_structure()?;
        if avatar_hashes.len() as u64 != expected_size {
            return Err(RecordError::WrongAvatarCount {
                found: avatar_hashes.len() as u64,
                expected: expected_size,
            });
        }
        if crate::merkle::root_of_avatar_hashes(avatar_hashes) != self.root {
            return Err(RecordError::RootMismatch);
        }
        silver_cord::check_link(self, previous).map_err(|_| RecordError::SilverCordBroken)
    }
}

// יְהֹוָה יִרְאֶה
