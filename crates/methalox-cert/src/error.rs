// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. Licensed under BUSL-1.1 (see LICENSE).
//! Explicit, panic-free errors for Phase 2c long-term record encoding and verification.

use core::fmt;

/// Every rejection condition for `methalox-cert` codecs and verifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertError {
    /// Input ended before the expected field was complete.
    Truncated,
    /// Input contained unconsumed bytes after the canonical encoding ended.
    TrailingBytes,
    /// Encoded payload exceeded its documented maximum byte bound.
    Oversize { actual: usize, max: usize },
    /// Magic header did not match the expected 4-byte record tag.
    BadMagic,
    /// Record format version byte was not supported.
    UnsupportedVersion(u8),
    /// Algorithm suite identifier bytes did not match a known suite.
    UnknownAlgSuite(u16),
    /// Prefixed object kind tag did not match a known kind.
    UnknownObjectKind(u8),
    /// Hex string was not valid lowercase/uppercase hex or had the wrong length.
    InvalidHex,
    /// Fixed-length digest slice did not have the expected length.
    InvalidDigestLength { expected: usize, actual: usize },
    /// A Seven-Certificate did not cover exactly 7 Demiurges.
    InvalidDemiurgeCount(usize),
    /// A Demiurge referenced by a Seven-Certificate was not in the WITNESSED state.
    DemiurgeNotWitnessed { demiurge_id: u64, state_tag: u8 },
    /// A Demiurge state tag was not recognized.
    UnknownDemiurgeState(u8),
    /// Demiurge IDs in a Seven-Certificate were duplicated or not strictly ascending.
    DemiurgeIdsNotStrictlyAscending,
    /// Genesis certificate (index 0) carried a non-zero previous certificate hash.
    GenesisMustHaveZeroPrevHash,
    /// Non-genesis certificate (index > 0) carried an all-zero previous certificate hash.
    NonGenesisZeroPrevHash,
    /// Certificate link did not match the preceding certificate's index and body hash.
    BrokenCertificateLink,
    /// Encoded Demiurge Merkle root did not match the recomputed root over the 7 leaves.
    MerkleRootMismatch,
    /// Inclusion proof leaf index was outside `0..7`.
    InvalidLeafIndex(u8),
    /// Demiurge-level inclusion path did not have the exact required depth (18 steps).
    InvalidTxPathLength { expected: usize, actual: usize },
    /// Certificate-level inclusion path did not have the exact required depth (3 steps).
    InvalidCertPathLength { expected: usize, actual: usize },
    /// Merkle inclusion proof did not reconstruct the expected root.
    InclusionProofMismatch,
    /// Outside-chain receipt count exceeded `MAX_RECEIPTS`.
    TooManyReceipts(usize),
    /// Outside-chain receipt anchor reference was empty or exceeded `MAX_ANCHOR_REF_BYTES`.
    InvalidAnchorRefLength(usize),
    /// Outside-chain receipt boolean flag byte was neither `0x00` nor `0x01`.
    InvalidBoolByte(u8),
    /// Outside-chain receipt did not commit to this certificate's `body_hash`.
    ReceiptCertHashMismatch,
    /// Lamp number was outside `1..=7`.
    UnknownLampId(u8),
    /// Commit-reveal message did not match the draw's epoch.
    WrongDrawEpoch { expected: u64, actual: u64 },
    /// Lamp already submitted a commitment for this draw.
    DuplicateCommitment(u8),
    /// Lamp already submitted a reveal for this draw.
    DuplicateReveal(u8),
    /// Reveal arrived from a lamp that never committed.
    MissingCommitment(u8),
    /// Reveal bytes did not match the previously committed digest.
    CommitmentMismatch(u8),
    /// Finalization attempted before all 7 lamps committed.
    IncompleteCommitments { count: usize },
    /// Finalization attempted when all 7 lamps withheld their reveals.
    NoRevealsSubmitted,
    /// Encoded draw outcome bitmap did not match the listed lamp sets or contained duplicates.
    InvalidLampBitmap,
    /// Snapshot signature bytes were empty or exceeded `MAX_SNAPSHOT_SIG_BYTES`.
    InvalidSignatureLength(usize),
    /// Snapshot signature verification failed.
    SnapshotSignatureInvalid,
    /// Snapshot anchor did not match recorded history during pruning.
    SnapshotAnchorMismatch,
    /// Post-snapshot certificate sequence did not connect cleanly to the snapshot anchor.
    SnapshotReplayMismatch,
    /// Boolean or enum invariant failed inside a decoded snapshot or proof.
    InvalidField(&'static str),
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertError::Truncated => write!(f, "input truncated"),
            CertError::TrailingBytes => write!(f, "trailing bytes after canonical encoding"),
            CertError::Oversize { actual, max } => {
                write!(f, "payload size {actual} exceeds maximum {max}")
            }
            CertError::BadMagic => write!(f, "unrecognized record magic"),
            CertError::UnsupportedVersion(v) => write!(f, "unsupported format version {v}"),
            CertError::UnknownAlgSuite(raw) => write!(f, "unknown AlgSuiteId 0x{raw:04x}"),
            CertError::UnknownObjectKind(k) => write!(f, "unknown object kind tag 0x{k:02x}"),
            CertError::InvalidHex => write!(f, "invalid hexadecimal encoding"),
            CertError::InvalidDigestLength { expected, actual } => {
                write!(f, "expected {expected}-byte digest, got {actual}")
            }
            CertError::InvalidDemiurgeCount(n) => {
                write!(f, "Seven-Certificate requires exactly 7 Demiurges, got {n}")
            }
            CertError::DemiurgeNotWitnessed {
                demiurge_id,
                state_tag,
            } => write!(
                f,
                "Demiurge {demiurge_id} is not WITNESSED (state tag 0x{state_tag:02x})"
            ),
            CertError::UnknownDemiurgeState(tag) => {
                write!(f, "unknown Demiurge state tag 0x{tag:02x}")
            }
            CertError::DemiurgeIdsNotStrictlyAscending => {
                write!(f, "Demiurge IDs must be unique and strictly ascending")
            }
            CertError::GenesisMustHaveZeroPrevHash => {
                write!(f, "genesis certificate must have all-zero prev_cert_hash")
            }
            CertError::NonGenesisZeroPrevHash => {
                write!(
                    f,
                    "non-genesis certificate must have non-zero prev_cert_hash"
                )
            }
            CertError::BrokenCertificateLink => {
                write!(f, "certificate does not link to the previous certificate")
            }
            CertError::MerkleRootMismatch => {
                write!(f, "recomputed Demiurge Merkle root does not match record")
            }
            CertError::InvalidLeafIndex(idx) => {
                write!(f, "leaf index {idx} out of bounds for 7-leaf certificate")
            }
            CertError::InvalidTxPathLength { expected, actual } => write!(
                f,
                "Demiurge inclusion path must have exactly {expected} steps, got {actual}"
            ),
            CertError::InvalidCertPathLength { expected, actual } => write!(
                f,
                "certificate inclusion path must have exactly {expected} steps, got {actual}"
            ),
            CertError::InclusionProofMismatch => {
                write!(f, "inclusion proof did not match committed root")
            }
            CertError::TooManyReceipts(n) => {
                write!(f, "receipt count {n} exceeds maximum")
            }
            CertError::InvalidAnchorRefLength(n) => {
                write!(f, "invalid outside-chain anchor ref length {n}")
            }
            CertError::InvalidBoolByte(b) => {
                write!(f, "invalid boolean byte 0x{b:02x} (expected 0x00 or 0x01)")
            }
            CertError::ReceiptCertHashMismatch => {
                write!(f, "receipt does not commit to this certificate body hash")
            }
            CertError::UnknownLampId(id) => {
                write!(f, "unknown lamp id {id} (expected 1..=7)")
            }
            CertError::WrongDrawEpoch { expected, actual } => {
                write!(f, "wrong draw epoch: expected {expected}, got {actual}")
            }
            CertError::DuplicateCommitment(id) => {
                write!(f, "duplicate commitment for lamp {id}")
            }
            CertError::DuplicateReveal(id) => {
                write!(f, "duplicate reveal for lamp {id}")
            }
            CertError::MissingCommitment(id) => {
                write!(f, "reveal received without prior commitment for lamp {id}")
            }
            CertError::CommitmentMismatch(id) => {
                write!(f, "reveal does not match commitment for lamp {id}")
            }
            CertError::IncompleteCommitments { count } => {
                write!(
                    f,
                    "outside-print draw requires all 7 lamp commitments, got {count}"
                )
            }
            CertError::NoRevealsSubmitted => {
                write!(f, "all 7 lamps withheld reveals; cannot form a pick")
            }
            CertError::InvalidLampBitmap => {
                write!(f, "lamp bitmap does not match encoded lamp list")
            }
            CertError::InvalidSignatureLength(n) => {
                write!(f, "invalid snapshot signature length {n}")
            }
            CertError::SnapshotSignatureInvalid => {
                write!(f, "epoch snapshot signature verification failed")
            }
            CertError::SnapshotAnchorMismatch => {
                write!(f, "epoch snapshot does not match recorded history anchor")
            }
            CertError::SnapshotReplayMismatch => {
                write!(f, "post-snapshot replay does not match snapshot anchor")
            }
            CertError::InvalidField(msg) => write!(f, "invalid field: {msg}"),
        }
    }
}

impl std::error::Error for CertError {}

// יְהֹוָה יִרְאֶה
