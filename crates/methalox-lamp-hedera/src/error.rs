// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Error type of the Hedera lamp.

use core::fmt;

/// Errors returned by the Hedera lamp verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LampHederaError {
    /// Input ended before a field was complete.
    Truncated,
    /// Protobuf wire data is malformed.
    BadProtobuf(&'static str),
    /// The record file version is not 6.
    UnsupportedVersion(u32),
    /// A required record file field is missing.
    MissingField(&'static str),
    /// A hash is not 48 bytes.
    BadHashLength(usize),
    /// Input exceeds a configured size bound.
    TooLarge(&'static str),
    /// The record file hash does not equal the hash claimed in a signature file.
    FileHashMismatch,
    /// The metadata hash does not equal the hash claimed in a signature file.
    MetadataHashMismatch,
    /// Replaying the record stream items does not reach the end running hash.
    RunningHashMismatch,
    /// A sidecar file does not match the sidecar metadata in the record file.
    SidecarMismatch,
    /// A DER public key is malformed or not RSA.
    BadPublicKey(&'static str),
    /// An RSA signature is malformed or does not verify.
    BadSignature,
    /// The signing node is not in the address book.
    UnknownNode(u64),
    /// The same node signed more than once.
    DuplicateNode(u64),
    /// Valid signatures do not exceed the stake threshold.
    InsufficientStake {
        /// Stake of nodes with valid signatures.
        signed: u128,
        /// Total stake of the address book.
        total: u128,
    },
    /// Invalid configuration.
    InvalidConfig(&'static str),
    /// Block already stored.
    DuplicateBlock,
    /// Parent block is not stored.
    UnknownParent,
    /// Block number is not exactly parent block number + 1.
    BadBlockNumber,
    /// Block is not stored.
    UnknownBlock,
    /// Block is not on the active chain.
    BlockNotActive,
    /// Merkle path is too long.
    MerklePathTooLong {
        /// Path length.
        got: usize,
    },
    /// Merkle path does not reach the root.
    MerkleRootMismatch,
    /// Item index is outside the record file.
    ItemIndexOutOfRange,
    /// The Merkle proof names a different item than the record file holds at that index.
    ItemMismatch,
    /// HCS running hash version is not supported.
    UnsupportedRunningHashVersion(u64),
    /// HCS sequence numbers are not consecutive.
    SequenceNotConsecutive,
    /// HCS running hash does not match the recomputed value.
    HcsRunningHashMismatch,
    /// The HCS message is on a different topic than the configured emitter topic.
    WrongTopic,
    /// The transaction memo does not match the configured memo.
    WrongMemo,
    /// Malformed stamp.
    StampMalformed(&'static str),
    /// Stamp states SEEN, not VALID.
    StampSaysSeen,
    /// Not enough confirmations.
    InsufficientConfirmations {
        /// Confirmations available.
        have: u64,
        /// Confirmations required.
        need: u64,
    },
}

impl fmt::Display for LampHederaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LampHederaError::Truncated => write!(f, "input truncated"),
            LampHederaError::BadProtobuf(m) => write!(f, "malformed protobuf: {m}"),
            LampHederaError::UnsupportedVersion(v) => {
                write!(f, "unsupported record file version {v}")
            }
            LampHederaError::MissingField(m) => write!(f, "missing field: {m}"),
            LampHederaError::BadHashLength(n) => write!(f, "hash has {n} bytes, expected 48"),
            LampHederaError::TooLarge(m) => write!(f, "input too large: {m}"),
            LampHederaError::FileHashMismatch => write!(f, "record file hash mismatch"),
            LampHederaError::MetadataHashMismatch => write!(f, "metadata hash mismatch"),
            LampHederaError::RunningHashMismatch => {
                write!(f, "record stream running hash mismatch")
            }
            LampHederaError::SidecarMismatch => write!(f, "sidecar file does not match metadata"),
            LampHederaError::BadPublicKey(m) => write!(f, "bad public key: {m}"),
            LampHederaError::BadSignature => write!(f, "signature does not verify"),
            LampHederaError::UnknownNode(n) => {
                write!(f, "node account 0.0.{n} is not in the address book")
            }
            LampHederaError::DuplicateNode(n) => {
                write!(f, "duplicate signature from node account 0.0.{n}")
            }
            LampHederaError::InsufficientStake { signed, total } => {
                write!(
                    f,
                    "signed stake {signed} of {total} does not exceed the threshold"
                )
            }
            LampHederaError::InvalidConfig(m) => write!(f, "invalid configuration: {m}"),
            LampHederaError::DuplicateBlock => write!(f, "block already stored"),
            LampHederaError::UnknownParent => write!(f, "parent block is not stored"),
            LampHederaError::BadBlockNumber => {
                write!(f, "block number is not parent block number + 1")
            }
            LampHederaError::UnknownBlock => write!(f, "block is not stored"),
            LampHederaError::BlockNotActive => write!(f, "block is not on the active chain"),
            LampHederaError::MerklePathTooLong { got } => {
                write!(f, "merkle path has {got} items, too many")
            }
            LampHederaError::MerkleRootMismatch => write!(f, "merkle path does not reach the root"),
            LampHederaError::ItemIndexOutOfRange => write!(f, "item index out of range"),
            LampHederaError::ItemMismatch => {
                write!(f, "merkle proof item differs from the record file item")
            }
            LampHederaError::UnsupportedRunningHashVersion(v) => {
                write!(f, "unsupported HCS running hash version {v}")
            }
            LampHederaError::SequenceNotConsecutive => {
                write!(f, "HCS sequence numbers are not consecutive")
            }
            LampHederaError::HcsRunningHashMismatch => write!(f, "HCS running hash mismatch"),
            LampHederaError::WrongTopic => write!(f, "HCS message is not on the emitter topic"),
            LampHederaError::WrongMemo => write!(f, "transaction memo does not match"),
            LampHederaError::StampMalformed(m) => write!(f, "malformed stamp: {m}"),
            LampHederaError::StampSaysSeen => write!(f, "stamp states SEEN, not VALID"),
            LampHederaError::InsufficientConfirmations { have, need } => {
                write!(f, "{have} confirmations, {need} required")
            }
        }
    }
}

impl std::error::Error for LampHederaError {}
// יְהֹוָה יִרְאֶה
