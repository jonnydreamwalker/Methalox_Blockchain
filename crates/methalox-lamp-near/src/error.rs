// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Error type of the NEAR Lampstand verifier.

use core::fmt;

/// Every way a NEAR lamp check can fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LampNearError {
    /// Input ended before the field was complete.
    BorshTruncated,
    /// Bytes remained after a top-level object was decoded.
    BorshTrailingBytes {
        /// Number of unread bytes.
        extra: usize,
    },
    /// A bool byte was neither 0 nor 1.
    BorshInvalidBool {
        /// The byte found.
        got: u8,
    },
    /// An enum discriminant is not defined.
    BorshInvalidEnum {
        /// The discriminant found.
        got: u8,
    },
    /// A length prefix exceeds the configured cap.
    BorshLengthExceedsCap {
        /// Length in the input.
        len: u64,
        /// Largest allowed length.
        cap: u64,
    },
    /// A string field is not UTF-8.
    BorshInvalidUtf8,
    /// A base58 string has an invalid character or is too long.
    Base58Invalid,
    /// A base58 hash does not decode to 32 bytes.
    Base58HashLength {
        /// Decoded length.
        got: usize,
    },
    /// inner_lite bytes are not exactly 208 bytes.
    InnerLiteLength {
        /// Length found.
        got: usize,
    },
    /// inner_rest bytes do not hash to the stored inner_rest_hash.
    InnerRestHashMismatch,
    /// inner_rest bytes exceed the configured cap.
    InnerRestTooLong {
        /// Length found.
        got: usize,
    },
    /// Header configuration is invalid.
    InvalidConfig(&'static str),
    /// The header is already stored.
    DuplicateHeader,
    /// The header's prev_hash is not stored.
    UnknownParent,
    /// The header's height is not greater than its parent's height.
    BadHeight,
    /// The header's timestamp is not greater than its parent's timestamp.
    TimestampNotIncreasing,
    /// The header is not stored.
    UnknownHeader,
    /// The header is stored but not on the active chain.
    HeaderNotActive,
    /// A Merkle path is longer than allowed.
    MerklePathTooLong {
        /// Path length.
        got: usize,
    },
    /// A Merkle path does not lead to the expected root.
    MerkleRootMismatch,
    /// The outcome proof names a block other than the supplied inclusion header.
    OutcomeBlockMismatch,
    /// The execution status is Failure or Unknown.
    ExecutionNotSuccessful,
    /// The outcome executor is not the configured emitter account.
    WrongEmitter,
    /// No log carries the configured stamp prefix.
    StampLogNotFound,
    /// Two stamp logs in one outcome carry different stamps.
    StampLogsConflict,
    /// The stamp log or payload is malformed.
    StampMalformed(&'static str),
    /// The stamp states SEEN, not VALID.
    StampSaysSeen,
    /// The inclusion header has fewer confirmations than required.
    InsufficientConfirmations {
        /// Confirmations found.
        have: u64,
        /// Confirmations required (W_near).
        need: u64,
    },
}

impl fmt::Display for LampNearError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LampNearError::BorshTruncated => write!(f, "borsh input truncated"),
            LampNearError::BorshTrailingBytes { extra } => {
                write!(f, "{extra} trailing bytes after borsh object")
            }
            LampNearError::BorshInvalidBool { got } => write!(f, "invalid borsh bool byte {got}"),
            LampNearError::BorshInvalidEnum { got } => {
                write!(f, "invalid borsh enum discriminant {got}")
            }
            LampNearError::BorshLengthExceedsCap { len, cap } => {
                write!(f, "borsh length {len} exceeds cap {cap}")
            }
            LampNearError::BorshInvalidUtf8 => write!(f, "borsh string is not UTF-8"),
            LampNearError::Base58Invalid => write!(f, "invalid base58 string"),
            LampNearError::Base58HashLength { got } => {
                write!(f, "base58 hash decodes to {got} bytes, expected 32")
            }
            LampNearError::InnerLiteLength { got } => {
                write!(f, "inner_lite is {got} bytes, expected 208")
            }
            LampNearError::InnerRestHashMismatch => {
                write!(f, "inner_rest bytes do not match inner_rest_hash")
            }
            LampNearError::InnerRestTooLong { got } => {
                write!(f, "inner_rest is {got} bytes, too long")
            }
            LampNearError::InvalidConfig(m) => write!(f, "invalid configuration: {m}"),
            LampNearError::DuplicateHeader => write!(f, "header already stored"),
            LampNearError::UnknownParent => write!(f, "parent header is not stored"),
            LampNearError::BadHeight => write!(f, "height is not greater than the parent height"),
            LampNearError::TimestampNotIncreasing => {
                write!(f, "timestamp is not greater than the parent timestamp")
            }
            LampNearError::UnknownHeader => write!(f, "header is not stored"),
            LampNearError::HeaderNotActive => write!(f, "header is not on the active chain"),
            LampNearError::MerklePathTooLong { got } => {
                write!(f, "merkle path has {got} items, too many")
            }
            LampNearError::MerkleRootMismatch => write!(f, "merkle path does not reach the root"),
            LampNearError::OutcomeBlockMismatch => {
                write!(
                    f,
                    "outcome proof names a different block than the inclusion header"
                )
            }
            LampNearError::ExecutionNotSuccessful => {
                write!(f, "execution status is not successful")
            }
            LampNearError::WrongEmitter => write!(f, "outcome executor is not the emitter account"),
            LampNearError::StampLogNotFound => write!(f, "no log with the stamp prefix"),
            LampNearError::StampLogsConflict => write!(f, "conflicting stamp logs in one outcome"),
            LampNearError::StampMalformed(m) => write!(f, "malformed stamp: {m}"),
            LampNearError::StampSaysSeen => write!(f, "stamp states SEEN, not VALID"),
            LampNearError::InsufficientConfirmations { have, need } => {
                write!(f, "{have} confirmations, {need} required")
            }
        }
    }
}

impl std::error::Error for LampNearError {}
// יְהֹוָה יִרְאֶה
