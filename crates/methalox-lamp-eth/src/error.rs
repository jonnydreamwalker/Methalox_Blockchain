// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Error type for the Ethereum Lampstand verifier.

use std::fmt;

/// Every way an Ethereum lamp check can fail. Decoding errors are strict: malformed or
/// non-canonical input is rejected, never repaired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LampEthError {
    /// The RLP input ended before the item was complete.
    RlpTruncated,
    /// Bytes remain after the single top-level RLP item.
    RlpTrailingBytes,
    /// A single byte below 0x80 was encoded as a one-byte string (0x81 followed by it).
    RlpNonCanonicalSingleByte,
    /// A long-form length prefix was used for a payload shorter than 56 bytes.
    RlpLongFormForShortPayload,
    /// A long-form length starts with a zero byte.
    RlpLeadingZeroInLength,
    /// A long-form length does not fit in memory addressing.
    RlpLengthOverflow,
    /// List nesting is deeper than the configured limit.
    RlpDepthExceeded,
    /// The input is larger than the configured limit.
    RlpOversize {
        /// Bytes received.
        got: usize,
        /// Largest accepted input.
        max: usize,
    },
    /// An integer was encoded with a leading zero byte.
    RlpLeadingZeroInInteger,
    /// An integer does not fit the requested type.
    RlpIntegerOverflow,
    /// A byte string was expected.
    RlpExpectedBytes,
    /// A list was expected.
    RlpExpectedList,
    /// A byte string has the wrong length for a fixed-size field.
    RlpWrongLength {
        /// Expected length.
        expected: usize,
        /// Length received.
        got: usize,
    },
    /// A block header list has a field count that no supported fork uses.
    HeaderFieldCount {
        /// Field count received.
        got: usize,
    },
    /// A block header field is malformed.
    HeaderMalformed(&'static str),
    /// A configured chain parameter is invalid.
    InvalidConfig(&'static str),
    /// The header is already stored.
    DuplicateHeader,
    /// The header's parent is not a stored header.
    UnknownParent,
    /// The header number is not parent number + 1.
    BadBlockNumber,
    /// The header timestamp is not greater than its parent's timestamp.
    TimestampNotIncreasing,
    /// The header hash is not stored.
    UnknownHeader,
    /// The header is stored but not on the active chain.
    HeaderNotActive,
    /// A trie node or proof is malformed.
    MptMalformed(&'static str),
    /// A proof node does not match the hash or inline reference that points to it.
    MptHashMismatch,
    /// The key is not present in the trie (or the proof shows absence).
    MptKeyNotFound,
    /// Proof nodes remain after the key was resolved.
    MptExtraNodes,
    /// A receipt is malformed.
    ReceiptMalformed(&'static str),
    /// A stamp log is malformed.
    StampMalformed(&'static str),
    /// No log in the receipt comes from the configured emitter with the configured topic0.
    StampLogNotFound,
    /// More than one matching stamp log in one receipt names different roots.
    StampLogsConflict,
    /// The stamp states SEEN, not VALID (spec 6.4).
    StampSaysSeen,
    /// The inclusion header has fewer than min_confirmations (W_eth) confirmations.
    InsufficientConfirmations {
        /// Confirmations available.
        have: u64,
        /// Confirmations required.
        need: u64,
    },
}

impl fmt::Display for LampEthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LampEthError::RlpTruncated => write!(f, "RLP input truncated"),
            LampEthError::RlpTrailingBytes => write!(f, "trailing bytes after RLP item"),
            LampEthError::RlpNonCanonicalSingleByte => {
                write!(f, "non-canonical RLP single byte")
            }
            LampEthError::RlpLongFormForShortPayload => {
                write!(f, "RLP long-form length used for short payload")
            }
            LampEthError::RlpLeadingZeroInLength => write!(f, "leading zero in RLP length"),
            LampEthError::RlpLengthOverflow => write!(f, "RLP length overflow"),
            LampEthError::RlpDepthExceeded => write!(f, "RLP nesting too deep"),
            LampEthError::RlpOversize { got, max } => {
                write!(f, "RLP input of {got} bytes exceeds limit {max}")
            }
            LampEthError::RlpLeadingZeroInInteger => write!(f, "leading zero in RLP integer"),
            LampEthError::RlpIntegerOverflow => write!(f, "RLP integer overflow"),
            LampEthError::RlpExpectedBytes => write!(f, "RLP byte string expected"),
            LampEthError::RlpExpectedList => write!(f, "RLP list expected"),
            LampEthError::RlpWrongLength { expected, got } => {
                write!(f, "RLP byte string length {got}, expected {expected}")
            }
            LampEthError::HeaderFieldCount { got } => {
                write!(f, "unsupported block header field count {got}")
            }
            LampEthError::HeaderMalformed(m) => write!(f, "malformed block header: {m}"),
            LampEthError::InvalidConfig(m) => write!(f, "invalid configuration: {m}"),
            LampEthError::DuplicateHeader => write!(f, "duplicate header"),
            LampEthError::UnknownParent => write!(f, "unknown parent header"),
            LampEthError::BadBlockNumber => write!(f, "block number is not parent number + 1"),
            LampEthError::TimestampNotIncreasing => {
                write!(f, "timestamp not greater than parent timestamp")
            }
            LampEthError::UnknownHeader => write!(f, "unknown header"),
            LampEthError::HeaderNotActive => write!(f, "header is not on the active chain"),
            LampEthError::MptMalformed(m) => write!(f, "malformed trie proof: {m}"),
            LampEthError::MptHashMismatch => write!(f, "trie node hash mismatch"),
            LampEthError::MptKeyNotFound => write!(f, "key not found in trie"),
            LampEthError::MptExtraNodes => write!(f, "unused proof nodes"),
            LampEthError::ReceiptMalformed(m) => write!(f, "malformed receipt: {m}"),
            LampEthError::StampMalformed(m) => write!(f, "malformed stamp: {m}"),
            LampEthError::StampLogNotFound => write!(f, "no matching stamp log"),
            LampEthError::StampLogsConflict => write!(f, "conflicting stamp logs in one receipt"),
            LampEthError::StampSaysSeen => write!(f, "stamp states SEEN, not VALID"),
            LampEthError::InsufficientConfirmations { have, need } => {
                write!(f, "{have} confirmations, {need} required")
            }
        }
    }
}

impl std::error::Error for LampEthError {}
// יְהֹוָה יִרְאֶה
