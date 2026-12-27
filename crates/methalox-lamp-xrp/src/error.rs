// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Error type for the XRPL Lampstand verifier.

use std::fmt;

/// Every way an XRPL lamp check can fail. Decoding errors are strict: malformed or
/// non-canonical input is rejected, never repaired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LampXrpError {
    /// The input ended inside a variable-length prefix or its payload.
    VlTruncated,
    /// A two-byte or three-byte length prefix encodes a length that fits a shorter prefix.
    VlNonCanonical,
    /// A length prefix is above the XRPL maximum of 918744 bytes (first byte 0xFF).
    VlLengthTooLarge,
    /// A ledger header is not exactly 118 bytes.
    HeaderLength {
        /// Bytes received.
        got: usize,
    },
    /// A ledger header field is malformed.
    HeaderMalformed(&'static str),
    /// A configured chain parameter is invalid.
    InvalidConfig(&'static str),
    /// The ledger is already stored.
    DuplicateLedger,
    /// The ledger's parent is not a stored ledger.
    UnknownParent,
    /// The ledger sequence is not parent sequence + 1.
    BadLedgerSequence,
    /// The ledger's parent_close_time differs from its parent's close_time.
    ParentCloseTimeMismatch,
    /// The ledger hash is not stored.
    UnknownLedger,
    /// The ledger is stored but not on the active chain.
    LedgerNotActive,
    /// The transaction blob is empty.
    EmptyTxBlob,
    /// The metadata blob is empty.
    EmptyMetaBlob,
    /// A SHAMap proof node is not exactly 512 bytes (16 child hashes).
    ShamapNodeLength {
        /// Bytes received.
        got: usize,
    },
    /// A SHAMap proof has no inner nodes.
    ShamapProofEmpty,
    /// A SHAMap proof has more inner nodes than the 64 nibbles of a key allow.
    ShamapProofTooDeep {
        /// Nodes received.
        got: usize,
    },
    /// A SHAMap proof node does not match the root or the parent slot that points to it.
    ShamapHashMismatch,
    /// A SHAMap inner node has no children.
    ShamapEmptyInnerNode,
    /// A non-root SHAMap inner node has only one child (SHAMap compression violation).
    ShamapSingleChildInnerNode,
    /// The branch slot selected by the transaction ID is empty.
    ShamapEmptyBranch,
    /// The leaf is not in the slot selected by its transaction ID.
    ShamapLeafMismatch,
    /// A binary transaction or metadata object is malformed.
    BinaryMalformed(&'static str),
    /// A binary object nests objects and arrays deeper than the limit.
    BinaryDepthExceeded,
    /// The transaction has no Account field.
    AccountMissing,
    /// The metadata has no TransactionResult field.
    TransactionResultMissing,
    /// The metadata TransactionResult is not tesSUCCESS.
    TransactionNotSuccessful {
        /// TransactionResult code from the metadata.
        code: u8,
    },
    /// The transaction was sent by an account other than the configured emitter.
    WrongEmitter,
    /// No memo carries the configured MemoType.
    MemoNotFound,
    /// More than one memo with the configured MemoType carries different stamp payloads.
    MemosConflict,
    /// A stamp payload is malformed.
    StampMalformed(&'static str),
    /// The stamp states SEEN, not VALID (spec 6.4).
    StampSaysSeen,
    /// The inclusion ledger has fewer than min_confirmations (W_xrp) confirmations.
    InsufficientConfirmations {
        /// Confirmations available.
        have: u32,
        /// Confirmations required.
        need: u32,
    },
}

impl fmt::Display for LampXrpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LampXrpError::VlTruncated => write!(f, "variable-length prefix or payload truncated"),
            LampXrpError::VlNonCanonical => write!(f, "non-canonical variable-length prefix"),
            LampXrpError::VlLengthTooLarge => write!(f, "variable-length prefix above 918744"),
            LampXrpError::HeaderLength { got } => {
                write!(f, "ledger header is {got} bytes, expected 118")
            }
            LampXrpError::HeaderMalformed(m) => write!(f, "malformed ledger header: {m}"),
            LampXrpError::InvalidConfig(m) => write!(f, "invalid configuration: {m}"),
            LampXrpError::DuplicateLedger => write!(f, "duplicate ledger"),
            LampXrpError::UnknownParent => write!(f, "unknown parent ledger"),
            LampXrpError::BadLedgerSequence => {
                write!(f, "ledger sequence is not parent sequence + 1")
            }
            LampXrpError::ParentCloseTimeMismatch => {
                write!(f, "parent_close_time differs from parent close_time")
            }
            LampXrpError::UnknownLedger => write!(f, "unknown ledger"),
            LampXrpError::LedgerNotActive => write!(f, "ledger is not on the active chain"),
            LampXrpError::EmptyTxBlob => write!(f, "empty transaction blob"),
            LampXrpError::EmptyMetaBlob => write!(f, "empty metadata blob"),
            LampXrpError::ShamapNodeLength { got } => {
                write!(f, "SHAMap inner node is {got} bytes, expected 512")
            }
            LampXrpError::ShamapProofEmpty => write!(f, "SHAMap proof has no inner nodes"),
            LampXrpError::ShamapProofTooDeep { got } => {
                write!(f, "SHAMap proof has {got} inner nodes, at most 64 allowed")
            }
            LampXrpError::ShamapHashMismatch => write!(f, "SHAMap node hash mismatch"),
            LampXrpError::ShamapEmptyInnerNode => write!(f, "SHAMap inner node has no children"),
            LampXrpError::ShamapSingleChildInnerNode => {
                write!(f, "non-root SHAMap inner node has a single child")
            }
            LampXrpError::ShamapEmptyBranch => write!(f, "SHAMap branch slot is empty"),
            LampXrpError::ShamapLeafMismatch => write!(f, "SHAMap leaf hash mismatch"),
            LampXrpError::BinaryMalformed(m) => write!(f, "malformed binary object: {m}"),
            LampXrpError::BinaryDepthExceeded => write!(f, "binary object nesting too deep"),
            LampXrpError::AccountMissing => write!(f, "transaction has no Account field"),
            LampXrpError::TransactionResultMissing => {
                write!(f, "metadata has no TransactionResult field")
            }
            LampXrpError::TransactionNotSuccessful { code } => {
                write!(f, "transaction result code {code} is not tesSUCCESS")
            }
            LampXrpError::WrongEmitter => write!(f, "transaction account is not the emitter"),
            LampXrpError::MemoNotFound => write!(f, "no memo with the configured MemoType"),
            LampXrpError::MemosConflict => write!(f, "conflicting stamp memos in one transaction"),
            LampXrpError::StampMalformed(m) => write!(f, "malformed stamp: {m}"),
            LampXrpError::StampSaysSeen => write!(f, "stamp states SEEN, not VALID"),
            LampXrpError::InsufficientConfirmations { have, need } => {
                write!(f, "{have} confirmations, {need} required")
            }
        }
    }
}

impl std::error::Error for LampXrpError {}
// יְהֹוָה יִרְאֶה
