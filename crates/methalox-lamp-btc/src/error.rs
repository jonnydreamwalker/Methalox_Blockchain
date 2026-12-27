// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Error type for the Bitcoin Lampstand verifier.

use std::fmt;

/// Every way a Bitcoin lamp check can fail. Decoding errors are strict: malformed input is
/// rejected, never repaired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LampBtcError {
    /// A block header was not exactly 80 bytes.
    HeaderLength {
        /// Bytes received.
        got: usize,
    },
    /// Compact \`nBits\` has the sign bit set with a non-zero mantissa.
    NegativeTarget,
    /// Compact \`nBits\` encodes a target above 256 bits.
    TargetOverflow,
    /// Compact \`nBits\` decodes to a zero target.
    ZeroTarget,
    /// The decoded target is above the configured proof-of-work limit.
    TargetAbovePowLimit,
    /// The header hash is above its target.
    InvalidPow,
    /// A configured chain parameter is invalid.
    InvalidConfig(&'static str),
    /// The header is already stored.
    DuplicateHeader,
    /// The header's \`prev_block\` is not a stored header.
    UnknownParent,
    /// The header's height would overflow \`u32\`.
    HeightOverflow,
    /// Cumulative chainwork overflowed 256 bits.
    WorkOverflow,
    /// The header hash is not stored.
    UnknownHeader,
    /// The header is stored but not on the active (most-work) chain.
    HeaderNotActive,
    /// A Merkle proof is malformed or does not reach the expected root.
    MerkleProofInvalid(&'static str),
    /// A raw transaction is malformed.
    TxMalformed(&'static str),
    /// A 64-byte transaction is refused (CVE-2017-12842: it is indistinguishable from an inner
    /// Merkle node).
    TxIs64Bytes,
    /// The transaction id computed from the raw transaction differs from the proof's leaf.
    TxidMismatch,
    /// An \`OP_RETURN\` script is not a well-formed Methalox Demiurge stamp.
    StampMalformed(&'static str),
    /// The transaction carries no Methalox Demiurge stamp output.
    NoStampOutput,
    /// The transaction carries more than one Methalox Demiurge stamp output.
    MultipleStampOutputs,
    /// The stamp states SEEN, not VALID (spec 6.4).
    StampSaysSeen,
    /// The stamp states a verdict other than VALID.
    StampNotValid,
    /// The inclusion block has fewer than \`min_confirmations\` (\`W_btc\`) confirmations.
    InsufficientConfirmations {
        /// Confirmations the inclusion block has on the active chain.
        have: u32,
        /// Required confirmations (\`W_btc\`).
        need: u32,
    },
}

impl fmt::Display for LampBtcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LampBtcError::HeaderLength { got } => {
                write!(f, "block header must be exactly 80 bytes, got {got}")
            }
            LampBtcError::NegativeTarget => f.write_str("nBits encodes a negative target"),
            LampBtcError::TargetOverflow => f.write_str("nBits target overflows 256 bits"),
            LampBtcError::ZeroTarget => f.write_str("nBits encodes a zero target"),
            LampBtcError::TargetAbovePowLimit => {
                f.write_str("nBits target is above the proof-of-work limit")
            }
            LampBtcError::InvalidPow => {
                f.write_str("header hash is above its proof-of-work target")
            }
            LampBtcError::InvalidConfig(why) => write!(f, "invalid chain config: {why}"),
            LampBtcError::DuplicateHeader => f.write_str("header already stored"),
            LampBtcError::UnknownParent => f.write_str("header parent is not stored"),
            LampBtcError::HeightOverflow => f.write_str("header height overflows"),
            LampBtcError::WorkOverflow => f.write_str("cumulative chainwork overflows 256 bits"),
            LampBtcError::UnknownHeader => f.write_str("header is not stored"),
            LampBtcError::HeaderNotActive => {
                f.write_str("header is not on the active chain (orphaned or rolled back)")
            }
            LampBtcError::MerkleProofInvalid(why) => write!(f, "merkle proof invalid: {why}"),
            LampBtcError::TxMalformed(why) => write!(f, "transaction malformed: {why}"),
            LampBtcError::TxIs64Bytes => {
                f.write_str("64-byte transactions are refused (CVE-2017-12842)")
            }
            LampBtcError::TxidMismatch => {
                f.write_str("raw transaction id does not match the Merkle proof leaf")
            }
            LampBtcError::StampMalformed(why) => write!(f, "stamp malformed: {why}"),
            LampBtcError::NoStampOutput => f.write_str("transaction has no Methalox stamp output"),
            LampBtcError::MultipleStampOutputs => {
                f.write_str("transaction has more than one Methalox stamp output")
            }
            LampBtcError::StampSaysSeen => f.write_str("stamp states SEEN, not VALID"),
            LampBtcError::StampNotValid => f.write_str("stamp does not state VALID"),
            LampBtcError::InsufficientConfirmations { have, need } => write!(
                f,
                "inclusion block has {have} confirmations, {need} required (W_btc)"
            ),
        }
    }
}

impl std::error::Error for LampBtcError {}
// יְהֹוָה יִרְאֶה
