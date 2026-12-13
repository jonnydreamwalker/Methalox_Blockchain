// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Error types. Each layer has its own: the envelope (bytes in, bytes out), the framing layer,
//! the device, and the wallet flow that sits on top of all three.

use crate::device::Algorithm;
use crate::envelope::RefusalReason;
use std::fmt;

/// A request or response is not a well-formed, canonical envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    Truncated,
    TrailingBytes,
    BadMagic,
    WrongMessageType {
        expected: u8,
        got: u8,
    },
    UnsupportedVersion(u8),
    /// The envelope or the signing bytes name a chain other than methalox-v13.
    WrongChainId,
    Oversize {
        field: &'static str,
        max: usize,
        got: usize,
    },
    /// A structurally invalid field (named).
    InvalidField(&'static str),
    UnknownKind(u8),
    UnknownMajorAction(u8),
    UnknownStatus(u8),
    /// Display text that is empty, too long, or not printable ASCII.
    InvalidDisplayText(&'static str),
    /// The signing bytes are not exactly what tx_signing_bytes produces for a transaction.
    SigningBytes(&'static str),
    /// A display field does not match what the signing bytes say (named field).
    SummaryMismatch(&'static str),
    /// A transaction this protocol version will not cold-sign (named reason).
    UnsupportedTransaction(&'static str),
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnvelopeError::Truncated => write!(f, "envelope is truncated"),
            EnvelopeError::TrailingBytes => write!(f, "envelope has trailing bytes"),
            EnvelopeError::BadMagic => write!(f, "envelope magic is wrong"),
            EnvelopeError::WrongMessageType { expected, got } => {
                write!(
                    f,
                    "envelope message type 0x{got:02x}, expected 0x{expected:02x}"
                )
            }
            EnvelopeError::UnsupportedVersion(v) => write!(f, "unsupported envelope version {v}"),
            EnvelopeError::WrongChainId => {
                write!(f, "chain id is not the one this wallet signs for")
            }
            EnvelopeError::Oversize { field, max, got } => {
                write!(f, "{field} is {got} bytes, the limit is {max}")
            }
            EnvelopeError::InvalidField(n) => write!(f, "invalid field: {n}"),
            EnvelopeError::UnknownKind(k) => write!(f, "unknown transaction kind code {k}"),
            EnvelopeError::UnknownMajorAction(a) => write!(f, "unknown major action tag {a}"),
            EnvelopeError::UnknownStatus(s) => write!(f, "unknown response status {s}"),
            EnvelopeError::InvalidDisplayText(n) => {
                write!(f, "display text for {n} is not allowed")
            }
            EnvelopeError::SigningBytes(n) => write!(f, "signing bytes rejected: {n}"),
            EnvelopeError::SummaryMismatch(n) => {
                write!(f, "display field {n} does not match the signing bytes")
            }
            EnvelopeError::UnsupportedTransaction(n) => {
                write!(f, "transaction not cold-signable: {n}")
            }
        }
    }
}
impl std::error::Error for EnvelopeError {}

/// A transport frame could not be built, parsed or reassembled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FramingError {
    BadMagic,
    UnsupportedVersion(u8),
    Truncated,
    BadChecksum,
    /// The payload length field does not match the frame length.
    BadLength,
    InvalidSequence {
        seq: u16,
        total: u16,
    },
    EmptyMessage,
    MessageTooLarge {
        max: usize,
        got: usize,
    },
    TooManyFrames {
        max: usize,
        got: usize,
    },
    /// The frame size limit leaves no room for payload, or exceeds what the format can express.
    BadFrameSize(usize),
    /// A frame of another message arrived while one is being assembled.
    MessageIdMismatch {
        expected: u32,
        got: u32,
    },
    /// A frame disagrees with the message in progress about the total frame count.
    TotalMismatch {
        expected: u16,
        got: u16,
    },
    /// The same sequence number arrived twice with different content.
    ConflictingDuplicate {
        seq: u16,
    },
    /// The message was asked for before every frame arrived.
    Incomplete {
        missing: Vec<u16>,
    },
}

impl fmt::Display for FramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for FramingError {}

/// What a device (or the link to it) reports. Never carries secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceError {
    /// The device answered with a refusal (user declined, unsupported, key unavailable, ...).
    Refused(RefusalReason),
    /// The device could not accept the request bytes.
    InvalidRequest(EnvelopeError),
    /// The device sent a response that is not a well-formed envelope.
    InvalidResponse(EnvelopeError),
    Framing(FramingError),
    RequestTooLarge {
        max: usize,
        got: usize,
    },
    /// The device does not implement this operation.
    Unsupported(&'static str),
    /// The link failed (text is for humans only).
    Transport(String),
    Timeout,
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeviceError::Refused(r) => write!(f, "device refused: {r:?}"),
            DeviceError::InvalidRequest(e) => write!(f, "device rejected the request: {e}"),
            DeviceError::InvalidResponse(e) => write!(f, "device response is invalid: {e}"),
            DeviceError::Framing(e) => write!(f, "framing error: {e}"),
            DeviceError::RequestTooLarge { max, got } => {
                write!(f, "request is {got} bytes, the device accepts {max}")
            }
            DeviceError::Unsupported(w) => write!(f, "device does not support {w}"),
            DeviceError::Transport(m) => write!(f, "transport error: {m}"),
            DeviceError::Timeout => write!(f, "device timed out"),
        }
    }
}
impl std::error::Error for DeviceError {}

impl From<FramingError> for DeviceError {
    fn from(e: FramingError) -> Self {
        DeviceError::Framing(e)
    }
}

/// Why the wallet refused to build, send or accept a cold signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColdSignError {
    /// The transaction cannot be turned into a request.
    Request(EnvelopeError),
    Device(DeviceError),
    /// The device does not support an algorithm this request needs.
    MissingCapability(Algorithm),
    /// The device speaks an envelope version this wallet does not.
    VersionMismatch {
        device: u8,
    },
    /// The device's key is not the key (and address) of the transaction's sender.
    DeviceKeyMismatch,
    /// The device refused to sign.
    DeviceRefused(RefusalReason),
    /// The response is bound to a different request.
    RequestHashMismatch,
    /// The response carries a different public key than the device reported.
    ResponseKeyMismatch,
    /// The response has a different set of signatures than the request required.
    SignatureSetMismatch,
    /// A returned signature does not verify against the device key and the request bytes.
    InvalidSignature(Algorithm),
    /// An attestation was required and was missing or rejected.
    Attestation(String),
    /// The assembled transaction failed the node's own stateless check.
    Assembly(String),
}

impl fmt::Display for ColdSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ColdSignError {}

impl From<EnvelopeError> for ColdSignError {
    fn from(e: EnvelopeError) -> Self {
        ColdSignError::Request(e)
    }
}
impl From<DeviceError> for ColdSignError {
    fn from(e: DeviceError) -> Self {
        ColdSignError::Device(e)
    }
}

// יְהֹוָה יִרְאֶה
