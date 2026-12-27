// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.
// Licensed under BUSL-1.1. See LICENSE and NOTICE in the repository root.

use std::fmt;

/// Errors returned by fee calculation, reserve accounting, fee parity, notice gating, and
/// canonical codec operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReserveError {
    /// A basis-point parameter exceeded 10,000.
    InvalidBps { field: &'static str, value: u16 },
    /// The fee-split basis points did not sum to 10,000.
    SplitSumMismatch { sum: u32, expected: u32 },
    /// Arithmetic overflow or underflow occurred during checked integer math.
    Overflow,
    /// A fee-parity floor exceeded its ceiling.
    InvalidParityBounds { floor: u128, ceiling: u128 },
    /// The fee-parity window length was zero.
    InvalidWindow { window: usize },
    /// No epoch fee observations were provided for median computation.
    EmptyObservations,
    /// A notice delay was zero blocks.
    InvalidNoticeBlocks { notice_blocks: u64 },
    /// Paid co-witnessing payout was attempted while the switch is OFF.
    PaidCowitnessDisabled,
    /// Paid co-witnessing reserve balance is below the requested payout.
    InsufficientReserveBalance { balance: u128, requested: u128 },
    /// A payout request exceeded the configured per-Demiurge cap.
    CowitnessCapExceeded { requested: u128, cap: u128 },
    /// A proposal already exists; cancel or supersede it explicitly first.
    ProposalAlreadyPending { activates_at_block: u64 },
    /// No configuration change proposal is currently pending.
    NoPendingProposal,
    /// Activation was attempted before the required notice block height.
    ProposalNotReady {
        current_block: u64,
        activates_at_block: u64,
    },
    /// A config parameter failed general validation.
    InvalidConfig { reason: &'static str },
    /// Canonical decoder saw an unexpected schema version.
    VersionMismatch { got: u16, expected: u16 },
    /// Canonical decoder saw an unknown enum tag.
    InvalidTag { kind: &'static str, tag: u8 },
    /// Canonical decoder saw a boolean byte other than 0 or 1.
    InvalidBool { value: u8 },
    /// Canonical decoder ran out of input bytes.
    UnexpectedEof,
    /// Canonical decoder found unconsumed trailing bytes.
    TrailingBytes { remaining: usize },
}

impl fmt::Display for ReserveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBps { field, value } => {
                write!(f, "invalid basis points for {field}: {value} (max 10000)")
            }
            Self::SplitSumMismatch { sum, expected } => {
                write!(
                    f,
                    "fee split basis points sum to {sum}, expected {expected}"
                )
            }
            Self::Overflow => write!(f, "checked integer arithmetic overflow"),
            Self::InvalidParityBounds { floor, ceiling } => {
                write!(
                    f,
                    "invalid fee-parity bounds: floor {floor} exceeds ceiling {ceiling}"
                )
            }
            Self::InvalidWindow { window } => {
                write!(
                    f,
                    "invalid fee-parity window length: {window} (must be >= 1)"
                )
            }
            Self::EmptyObservations => {
                write!(
                    f,
                    "fee-parity median requires at least one epoch observation"
                )
            }
            Self::InvalidNoticeBlocks { notice_blocks } => {
                write!(f, "invalid notice delay: {notice_blocks} (must be >= 1)")
            }
            Self::PaidCowitnessDisabled => {
                write!(f, "paid co-witnessing switch is OFF; payout refused")
            }
            Self::InsufficientReserveBalance { balance, requested } => {
                write!(
                    f,
                    "insufficient reserve balance: have {balance}, requested {requested}"
                )
            }
            Self::CowitnessCapExceeded { requested, cap } => {
                write!(
                    f,
                    "paid co-witnessing payout {requested} exceeds per-Demiurge cap {cap}"
                )
            }
            Self::ProposalAlreadyPending { activates_at_block } => {
                write!(
                    f,
                    "a configuration proposal is already pending for block {activates_at_block}"
                )
            }
            Self::NoPendingProposal => write!(f, "no configuration proposal is pending"),
            Self::ProposalNotReady {
                current_block,
                activates_at_block,
            } => {
                write!(
                    f,
                    "proposal cannot activate at block {current_block}; waits until {activates_at_block}"
                )
            }
            Self::InvalidConfig { reason } => write!(f, "invalid reserve config: {reason}"),
            Self::VersionMismatch { got, expected } => {
                write!(f, "unsupported version {got}, expected {expected}")
            }
            Self::InvalidTag { kind, tag } => write!(f, "invalid {kind} tag: {tag}"),
            Self::InvalidBool { value } => write!(f, "invalid bool byte: {value}"),
            Self::UnexpectedEof => write!(f, "unexpected end of canonical input"),
            Self::TrailingBytes { remaining } => {
                write!(f, "unexpected trailing bytes: {remaining}")
            }
        }
    }
}

impl std::error::Error for ReserveError {}
// יְהֹוָה יִרְאֶה
