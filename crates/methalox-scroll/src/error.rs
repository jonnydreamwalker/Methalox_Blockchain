// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Error types for `methalox-scroll`.

use core::fmt;

/// Unified error returned by canonical decoding, configuration validation,
/// founder rotation/recovery (spec 14.1), witness registry (spec 7.3a), and
/// council role verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScrollError {
    // --- Codec & hashing ---
    UnexpectedEof {
        needed: usize,
        remaining: usize,
    },
    TrailingBytes {
        remaining: usize,
    },
    InvalidTag {
        context: &'static str,
        tag: u8,
    },
    LengthOverflow,
    LengthTooLarge {
        len: usize,
        max: usize,
    },
    InvalidUtf8,

    // --- Keys & signatures ---
    InvalidPublicKeyLength {
        expected: usize,
        actual: usize,
    },
    InvalidKemPublicKeyLength {
        expected: usize,
        actual: usize,
    },
    InvalidSignatureLength {
        expected: usize,
        actual: usize,
    },
    InvalidSignature {
        context: &'static str,
    },
    DuplicateKey {
        context: &'static str,
    },
    DualFamilySignatureMissing,
    DualFamilyKeyNotRegistered,
    InvalidDualFamilySignature,

    // --- Config ---
    InvalidConfig {
        reason: &'static str,
    },

    // --- Founder state machine (spec 14.1) ---
    FounderRulesNotScheduled,
    FounderRulesAlreadyScheduled {
        existing_height: u64,
    },
    FounderActionBeforeActivation {
        height: u64,
        activation_height: u64,
    },
    NoticePeriodTooShort {
        inclusion_height: u64,
        activation_height: u64,
        required_notice_blocks: u64,
    },
    ActivationBelowFloor {
        activation_height: u64,
        floor_height: u64,
    },
    UnauthorizedFounder,
    RecoveryKeysNotRegistered,
    RecoveryKeyEqualsFounder,
    CannotReregisterDuringPendingRecovery,
    NewFounderEqualsCurrent,
    NewFounderIsRecoveryKey,
    UnauthorizedRecoveryKey,
    PendingRecoveryExists,
    ConflictingRecoveryKey,
    DuplicateRecoveryApproval,
    NoPendingRecovery,
    RecoveryIdMismatch {
        expected: u64,
        actual: u64,
    },
    InsufficientRecoveryApprovals {
        have: usize,
        need: usize,
    },
    RecoveryDelayNotElapsed {
        current_ts: u64,
        ready_ts: u64,
    },
    TimestampOverflow,
    EpochOverflow,
    RecoveryIdOverflow,
    HeightOverflow,

    // --- Witness registry (spec 7.3a) ---
    WitnessActionBeforeActivation {
        height: u64,
        activation_height: u64,
    },
    UnauthorizedWitness,
    WitnessKeyAlreadyInUse,
    NewWitnessKeyEqualsCurrent,
    NewWitnessKeyIsRecoveryKey,
    WitnessRecoveryKeysNotRegistered,
    WitnessRecoveryExists,
    WitnessNoPendingRecovery,
    WitnessRecoveryIdMismatch {
        expected: u64,
        actual: u64,
    },
    WitnessReplacementExists,
    WitnessNoPendingReplacement,
    WitnessReplacementIdMismatch {
        expected: u64,
        actual: u64,
    },
    ReplacementRequiresFounderAndOtherWitness,
    ReplacementMissingConditionNotMet,
    ReplacementDelayNotElapsed {
        current_ts: u64,
        ready_ts: u64,
    },
    UnauthorizedReplacementObjection,
    CapsuleResendAlreadyWitnessed,
    CapsuleResendUnregisteredKemKey,
    HalfCommitmentMismatch,
    OpeningReceiptMissingWitness,
    OpeningReceiptDuplicateWitness,
    ReplacementAttestationDisabled,

    // --- Council roles (spec 7.3a / section 9) ---
    UnauthorizedArchangel,
    ArchangelsBurnNeedsBoth,
    ArchangelsBurnDuplicate,
    UnauthorizedSeraphim,
    SeraphimDuplicate,
    SeraphimNeedsBoth,
    CryptoCheckFailed,
    UnauthorizedHighSovereign,
    HighSovereignCommitmentMismatch,
    DemiurgeMismatch,
}

impl fmt::Display for ScrollError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScrollError::UnexpectedEof { needed, remaining } => {
                write!(f, "unexpected EOF: needed {needed} bytes, {remaining} remaining")
            }
            ScrollError::TrailingBytes { remaining } => {
                write!(f, "trailing bytes after canonical decode: {remaining} remaining")
            }
            ScrollError::InvalidTag { context, tag } => {
                write!(f, "invalid tag 0x{tag:02x} for {context}")
            }
            ScrollError::LengthOverflow => write!(f, "length arithmetic overflow"),
            ScrollError::LengthTooLarge { len, max } => {
                write!(f, "length {len} exceeds maximum {max}")
            }
            ScrollError::InvalidUtf8 => write!(f, "invalid UTF-8 string"),
            ScrollError::InvalidPublicKeyLength { expected, actual } => {
                write!(f, "invalid ML-DSA-44 public key length: expected {expected}, got {actual}")
            }
            ScrollError::InvalidKemPublicKeyLength { expected, actual } => {
                write!(f, "invalid ML-KEM-1024 public key length: expected {expected}, got {actual}")
            }
            ScrollError::InvalidSignatureLength { expected, actual } => {
                write!(f, "invalid ML-DSA-44 signature length: expected {expected}, got {actual}")
            }
            ScrollError::InvalidSignature { context } => {
                write!(f, "invalid signature for {context}")
            }
            ScrollError::DuplicateKey { context } => {
                write!(f, "duplicate public key in {context}")
            }
            ScrollError::DualFamilySignatureMissing => {
                write!(f, "second-family SLH-DSA signature required for major action")
            }
            ScrollError::DualFamilyKeyNotRegistered => {
                write!(f, "SLH-DSA public key is not registered")
            }
            ScrollError::InvalidDualFamilySignature => {
                write!(f, "invalid SLH-DSA signature for major action")
            }
            ScrollError::InvalidConfig { reason } => write!(f, "invalid config: {reason}"),
            ScrollError::FounderRulesNotScheduled => {
                write!(f, "founder rules have not been scheduled yet")
            }
            ScrollError::FounderRulesAlreadyScheduled { existing_height } => {
                write!(f, "founder rules already scheduled for height {existing_height}")
            }
            ScrollError::FounderActionBeforeActivation {
                height,
                activation_height,
            } => write!(
                f,
                "founder action at height {height} rejected before activation height {activation_height}"
            ),
            ScrollError::NoticePeriodTooShort {
                inclusion_height,
                activation_height,
                required_notice_blocks,
            } => write!(
                f,
                "activation height {activation_height} at inclusion {inclusion_height} violates required {required_notice_blocks}-block notice"
            ),
            ScrollError::ActivationBelowFloor {
                activation_height,
                floor_height,
            } => write!(
                f,
                "activation height {activation_height} is below configured floor {floor_height}"
            ),
            ScrollError::UnauthorizedFounder => {
                write!(f, "signer is not the current founder key")
            }
            ScrollError::RecoveryKeysNotRegistered => {
                write!(f, "founder recovery keys have not been registered")
            }
            ScrollError::RecoveryKeyEqualsFounder => {
                write!(f, "recovery key must not equal the current founder key")
            }
            ScrollError::CannotReregisterDuringPendingRecovery => {
                write!(f, "cannot replace recovery keys while a recovery is pending")
            }
            ScrollError::NewFounderEqualsCurrent => {
                write!(f, "new founder key must differ from current founder key")
            }
            ScrollError::NewFounderIsRecoveryKey => {
                write!(f, "new founder key must not be one of the registered recovery keys")
            }
            ScrollError::UnauthorizedRecoveryKey => {
                write!(f, "signer is not a registered recovery key")
            }
            ScrollError::PendingRecoveryExists => write!(f, "a founder recovery is already pending"),
            ScrollError::ConflictingRecoveryKey => {
                write!(f, "pending recovery targets a different new key")
            }
            ScrollError::DuplicateRecoveryApproval => {
                write!(f, "recovery key has already approved this recovery")
            }
            ScrollError::NoPendingRecovery => write!(f, "no pending founder recovery"),
            ScrollError::RecoveryIdMismatch { expected, actual } => {
                write!(f, "recovery id mismatch: expected {expected}, got {actual}")
            }
            ScrollError::InsufficientRecoveryApprovals { have, need } => {
                write!(f, "insufficient recovery approvals: have {have}, need {need}")
            }
            ScrollError::RecoveryDelayNotElapsed { current_ts, ready_ts } => {
                write!(f, "recovery delay not elapsed: current {current_ts}, ready at {ready_ts}")
            }
            ScrollError::TimestampOverflow => write!(f, "timestamp arithmetic overflow"),
            ScrollError::EpochOverflow => write!(f, "epoch counter overflow"),
            ScrollError::RecoveryIdOverflow => write!(f, "recovery id counter overflow"),
            ScrollError::HeightOverflow => write!(f, "block height arithmetic overflow"),
            ScrollError::WitnessActionBeforeActivation {
                height,
                activation_height,
            } => write!(
                f,
                "witness action at height {height} rejected before activation height {activation_height}"
            ),
            ScrollError::UnauthorizedWitness => {
                write!(f, "signer is not the current witness key")
            }
            ScrollError::WitnessKeyAlreadyInUse => {
                write!(f, "witness key is already registered to another role")
            }
            ScrollError::NewWitnessKeyEqualsCurrent => {
                write!(f, "new witness key must differ from current witness key")
            }
            ScrollError::NewWitnessKeyIsRecoveryKey => {
                write!(f, "new witness key must not be one of that witness's recovery keys")
            }
            ScrollError::WitnessRecoveryKeysNotRegistered => {
                write!(f, "witness recovery keys have not been registered")
            }
            ScrollError::WitnessRecoveryExists => {
                write!(f, "a witness recovery is already pending")
            }
            ScrollError::WitnessNoPendingRecovery => write!(f, "no pending witness recovery"),
            ScrollError::WitnessRecoveryIdMismatch { expected, actual } => {
                write!(f, "witness recovery id mismatch: expected {expected}, got {actual}")
            }
            ScrollError::WitnessReplacementExists => {
                write!(f, "a witness replacement is already pending")
            }
            ScrollError::WitnessNoPendingReplacement => {
                write!(f, "no pending witness replacement")
            }
            ScrollError::WitnessReplacementIdMismatch { expected, actual } => {
                write!(f, "witness replacement id mismatch: expected {expected}, got {actual}")
            }
            ScrollError::ReplacementRequiresFounderAndOtherWitness => {
                write!(f, "witness replacement requires both current founder and the other witness")
            }
            ScrollError::ReplacementMissingConditionNotMet => {
                write!(f, "witness replacement missing-window or signed statement condition not met")
            }
            ScrollError::ReplacementDelayNotElapsed { current_ts, ready_ts } => {
                write!(f, "replacement delay not elapsed: current {current_ts}, ready at {ready_ts}")
            }
            ScrollError::UnauthorizedReplacementObjection => {
                write!(f, "objection must be signed by the missing witness key or its recovery key")
            }
            ScrollError::CapsuleResendAlreadyWitnessed => {
                write!(f, "capsule resend forbidden for an already WITNESSED record")
            }
            ScrollError::CapsuleResendUnregisteredKemKey => {
                write!(f, "capsule resend target does not match the witness's registered KEM key")
            }
            ScrollError::HalfCommitmentMismatch => {
                write!(f, "revealed witness half does not match seal-time commitment")
            }
            ScrollError::OpeningReceiptMissingWitness => {
                write!(f, "opening receipt requires both Enoch and Elijah signatures")
            }
            ScrollError::OpeningReceiptDuplicateWitness => {
                write!(f, "opening receipt cannot use the same witness twice")
            }
            ScrollError::ReplacementAttestationDisabled => {
                write!(f, "replacement attestation option is disabled by config")
            }
            ScrollError::UnauthorizedArchangel => {
                write!(f, "signer is not a registered Archangel")
            }
            ScrollError::ArchangelsBurnNeedsBoth => {
                write!(f, "Archangels fee-dust burn requires both Archangel signatures")
            }
            ScrollError::ArchangelsBurnDuplicate => {
                write!(f, "Archangels fee-dust burn cannot reuse the same Archangel signature")
            }
            ScrollError::UnauthorizedSeraphim => {
                write!(f, "signer is not a registered Seraphim")
            }
            ScrollError::SeraphimDuplicate => {
                write!(f, "Seraphim check cannot reuse the same Seraphim signature")
            }
            ScrollError::SeraphimNeedsBoth => {
                write!(f, "both Seraphim attestations are required")
            }
            ScrollError::CryptoCheckFailed => {
                write!(f, "cryptographic check failed; Seraphim attestation cannot replace it")
            }
            ScrollError::UnauthorizedHighSovereign => {
                write!(f, "signer is not the registered High Sovereign key")
            }
            ScrollError::HighSovereignCommitmentMismatch => {
                write!(f, "High Sovereign commitment hash does not match (demiurge_index, final_root)")
            }
            ScrollError::DemiurgeMismatch => {
                write!(f, "demiurge index or root does not match expected record")
            }
        }
    }
}

impl std::error::Error for ScrollError {}
// יְהֹוָה יִרְאֶה
