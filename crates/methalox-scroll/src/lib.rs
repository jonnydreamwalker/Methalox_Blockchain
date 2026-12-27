// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # methalox-scroll (Phase 3)
//!
//! **Status: standalone crate, NOT wired into `methalox-consensus`, `methalox-node`, or
//! `methalox-types`.** The frozen `Transaction` field order is unchanged.
//!
//! Implements the public governance state machines specified in Phase 3:
//! - [`founder`]: founder-key rotation, 10,000-block activation notice, 2-of-3 recovery with
//!   30-day block-timestamp delay, cancellation, and deterministic same-block handling (spec 14.1),
//!   plus an optional SLH-DSA second-family verification hook (spec 18.2).
//! - [`witness`]: Enoch & Elijah witness registry, 2-of-3 key recovery, witness replacement
//!   requiring current founder + other witness, capsule resend restrictions, half commitments,
//!   and dual-witness opening receipts (spec 7.3a).
//! - [`council`]: two Archangels fee-dust burn approval, two Seraphim advisory verification
//!   (never replaces cryptographic checks), and High Sovereign root-only commitments
//!   (spec 7.3a / section 9).
//!
//! ## Key-hygiene boundary
//! `methalox-scroll` performs **public-key verification only** through
//! [`auth::SignatureVerifier`]. It never generates, stores, loads, or touches any private
//! signing key.

pub mod auth;
pub mod codec;
pub mod council;
pub mod error;
pub mod founder;
pub mod witness;

pub use auth::{
    slh_dsa_signing_digest, MlKemPublicKey, PublicKey, PublicKeyId, Signature, SignatureVerifier,
    SlhDsaPublicKey, SlhDsaSignature, MLDSA44_PUBLIC_KEY_BYTES, MLDSA44_SIGNATURE_BYTES,
    MLKEM1024_PUBLIC_KEY_BYTES,
};
pub use codec::{domain_hash, Decoder, Encoder};
pub use council::{
    compute_high_sovereign_commitment, ArchangelBurnApproval, ArchangelId, ArchangelSignature,
    CouncilRegistry, HighSovereignCommitment, SeraphimAttestation, SeraphimCheckResult, SeraphimId,
    SeraphimSignature,
};
pub use error::ScrollError;
pub use founder::{
    FounderAction, FounderConfig, FounderHistoryEntry, FounderRotationReason, FounderState,
    PendingFounderRecovery, FOUNDER_NOTICE_BLOCKS_DEFAULT, FOUNDER_RECOVERY_DELAY_SECS_DEFAULT,
    RECOVERY_ID_EPOCH_STRIDE,
};
pub use witness::{
    commit_half, verify_half_commitment, MissingDeclaration, OpeningReceipt,
    PendingWitnessRecovery, PendingWitnessReplacement, RecordLifecycleState,
    ReplacementAttestation, WitnessConfig, WitnessId, WitnessRegistry, WitnessSeat,
    WitnessSignature, WITNESS_RECOVERY_DELAY_SECS_DEFAULT, WITNESS_REPLACEMENT_DELAY_SECS_DEFAULT,
};
// יְהֹוָה יִרְאֶה
