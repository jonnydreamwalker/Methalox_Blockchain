// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. Licensed under BUSL-1.1 (see LICENSE).
//! Phase 2c standalone crate: long-term records for Methalox (spec section 8).
//!
//! What is here:
//! - `alg_suite`: versioned 2-byte `AlgSuiteId` prefix and `PrefixedObject` envelope.
//! - `dual_hash`: domain-separated dual-family hashing (SHA-256 + SHA3-256) and tagged digests.
//! - `certificate`: `SevenCertificate` covering **exactly 7 WITNESSED Demiurges**, linked to the
//!   previous certificate's `body_hash`, carrying roots only (never re-aggregating transactions),
//!   with exact `18 + 3`-step inclusion-proof verification.
//! - `snapshot`: signed `EpochSnapshot` with verifier trait and safe prune-then-replay helpers.
//! - `outside_print`: 7-lamp commit-reveal random draw that requires all 7 commitments, flags
//!   withheld reveals, and still forms a deterministic pick from the remaining valid reveals.
//!
//! What is NOT here:
//! - Nothing in this crate is wired into `methalox-consensus`, `methalox-node`, or live v13.5.1
//!   block replay. The frozen `Transaction` layout is untouched.
//! - This crate holds no secret keys and has no dependency on `methalox-crypto`.
//!
//! Documented limits (spec section 8 / brief):
//! - Threshold methods such as Pedersen and FROST rely on math a quantum computer can break, and
//!   Plan A hash commitments do not prove shares fit one polynomial.
//! - In commit-reveal draws, a lamp that withholds its reveal introduces bounded bias; this crate
//!   explicitly flags withheld lamps rather than hiding them.
//! - Outside-chain printing proves order and existence, not correctness.

pub mod alg_suite;
pub mod certificate;
mod codec;
pub mod dual_hash;
pub mod error;
pub mod outside_print;
pub mod snapshot;

pub use alg_suite::{AlgSuiteId, ObjectKind, PrefixedObject, ALG_SUITE_ID_BYTES};
pub use certificate::{
    cert_empty_leaf_hash, fold_merkle_path, hash_merkle_node, hash_tx_leaf, DemiurgeState,
    MerkleStep, OutsidePrintReceipt, SevenCertificate, TxToCertInclusionProof,
    WitnessedDemiurgeRef, CERT_MAGIC, CERT_MERKLE_DEPTH, CERT_VERSION, DEMIURGES_PER_CERT,
    DEMIURGE_MERKLE_DEPTH, MAX_ANCHOR_REF_BYTES, MAX_CERT_BYTES, MAX_RECEIPTS,
    TOTAL_INCLUSION_STEPS,
};
pub use dual_hash::{
    DualHash, TaggedDualHash, DOMAIN_HEADER, DOMAIN_STATE_ROOT, DUAL_HASH_BYTES, DUAL_HASH_PREFIX,
};
pub use error::CertError;
pub use outside_print::{
    commit_contribution, DrawOutcome, LampCommitment, LampId, LampReveal, OutsidePrintDraw,
    ALL_LAMPS_MASK, COMMIT_DOMAIN, DRAW_DOMAIN, LAMP_COUNT,
};
pub use snapshot::{
    prune_with_snapshot, replay_from_genesis, replay_from_snapshot, step_state_root, EpochSnapshot,
    ReplaySummary, SnapshotAnchor, SnapshotVerifier, MAX_SNAPSHOT_SIG_BYTES, SNAPSHOT_MAGIC,
    SNAPSHOT_VERSION,
};

// יְהֹוָה יִרְאֶה
