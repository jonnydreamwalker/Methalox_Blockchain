// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # methalox-lamp-near (Phase 4d, lamp 4 of 7)
//!
//! **Status: standalone crate, NOT wired into methalox-consensus, methalox-logos,
//! methalox-node, or methalox-types.**
//!
//! The NEAR Protocol (Nightshade) Lampstand verifier: the free, local copy of NEAR checking
//! code that answers whether a Demiurge stamp log is really included in a NEAR block (spec
//! 6.4 point 3: inclusion and finality by the lamp chain's own rules, here the light-client
//! execution outcome proof and confirmation depth).
//!
//! - [borsh]: strict Borsh reader and writer, base58.
//! - [header]: BlockHeaderInnerLite codec and the NEAR block hash.
//! - [chain]: [chain::NearHeaderChain], linkage with skipped heights, highest-height fork
//!   choice with a deterministic tie-break, confirmation depth in active-chain blocks against
//!   a parameterized min_confirmations (W_near), orphan and rollback detection.
//! - [outcome]: execution outcome fields and the light-client outcome leaf hash.
//! - [merkle]: Merkle paths and light-client execution outcome proofs.
//! - [stamp]: strict log stamp extraction, stamp verification and equivocation tracking.
//!
//! The crate holds no keys, opens no network connection and uses no floating-point arithmetic.
//! Operator-key registration (spec 6.4 point 2) is not checked here; it belongs to the lamp
//! registry that integrates this crate later.

pub mod borsh;
pub mod chain;
pub mod error;
pub mod header;
pub mod merkle;
pub mod outcome;
pub mod stamp;

pub use borsh::{
    base58_decode, base58_decode_hash, base58_encode, hex_lower, BorshLimits, BorshReader, Hash32,
};
pub use chain::{HeaderStatus, InsertOutcome, NearChainConfig, NearHeaderChain};
pub use error::LampNearError;
pub use header::{
    combine_hash, sha256, sha256_parts, BlockHeaderInnerLite, NearBlockHeader, INNER_LITE_LEN,
};
pub use merkle::{
    compute_root_from_path, decode_merkle_path, encode_merkle_path, verify_block_in_head,
    verify_merkle_path, verify_outcome_in_block, Direction, MerklePathItem, OutcomeInclusion,
    OutcomeProof, MAX_MERKLE_PATH_LEN,
};
pub use outcome::{ExecutionOutcomeWithId, ExecutionStatus};
pub use stamp::{
    decode_stamp_log, decode_stamp_payload, encode_stamp_log, encode_stamp_payload,
    stamp_from_outcome, verify_stamp, DemiurgeStamp, Position, RecordOutcome, StampConfig,
    StampLog, StampProof, StampVerdict, VerifiedStamp, ANCHOR_TAG, DEFAULT_LOG_PREFIX,
    STAMP_PAYLOAD_LEN, STAMP_VERSION, VERDICT_SEEN, VERDICT_VALID,
};
// יְהֹוָה יִרְאֶה
