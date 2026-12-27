// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # methalox-lamp-btc (Phase 4a)
//!
//! **Status: standalone crate, NOT wired into methalox-consensus, methalox-logos,
//! methalox-node, or methalox-types.**
//!
//! The Bitcoin Lampstand verifier: the free, local copy of Bitcoin's checking code that
//! answers whether a Demiurge stamp is really included and confirmed on Bitcoin (spec 6.4
//! point 3: header chain, proof of work, confirmation depth).
//!
//! - [header]: strict 80-byte header codec, double-SHA-256 block hash, compact nBits target
//!   decoding and proof-of-work checks.
//! - [u256]: integer-only 256-bit arithmetic, targets and chainwork.
//! - [chain]: [chain::BtcHeaderChain], most-work fork choice, confirmation depth against a
//!   parameterized min_confirmations (W_btc), orphan and rollback detection.
//! - [merkle]: Merkle inclusion proofs with odd-node duplication and CVE-2012-2459 hardening.
//! - [tx]: minimal strict transaction parser (txid and outputs).
//! - [op_return]: strict OP_RETURN Demiurge stamp extractor.
//! - [stamp]: stamp verification and equivocation tracking.
//!
//! The crate holds no keys, opens no network connection and uses no floating-point arithmetic.
//! Operator-key registration (spec 6.4 point 2) is not checked here; it belongs to the lamp
//! registry that integrates this crate later.

pub mod chain;
pub mod error;
pub mod header;
pub mod merkle;
pub mod op_return;
pub mod stamp;
pub mod tx;
pub mod u256;

pub use chain::{BtcChainConfig, BtcHeaderChain, HeaderStatus, InsertOutcome};
pub use error::LampBtcError;
pub use header::{
    display_hex, mainnet_pow_limit, reversed, sha256d, BtcHeader, Hash32, HEADER_LEN,
    MAINNET_POW_LIMIT_BITS,
};
pub use merkle::{merkle_branch, merkle_parent, merkle_root, verify_merkle_proof, MerkleProof};
pub use op_return::{
    decode_stamp_payload, encode_stamp_payload, encode_stamp_script, extract_stamp,
    op_return_payload, stamp_fingerprint, stamp_from_tx, DemiurgeStamp, Position, StampVerdict,
    ANCHOR_TAG, MAX_OP_RETURN_SCRIPT_LEN, STAMP_PAYLOAD_LEN, STAMP_VERSION,
};
pub use stamp::{verify_stamp, RecordOutcome, StampLog, StampProof, VerifiedStamp};
pub use tx::{parse_tx, ParsedTx, TxOut};
pub use u256::{block_work, checked_target_from_compact, decode_compact, encode_compact, U256};
// יְהֹוָה יִרְאֶה
