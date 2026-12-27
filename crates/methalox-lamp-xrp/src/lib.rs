// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # methalox-lamp-xrp (Phase 4c)
//!
//! **Status: standalone crate, NOT wired into methalox-consensus, methalox-logos,
//! methalox-node, or methalox-types.**
//!
//! The XRPL Lampstand verifier: the free, local copy of XRP Ledger checking code that answers
//! whether a Demiurge stamp memo is really included in a validated XRPL ledger (spec 6.4
//! point 3: inclusion and finality by the lamp chain's own rules, here transaction SHAMap
//! inclusion and confirmation depth).
//!
//! - [hash]: SHA-512-Half, canonical XRPL hash prefixes, strict VL codec.
//! - [header]: 118-byte ledger header codec and ledger hash.
//! - [chain]: [chain::XrpLedgerChain], linkage, highest-sequence fork choice with a
//!   deterministic tie-break, confirmation depth against a parameterized min_confirmations
//!   (W_xrp), orphan and rollback detection.
//! - [shamap]: SHAMap transaction inclusion proof verifier.
//! - [memo]: strict binary parser for Account, Memos and metadata TransactionResult.
//! - [stamp]: strict Memo stamp extraction, stamp verification and equivocation tracking.
//!
//! The crate holds no keys, opens no network connection and uses no floating-point arithmetic.
//! Operator-key registration (spec 6.4 point 2) is not checked here; it belongs to the lamp
//! registry that integrates this crate later.

pub mod chain;
pub mod error;
pub mod hash;
pub mod header;
pub mod memo;
pub mod shamap;
pub mod stamp;

pub use chain::{InsertOutcome, LedgerStatus, XrpChainConfig, XrpLedgerChain};
pub use error::LampXrpError;
pub use hash::{
    decode_vl, decode_vl_length, encode_vl, encode_vl_length, hex_lower, ledger_hash, sha512_half,
    sha512_half_parts, tx_id, tx_leaf_hash, Hash32, HASH_PREFIX_INNER_NODE,
    HASH_PREFIX_LEDGER_MASTER, HASH_PREFIX_TX_ID, HASH_PREFIX_TX_NODE, VL_MAX_LEN,
};
pub use header::{XrpLedgerHeader, LEDGER_HEADER_LEN};
pub use memo::{
    metadata_transaction_result, parse_transaction, ParsedTransaction, XrpMemo, TES_SUCCESS,
};
pub use shamap::{
    inner_node_hash, nibble_at, verify_shamap_proof, ShamapInclusion, INNER_NODE_LEN,
};
pub use stamp::{
    decode_stamp_payload, encode_stamp_payload, stamp_from_transaction, verify_stamp,
    DemiurgeStamp, Position, RecordOutcome, StampConfig, StampLog, StampProof, StampVerdict,
    VerifiedStamp, ANCHOR_TAG, STAMP_PAYLOAD_LEN, STAMP_VERSION, VERDICT_SEEN, VERDICT_VALID,
};
// יְהֹוָה יִרְאֶה
