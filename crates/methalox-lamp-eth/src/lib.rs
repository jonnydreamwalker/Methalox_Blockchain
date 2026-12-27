// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # methalox-lamp-eth (Phase 4b)
//!
//! **Status: standalone crate, NOT wired into methalox-consensus, methalox-logos,
//! methalox-node, or methalox-types.**
//!
//! The Ethereum Lampstand verifier: the free, local copy of Ethereum's checking code that
//! answers whether a Demiurge stamp log is really included in a confirmed Ethereum block
//! (spec 6.4 point 3: inclusion and finality by the lamp chain's own rules, here receipt-trie
//! inclusion and confirmation depth).
//!
//! - [rlp]: strict canonical RLP encoder and decoder.
//! - [header]: Ethereum block header codec across forks and the Keccak-256 block hash.
//! - [chain]: [chain::EthHeaderChain], linkage, highest-block fork choice with a deterministic
//!   tie-break, confirmation depth against a parameterized min_confirmations (W_eth), orphan
//!   and rollback detection.
//! - [mpt]: Modified Merkle Patricia Trie inclusion proof verifier.
//! - [receipt]: legacy and EIP-2718 typed receipt decoding.
//! - [stamp]: strict Log stamp extraction, stamp verification and equivocation tracking.
//!
//! The crate holds no keys, opens no network connection and uses no floating-point arithmetic.
//! Operator-key registration (spec 6.4 point 2) is not checked here; it belongs to the lamp
//! registry that integrates this crate later.

pub mod chain;
pub mod error;
pub mod header;
pub mod mpt;
pub mod receipt;
pub mod rlp;
pub mod stamp;

pub use chain::{EthChainConfig, EthHeaderChain, HeaderStatus, InsertOutcome};
pub use error::LampEthError;
pub use header::{hex_lower, keccak256, EthHeader, Hash32, EMPTY_TRIE_ROOT};
pub use mpt::{
    decode_hex_prefix, decode_proof_list, index_key, to_nibbles, verify_mpt_proof,
    verify_receipt_proof,
};
pub use receipt::{decode_receipt, Log, Receipt, ReceiptStatus};
pub use rlp::{
    decode as rlp_decode, decode_with_limits, encode_bytes, encode_list, encode_u64, DecodeLimits,
    RlpItem,
};
pub use stamp::{
    decode_stamp_payload, encode_stamp_payload, stamp_from_logs, verify_stamp, DemiurgeStamp,
    Position, RecordOutcome, StampConfig, StampLog, StampProof, StampVerdict, VerifiedStamp,
    ANCHOR_TAG, STAMP_PAYLOAD_LEN, STAMP_VERSION,
};
// יְהֹוָה יִרְאֶה
