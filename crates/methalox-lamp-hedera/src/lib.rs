// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Standalone Hedera Hashgraph light-client verifier for the Methalox lampstand.
//!
//! This crate is not wired into consensus, logos, node, or types.
//!
//! It verifies v6 record stream files: the SHA-384 file hash the nodes sign, the metadata
//! hash, the record stream running hash, sidecar hashes, RSA-3072 SHA384withRSA node
//! signatures, and a stake-weighted threshold. It tracks the record file hash chain with
//! confirmation depth, builds SHA-384 Merkle inclusion proofs over record stream items,
//! checks HCS topic running hash version 3, and extracts the 54-byte `MTHX` stamp from an
//! HCS message.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod chain;
pub mod error;
pub mod hash;
pub mod hcs;
pub mod merkle;
pub mod proto;
pub mod record;
pub mod rsa;
pub mod sig;
pub mod stamp;

pub use chain::{BlockHeader, BlockStatus, HederaBlockChain, HederaChainConfig, InsertOutcome};
pub use error::LampHederaError;
pub use hash::{hex_lower, sha384, Hash48};
pub use hcs::{
    hcs_running_hash_preimage, hcs_running_hash_v3, verify_hcs_chain, verify_hcs_link, HcsMessage,
    HcsRunningHashInput, RUNNING_HASH_VERSION_V3,
};
pub use merkle::{
    build_proof, merkle_root, root_from_proof, verify_item_inclusion, MerkleProof, MerkleStep,
};
pub use record::{
    metadata_hash, parse_record_file, record_file_hash, replay_running_hash, verify_running_hash,
    verify_sidecars, EntityId, RecordFile,
};
pub use rsa::RsaPublicKey;
pub use sig::{
    attest_record_file, parse_signature_file, AddressBook, NodeEntry, NodeSignature, StakeThreshold,
};
pub use stamp::{
    decode_stamp_message, decode_stamp_payload, encode_stamp_payload, DemiurgeStamp, Position,
    StampConfig, StampLog, StampVerdict, VerifiedStamp,
};
// יְהֹוָה יִרְאֶה
