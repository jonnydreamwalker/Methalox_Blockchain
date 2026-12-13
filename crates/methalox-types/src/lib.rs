// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Methalox wire types: transactions, blocks, sync messages and the public settlement anchor.
//!
//! Moved verbatim from the v13.5.1 single-file node (fields made pub, nothing else changed).
//! Field order is part of the bincode wire, hash and signing format: never reorder fields.
//! Golden vectors in methalox-node pin the exact encodings.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum SyncMessage {
    RequestBlocks { from_index: u64 },
    RequestBlocksLocator { locators: Vec<String> },
    BlocksResponse { blocks: Vec<Block> },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum TransactionKind {
    Transfer,
    Stake {
        amount: u64,
        vrf_pubkey: Vec<u8>,
    },
    /// Public record of a private-domain settlement. It carries no public amount.
    AnchorPrivate {
        anchor: PublicSettlementAnchor,
    },
}

/// Field order is part of the wire and signing format (bincode) — do not reorder.
/// The chain ID is not a field: it is bound into the signing bytes (`tx_signing_bytes`).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Transaction {
    /// Account address: hex(SHA-256(ADDRESS_DOMAIN ‖ public_key)).
    pub from: String,
    /// Tagged account public key (scheme tag ‖ key parts), see `AccountKey`.
    pub public_key: Vec<u8>,
    pub to: String,
    pub amount: u64,
    pub kind: TransactionKind,
    /// Tagged signature (same scheme tag ‖ signature parts) over `tx_signing_bytes`.
    pub signature: Vec<u8>,
    pub timestamp: u64,
    pub nonce: u64,
    pub commitment: String,
    pub blinding_factor: u64,
    pub asset: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Block {
    pub index: u64,
    pub timestamp: u64,
    pub transactions: Vec<Transaction>,
    pub prev_hash: String,
    pub hash: String,
    /// ML-DSA-44 signature over BLOCK_SIGNING_DOMAIN ‖ chain id ‖ `hash`, by the validator key
    pub validator_signature: Vec<u8>,
    pub validator: String,
    pub fees_collected: BTreeMap<String, u64>,
    pub vrf_proof: Vec<u8>,
    pub vrf_output: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicSettlementAnchor {
    pub domain_id: String,
    pub transaction_id: String,
    pub amount_commitment: String,
    pub event_hash: String,
}

/// Network / consensus identifier. Bound into the transaction signing bytes, the block hash and
/// block-signature domains, the gossip topics and the state file. `methalox-v13` is a new network:
/// v11.5 / v13.4 (`methalox-v11`) transactions, blocks, peers and state files are rejected.
pub const CHAIN_ID: &str = "methalox-v13";

pub fn valid_public_anchor(anchor: &PublicSettlementAnchor) -> bool {
    if anchor.domain_id.trim().is_empty()
        || !is_fixed_hex(&anchor.transaction_id, 32)
        || !is_fixed_hex(&anchor.amount_commitment, 32)
        || !is_fixed_hex(&anchor.event_hash, 32)
    {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"METHALOX_PRIVATE_EVENT_V2");
    hasher.update(anchor.domain_id.as_bytes());
    hasher.update(anchor.transaction_id.as_bytes());
    hasher.update(anchor.amount_commitment.as_bytes());
    hex::encode(hasher.finalize()) == anchor.event_hash
}

pub fn is_fixed_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && hex::decode(value)
            .map(|v| v.len() == bytes)
            .unwrap_or(false)
}

/// Escrow relay wire types (cross-domain receipts exchanged over libp2p request-response, CBOR).
/// Moved verbatim from the v13.5.1 node; field order unchanged.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum EscrowPhase {
    SourceLocked,
    DestinationReserved,
    SourceCommitted,
    DestinationCommitted,
    AbortIntent,
    DestinationCancelled,
    Released,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EscrowReceipt {
    pub workflow_id: String,
    pub source_domain: String,
    pub destination_domain: String,
    pub sender_id: String,
    pub sender_signing_public_key_hex: String,
    pub sender_authorization_signature: Vec<u8>,
    pub recipient_id: String,
    pub asset: String,
    pub amount: u64,
    pub created_at: u64,
    /// An operational deadline only. It is not, by itself, authority to unlock funds.
    pub expires_at: u64,
    pub phase: EscrowPhase,
    pub signer_domain: String,
    pub signer_public_key_hex: String,
    pub signature: Vec<u8>,
}

pub const PRIVATE_RELAY_PROTOCOL_VERSION: &str = "methalox-escrow-relay-v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateRelayRequest {
    pub protocol_version: String,
    pub target_domain_id: String,
    pub receipt: EscrowReceipt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateRelayResponse {
    pub protocol_version: String,
    pub ok: bool,
    pub target_domain_id: String,
    pub workflow_id: String,
    pub phase: Option<EscrowPhase>,
    pub receipt: Option<EscrowReceipt>,
    pub message: String,
}

// יְהֹוָה יִרְאֶה
