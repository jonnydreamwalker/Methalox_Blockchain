// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Private domains: participants, KEM-encrypted transfer envelopes, ZK balance proofs, encrypted
//! local state (redb), cross-domain escrow and the escrow relay. Moved from the v13.5.1 node;
//! behavior, logs and messages unchanged.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libp2p::PeerId;

use tokio::sync::{mpsc, oneshot};
use tokio::time;

use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use merlin::Transcript;
use methalox_env::InjectedRng;
use ml_kem::{EncapsulationKey, MlKem768, TryKeyInit};
use rand::RngCore;
use redb::{Database, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use methalox_crypto::mldsa44;

use subtle::ConstantTimeEq;

use methalox_consensus::*;
use methalox_crypto::*;
use methalox_net::*;
use methalox_types::{
    EscrowPhase, EscrowReceipt, PrivateRelayRequest, PrivateRelayResponse, PublicSettlementAnchor,
    PRIVATE_RELAY_PROTOCOL_VERSION,
};

pub const PRIVATE_PROTOCOL_VERSION: &str = "methalox-private-v3";
pub const PRIVATE_REQUEST_PROTOCOL_VERSION: &str = "methalox-private-request-v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum PrivatePermission {
    AdministerDomain,
    InitiateTransfer,
    ReceiveTransfer,
    ViewTransaction,
    AuditTransaction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateParticipant {
    pub participant_id: String,
    pub signing_public_key_hex: String,
    /// Current ML-KEM-768 encapsulation key. Never store the private decapsulation key here.
    #[serde(default)]
    pub encryption_public_key_hex: Option<String>,
    #[serde(default)]
    pub encryption_key_version: u64,
    #[serde(default)]
    pub encryption_key_active: bool,
    pub permissions: HashSet<PrivatePermission>,
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateTransferRequest {
    pub domain_id: String,
    pub from: String,
    pub to: String,
    pub asset: String,
    pub amount: u64,
    pub nonce: u64,
    pub timestamp: u64,
    pub memo: String,
    /// Disclosure recipients are included in the sender's signature.
    #[serde(default)]
    pub disclosure_readers: Vec<String>,
    pub signature: Vec<u8>,
}

impl PrivateTransferRequest {
    /// Canonical signing payload. The signature itself is deliberately excluded.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        bincode::serialize(&(
            PRIVATE_REQUEST_PROTOCOL_VERSION,
            &self.domain_id,
            &self.from,
            &self.to,
            &self.asset,
            self.amount,
            self.nonce,
            self.timestamp,
            &self.memo,
            &self.disclosure_readers,
        ))
        .map_err(|e| format!("private request serialization failed: {e}"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateTransferPayload {
    pub protocol_version: String,
    pub domain_id: String,
    pub transaction_id: String,
    pub from: String,
    pub to: String,
    pub asset: String,
    pub amount: u64,
    pub blinding_factor: [u8; 32],
    /// Pedersen commitment to the amount, bound to the balance proof below.
    pub pedersen_amount_commitment: String,
    pub nonce: u64,
    pub timestamp: u64,
    pub memo: String,
    pub amount_commitment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateEnvelope {
    pub recipient_id: String,
    /// ML-KEM-768 encapsulated shared secret for this recipient.
    pub kem_ciphertext: Vec<u8>,
    pub key_version: u64,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkBalanceTransferProof {
    pub transaction_id: String,
    /// Eight Pedersen commitments: sender-before, recipient-before, sender-after,
    /// recipient-after, amount, plus three padding commitments for 8-way aggregation.
    pub commitments: Vec<String>,
    pub proof: Vec<u8>,
    pub bit_length: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateTransferRecord {
    pub transaction_id: String,
    pub sender_id: String,
    pub recipient_id: String,
    pub asset: String,
    /// Hash commitment retained for recipient-side payload consistency checks.
    pub amount_commitment: String,
    /// Pedersen commitment used by the public anchor; hides the amount and is proof-bound.
    pub pedersen_amount_commitment: String,
    pub zk_balance_proof: ZkBalanceTransferProof,
    pub event_hash: String,
    pub envelopes: BTreeMap<String, PrivateEnvelope>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateDisclosurePackage {
    pub transaction_id: String,
    pub reader_id: String,
    pub envelope: PrivateEnvelope,
    pub zk_balance_proof: ZkBalanceTransferProof,
    pub amount_commitment: String,
    pub pedersen_amount_commitment: String,
    pub event_hash: String,
}

#[derive(Clone, Debug)]
pub struct PrivateDomain {
    pub domain_id: String,
    pub storage_path: Option<PathBuf>,
    pub participants: HashMap<String, PrivateParticipant>,
    /// Balances are visible only inside this domain's trusted execution boundary.
    pub balances: HashMap<String, HashMap<String, u64>>,
    pub nonces: HashMap<String, u64>,
    pub transactions: BTreeMap<String, PrivateTransferRecord>,
    pub outgoing_escrows: HashMap<String, EscrowLocalRecord>,
    pub incoming_escrows: HashMap<String, EscrowLocalRecord>,
    pub trusted_domain_keys: HashMap<String, String>,
}

pub fn private_amount_commitment(
    domain_id: &str,
    transaction_id: &str,
    asset: &str,
    amount: u64,
    blinding_factor: &[u8; 32],
) -> String {
    let mut h = Sha256::new();
    h.update(b"METHALOX_AMOUNT_COMMITMENT_V1");
    h.update((domain_id.len() as u64).to_be_bytes());
    h.update(domain_id.as_bytes());
    h.update((transaction_id.len() as u64).to_be_bytes());
    h.update(transaction_id.as_bytes());
    h.update((asset.len() as u64).to_be_bytes());
    h.update(asset.as_bytes());
    h.update(amount.to_be_bytes());
    h.update(blinding_factor);
    hex::encode(h.finalize())
}

pub fn private_aad(domain_id: &str, transaction_id: &str, recipient_id: &str) -> Vec<u8> {
    format!("{PRIVATE_PROTOCOL_VERSION}|{domain_id}|{transaction_id}|{recipient_id}").into_bytes()
}

#[derive(Serialize, Deserialize)]
pub struct PrivateDomainSnapshot {
    pub format_version: u32,
    pub domain_id: String,
    pub participants: HashMap<String, PrivateParticipant>,
    pub balances: HashMap<String, HashMap<String, u64>>,
    pub nonces: HashMap<String, u64>,
    pub transactions: BTreeMap<String, PrivateTransferRecord>,
    pub outgoing_escrows: HashMap<String, EscrowLocalRecord>,
    pub incoming_escrows: HashMap<String, EscrowLocalRecord>,
    pub trusted_domain_keys: HashMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EscrowLocalRecord {
    pub workflow_id: String,
    pub source_domain: String,
    pub destination_domain: String,
    pub sender_id: String,
    pub recipient_id: String,
    pub asset: String,
    pub amount: u64,
    pub expires_at: u64,
    pub phase: EscrowPhase,
    pub last_receipt: EscrowReceipt,
}

pub const PRIVATE_DOMAIN_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("private_domain_state_v13");

#[derive(Serialize, Deserialize)]
pub struct PrivateStateBlob {
    pub magic: [u8; 8],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

#[derive(Deserialize)]
pub struct PrivateStateBlobV13 {
    pub magic: [u8; 8],
    pub digest: [u8; 32],
    pub payload: Vec<u8>,
}

pub const PRIVATE_STATE_MAGIC: [u8; 8] = *b"MLXPRV14";
pub const PRIVATE_STATE_MAGIC_V13: [u8; 8] = *b"MLXPRV13";

/// Master key is held outside the database. Separate encryption and authentication keys
/// are derived with domain-separated HKDF labels; the master is never written to redb.
pub fn private_db_master_key() -> Result<[u8; 32], String> {
    let configured = std::env::var("METHALOX_PRIVATE_DB_MASTER_KEY_HEX")
        .or_else(|_| std::env::var("METHALOX_PRIVATE_DB_MAC_KEY_HEX"));
    let encoded = match configured {
        Ok(value) => value,
        Err(_) => {
            #[cfg(any(test, feature = "test-db-key"))]
            {
                return Ok([0x6d; 32]);
            }
            #[cfg(not(any(test, feature = "test-db-key")))]
            {
                return Err(
                    "METHALOX_PRIVATE_DB_MASTER_KEY_HEX must be configured (64 hex characters)"
                        .into(),
                );
            }
        }
    };
    let decoded = hex::decode(encoded)
        .map_err(|_| "METHALOX_PRIVATE_DB_MASTER_KEY_HEX must be valid hex".to_string())?;
    decoded.try_into().map_err(|_| {
        "METHALOX_PRIVATE_DB_MASTER_KEY_HEX must decode to exactly 32 bytes".to_string()
    })
}

pub fn private_state_subkeys() -> Result<([u8; 32], [u8; 32]), String> {
    let master = private_db_master_key()?;
    let hkdf = Hkdf::<Sha256>::new(Some(b"METHALOX_PRIVATE_DB_KDF_V1"), &master);
    let mut encryption_key = [0u8; 32];
    let mut authentication_key = [0u8; 32];
    hkdf.expand(b"private-state-encryption-key-v1", &mut encryption_key)
        .map_err(|_| "cannot derive private state encryption key".to_string())?;
    hkdf.expand(
        b"private-state-authentication-key-v1",
        &mut authentication_key,
    )
    .map_err(|_| "cannot derive private state authentication key".to_string())?;
    Ok((encryption_key, authentication_key))
}

pub fn private_state_mac(
    magic: &[u8; 8],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<[u8; 32], String> {
    let (_, key) = private_state_subkeys()?;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key)
        .map_err(|_| "cannot initialize private state HMAC".to_string())?;
    mac.update(magic);
    mac.update(nonce);
    mac.update(ciphertext);
    let digest = mac.finalize().into_bytes();
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    Ok(output)
}

/// (XChaCha20 nonce, AEAD ciphertext, integrity MAC) of a sealed private-state snapshot.
pub type SealedPrivateState = ([u8; 24], Vec<u8>, [u8; 32]);

pub fn encrypt_private_state(payload: &[u8]) -> Result<SealedPrivateState, String> {
    let (key, _) = private_state_subkeys()?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "cannot initialize private state encryption".to_string())?;
    let mut nonce = [0u8; 24];
    InjectedRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: payload,
                aad: &PRIVATE_STATE_MAGIC,
            },
        )
        .map_err(|_| "encrypt private state snapshot failed".to_string())?;
    let mac = private_state_mac(&PRIVATE_STATE_MAGIC, &nonce, &ciphertext)?;
    Ok((nonce, ciphertext, mac))
}

pub fn decrypt_private_state(blob: &PrivateStateBlob) -> Result<Vec<u8>, String> {
    let expected_mac = private_state_mac(&blob.magic, &blob.nonce, &blob.ciphertext)?;
    if expected_mac.ct_eq(&blob.mac).unwrap_u8() != 1 {
        return Err(
            "private state authentication failed; refusing to load modified or corrupted data"
                .into(),
        );
    }
    let (key, _) = private_state_subkeys()?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "cannot initialize private state decryption".to_string())?;
    cipher
        .decrypt(
            XNonce::from_slice(&blob.nonce),
            Payload {
                msg: &blob.ciphertext,
                aad: &blob.magic,
            },
        )
        .map_err(|_| "private state decryption failed; wrong key or corrupted data".to_string())
}

pub fn open_private_db(path: &Path, create: bool) -> Result<Database, String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create private database directory: {e}"))?;
    }
    let db = if path.exists() {
        Database::open(path).map_err(|e| format!("open private redb database: {e}"))?
    } else if create {
        Database::create(path).map_err(|e| format!("create private redb database: {e}"))?
    } else {
        return Err("private redb database does not exist".into());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("restrict private database permissions: {e}"))?;
    }
    Ok(db)
}

pub fn write_private_db(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let db = open_private_db(path, true)?;
    let write_txn = db
        .begin_write()
        .map_err(|e| format!("begin private DB write: {e}"))?;
    {
        let mut table = write_txn
            .open_table(PRIVATE_DOMAIN_TABLE)
            .map_err(|e| format!("open private DB table: {e}"))?;
        table
            .insert("snapshot", bytes)
            .map_err(|e| format!("write private DB snapshot: {e}"))?;
    }
    write_txn
        .commit()
        .map_err(|e| format!("commit private DB snapshot: {e}"))?;
    Ok(())
}

pub fn read_private_db(path: &Path) -> Result<Vec<u8>, String> {
    let db = open_private_db(path, false)?;
    let read_txn = db
        .begin_read()
        .map_err(|e| format!("begin private DB read: {e}"))?;
    let table = read_txn
        .open_table(PRIVATE_DOMAIN_TABLE)
        .map_err(|e| format!("open private DB table: {e}"))?;
    let value = table
        .get("snapshot")
        .map_err(|e| format!("read private DB snapshot: {e}"))?
        .ok_or_else(|| "private DB snapshot is missing".to_string())?;
    Ok(value.value().to_vec())
}

pub fn verify_mldsa_secret_matches(
    public_key_hex: &str,
    secret_key: &MlDsaSigner,
) -> Result<(), String> {
    let pk_bytes = hex::decode(public_key_hex)
        .map_err(|_| "domain authority public key is not hex".to_string())?;
    let pk = mldsa44::PublicKey::from_bytes(&pk_bytes)
        .map_err(|_| "invalid domain authority ML-DSA key".to_string())?;
    let probe = b"METHALOX_ESCROW_AUTHORITY_PROBE_V1";
    let sig = secret_key.sign_detached(probe);
    methalox_crypto::verify_detached_signature(&sig, probe, &pk)
        .map_err(|_| "domain authority secret key does not match its public key".to_string())
}

pub fn private_signing_key_rotation_bytes(
    domain_id: &str,
    participant_id: &str,
    current_public_key_hex: &str,
    new_public_key_hex: &str,
) -> Result<Vec<u8>, String> {
    if domain_id.trim().is_empty()
        || participant_id.trim().is_empty()
        || current_public_key_hex == new_public_key_hex
    {
        return Err("invalid participant signing-key rotation fields".into());
    }
    bincode::serialize(&(
        "METHALOX_PARTICIPANT_SIGNING_KEY_ROTATION_V1",
        domain_id,
        participant_id,
        current_public_key_hex,
        new_public_key_hex,
    ))
    .map_err(|e| format!("serialize participant signing-key rotation: {e}"))
}

/// Terms a sender signs to authorize a cross-domain escrow (see escrow_authorization_signing_bytes).
#[derive(Clone, Copy, Debug)]
pub struct EscrowAuthorization<'a> {
    pub source_domain: &'a str,
    pub workflow_id: &'a str,
    pub destination_domain: &'a str,
    pub sender_id: &'a str,
    pub recipient_id: &'a str,
    pub asset: &'a str,
    pub amount: u64,
    pub expires_at: u64,
}

pub fn escrow_authorization_signing_bytes(
    auth: &EscrowAuthorization<'_>,
) -> Result<Vec<u8>, String> {
    bincode::serialize(&(
        "METHALOX_ESCROW_AUTHORIZATION_V1",
        auth.source_domain,
        auth.workflow_id,
        auth.destination_domain,
        auth.sender_id,
        auth.recipient_id,
        auth.asset,
        auth.amount,
        auth.expires_at,
    ))
    .map_err(|e| format!("serialize escrow authorization: {e}"))
}

pub fn escrow_receipt_signing_bytes(receipt: &EscrowReceipt) -> Result<Vec<u8>, String> {
    let mut unsigned = receipt.clone();
    unsigned.signature.clear();
    bincode::serialize(&unsigned).map_err(|e| format!("serialize escrow receipt: {e}"))
}

pub fn sign_escrow_receipt(
    mut receipt: EscrowReceipt,
    signer_public_key_hex: &str,
    signer_secret_key: &MlDsaSigner,
) -> Result<EscrowReceipt, String> {
    verify_mldsa_secret_matches(signer_public_key_hex, signer_secret_key)?;
    receipt.signer_public_key_hex = signer_public_key_hex.to_string();
    receipt.signature.clear();
    let bytes = escrow_receipt_signing_bytes(&receipt)?;
    receipt.signature = signer_secret_key.sign(&bytes);
    Ok(receipt)
}

pub fn verify_escrow_receipt(
    receipt: &EscrowReceipt,
    trusted_public_key_hex: &str,
) -> Result<(), String> {
    if receipt.signature.is_empty()
        || receipt.signer_public_key_hex != trusted_public_key_hex
        || receipt.amount == 0
        || receipt.workflow_id.trim().is_empty()
    {
        return Err("escrow receipt fields or trusted signer do not match".into());
    }
    let pk_bytes = hex::decode(trusted_public_key_hex)
        .map_err(|_| "trusted domain key is not hex".to_string())?;
    let pk = mldsa44::PublicKey::from_bytes(&pk_bytes)
        .map_err(|_| "trusted domain key is invalid".to_string())?;
    let sender_pk_bytes = hex::decode(&receipt.sender_signing_public_key_hex)
        .map_err(|_| "escrow sender signing key is not hex".to_string())?;
    let sender_pk = mldsa44::PublicKey::from_bytes(&sender_pk_bytes)
        .map_err(|_| "escrow sender signing key is invalid".to_string())?;
    let sender_sig =
        mldsa44::DetachedSignature::from_bytes(&receipt.sender_authorization_signature)
            .map_err(|_| "invalid escrow sender authorization signature encoding".to_string())?;
    let authorization = escrow_authorization_signing_bytes(&EscrowAuthorization {
        source_domain: &receipt.source_domain,
        workflow_id: &receipt.workflow_id,
        destination_domain: &receipt.destination_domain,
        sender_id: &receipt.sender_id,
        recipient_id: &receipt.recipient_id,
        asset: &receipt.asset,
        amount: receipt.amount,
        expires_at: receipt.expires_at,
    })?;
    methalox_crypto::verify_detached_signature(&sender_sig, &authorization, &sender_pk)
        .map_err(|_| "escrow sender authorization signature verification failed".to_string())?;

    let sig = mldsa44::DetachedSignature::from_bytes(&receipt.signature)
        .map_err(|_| "invalid escrow receipt signature encoding".to_string())?;
    let bytes = escrow_receipt_signing_bytes(receipt)?;
    methalox_crypto::verify_detached_signature(&sig, &bytes, &pk)
        .map_err(|_| "escrow receipt signature verification failed".to_string())
}

pub fn encrypt_private_payload_kem(
    recipient_id: &str,
    recipient_public_key_hex: &str,
    key_version: u64,
    domain_id: &str,
    transaction_id: &str,
    plaintext: &[u8],
) -> Result<PrivateEnvelope, String> {
    let aad = private_aad(domain_id, transaction_id, recipient_id);
    let ctx = KemPayloadContext {
        domain_id,
        transaction_id,
        recipient_id,
        key_version,
        aad: &aad,
    };
    let sealed = kem_seal_payload(recipient_public_key_hex, &ctx, plaintext)?;
    Ok(PrivateEnvelope {
        recipient_id: recipient_id.to_string(),
        kem_ciphertext: sealed.kem_ciphertext,
        key_version,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
    })
}

pub fn decrypt_private_payload_kem(
    secret: &MlKemSecret,
    domain_id: &str,
    transaction_id: &str,
    envelope: &PrivateEnvelope,
) -> Result<Vec<u8>, String> {
    let aad = private_aad(domain_id, transaction_id, &envelope.recipient_id);
    let ctx = KemPayloadContext {
        domain_id,
        transaction_id,
        recipient_id: &envelope.recipient_id,
        key_version: envelope.key_version,
        aad: &aad,
    };
    secret.open_payload(
        &ctx,
        &envelope.kem_ciphertext,
        &envelope.nonce,
        &envelope.ciphertext,
    )
}

pub fn create_zk_balance_transfer_proof(
    transaction_id: &str,
    sender_before: u64,
    recipient_before: u64,
    sender_after: u64,
    recipient_after: u64,
    amount: u64,
) -> Result<ZkBalanceTransferProof, String> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(64, 8);
    let mut rng = InjectedRng;
    let r_sender_before = Scalar::random(&mut rng);
    let r_recipient_before = Scalar::random(&mut rng);
    let r_amount = Scalar::random(&mut rng);
    // These blinding relations make the Pedersen equations prove both sides
    // of the transfer: sender_before = sender_after + amount, and
    // recipient_after = recipient_before + amount.
    let r_sender_after = r_sender_before - r_amount;
    let r_recipient_after = r_recipient_before + r_amount;
    let blindings = vec![
        r_sender_before,
        r_recipient_before,
        r_sender_after,
        r_recipient_after,
        r_amount,
        Scalar::random(&mut rng),
        Scalar::random(&mut rng),
        Scalar::random(&mut rng),
    ];
    let values = [
        sender_before,
        recipient_before,
        sender_after,
        recipient_after,
        amount,
        0,
        0,
        0,
    ];
    let mut transcript = Transcript::new(b"METHALOX_BULLETPROOF_BALANCE_TRANSFER_V1");
    transcript.append_message(b"transaction_id", transaction_id.as_bytes());
    let (proof, commitments) =
        RangeProof::prove_multiple(&bp_gens, &pc_gens, &mut transcript, &values, &blindings, 64)
            .map_err(|e| format!("create Bulletproof range/balance proof: {e}"))?;
    Ok(ZkBalanceTransferProof {
        transaction_id: transaction_id.to_string(),
        commitments: commitments
            .iter()
            .map(|c| hex::encode(c.to_bytes()))
            .collect(),
        proof: proof.to_bytes(),
        bit_length: 64,
    })
}

pub fn verify_zk_balance_transfer(proof: &ZkBalanceTransferProof) -> bool {
    if proof.bit_length != 64 || proof.commitments.len() != 8 || proof.transaction_id.is_empty() {
        return false;
    }
    let mut commitments = Vec::with_capacity(8);
    for encoded in &proof.commitments {
        let Ok(bytes) = hex::decode(encoded) else {
            return false;
        };
        let Ok(array): Result<[u8; 32], _> = bytes.try_into() else {
            return false;
        };
        commitments.push(CompressedRistretto(array));
    }
    let Ok(range_proof) = RangeProof::from_bytes(&proof.proof) else {
        return false;
    };
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(64, 8);
    let mut transcript = Transcript::new(b"METHALOX_BULLETPROOF_BALANCE_TRANSFER_V1");
    transcript.append_message(b"transaction_id", proof.transaction_id.as_bytes());
    if range_proof
        .verify_multiple(&bp_gens, &pc_gens, &mut transcript, &commitments, 64)
        .is_err()
    {
        return false;
    }
    let (Some(sb), Some(rb), Some(sa), Some(ra), Some(amount)) = (
        commitments[0].decompress(),
        commitments[1].decompress(),
        commitments[2].decompress(),
        commitments[3].decompress(),
        commitments[4].decompress(),
    ) else {
        return false;
    };
    // Verify the actual transfer equations, not merely aggregate conservation.
    sb == sa + amount && ra == rb + amount
}

/// A request to lock source funds for a cross-domain escrow (see PrivateDomain::prepare_outgoing_escrow).
#[derive(Clone, Copy, Debug)]
pub struct OutgoingEscrowRequest<'a> {
    pub workflow_id: &'a str,
    pub destination_domain: &'a str,
    pub sender_id: &'a str,
    pub recipient_id: &'a str,
    pub asset: &'a str,
    pub amount: u64,
    pub expires_at: u64,
    /// ML-DSA-44 signature by the sender over escrow_authorization_signing_bytes.
    pub sender_authorization_signature: &'a [u8],
}

impl PrivateDomain {
    pub fn new(domain_id: impl Into<String>) -> Result<Self, String> {
        let domain_id = domain_id.into();
        if domain_id.trim().is_empty() {
            return Err("domain_id cannot be empty".into());
        }
        Ok(Self {
            domain_id,
            storage_path: None,
            participants: HashMap::new(),
            balances: HashMap::new(),
            nonces: HashMap::new(),
            transactions: BTreeMap::new(),
            outgoing_escrows: HashMap::new(),
            incoming_escrows: HashMap::new(),
            trusted_domain_keys: HashMap::new(),
        })
    }

    /// Create a persistent private domain and immediately write its initial state.
    pub fn create_persistent(
        domain_id: impl Into<String>,
        path: impl Into<PathBuf>,
    ) -> Result<Self, String> {
        let mut domain = Self::new(domain_id)?;
        domain.storage_path = Some(path.into());
        domain.persist_if_configured()?;
        Ok(domain)
    }

    /// Load an existing private domain and bind future mutations to the same state file.
    pub fn load_persistent(
        path: impl Into<PathBuf>,
        expected_domain_id: &str,
    ) -> Result<Self, String> {
        let path = path.into();
        let stored = read_private_db(&path)?;
        let header: [u8; 8] = stored
            .get(..8)
            .ok_or_else(|| "private DB state is shorter than its header".to_string())?
            .try_into()
            .map_err(|_| "invalid private DB header".to_string())?;

        let (snapshot, needs_v13_upgrade) = if header == PRIVATE_STATE_MAGIC {
            let blob: PrivateStateBlob = bincode::deserialize(&stored)
                .map_err(|e| format!("decode private DB blob: {e}"))?;
            let plaintext = decrypt_private_state(&blob)?;
            let snapshot: PrivateDomainSnapshot = bincode::deserialize(&plaintext)
                .map_err(|e| format!("decode private state snapshot: {e}"))?;
            if snapshot.format_version != 14 {
                return Err(format!(
                    "unsupported private state version {} (want 14)",
                    snapshot.format_version
                ));
            }
            (snapshot, false)
        } else if header == PRIVATE_STATE_MAGIC_V13 {
            let blob: PrivateStateBlobV13 = bincode::deserialize(&stored)
                .map_err(|e| format!("decode legacy v13 private DB blob: {e}"))?;
            let mut hasher = Sha256::new();
            hasher.update(blob.magic);
            hasher.update(&blob.payload);
            let actual_digest: [u8; 32] = hasher.finalize().into();
            if actual_digest != blob.digest {
                return Err("legacy v13 private state checksum mismatch".into());
            }
            let snapshot: PrivateDomainSnapshot = bincode::deserialize(&blob.payload)
                .map_err(|e| format!("decode legacy v13 private state: {e}"))?;
            if snapshot.format_version != 13 {
                return Err(format!(
                    "unsupported legacy private state version {} (want 13)",
                    snapshot.format_version
                ));
            }
            (snapshot, true)
        } else {
            return Err("private DB state has an unsupported header".into());
        };

        if snapshot.domain_id != expected_domain_id {
            return Err("private state domain identifier mismatch".into());
        }
        let domain = Self {
            domain_id: snapshot.domain_id,
            storage_path: Some(path.clone()),
            participants: snapshot.participants,
            balances: snapshot.balances,
            nonces: snapshot.nonces,
            transactions: snapshot.transactions,
            outgoing_escrows: snapshot.outgoing_escrows,
            incoming_escrows: snapshot.incoming_escrows,
            trusted_domain_keys: snapshot.trusted_domain_keys,
        };
        if needs_v13_upgrade {
            // Legacy v13 data is upgraded to encrypted v14. The external database key
            // must be configured before migration; the redb replacement is transactional.
            domain.save_to_path(&path)?;
        }
        Ok(domain)
    }

    /// Persist encrypted private-domain state in redb. The 32-byte master key is external;
    /// independent HKDF subkeys protect confidentiality and integrity.
    pub fn save_to_path(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let snapshot = PrivateDomainSnapshot {
            format_version: 14,
            domain_id: self.domain_id.clone(),
            participants: self.participants.clone(),
            balances: self.balances.clone(),
            nonces: self.nonces.clone(),
            transactions: self.transactions.clone(),
            outgoing_escrows: self.outgoing_escrows.clone(),
            incoming_escrows: self.incoming_escrows.clone(),
            trusted_domain_keys: self.trusted_domain_keys.clone(),
        };
        let payload =
            bincode::serialize(&snapshot).map_err(|e| format!("serialize private state: {e}"))?;
        let (nonce, ciphertext, mac) = encrypt_private_state(&payload)?;
        let blob = PrivateStateBlob {
            magic: PRIVATE_STATE_MAGIC,
            nonce,
            ciphertext,
            mac,
        };
        let encoded =
            bincode::serialize(&blob).map_err(|e| format!("serialize private DB blob: {e}"))?;
        write_private_db(path.as_ref(), &encoded)
    }

    pub fn persist_if_configured(&self) -> Result<(), String> {
        if let Some(path) = &self.storage_path {
            self.save_to_path(path)
        } else {
            Ok(())
        }
    }

    pub fn register_participant(
        &mut self,
        participant_id: impl Into<String>,
        signing_public_key_hex: impl Into<String>,
        permissions: HashSet<PrivatePermission>,
    ) -> Result<(), String> {
        let participant_id = participant_id.into();
        let signing_public_key_hex = signing_public_key_hex.into();
        if participant_id.trim().is_empty() {
            return Err("participant_id cannot be empty".into());
        }
        let key_bytes = hex::decode(&signing_public_key_hex)
            .map_err(|_| "participant public key is not valid hex".to_string())?;
        mldsa44::PublicKey::from_bytes(&key_bytes)
            .map_err(|_| "participant public key is not a valid ML-DSA-44 key".to_string())?;
        if self.participants.contains_key(&participant_id) {
            return Err("participant already registered".into());
        }
        self.participants.insert(
            participant_id.clone(),
            PrivateParticipant {
                participant_id: participant_id.clone(),
                signing_public_key_hex,
                encryption_public_key_hex: None,
                encryption_key_version: 0,
                encryption_key_active: false,
                permissions,
                active: true,
            },
        );
        if let Err(error) = self.persist_if_configured() {
            self.participants.remove(&participant_id);
            return Err(error);
        }
        Ok(())
    }

    pub fn set_initial_balance(
        &mut self,
        administrator_id: &str,
        participant_id: &str,
        asset: &str,
        amount: u64,
    ) -> Result<(), String> {
        let admin = self
            .participants
            .get(administrator_id)
            .ok_or_else(|| "unknown administrator".to_string())?;
        if !admin.active
            || !admin
                .permissions
                .contains(&PrivatePermission::AdministerDomain)
        {
            return Err("participant lacks domain administration permission".into());
        }
        if !self
            .participants
            .get(participant_id)
            .map(|p| p.active)
            .unwrap_or(false)
        {
            return Err("unknown or inactive balance owner".into());
        }
        if !self.transactions.is_empty()
            || !self.outgoing_escrows.is_empty()
            || !self.incoming_escrows.is_empty()
        {
            return Err(
                "initial balance provisioning is locked after the domain begins activity".into(),
            );
        }
        if asset.trim().is_empty() {
            return Err("asset cannot be empty".into());
        }
        if self
            .balances
            .get(participant_id)
            .and_then(|assets| assets.get(asset))
            .is_some()
        {
            return Err(
                "initial balance for this participant and asset was already provisioned".into(),
            );
        }
        let previous = self.balance_of(participant_id, asset);
        self.balances
            .entry(participant_id.to_string())
            .or_default()
            .insert(asset.to_string(), amount);
        if let Err(error) = self.persist_if_configured() {
            self.balances
                .entry(participant_id.to_string())
                .or_default()
                .insert(asset.to_string(), previous);
            return Err(error);
        }
        Ok(())
    }

    /// Pin a remote domain's ML-DSA authority key. This is an out-of-band trust decision;
    /// receipt-provided keys are never trusted automatically. Existing pins cannot be silently replaced.
    pub fn trust_domain(
        &mut self,
        remote_domain_id: &str,
        authority_public_key_hex: &str,
    ) -> Result<(), String> {
        if remote_domain_id.trim().is_empty() || remote_domain_id == self.domain_id {
            return Err(
                "remote domain identifier must be nonempty and different from this domain".into(),
            );
        }
        let bytes = hex::decode(authority_public_key_hex)
            .map_err(|_| "remote domain authority key is not hex".to_string())?;
        mldsa44::PublicKey::from_bytes(&bytes)
            .map_err(|_| "remote domain authority key is invalid".to_string())?;
        if self.trusted_domain_keys.contains_key(remote_domain_id) {
            return Err(
                "remote domain key is already pinned; use a controlled key-rotation process".into(),
            );
        }
        self.trusted_domain_keys.insert(
            remote_domain_id.to_string(),
            authority_public_key_hex.to_string(),
        );
        if let Err(error) = self.persist_if_configured() {
            self.trusted_domain_keys.remove(remote_domain_id);
            return Err(error);
        }
        Ok(())
    }

    pub fn next_nonce_for(&self, participant_id: &str) -> Result<u64, String> {
        let participant = self
            .participants
            .get(participant_id)
            .ok_or_else(|| "unknown participant".to_string())?;
        if !participant.active
            || !participant
                .permissions
                .contains(&PrivatePermission::InitiateTransfer)
        {
            return Err("participant is not authorized to initiate transfers".into());
        }
        self.nonces
            .get(participant_id)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| "participant nonce overflow".into())
    }

    /// Rotate the participant ML-DSA signing key. Authorization must be signed by
    /// the currently registered key; the new key is used only for future requests.
    pub fn rotate_signing_key(
        &mut self,
        participant_id: &str,
        new_public_key_hex: &str,
        old_key_authorization: &[u8],
    ) -> Result<(), String> {
        let new_key_bytes = hex::decode(new_public_key_hex)
            .map_err(|_| "new participant signing key is not hex".to_string())?;
        mldsa44::PublicKey::from_bytes(&new_key_bytes)
            .map_err(|_| "new participant signing key is not valid ML-DSA-44".to_string())?;
        let participant = self
            .participants
            .get(participant_id)
            .ok_or_else(|| "unknown participant".to_string())?;
        if !participant.active {
            return Err("inactive participant cannot rotate its signing key".into());
        }
        let old_public_key_hex = participant.signing_public_key_hex.clone();
        if old_public_key_hex == new_public_key_hex {
            return Err("new signing key must differ from the current key".into());
        }
        let old_key_bytes = hex::decode(&old_public_key_hex)
            .map_err(|_| "stored participant signing key is invalid".to_string())?;
        let old_public_key = mldsa44::PublicKey::from_bytes(&old_key_bytes)
            .map_err(|_| "stored participant signing key is invalid".to_string())?;
        let message = private_signing_key_rotation_bytes(
            &self.domain_id,
            participant_id,
            &old_public_key_hex,
            new_public_key_hex,
        )?;
        let signature = mldsa44::DetachedSignature::from_bytes(old_key_authorization)
            .map_err(|_| "invalid signing-key rotation authorization signature".to_string())?;
        methalox_crypto::verify_detached_signature(&signature, &message, &old_public_key).map_err(
            |_| "signing-key rotation was not authorized by the current key".to_string(),
        )?;

        self.participants
            .get_mut(participant_id)
            .unwrap()
            .signing_public_key_hex = new_public_key_hex.to_string();
        if let Err(error) = self.persist_if_configured() {
            self.participants
                .get_mut(participant_id)
                .unwrap()
                .signing_public_key_hex = old_public_key_hex;
            return Err(error);
        }
        Ok(())
    }

    pub fn balance_of(&self, participant_id: &str, asset: &str) -> u64 {
        self.balances
            .get(participant_id)
            .and_then(|m| m.get(asset))
            .copied()
            .unwrap_or(0)
    }

    /// Register a participant with an ML-KEM-768 public encapsulation key.
    /// Private decapsulation keys remain with the participant and are never stored by the domain.
    pub fn register_participant_with_kem(
        &mut self,
        participant_id: impl Into<String>,
        signing_public_key_hex: impl Into<String>,
        kem_public_key_hex: impl Into<String>,
        permissions: HashSet<PrivatePermission>,
    ) -> Result<(), String> {
        let participant_id = participant_id.into();
        let signing_public_key_hex = signing_public_key_hex.into();
        let kem_public_key_hex = kem_public_key_hex.into();
        if participant_id.trim().is_empty() {
            return Err("participant_id cannot be empty".into());
        }
        let signing_bytes = hex::decode(&signing_public_key_hex)
            .map_err(|_| "participant signing public key is not hex".to_string())?;
        mldsa44::PublicKey::from_bytes(&signing_bytes)
            .map_err(|_| "participant signing public key is invalid".to_string())?;
        let kem_bytes = hex::decode(&kem_public_key_hex)
            .map_err(|_| "ML-KEM-768 public key is not hex".to_string())?;
        EncapsulationKey::<MlKem768>::new_from_slice(&kem_bytes)
            .map_err(|_| "invalid ML-KEM-768 public key".to_string())?;
        if self.participants.contains_key(&participant_id) {
            return Err("participant already registered".into());
        }
        self.participants.insert(
            participant_id.clone(),
            PrivateParticipant {
                participant_id: participant_id.clone(),
                signing_public_key_hex,
                encryption_public_key_hex: Some(kem_public_key_hex),
                encryption_key_version: 1,
                encryption_key_active: true,
                permissions,
                active: true,
            },
        );
        if let Err(error) = self.persist_if_configured() {
            self.participants.remove(&participant_id);
            return Err(error);
        }
        Ok(())
    }

    /// Rotate a participant's ML-KEM public key for future envelopes. Previously issued
    /// envelopes remain decryptable only with their matching historical private key.
    pub fn rotate_encryption_key(
        &mut self,
        participant_id: &str,
        new_public_key_hex: &str,
    ) -> Result<u64, String> {
        let bytes = hex::decode(new_public_key_hex)
            .map_err(|_| "new ML-KEM public key is not hex".to_string())?;
        EncapsulationKey::<MlKem768>::new_from_slice(&bytes)
            .map_err(|_| "new ML-KEM public key is invalid".to_string())?;
        let participant = self
            .participants
            .get(participant_id)
            .ok_or_else(|| "unknown participant".to_string())?;
        let old_key = participant.encryption_public_key_hex.clone();
        let old_version = participant.encryption_key_version;
        let old_active = participant.encryption_key_active;
        let version = old_version
            .checked_add(1)
            .ok_or_else(|| "encryption key version overflow".to_string())?;
        {
            let participant = self.participants.get_mut(participant_id).unwrap();
            participant.encryption_public_key_hex = Some(new_public_key_hex.to_string());
            participant.encryption_key_version = version;
            participant.encryption_key_active = true;
        }
        if let Err(error) = self.persist_if_configured() {
            let participant = self.participants.get_mut(participant_id).unwrap();
            participant.encryption_public_key_hex = old_key;
            participant.encryption_key_version = old_version;
            participant.encryption_key_active = old_active;
            return Err(error);
        }
        Ok(version)
    }

    /// Revoke the current key for future transfers. This cannot claw back plaintext
    /// already disclosed or make previously copied private keys disappear.
    pub fn revoke_encryption_key(&mut self, participant_id: &str) -> Result<(), String> {
        let participant = self
            .participants
            .get_mut(participant_id)
            .ok_or_else(|| "unknown participant".to_string())?;
        let old_active = participant.encryption_key_active;
        participant.encryption_key_active = false;
        if let Err(error) = self.persist_if_configured() {
            self.participants
                .get_mut(participant_id)
                .unwrap()
                .encryption_key_active = old_active;
            return Err(error);
        }
        Ok(())
    }

    pub fn transfer(
        &mut self,
        request: PrivateTransferRequest,
        reader_ids: &[String],
    ) -> Result<String, String> {
        if request.domain_id != self.domain_id {
            return Err("private transaction domain mismatch".into());
        }
        if request.from == request.to {
            return Err("self-transfers are not supported".into());
        }
        if request.amount == 0 || request.asset.trim().is_empty() {
            return Err("amount and asset must be valid".into());
        }
        let now = now_secs();
        if request.timestamp > now.saturating_add(MAX_FUTURE_SKEW_SECS)
            || now.saturating_sub(request.timestamp) > 24 * 60 * 60
        {
            return Err("private transaction timestamp is outside the accepted time window".into());
        }
        let mut signed_readers = request.disclosure_readers.clone();
        let signed_count = signed_readers.len();
        signed_readers.sort();
        signed_readers.dedup();
        let mut supplied_readers = reader_ids.to_vec();
        let supplied_count = supplied_readers.len();
        supplied_readers.sort();
        supplied_readers.dedup();
        if signed_readers.len() != signed_count
            || supplied_readers.len() != supplied_count
            || signed_readers != supplied_readers
        {
            return Err(
                "disclosure recipient list must exactly match the sender-signed request".into(),
            );
        }
        let sender = self
            .participants
            .get(&request.from)
            .ok_or_else(|| "unknown sender".to_string())?;
        let recipient = self
            .participants
            .get(&request.to)
            .ok_or_else(|| "unknown recipient".to_string())?;
        if !sender.active
            || !sender
                .permissions
                .contains(&PrivatePermission::InitiateTransfer)
        {
            return Err("sender is not authorized to initiate transfers".into());
        }
        if !recipient.active
            || !recipient
                .permissions
                .contains(&PrivatePermission::ReceiveTransfer)
        {
            return Err("recipient is not authorized to receive transfers".into());
        }
        let signing_bytes = request.signing_bytes()?;
        let sender_pk_bytes = hex::decode(&sender.signing_public_key_hex)
            .map_err(|_| "stored sender public key is invalid".to_string())?;
        let sender_pk = mldsa44::PublicKey::from_bytes(&sender_pk_bytes)
            .map_err(|_| "stored sender public key is invalid".to_string())?;
        let signature = mldsa44::DetachedSignature::from_bytes(&request.signature)
            .map_err(|_| "invalid private transaction signature".to_string())?;
        methalox_crypto::verify_detached_signature(&signature, &signing_bytes, &sender_pk)
            .map_err(|_| "private transaction signature verification failed".to_string())?;

        let expected_nonce = self
            .nonces
            .get(&request.from)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| "sender nonce overflow".to_string())?;
        if request.nonce != expected_nonce {
            return Err(format!(
                "invalid private transaction nonce; expected {expected_nonce}"
            ));
        }
        let sender_balance = self.balance_of(&request.from, &request.asset);
        let new_sender_balance = sender_balance
            .checked_sub(request.amount)
            .ok_or_else(|| "insufficient private-domain balance".to_string())?;
        let recipient_balance = self.balance_of(&request.to, &request.asset);
        let new_recipient_balance = recipient_balance
            .checked_add(request.amount)
            .ok_or_else(|| "recipient balance overflow".to_string())?;
        let mut tx_hash_input = signing_bytes.clone();
        tx_hash_input.extend_from_slice(&request.signature);
        let transaction_id = hex::encode(Sha256::digest(&tx_hash_input));
        if self.transactions.contains_key(&transaction_id) {
            return Err("duplicate private transaction".into());
        }

        let zk_balance_proof = create_zk_balance_transfer_proof(
            &transaction_id,
            sender_balance,
            recipient_balance,
            new_sender_balance,
            new_recipient_balance,
            request.amount,
        )?;
        if !verify_zk_balance_transfer(&zk_balance_proof) {
            return Err("locally generated balance proof failed verification".into());
        }
        let pedersen_amount_commitment = zk_balance_proof.commitments[4].clone();
        let mut blinding_factor = [0u8; 32];
        InjectedRng.fill_bytes(&mut blinding_factor);
        let amount_commitment = private_amount_commitment(
            &self.domain_id,
            &transaction_id,
            &request.asset,
            request.amount,
            &blinding_factor,
        );
        let payload = PrivateTransferPayload {
            protocol_version: PRIVATE_PROTOCOL_VERSION.to_string(),
            domain_id: self.domain_id.clone(),
            transaction_id: transaction_id.clone(),
            from: request.from.clone(),
            to: request.to.clone(),
            asset: request.asset.clone(),
            amount: request.amount,
            blinding_factor,
            pedersen_amount_commitment: pedersen_amount_commitment.clone(),
            nonce: request.nonce,
            timestamp: request.timestamp,
            memo: request.memo.clone(),
            amount_commitment: amount_commitment.clone(),
        };
        let plaintext = bincode::serialize(&payload)
            .map_err(|e| format!("private payload serialization failed: {e}"))?;

        let mut readers = BTreeSet::new();
        readers.insert(request.from.clone());
        readers.insert(request.to.clone());
        for reader_id in reader_ids {
            if reader_id == &request.from || reader_id == &request.to {
                continue;
            }
            let participant = self
                .participants
                .get(reader_id)
                .ok_or_else(|| format!("unknown disclosure recipient: {reader_id}"))?;
            if !participant.active
                || !(participant
                    .permissions
                    .contains(&PrivatePermission::ViewTransaction)
                    || participant
                        .permissions
                        .contains(&PrivatePermission::AuditTransaction))
            {
                return Err(format!(
                    "{reader_id} is not authorized for transaction disclosure"
                ));
            }
            readers.insert(reader_id.clone());
        }

        let mut envelopes = BTreeMap::new();
        for reader_id in readers {
            let participant = self
                .participants
                .get(&reader_id)
                .ok_or_else(|| format!("unknown envelope recipient: {reader_id}"))?;
            if !participant.active || !participant.encryption_key_active {
                return Err(format!(
                    "recipient {reader_id} has no active encryption key"
                ));
            }
            let public_key = participant
                .encryption_public_key_hex
                .as_deref()
                .ok_or_else(|| format!("recipient {reader_id} has no registered ML-KEM key"))?;
            let envelope = encrypt_private_payload_kem(
                &reader_id,
                public_key,
                participant.encryption_key_version,
                &self.domain_id,
                &transaction_id,
                &plaintext,
            )?;
            envelopes.insert(reader_id, envelope);
        }

        let mut event_hasher = Sha256::new();
        event_hasher.update(b"METHALOX_PRIVATE_EVENT_V2");
        event_hasher.update(self.domain_id.as_bytes());
        event_hasher.update(transaction_id.as_bytes());
        event_hasher.update(pedersen_amount_commitment.as_bytes());
        let record = PrivateTransferRecord {
            transaction_id: transaction_id.clone(),
            sender_id: request.from.clone(),
            recipient_id: request.to.clone(),
            asset: request.asset.clone(),
            amount_commitment,
            pedersen_amount_commitment,
            zk_balance_proof,
            event_hash: hex::encode(event_hasher.finalize()),
            envelopes,
        };

        self.balances
            .entry(request.from.clone())
            .or_default()
            .insert(request.asset.clone(), new_sender_balance);
        self.balances
            .entry(request.to.clone())
            .or_default()
            .insert(request.asset.clone(), new_recipient_balance);
        let previous_nonce = self.nonces.get(&request.from).copied();
        self.nonces.insert(request.from.clone(), request.nonce);
        self.transactions.insert(transaction_id.clone(), record);
        if let Err(error) = self.persist_if_configured() {
            self.balances
                .entry(request.from.clone())
                .or_default()
                .insert(request.asset.clone(), sender_balance);
            self.balances
                .entry(request.to.clone())
                .or_default()
                .insert(request.asset.clone(), recipient_balance);
            match previous_nonce {
                Some(value) => {
                    self.nonces.insert(request.from.clone(), value);
                }
                None => {
                    self.nonces.remove(&request.from);
                }
            }
            self.transactions.remove(&transaction_id);
            return Err(error);
        }
        Ok(transaction_id)
    }

    pub fn disclosure_package_for(
        &self,
        transaction_id: &str,
        viewer_id: &str,
    ) -> Result<PrivateDisclosurePackage, String> {
        let participant = self
            .participants
            .get(viewer_id)
            .ok_or_else(|| "unknown disclosure viewer".to_string())?;
        if !participant.active {
            return Err("disclosure viewer is inactive".into());
        }
        let record = self
            .transactions
            .get(transaction_id)
            .ok_or_else(|| "unknown private transaction".to_string())?;
        let is_party = viewer_id == record.sender_id || viewer_id == record.recipient_id;
        let is_authorized_viewer = participant
            .permissions
            .contains(&PrivatePermission::ViewTransaction)
            || participant
                .permissions
                .contains(&PrivatePermission::AuditTransaction);
        if !is_party && !is_authorized_viewer {
            return Err("viewer is not authorized to retrieve this transaction disclosure".into());
        }
        let envelope = record
            .envelopes
            .get(viewer_id)
            .cloned()
            .ok_or_else(|| "no disclosure envelope exists for this viewer".to_string())?;
        Ok(PrivateDisclosurePackage {
            transaction_id: transaction_id.to_string(),
            reader_id: viewer_id.to_string(),
            envelope,
            zk_balance_proof: record.zk_balance_proof.clone(),
            amount_commitment: record.amount_commitment.clone(),
            pedersen_amount_commitment: record.pedersen_amount_commitment.clone(),
            event_hash: record.event_hash.clone(),
        })
    }

    pub fn open_for(
        &self,
        transaction_id: &str,
        viewer_id: &str,
        kem_secret: &MlKemSecret,
    ) -> Result<PrivateTransferPayload, String> {
        let participant = self
            .participants
            .get(viewer_id)
            .ok_or_else(|| "unknown disclosure viewer".to_string())?;
        if !participant.active {
            return Err("disclosure viewer is inactive".into());
        }
        let record = self
            .transactions
            .get(transaction_id)
            .ok_or_else(|| "unknown private transaction".to_string())?;
        let is_party = viewer_id == record.sender_id || viewer_id == record.recipient_id;
        let is_authorized_viewer = participant
            .permissions
            .contains(&PrivatePermission::ViewTransaction)
            || participant
                .permissions
                .contains(&PrivatePermission::AuditTransaction);
        if !is_party && !is_authorized_viewer {
            return Err("viewer is not authorized to inspect this transaction".into());
        }
        let envelope = record
            .envelopes
            .get(viewer_id)
            .ok_or_else(|| "no disclosure envelope exists for this viewer".to_string())?;
        let plaintext =
            decrypt_private_payload_kem(kem_secret, &self.domain_id, transaction_id, envelope)?;
        let payload: PrivateTransferPayload = bincode::deserialize(&plaintext)
            .map_err(|e| format!("private payload decoding failed: {e}"))?;
        if payload.transaction_id != transaction_id
            || record.zk_balance_proof.transaction_id != transaction_id
            || payload.amount_commitment != record.amount_commitment
            || payload.pedersen_amount_commitment != record.pedersen_amount_commitment
            || record.zk_balance_proof.commitments.get(4)
                != Some(&record.pedersen_amount_commitment)
            || !verify_private_amount_commitment(&payload)
            || !verify_zk_balance_transfer(&record.zk_balance_proof)
        {
            return Err(
                "private payload commitment or ZK balance proof verification failed".into(),
            );
        }
        Ok(payload)
    }

    pub fn open_for_auditor(
        &self,
        transaction_id: &str,
        auditor_id: &str,
        kem_secret: &MlKemSecret,
    ) -> Result<PrivateTransferPayload, String> {
        let auditor = self
            .participants
            .get(auditor_id)
            .ok_or_else(|| "unknown auditor".to_string())?;
        if !auditor.active
            || !auditor
                .permissions
                .contains(&PrivatePermission::AuditTransaction)
        {
            return Err("participant is not an authorized auditor".into());
        }
        self.open_for(transaction_id, auditor_id, kem_secret)
    }

    /// Require sender authorization, lock source funds and issue a signed source-lock receipt. Calling this twice
    /// with the same workflow is idempotent; mismatched reuse of a workflow ID is rejected.
    pub fn prepare_outgoing_escrow(
        &mut self,
        request: OutgoingEscrowRequest<'_>,
        source_authority_public_key_hex: &str,
        source_authority_secret_key: &MlDsaSigner,
    ) -> Result<EscrowReceipt, String> {
        let OutgoingEscrowRequest {
            workflow_id,
            destination_domain,
            sender_id,
            recipient_id,
            asset,
            amount,
            expires_at,
            sender_authorization_signature,
        } = request;
        if workflow_id.trim().is_empty()
            || destination_domain.trim().is_empty()
            || destination_domain == self.domain_id
            || asset.trim().is_empty()
            || amount == 0
        {
            return Err("invalid escrow identifiers, asset, or amount".into());
        }
        if expires_at <= now_secs() {
            return Err("escrow expiry must be in the future".into());
        }
        if !self.trusted_domain_keys.contains_key(destination_domain) {
            return Err(
                "destination domain authority key must be pinned before locking source funds"
                    .into(),
            );
        }
        verify_mldsa_secret_matches(source_authority_public_key_hex, source_authority_secret_key)?;
        let sender = self
            .participants
            .get(sender_id)
            .ok_or_else(|| "unknown escrow sender".to_string())?;
        if !sender.active
            || !sender
                .permissions
                .contains(&PrivatePermission::InitiateTransfer)
        {
            return Err("escrow sender lacks transfer permission".into());
        }
        let sender_pk_bytes = hex::decode(&sender.signing_public_key_hex)
            .map_err(|_| "stored escrow sender public key is invalid".to_string())?;
        let sender_pk = mldsa44::PublicKey::from_bytes(&sender_pk_bytes)
            .map_err(|_| "stored escrow sender public key is invalid".to_string())?;
        let authorization = escrow_authorization_signing_bytes(&EscrowAuthorization {
            source_domain: &self.domain_id,
            workflow_id,
            destination_domain,
            sender_id,
            recipient_id,
            asset,
            amount,
            expires_at,
        })?;
        let sender_sig = mldsa44::DetachedSignature::from_bytes(sender_authorization_signature)
            .map_err(|_| "invalid sender escrow authorization signature encoding".to_string())?;
        methalox_crypto::verify_detached_signature(&sender_sig, &authorization, &sender_pk)
            .map_err(|_| "sender did not authorize this escrow".to_string())?;
        if let Some(existing) = self.outgoing_escrows.get(workflow_id) {
            if existing.destination_domain == destination_domain
                && existing.sender_id == sender_id
                && existing.recipient_id == recipient_id
                && existing.asset == asset
                && existing.amount == amount
                && existing.expires_at == expires_at
            {
                if existing.phase == EscrowPhase::SourceLocked {
                    return Ok(existing.last_receipt.clone());
                }
                return Err(format!("workflow already advanced to {:?}", existing.phase));
            }
            return Err("workflow ID already exists with different escrow terms".into());
        }
        let old_balance = self.balance_of(sender_id, asset);
        let new_balance = old_balance
            .checked_sub(amount)
            .ok_or_else(|| "insufficient source balance for escrow lock".to_string())?;
        let receipt = sign_escrow_receipt(
            EscrowReceipt {
                workflow_id: workflow_id.to_string(),
                source_domain: self.domain_id.clone(),
                destination_domain: destination_domain.to_string(),
                sender_id: sender_id.to_string(),
                sender_signing_public_key_hex: sender.signing_public_key_hex.clone(),
                sender_authorization_signature: sender_authorization_signature.to_vec(),
                recipient_id: recipient_id.to_string(),
                asset: asset.to_string(),
                amount,
                created_at: now_secs(),
                expires_at,
                phase: EscrowPhase::SourceLocked,
                signer_domain: self.domain_id.clone(),
                signer_public_key_hex: String::new(),
                signature: Vec::new(),
            },
            source_authority_public_key_hex,
            source_authority_secret_key,
        )?;
        self.balances
            .entry(sender_id.to_string())
            .or_default()
            .insert(asset.to_string(), new_balance);
        self.outgoing_escrows.insert(
            workflow_id.to_string(),
            EscrowLocalRecord {
                workflow_id: workflow_id.to_string(),
                source_domain: self.domain_id.clone(),
                destination_domain: destination_domain.to_string(),
                sender_id: sender_id.to_string(),
                recipient_id: recipient_id.to_string(),
                asset: asset.to_string(),
                amount,
                expires_at,
                phase: EscrowPhase::SourceLocked,
                last_receipt: receipt.clone(),
            },
        );
        if let Err(error) = self.persist_if_configured() {
            self.balances
                .entry(sender_id.to_string())
                .or_default()
                .insert(asset.to_string(), old_balance);
            self.outgoing_escrows.remove(workflow_id);
            return Err(error);
        }
        Ok(receipt)
    }

    /// Destination verifies the source's lock proof and reserves the incoming credit.
    /// Reservation is not spendable and is not credited to the recipient until source commit.
    pub fn prepare_incoming_escrow(
        &mut self,
        source_lock: &EscrowReceipt,
        destination_authority_public_key_hex: &str,
        destination_authority_secret_key: &MlDsaSigner,
    ) -> Result<EscrowReceipt, String> {
        let trusted_source_public_key_hex = self
            .trusted_domain_keys
            .get(&source_lock.source_domain)
            .ok_or_else(|| "source domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(source_lock, trusted_source_public_key_hex)?;
        if source_lock.phase != EscrowPhase::SourceLocked
            || source_lock.signer_domain != source_lock.source_domain
            || source_lock.destination_domain != self.domain_id
        {
            return Err("source lock receipt is not for this destination".into());
        }
        if source_lock.expires_at <= now_secs() {
            return Err("source lock receipt has expired; no funds were released".into());
        }
        verify_mldsa_secret_matches(
            destination_authority_public_key_hex,
            destination_authority_secret_key,
        )?;
        if let Some(existing) = self.incoming_escrows.get(&source_lock.workflow_id) {
            if existing.source_domain == source_lock.source_domain
                && existing.sender_id == source_lock.sender_id
                && existing.recipient_id == source_lock.recipient_id
                && existing.asset == source_lock.asset
                && existing.amount == source_lock.amount
                && existing.expires_at == source_lock.expires_at
                && existing.phase == EscrowPhase::DestinationReserved
            {
                return Ok(existing.last_receipt.clone());
            }
            return Err("destination workflow ID already exists or is no longer reservable".into());
        }
        let recipient = self
            .participants
            .get(&source_lock.recipient_id)
            .ok_or_else(|| "unknown destination recipient".to_string())?;
        if !recipient.active
            || !recipient
                .permissions
                .contains(&PrivatePermission::ReceiveTransfer)
        {
            return Err("destination recipient lacks receive permission".into());
        }
        self.balance_of(&source_lock.recipient_id, &source_lock.asset)
            .checked_add(source_lock.amount)
            .ok_or_else(|| "destination balance would overflow".to_string())?;
        let receipt = sign_escrow_receipt(
            EscrowReceipt {
                workflow_id: source_lock.workflow_id.clone(),
                source_domain: source_lock.source_domain.clone(),
                destination_domain: self.domain_id.clone(),
                sender_id: source_lock.sender_id.clone(),
                sender_signing_public_key_hex: source_lock.sender_signing_public_key_hex.clone(),
                sender_authorization_signature: source_lock.sender_authorization_signature.clone(),
                recipient_id: source_lock.recipient_id.clone(),
                asset: source_lock.asset.clone(),
                amount: source_lock.amount,
                created_at: now_secs(),
                expires_at: source_lock.expires_at,
                phase: EscrowPhase::DestinationReserved,
                signer_domain: self.domain_id.clone(),
                signer_public_key_hex: String::new(),
                signature: Vec::new(),
            },
            destination_authority_public_key_hex,
            destination_authority_secret_key,
        )?;
        self.incoming_escrows.insert(
            source_lock.workflow_id.clone(),
            EscrowLocalRecord {
                workflow_id: source_lock.workflow_id.clone(),
                source_domain: source_lock.source_domain.clone(),
                destination_domain: self.domain_id.clone(),
                sender_id: source_lock.sender_id.clone(),
                recipient_id: source_lock.recipient_id.clone(),
                asset: source_lock.asset.clone(),
                amount: source_lock.amount,
                expires_at: source_lock.expires_at,
                phase: EscrowPhase::DestinationReserved,
                last_receipt: receipt.clone(),
            },
        );
        if let Err(error) = self.persist_if_configured() {
            self.incoming_escrows.remove(&source_lock.workflow_id);
            return Err(error);
        }
        Ok(receipt)
    }

    /// Source commits its locked debit only after verifying the destination's signed reservation.
    /// Once this returns a SourceCommitted receipt, this source workflow cannot be aborted.
    pub fn commit_outgoing_escrow(
        &mut self,
        destination_reservation: &EscrowReceipt,
        source_authority_public_key_hex: &str,
        source_authority_secret_key: &MlDsaSigner,
    ) -> Result<EscrowReceipt, String> {
        let trusted_destination_public_key_hex = self
            .trusted_domain_keys
            .get(&destination_reservation.destination_domain)
            .ok_or_else(|| "destination domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(destination_reservation, trusted_destination_public_key_hex)?;
        if destination_reservation.phase != EscrowPhase::DestinationReserved
            || destination_reservation.signer_domain != destination_reservation.destination_domain
            || destination_reservation.source_domain != self.domain_id
        {
            return Err("destination reservation receipt is invalid for this source".into());
        }
        verify_mldsa_secret_matches(source_authority_public_key_hex, source_authority_secret_key)?;
        let current = self
            .outgoing_escrows
            .get(&destination_reservation.workflow_id)
            .cloned()
            .ok_or_else(|| "unknown outgoing escrow".to_string())?;
        if current.source_domain != destination_reservation.source_domain
            || current.destination_domain != destination_reservation.destination_domain
            || current.sender_id != destination_reservation.sender_id
            || current.recipient_id != destination_reservation.recipient_id
            || current.asset != destination_reservation.asset
            || current.amount != destination_reservation.amount
            || current.expires_at != destination_reservation.expires_at
        {
            return Err("source escrow terms do not match destination reservation".into());
        }
        if current.phase == EscrowPhase::SourceCommitted {
            return Ok(current.last_receipt.clone());
        }
        if current.phase != EscrowPhase::SourceLocked || current.expires_at <= now_secs() {
            return Err("source escrow state does not match destination reservation".into());
        }
        let receipt = sign_escrow_receipt(
            EscrowReceipt {
                workflow_id: current.workflow_id.clone(),
                source_domain: self.domain_id.clone(),
                destination_domain: current.destination_domain.clone(),
                sender_id: current.sender_id.clone(),
                sender_signing_public_key_hex: current
                    .last_receipt
                    .sender_signing_public_key_hex
                    .clone(),
                sender_authorization_signature: current
                    .last_receipt
                    .sender_authorization_signature
                    .clone(),
                recipient_id: current.recipient_id.clone(),
                asset: current.asset.clone(),
                amount: current.amount,
                created_at: now_secs(),
                expires_at: current.expires_at,
                phase: EscrowPhase::SourceCommitted,
                signer_domain: self.domain_id.clone(),
                signer_public_key_hex: String::new(),
                signature: Vec::new(),
            },
            source_authority_public_key_hex,
            source_authority_secret_key,
        )?;
        let record = self
            .outgoing_escrows
            .get_mut(&destination_reservation.workflow_id)
            .unwrap();
        record.phase = EscrowPhase::SourceCommitted;
        record.last_receipt = receipt.clone();
        if let Err(error) = self.persist_if_configured() {
            let record = self
                .outgoing_escrows
                .get_mut(&destination_reservation.workflow_id)
                .unwrap();
            record.phase = EscrowPhase::SourceLocked;
            record.last_receipt = current.last_receipt;
            return Err(error);
        }
        Ok(receipt)
    }

    /// Destination finalizes exactly once after authenticating the source's commit receipt.
    /// Replayed commit messages are idempotent and cannot credit the balance twice.
    pub fn finalize_incoming_escrow(
        &mut self,
        source_commit: &EscrowReceipt,
        destination_authority_public_key_hex: &str,
        destination_authority_secret_key: &MlDsaSigner,
    ) -> Result<EscrowReceipt, String> {
        let trusted_source_public_key_hex = self
            .trusted_domain_keys
            .get(&source_commit.source_domain)
            .ok_or_else(|| "source domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(source_commit, trusted_source_public_key_hex)?;
        if source_commit.phase != EscrowPhase::SourceCommitted
            || source_commit.signer_domain != source_commit.source_domain
            || source_commit.destination_domain != self.domain_id
        {
            return Err("source commit receipt is invalid for this destination".into());
        }
        verify_mldsa_secret_matches(
            destination_authority_public_key_hex,
            destination_authority_secret_key,
        )?;
        let current = self
            .incoming_escrows
            .get(&source_commit.workflow_id)
            .cloned()
            .ok_or_else(|| "unknown incoming escrow reservation".to_string())?;
        if current.source_domain != source_commit.source_domain
            || current.destination_domain != source_commit.destination_domain
            || current.sender_id != source_commit.sender_id
            || current.recipient_id != source_commit.recipient_id
            || current.asset != source_commit.asset
            || current.amount != source_commit.amount
            || current.expires_at != source_commit.expires_at
        {
            return Err("destination reservation terms do not match source commit".into());
        }
        if current.phase == EscrowPhase::DestinationCommitted {
            if current.last_receipt.phase == EscrowPhase::DestinationCommitted
                && current.last_receipt.signer_domain == self.domain_id
            {
                return Ok(current.last_receipt.clone());
            }
            // Migrate an older v13 snapshot where the destination had credited the
            // balance but had stored the source receipt instead of a signed acknowledgement.
            let destination_receipt = sign_escrow_receipt(
                EscrowReceipt {
                    workflow_id: source_commit.workflow_id.clone(),
                    source_domain: source_commit.source_domain.clone(),
                    destination_domain: self.domain_id.clone(),
                    sender_id: source_commit.sender_id.clone(),
                    sender_signing_public_key_hex: source_commit
                        .sender_signing_public_key_hex
                        .clone(),
                    sender_authorization_signature: source_commit
                        .sender_authorization_signature
                        .clone(),
                    recipient_id: source_commit.recipient_id.clone(),
                    asset: source_commit.asset.clone(),
                    amount: source_commit.amount,
                    created_at: now_secs(),
                    expires_at: source_commit.expires_at,
                    phase: EscrowPhase::DestinationCommitted,
                    signer_domain: self.domain_id.clone(),
                    signer_public_key_hex: String::new(),
                    signature: Vec::new(),
                },
                destination_authority_public_key_hex,
                destination_authority_secret_key,
            )?;
            let record = self
                .incoming_escrows
                .get_mut(&source_commit.workflow_id)
                .unwrap();
            record.last_receipt = destination_receipt.clone();
            if let Err(error) = self.persist_if_configured() {
                self.incoming_escrows
                    .insert(source_commit.workflow_id.clone(), current);
                return Err(error);
            }
            return Ok(destination_receipt);
        }
        if current.phase != EscrowPhase::DestinationReserved {
            return Err("destination reservation does not match source commit".into());
        }
        let old_balance = self.balance_of(&current.recipient_id, &current.asset);
        let new_balance = old_balance
            .checked_add(current.amount)
            .ok_or_else(|| "destination recipient balance overflow".to_string())?;
        let destination_receipt = sign_escrow_receipt(
            EscrowReceipt {
                workflow_id: source_commit.workflow_id.clone(),
                source_domain: source_commit.source_domain.clone(),
                destination_domain: self.domain_id.clone(),
                sender_id: source_commit.sender_id.clone(),
                sender_signing_public_key_hex: source_commit.sender_signing_public_key_hex.clone(),
                sender_authorization_signature: source_commit
                    .sender_authorization_signature
                    .clone(),
                recipient_id: source_commit.recipient_id.clone(),
                asset: source_commit.asset.clone(),
                amount: source_commit.amount,
                created_at: now_secs(),
                expires_at: source_commit.expires_at,
                phase: EscrowPhase::DestinationCommitted,
                signer_domain: self.domain_id.clone(),
                signer_public_key_hex: String::new(),
                signature: Vec::new(),
            },
            destination_authority_public_key_hex,
            destination_authority_secret_key,
        )?;
        let mut updated = current.clone();
        updated.phase = EscrowPhase::DestinationCommitted;
        updated.last_receipt = destination_receipt.clone();
        self.balances
            .entry(updated.recipient_id.clone())
            .or_default()
            .insert(updated.asset.clone(), new_balance);
        self.incoming_escrows
            .insert(source_commit.workflow_id.clone(), updated);
        if let Err(error) = self.persist_if_configured() {
            self.balances
                .entry(current.recipient_id.clone())
                .or_default()
                .insert(current.asset.clone(), old_balance);
            self.incoming_escrows
                .insert(source_commit.workflow_id.clone(), current);
            return Err(error);
        }
        Ok(destination_receipt)
    }

    /// Persist the destination's signed finality acknowledgement at the source.
    /// This changes workflow status only; the source debit was applied at lock time.
    pub fn acknowledge_destination_commit(
        &mut self,
        receipt: &EscrowReceipt,
    ) -> Result<(), String> {
        let trusted_destination_public_key_hex = self
            .trusted_domain_keys
            .get(&receipt.destination_domain)
            .ok_or_else(|| "destination domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(receipt, trusted_destination_public_key_hex)?;
        if receipt.phase != EscrowPhase::DestinationCommitted
            || receipt.signer_domain != receipt.destination_domain
            || receipt.source_domain != self.domain_id
        {
            return Err("destination commit acknowledgement is invalid for this source".into());
        }
        let current = self
            .outgoing_escrows
            .get(&receipt.workflow_id)
            .cloned()
            .ok_or_else(|| "unknown outgoing escrow".to_string())?;
        if current.source_domain != receipt.source_domain
            || current.destination_domain != receipt.destination_domain
            || current.sender_id != receipt.sender_id
            || current.recipient_id != receipt.recipient_id
            || current.asset != receipt.asset
            || current.amount != receipt.amount
            || current.expires_at != receipt.expires_at
        {
            return Err(
                "destination commit acknowledgement terms do not match source escrow".into(),
            );
        }
        if current.phase == EscrowPhase::DestinationCommitted {
            return Ok(());
        }
        if current.phase != EscrowPhase::SourceCommitted {
            return Err(
                "source escrow has not committed; destination finality cannot be acknowledged"
                    .into(),
            );
        }
        let mut updated = current.clone();
        updated.phase = EscrowPhase::DestinationCommitted;
        updated.last_receipt = receipt.clone();
        self.outgoing_escrows
            .insert(receipt.workflow_id.clone(), updated);
        if let Err(error) = self.persist_if_configured() {
            self.outgoing_escrows
                .insert(receipt.workflow_id.clone(), current);
            return Err(error);
        }
        Ok(())
    }

    /// The source permanently chooses abort before asking the destination to cancel.
    /// This transition is mutually exclusive with SourceCommitted.
    pub fn begin_escrow_abort(
        &mut self,
        workflow_id: &str,
        source_authority_public_key_hex: &str,
        source_authority_secret_key: &MlDsaSigner,
    ) -> Result<EscrowReceipt, String> {
        verify_mldsa_secret_matches(source_authority_public_key_hex, source_authority_secret_key)?;
        let current = self
            .outgoing_escrows
            .get(workflow_id)
            .cloned()
            .ok_or_else(|| "unknown outgoing escrow".to_string())?;
        if current.phase == EscrowPhase::AbortIntent {
            return Ok(current.last_receipt.clone());
        }
        if current.phase != EscrowPhase::SourceLocked {
            return Err("only a source-locked escrow can enter abort intent".into());
        }
        let receipt = sign_escrow_receipt(
            EscrowReceipt {
                workflow_id: current.workflow_id.clone(),
                source_domain: self.domain_id.clone(),
                destination_domain: current.destination_domain.clone(),
                sender_id: current.sender_id.clone(),
                sender_signing_public_key_hex: current
                    .last_receipt
                    .sender_signing_public_key_hex
                    .clone(),
                sender_authorization_signature: current
                    .last_receipt
                    .sender_authorization_signature
                    .clone(),
                recipient_id: current.recipient_id.clone(),
                asset: current.asset.clone(),
                amount: current.amount,
                created_at: now_secs(),
                expires_at: current.expires_at,
                phase: EscrowPhase::AbortIntent,
                signer_domain: self.domain_id.clone(),
                signer_public_key_hex: String::new(),
                signature: Vec::new(),
            },
            source_authority_public_key_hex,
            source_authority_secret_key,
        )?;
        let record = self.outgoing_escrows.get_mut(workflow_id).unwrap();
        record.phase = EscrowPhase::AbortIntent;
        record.last_receipt = receipt.clone();
        if let Err(error) = self.persist_if_configured() {
            let record = self.outgoing_escrows.get_mut(workflow_id).unwrap();
            record.phase = EscrowPhase::SourceLocked;
            record.last_receipt = current.last_receipt;
            return Err(error);
        }
        Ok(receipt)
    }

    /// Destination releases its reservation only after a signed source AbortIntent.
    pub fn cancel_incoming_escrow(
        &mut self,
        abort_intent: &EscrowReceipt,
        destination_authority_public_key_hex: &str,
        destination_authority_secret_key: &MlDsaSigner,
    ) -> Result<EscrowReceipt, String> {
        let trusted_source_public_key_hex = self
            .trusted_domain_keys
            .get(&abort_intent.source_domain)
            .ok_or_else(|| "source domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(abort_intent, trusted_source_public_key_hex)?;
        if abort_intent.phase != EscrowPhase::AbortIntent
            || abort_intent.signer_domain != abort_intent.source_domain
            || abort_intent.destination_domain != self.domain_id
        {
            return Err("abort intent is invalid for this destination".into());
        }
        verify_mldsa_secret_matches(
            destination_authority_public_key_hex,
            destination_authority_secret_key,
        )?;
        let current = self
            .incoming_escrows
            .get(&abort_intent.workflow_id)
            .cloned();
        if let Some(existing) = &current {
            if existing.source_domain != abort_intent.source_domain
                || existing.destination_domain != self.domain_id
                || existing.sender_id != abort_intent.sender_id
                || existing.recipient_id != abort_intent.recipient_id
                || existing.amount != abort_intent.amount
                || existing.asset != abort_intent.asset
                || existing.expires_at != abort_intent.expires_at
            {
                return Err("abort intent does not match incoming escrow terms".into());
            }
            if existing.phase == EscrowPhase::DestinationCancelled {
                return Ok(existing.last_receipt.clone());
            }
            if existing.phase != EscrowPhase::DestinationReserved {
                return Err("incoming escrow cannot be cancelled in its current state".into());
            }
        }
        // Also acknowledge cancellation if the original lock/reservation message never
        // arrived. This is required to recover a source lock after a network interruption.
        let receipt = sign_escrow_receipt(
            EscrowReceipt {
                workflow_id: abort_intent.workflow_id.clone(),
                source_domain: abort_intent.source_domain.clone(),
                destination_domain: self.domain_id.clone(),
                sender_id: abort_intent.sender_id.clone(),
                sender_signing_public_key_hex: abort_intent.sender_signing_public_key_hex.clone(),
                sender_authorization_signature: abort_intent.sender_authorization_signature.clone(),
                recipient_id: abort_intent.recipient_id.clone(),
                asset: abort_intent.asset.clone(),
                amount: abort_intent.amount,
                created_at: now_secs(),
                expires_at: abort_intent.expires_at,
                phase: EscrowPhase::DestinationCancelled,
                signer_domain: self.domain_id.clone(),
                signer_public_key_hex: String::new(),
                signature: Vec::new(),
            },
            destination_authority_public_key_hex,
            destination_authority_secret_key,
        )?;
        let updated = EscrowLocalRecord {
            workflow_id: abort_intent.workflow_id.clone(),
            source_domain: abort_intent.source_domain.clone(),
            destination_domain: self.domain_id.clone(),
            sender_id: abort_intent.sender_id.clone(),
            recipient_id: abort_intent.recipient_id.clone(),
            asset: abort_intent.asset.clone(),
            amount: abort_intent.amount,
            expires_at: abort_intent.expires_at,
            phase: EscrowPhase::DestinationCancelled,
            last_receipt: receipt.clone(),
        };
        self.incoming_escrows
            .insert(abort_intent.workflow_id.clone(), updated);
        if let Err(error) = self.persist_if_configured() {
            match current {
                Some(previous) => {
                    self.incoming_escrows
                        .insert(abort_intent.workflow_id.clone(), previous);
                }
                None => {
                    self.incoming_escrows.remove(&abort_intent.workflow_id);
                }
            }
            return Err(error);
        }
        Ok(receipt)
    }

    /// Source returns locked value to spendable balance only after verifying the
    /// destination's signed cancellation acknowledgement. Local time alone is never enough.
    pub fn release_outgoing_escrow(
        &mut self,
        destination_cancel: &EscrowReceipt,
    ) -> Result<(), String> {
        let trusted_destination_public_key_hex = self
            .trusted_domain_keys
            .get(&destination_cancel.destination_domain)
            .ok_or_else(|| "destination domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(destination_cancel, trusted_destination_public_key_hex)?;
        if destination_cancel.phase != EscrowPhase::DestinationCancelled
            || destination_cancel.signer_domain != destination_cancel.destination_domain
            || destination_cancel.source_domain != self.domain_id
        {
            return Err("destination cancellation receipt is invalid for this source".into());
        }
        let current = self
            .outgoing_escrows
            .get(&destination_cancel.workflow_id)
            .cloned()
            .ok_or_else(|| "unknown outgoing escrow".to_string())?;
        if current.source_domain != destination_cancel.source_domain
            || current.destination_domain != destination_cancel.destination_domain
            || current.sender_id != destination_cancel.sender_id
            || current.recipient_id != destination_cancel.recipient_id
            || current.amount != destination_cancel.amount
            || current.asset != destination_cancel.asset
            || current.expires_at != destination_cancel.expires_at
        {
            return Err("destination cancellation terms do not match source escrow".into());
        }
        if current.phase == EscrowPhase::Released {
            return Ok(());
        }
        if current.phase != EscrowPhase::AbortIntent {
            return Err("source escrow is not eligible for release".into());
        }
        let old_balance = self.balance_of(&current.sender_id, &current.asset);
        let new_balance = old_balance
            .checked_add(current.amount)
            .ok_or_else(|| "source sender balance overflow on escrow release".to_string())?;
        let mut updated = current.clone();
        updated.phase = EscrowPhase::Released;
        updated.last_receipt = destination_cancel.clone();
        self.balances
            .entry(updated.sender_id.clone())
            .or_default()
            .insert(updated.asset.clone(), new_balance);
        self.outgoing_escrows
            .insert(destination_cancel.workflow_id.clone(), updated.clone());
        if let Err(error) = self.persist_if_configured() {
            self.balances
                .entry(updated.sender_id)
                .or_default()
                .insert(updated.asset, old_balance);
            self.outgoing_escrows
                .insert(destination_cancel.workflow_id.clone(), current.clone());
            return Err(error);
        }
        Ok(())
    }

    pub fn public_anchor(&self, transaction_id: &str) -> Result<PublicSettlementAnchor, String> {
        let record = self
            .transactions
            .get(transaction_id)
            .ok_or_else(|| "unknown private transaction".to_string())?;
        if record.zk_balance_proof.transaction_id != record.transaction_id
            || record.zk_balance_proof.commitments.get(4)
                != Some(&record.pedersen_amount_commitment)
            || !verify_zk_balance_transfer(&record.zk_balance_proof)
        {
            return Err(
                "private record has an invalid or mismatched Bulletproof commitment".into(),
            );
        }
        let mut event_hasher = Sha256::new();
        event_hasher.update(b"METHALOX_PRIVATE_EVENT_V2");
        event_hasher.update(self.domain_id.as_bytes());
        event_hasher.update(record.transaction_id.as_bytes());
        event_hasher.update(record.pedersen_amount_commitment.as_bytes());
        let expected_event_hash = hex::encode(event_hasher.finalize());
        if expected_event_hash != record.event_hash {
            return Err("private record event hash mismatch".into());
        }
        Ok(PublicSettlementAnchor {
            domain_id: self.domain_id.clone(),
            transaction_id: record.transaction_id.clone(),
            amount_commitment: record.pedersen_amount_commitment.clone(),
            event_hash: record.event_hash.clone(),
        })
    }
}

/// Apply one authenticated receipt to the named local domain. Each phase is idempotent
/// in the domain state machine, so a retry after a network timeout is safe.
pub fn apply_private_relay_receipt(
    domain: &mut PrivateDomain,
    target_domain_id: &str,
    receipt: &EscrowReceipt,
    authority: Option<(&str, &MlDsaSigner)>,
) -> Result<(Option<EscrowReceipt>, Option<EscrowPhase>, String), String> {
    if target_domain_id != domain.domain_id {
        return Err("relay request targets a different local domain".into());
    }
    let expected_target = match &receipt.phase {
        EscrowPhase::SourceLocked | EscrowPhase::SourceCommitted | EscrowPhase::AbortIntent => {
            if receipt.signer_domain != receipt.source_domain {
                return Err("source receipt is not signed by the source domain".into());
            }
            receipt.destination_domain.as_str()
        }
        EscrowPhase::DestinationReserved
        | EscrowPhase::DestinationCancelled
        | EscrowPhase::DestinationCommitted => {
            if receipt.signer_domain != receipt.destination_domain {
                return Err("destination receipt is not signed by the destination domain".into());
            }
            receipt.source_domain.as_str()
        }
        EscrowPhase::Released => {
            return Err("Released receipts are terminal and are not relay inputs".into());
        }
    };
    if expected_target != target_domain_id {
        return Err("receipt is addressed to a different domain".into());
    }

    match &receipt.phase {
        EscrowPhase::SourceLocked => {
            let (public_key, secret_key) =
                authority.ok_or_else(|| "destination authority key is unavailable".to_string())?;
            let response = domain.prepare_incoming_escrow(receipt, public_key, secret_key)?;
            Ok((
                Some(response),
                Some(EscrowPhase::DestinationReserved),
                "destination reserved incoming value".into(),
            ))
        }
        EscrowPhase::DestinationReserved => {
            let (public_key, secret_key) =
                authority.ok_or_else(|| "source authority key is unavailable".to_string())?;
            let response = domain.commit_outgoing_escrow(receipt, public_key, secret_key)?;
            Ok((
                Some(response),
                Some(EscrowPhase::SourceCommitted),
                "source committed locked value".into(),
            ))
        }
        EscrowPhase::SourceCommitted => {
            let (public_key, secret_key) =
                authority.ok_or_else(|| "destination authority key is unavailable".to_string())?;
            let response = domain.finalize_incoming_escrow(receipt, public_key, secret_key)?;
            Ok((
                Some(response),
                Some(EscrowPhase::DestinationCommitted),
                "destination credited recipient and signed finality acknowledgement".into(),
            ))
        }
        EscrowPhase::AbortIntent => {
            let (public_key, secret_key) =
                authority.ok_or_else(|| "destination authority key is unavailable".to_string())?;
            let response = domain.cancel_incoming_escrow(receipt, public_key, secret_key)?;
            Ok((
                Some(response),
                Some(EscrowPhase::DestinationCancelled),
                "destination acknowledged cancellation".into(),
            ))
        }
        EscrowPhase::DestinationCancelled => {
            domain.release_outgoing_escrow(receipt)?;
            Ok((
                None,
                Some(EscrowPhase::Released),
                "source released funds after destination cancellation".into(),
            ))
        }
        EscrowPhase::DestinationCommitted => {
            domain.acknowledge_destination_commit(receipt)?;
            Ok((
                None,
                Some(EscrowPhase::DestinationCommitted),
                "source recorded destination finality acknowledgement".into(),
            ))
        }
        EscrowPhase::Released => unreachable!(),
    }
}

pub fn process_private_relay_request(
    request: PrivateRelayRequest,
    domains: &Arc<Mutex<HashMap<String, PrivateDomain>>>,
) -> PrivateRelayResponse {
    let workflow_id = request.receipt.workflow_id.clone();
    let target_domain_id = request.target_domain_id.clone();
    let failure = |message: String| PrivateRelayResponse {
        protocol_version: PRIVATE_RELAY_PROTOCOL_VERSION.to_string(),
        ok: false,
        target_domain_id: target_domain_id.clone(),
        workflow_id: workflow_id.clone(),
        phase: None,
        receipt: None,
        message,
    };
    if request.protocol_version != PRIVATE_RELAY_PROTOCOL_VERSION {
        return failure("unsupported private relay protocol version".into());
    }
    let authority_required = matches!(
        &request.receipt.phase,
        EscrowPhase::SourceLocked
            | EscrowPhase::DestinationReserved
            | EscrowPhase::SourceCommitted
            | EscrowPhase::AbortIntent
    );
    let authority = if authority_required {
        match load_private_domain_authority_for(&target_domain_id) {
            Ok((public_key, secret_key)) => Some((public_key, secret_key)),
            Err(error) => return failure(error),
        }
    } else {
        None
    };
    let mut all = match domains.lock() {
        Ok(guard) => guard,
        Err(_) => return failure("private domain registry lock poisoned".into()),
    };
    let Some(domain) = all.get_mut(&target_domain_id) else {
        return failure("target private domain is not open on this node".into());
    };
    let authority_ref = authority
        .as_ref()
        .map(|(public_key, secret_key)| (public_key.as_str(), secret_key));
    match apply_private_relay_receipt(domain, &target_domain_id, &request.receipt, authority_ref) {
        Ok((receipt, phase, message)) => PrivateRelayResponse {
            protocol_version: PRIVATE_RELAY_PROTOCOL_VERSION.to_string(),
            ok: true,
            target_domain_id: target_domain_id.clone(),
            workflow_id: workflow_id.clone(),
            phase,
            receipt,
            message,
        },
        Err(error) => failure(error),
    }
}

pub async fn send_private_relay_request(
    sender: &mpsc::UnboundedSender<PrivateRelayCommand>,
    peer: PeerId,
    target_domain_id: String,
    receipt: EscrowReceipt,
) -> Result<PrivateRelayResponse, String> {
    let expected_target = target_domain_id.clone();
    let expected_workflow = receipt.workflow_id.clone();
    let (reply, response) = oneshot::channel();
    let request = PrivateRelayRequest {
        protocol_version: PRIVATE_RELAY_PROTOCOL_VERSION.to_string(),
        target_domain_id,
        receipt,
    };
    sender
        .send(PrivateRelayCommand {
            peer,
            request,
            reply,
        })
        .map_err(|_| "private relay network loop is unavailable".to_string())?;
    match time::timeout(Duration::from_secs(30), response).await {
        Ok(Ok(Ok(result))) => {
            if result.protocol_version != PRIVATE_RELAY_PROTOCOL_VERSION
                || result.target_domain_id != expected_target
                || result.workflow_id != expected_workflow
            {
                return Err("private relay response binding does not match the request".into());
            }
            let phase_matches_receipt = match (&result.receipt, &result.phase) {
                (Some(receipt), Some(phase)) => &receipt.phase == phase,
                (None, Some(EscrowPhase::Released | EscrowPhase::DestinationCommitted)) => true,
                (None, None) => true,
                _ => false,
            };
            if !phase_matches_receipt {
                return Err(
                    "private relay response phase does not match its signed receipt".into(),
                );
            }
            if !result.ok {
                return Err(format!(
                    "remote private domain rejected escrow receipt: {}",
                    result.message
                ));
            }
            Ok(result)
        }
        Ok(Ok(Err(error))) => Err(error),
        Ok(Err(_)) => Err("private relay network loop dropped the response".into()),
        Err(_) => Err("private relay request timed out after 30 seconds".into()),
    }
}

pub fn verify_private_amount_commitment(payload: &PrivateTransferPayload) -> bool {
    private_amount_commitment(
        &payload.domain_id,
        &payload.transaction_id,
        &payload.asset,
        payload.amount,
        &payload.blinding_factor,
    ) == payload.amount_commitment
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CrossDomainState {
    AwaitingPrepare,
    ReadyToCommit,
    Committed,
    Aborted,
    RecoveryRequired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
/// State-only coordination sketch retained for compatibility. It does not lock assets,
/// authenticate remote receipts, or provide atomic settlement. Use the signed
/// `PrivateDomain` escrow methods below for the local escrow protocol prototype.
pub struct CrossDomainWorkflow {
    pub workflow_id: String,
    pub source_domain: String,
    pub destination_domain: String,
    pub prepared_domains: BTreeSet<String>,
    pub state: CrossDomainState,
}

impl CrossDomainWorkflow {
    pub fn new(
        workflow_id: impl Into<String>,
        source_domain: impl Into<String>,
        destination_domain: impl Into<String>,
    ) -> Result<Self, String> {
        let workflow_id = workflow_id.into();
        let source_domain = source_domain.into();
        let destination_domain = destination_domain.into();
        if workflow_id.trim().is_empty()
            || source_domain.trim().is_empty()
            || destination_domain.trim().is_empty()
            || source_domain == destination_domain
        {
            return Err("workflow and two distinct domain identifiers are required".into());
        }
        Ok(Self {
            workflow_id,
            source_domain,
            destination_domain,
            prepared_domains: BTreeSet::new(),
            state: CrossDomainState::AwaitingPrepare,
        })
    }

    pub fn mark_prepared(&mut self, domain_id: &str) -> Result<(), String> {
        if self.state != CrossDomainState::AwaitingPrepare
            && self.state != CrossDomainState::ReadyToCommit
        {
            return Err("workflow is no longer accepting prepare confirmations".into());
        }
        if domain_id != self.source_domain && domain_id != self.destination_domain {
            return Err("unexpected domain prepare confirmation".into());
        }
        self.prepared_domains.insert(domain_id.to_string());
        if self.prepared_domains.contains(&self.source_domain)
            && self.prepared_domains.contains(&self.destination_domain)
        {
            self.state = CrossDomainState::ReadyToCommit;
        }
        Ok(())
    }

    pub fn commit(&mut self) -> Result<(), String> {
        if self.state != CrossDomainState::ReadyToCommit {
            return Err("both domains must prepare before commit".into());
        }
        self.state = CrossDomainState::Committed;
        Ok(())
    }

    pub fn abort(&mut self) -> Result<(), String> {
        if self.state != CrossDomainState::AwaitingPrepare {
            return Err(
                "abort is only allowed before both domains prepare; resolve uncertain states"
                    .into(),
            );
        }
        self.state = CrossDomainState::Aborted;
        Ok(())
    }

    pub fn require_recovery(&mut self) -> Result<(), String> {
        if self.state == CrossDomainState::Committed || self.state == CrossDomainState::Aborted {
            return Err("terminal workflow cannot enter recovery".into());
        }
        self.state = CrossDomainState::RecoveryRequired;
        Ok(())
    }
}

/// Load the per-node private-domain authority signing key from protected local storage.
/// Secret key bytes are never accepted over JSON-RPC.
pub fn domain_authority_env_prefix(domain_id: &str) -> Result<String, String> {
    let id_bytes = domain_id.as_bytes();
    if id_bytes.is_empty() || id_bytes.len() > 64 {
        return Err("domain id must contain between 1 and 64 UTF-8 bytes".into());
    }
    // Injective encoding: distinct IDs cannot collapse to the same environment prefix.
    let suffix = hex::encode(id_bytes).to_ascii_uppercase();
    Ok(format!("METHALOX_DOMAIN_HEX_{suffix}_AUTHORITY"))
}

/// Load a domain-specific ML-DSA authority. The legacy global variables are retained as
/// a single-domain fallback only; multi-domain nodes should set per-domain variables.
/// Secret key bytes are never accepted over JSON-RPC or P2P.
pub fn load_private_domain_authority_for(domain_id: &str) -> Result<(String, MlDsaSigner), String> {
    let prefix = domain_authority_env_prefix(domain_id)?;
    let public_var = format!("{prefix}_PUBLIC_KEY_HEX");
    let secret_var = format!("{prefix}_SECRET_FILE");
    let per_domain_public = std::env::var(&public_var);
    let per_domain_secret = std::env::var(&secret_var);
    let (public_key, secret_path) = match (per_domain_public, per_domain_secret) {
        (Ok(public_key), Ok(secret_path)) => (public_key, secret_path),
        (Err(_), Err(_))
            if std::env::var("METHALOX_DEFAULT_PRIVATE_DOMAIN").ok().as_deref() == Some(domain_id) =>
        {
            let public_key = std::env::var("METHALOX_DOMAIN_AUTHORITY_PUBLIC_KEY_HEX")
                .map_err(|_| format!("{public_var} or the explicitly configured single-domain fallback is required"))?;
            let secret_path = std::env::var("METHALOX_DOMAIN_AUTHORITY_SECRET_FILE")
                .map_err(|_| format!("{secret_var} or the explicitly configured single-domain fallback is required"))?;
            (public_key, secret_path)
        }
        _ => return Err(format!("both {public_var} and {secret_var} must be configured; the legacy fallback is permitted only for METHALOX_DEFAULT_PRIVATE_DOMAIN")),
    };
    let path = PathBuf::from(secret_path);
    let metadata = fs::metadata(&path)
        .map_err(|e| format!("cannot stat domain authority secret file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "domain authority secret file permissions are too broad ({mode:o}); set chmod 600"
            ));
        }
    }
    let secret = MlDsaSigner::from_secret_file(&path).map_err(|e| match e {
        SecretFileError::Read(e) => format!("cannot read domain authority secret file: {e}"),
        SecretFileError::Parse(e) => format!("invalid domain authority ML-DSA-44 secret: {e}"),
    })?;
    verify_mldsa_secret_matches(&public_key, &secret)?;
    Ok((public_key, secret))
}

/// Golden vectors for the private-domain encodings (Phase 0 small item).
#[cfg(test)]
mod golden_vectors;

// יְהֹוָה יִרְאֶה
