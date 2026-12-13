// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Golden vectors for the private-domain encodings (Phase 0 small item in docs/PHASED_PLAN.md).
//!
//! Private envelopes were covered only by round-trip tests, because encapsulation and the AEAD
//! nonce are random. Here every random input is fixed instead: the recipient's ML-KEM-768 key comes
//! from a fixed TEST-ONLY seed, and the encapsulation message and nonce are fixed, so the envelope
//! bytes are reproducible bit for bit. The vectors pin:
//! - the envelope itself (kem ciphertext, nonce, AEAD ciphertext) and its bincode encoding;
//! - the bincode encodings of the private transfer request, payload, record, disclosure package
//!   and state blob, the request signing bytes, the AAD and the amount commitment;
//! - the participant signing-key rotation bytes and the escrow receipt signing bytes.
//!
//! The pinned values were captured from this code on Dec 13, 2026 (v13.5.1 behaviour). They are a
//! regression lock: any change to one of these encodings fails here. Capture mode:
//!   METHALOX_PRIVATE_GOLDEN_OUT=/path/private_vectors.txt cargo test -p methalox-private golden_vectors -- --ignored
//! Only public values are stored. The ML-KEM seed below is a published test fixture, not a key in use.

use super::*;
use ml_kem::kem::KeyExport;
use ml_kem::{DecapsulationKey, MlKem768};
use std::collections::BTreeMap as Map;

const FIXTURE: &str = include_str!("../tests/golden/private_vectors.txt");

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn bincode_hex<T: Serialize>(v: &T) -> String {
    hex::encode(bincode::serialize(v).expect("serialize"))
}

/// TEST-ONLY recipient key from a fixed seed.
fn recipient_seed() -> Vec<u8> {
    (0u8..64)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect()
}

fn recipient_public_key_hex() -> String {
    let seed: [u8; 64] = recipient_seed().try_into().expect("64-byte seed");
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
    hex::encode(dk.encapsulation_key().to_bytes())
}

const DOMAIN: &str = "bank-a";
const TX_ID: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const RECIPIENT: &str = "bob";

fn payload() -> PrivateTransferPayload {
    let blinding = [0x5au8; 32];
    PrivateTransferPayload {
        protocol_version: PRIVATE_PROTOCOL_VERSION.to_string(),
        domain_id: DOMAIN.to_string(),
        transaction_id: TX_ID.to_string(),
        from: "alice".to_string(),
        to: RECIPIENT.to_string(),
        asset: "XSX".to_string(),
        amount: 4_200,
        blinding_factor: blinding,
        pedersen_amount_commitment: "cd".repeat(32),
        nonce: 7,
        timestamp: 1_800_000_000,
        memo: "golden".to_string(),
        amount_commitment: private_amount_commitment(DOMAIN, TX_ID, "XSX", 4_200, &blinding),
    }
}

fn request() -> PrivateTransferRequest {
    PrivateTransferRequest {
        domain_id: DOMAIN.to_string(),
        from: "alice".to_string(),
        to: RECIPIENT.to_string(),
        asset: "XSX".to_string(),
        amount: 4_200,
        nonce: 7,
        timestamp: 1_800_000_000,
        memo: "golden".to_string(),
        disclosure_readers: vec!["auditor".to_string()],
        signature: vec![0x11; 8],
    }
}

fn envelope() -> PrivateEnvelope {
    let aad = private_aad(DOMAIN, TX_ID, RECIPIENT);
    let ctx = KemPayloadContext {
        domain_id: DOMAIN,
        transaction_id: TX_ID,
        recipient_id: RECIPIENT,
        key_version: 2,
        aad: &aad,
    };
    let plaintext = bincode::serialize(&payload()).expect("payload");
    let sealed = kem_seal_payload_deterministic_for_test_vectors(
        &recipient_public_key_hex(),
        &ctx,
        &plaintext,
        &[0x42u8; 32],
        &[0x24u8; 24],
    )
    .expect("seal");
    PrivateEnvelope {
        recipient_id: RECIPIENT.to_string(),
        kem_ciphertext: sealed.kem_ciphertext,
        key_version: 2,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
    }
}

fn zk_proof() -> ZkBalanceTransferProof {
    ZkBalanceTransferProof {
        transaction_id: TX_ID.to_string(),
        commitments: (0..8)
            .map(|i| format!("{:02x}", 0xa0 + i).repeat(32))
            .collect(),
        proof: vec![0x33; 16],
        bit_length: 64,
    }
}

fn record(env: &PrivateEnvelope) -> PrivateTransferRecord {
    let mut envelopes = BTreeMap::new();
    envelopes.insert(RECIPIENT.to_string(), env.clone());
    envelopes.insert("auditor".to_string(), env.clone());
    PrivateTransferRecord {
        transaction_id: TX_ID.to_string(),
        sender_id: "alice".to_string(),
        recipient_id: RECIPIENT.to_string(),
        asset: "XSX".to_string(),
        amount_commitment: payload().amount_commitment,
        pedersen_amount_commitment: "cd".repeat(32),
        zk_balance_proof: zk_proof(),
        event_hash: "ee".repeat(32),
        envelopes,
    }
}

fn receipt() -> EscrowReceipt {
    EscrowReceipt {
        workflow_id: "wf-1".to_string(),
        source_domain: "bank-a".to_string(),
        destination_domain: "bank-b".to_string(),
        sender_id: "alice".to_string(),
        sender_signing_public_key_hex: "aa".repeat(32),
        sender_authorization_signature: vec![0x01; 4],
        recipient_id: "bob".to_string(),
        asset: "XSX".to_string(),
        amount: 250,
        created_at: 1_800_000_000,
        expires_at: 1_900_000_000,
        phase: EscrowPhase::SourceLocked,
        signer_domain: "bank-a".to_string(),
        signer_public_key_hex: "bb".repeat(32),
        signature: vec![0x02; 4],
    }
}

fn vectors() -> Map<String, String> {
    let mut v = Map::new();
    let env = envelope();
    v.insert(
        "kem_recipient_public_key_sha256".into(),
        sha(&hex::decode(recipient_public_key_hex()).unwrap()),
    );
    v.insert(
        "envelope_kem_ciphertext_sha256".into(),
        sha(&env.kem_ciphertext),
    );
    v.insert(
        "envelope_kem_ciphertext_len".into(),
        env.kem_ciphertext.len().to_string(),
    );
    v.insert("envelope_nonce_hex".into(), hex::encode(&env.nonce));
    v.insert(
        "envelope_ciphertext_hex".into(),
        hex::encode(&env.ciphertext),
    );
    v.insert("envelope_bincode_hex".into(), bincode_hex(&env));
    v.insert(
        "private_aad_hex".into(),
        hex::encode(private_aad(DOMAIN, TX_ID, RECIPIENT)),
    );
    let p = payload();
    v.insert("amount_commitment_hex".into(), p.amount_commitment.clone());
    v.insert("payload_bincode_hex".into(), bincode_hex(&p));
    let r = request();
    v.insert("request_bincode_hex".into(), bincode_hex(&r));
    v.insert(
        "request_signing_bytes_hex".into(),
        hex::encode(r.signing_bytes().unwrap()),
    );
    let rec = record(&env);
    v.insert(
        "record_bincode_sha256".into(),
        sha(&bincode::serialize(&rec).unwrap()),
    );
    let disclosure = PrivateDisclosurePackage {
        transaction_id: TX_ID.to_string(),
        reader_id: "auditor".to_string(),
        envelope: env.clone(),
        zk_balance_proof: zk_proof(),
        amount_commitment: p.amount_commitment.clone(),
        pedersen_amount_commitment: "cd".repeat(32),
        event_hash: "ee".repeat(32),
    };
    v.insert(
        "disclosure_bincode_sha256".into(),
        sha(&bincode::serialize(&disclosure).unwrap()),
    );
    let blob = PrivateStateBlob {
        magic: PRIVATE_STATE_MAGIC,
        nonce: [0x07; 24],
        ciphertext: vec![0x08; 20],
        mac: [0x09; 32],
    };
    v.insert("state_blob_bincode_hex".into(), bincode_hex(&blob));
    v.insert(
        "signing_key_rotation_bytes_hex".into(),
        hex::encode(
            private_signing_key_rotation_bytes(DOMAIN, "alice", &"aa".repeat(32), &"bb".repeat(32))
                .unwrap(),
        ),
    );
    v.insert(
        "escrow_receipt_signing_bytes_hex".into(),
        hex::encode(escrow_receipt_signing_bytes(&receipt()).unwrap()),
    );
    let relay = PrivateRelayRequest {
        protocol_version: PRIVATE_RELAY_PROTOCOL_VERSION.to_string(),
        target_domain_id: "bank-b".to_string(),
        receipt: receipt(),
    };
    v.insert(
        "relay_request_bincode_sha256".into(),
        sha(&bincode::serialize(&relay).unwrap()),
    );
    v
}

fn fixture() -> Map<String, String> {
    FIXTURE
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (k, v) = l.split_once('=').expect("key=value line");
            (k.trim().to_string(), v.trim().to_string())
        })
        .collect()
}

#[test]
fn private_golden_vectors_match() {
    let now = vectors();
    let want = fixture();
    assert_eq!(
        now.keys().collect::<Vec<_>>(),
        want.keys().collect::<Vec<_>>(),
        "vector names differ"
    );
    for (k, v) in &want {
        assert_eq!(now.get(k), Some(v), "vector {k} differs");
    }
}

#[test]
fn private_golden_envelope_opens_to_the_fixed_payload() {
    let env = envelope();
    let secret = MlKemSecret::from_bytes(recipient_seed());
    let opened = decrypt_private_payload_kem(&secret, DOMAIN, TX_ID, &env).expect("open");
    assert_eq!(opened, bincode::serialize(&payload()).unwrap());
    // wrong domain, transaction or recipient binding fails
    assert!(decrypt_private_payload_kem(&secret, "bank-b", TX_ID, &env).is_err());
    assert!(decrypt_private_payload_kem(&secret, DOMAIN, &"22".repeat(32), &env).is_err());
    let mut other = env.clone();
    other.recipient_id = "carol".to_string();
    assert!(decrypt_private_payload_kem(&secret, DOMAIN, TX_ID, &other).is_err());
    // the deterministic sealer reproduces the production format: same inputs, same bytes
    assert_eq!(envelope().ciphertext, env.ciphertext);
}

#[test]
#[ignore = "capture mode"]
fn capture() {
    let out =
        std::env::var("METHALOX_PRIVATE_GOLDEN_OUT").expect("set METHALOX_PRIVATE_GOLDEN_OUT");
    let text: String = vectors()
        .iter()
        .map(|(k, v)| format!("{k}={v}\n"))
        .collect();
    std::fs::write(out, text).unwrap();
}

// יְהֹוָה יִרְאֶה
