// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Golden test vectors: byte-exact wire, hash, address, genesis and signature checks.
//!
//! The fixture tests/golden/vectors.json was captured from the unmodified v13.5.1 source
//! (see tests/golden/PROVENANCE.md). Every refactor step must keep these vectors identical.
//! Capture mode (only ever run against the reference source):
//!   METHALOX_GOLDEN_OUT=/path/vectors.json cargo test golden_vectors::capture -- --ignored
//! Signed vectors use throwaway keys generated at capture time; only PUBLIC keys and
//! signatures are stored. No secret key is ever written.

use super::*;
use std::collections::BTreeMap as Map;

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn founder_tagged_key() -> Vec<u8> {
    let mut k = vec![0x01u8];
    k.extend(hex::decode(FOUNDER_ADDRESS).expect("founder hex"));
    k
}

fn fixed_tx(kind: TransactionKind) -> Transaction {
    let public_key = founder_tagged_key();
    Transaction {
        from: account_address(&public_key),
        public_key,
        to: "ab".repeat(32),
        amount: 123_456_789,
        kind,
        signature: vec![7u8; 2421],
        timestamp: 1_700_000_123,
        nonce: 5,
        commitment: "c0ffee".to_string(),
        blinding_factor: 9,
        asset: "XSX".to_string(),
    }
}

fn fixed_block() -> Block {
    let mut fees = BTreeMap::new();
    fees.insert("XSX".to_string(), 123_456u64);
    Block {
        index: 7,
        timestamp: 1_700_000_500,
        transactions: vec![
            fixed_tx(TransactionKind::Transfer),
            fixed_tx(TransactionKind::Stake {
                amount: 42,
                vrf_pubkey: vec![1, 2, 3],
            }),
        ],
        prev_hash: "cd".repeat(32),
        hash: String::new(),
        validator_signature: vec![9u8; 16],
        validator: "ef".repeat(32),
        fees_collected: fees,
        vrf_proof: vec![4, 5],
        vrf_output: vec![6],
    }
}

/// Deterministic vectors: recomputed from fixed inputs on every run.
fn deterministic_vectors() -> Map<String, String> {
    let mut v = Map::new();
    let transfer = fixed_tx(TransactionKind::Transfer);
    let stake = fixed_tx(TransactionKind::Stake {
        amount: 42,
        vrf_pubkey: vec![1, 2, 3],
    });
    v.insert(
        "tx_transfer_bincode_sha256".into(),
        sha(&bincode::serialize(&transfer).unwrap()),
    );
    v.insert(
        "tx_transfer_bincode_len".into(),
        bincode::serialize(&transfer).unwrap().len().to_string(),
    );
    v.insert(
        "tx_transfer_bincode_prefix_hex".into(),
        hex::encode(&bincode::serialize(&transfer).unwrap()[..96]),
    );
    let sb = tx_signing_bytes(CHAIN_ID, &transfer).unwrap();
    v.insert("tx_transfer_signing_bytes_sha256".into(), sha(&sb));
    v.insert(
        "tx_transfer_secp256k1_digest".into(),
        hex::encode(secp256k1_tx_digest(&sb)),
    );
    v.insert(
        "tx_stake_bincode_sha256".into(),
        sha(&bincode::serialize(&stake).unwrap()),
    );
    v.insert(
        "tx_stake_signing_bytes_sha256".into(),
        sha(&tx_signing_bytes(CHAIN_ID, &stake).unwrap()),
    );
    v.insert(
        "founder_address".into(),
        validator_id_from_pubkey_hex(FOUNDER_ADDRESS),
    );
    v.insert(
        "founder_address_from_tagged_key".into(),
        account_address(&founder_tagged_key()),
    );
    let chain = MethaloxChain::new_with_founder(String::new(), FOUNDER_ADDRESS.to_string());
    let genesis = chain.store.blocks[0].clone();
    v.insert("genesis_hash".into(), genesis.hash.clone());
    v.insert(
        "genesis_recomputed_hash".into(),
        MethaloxChain::hash_block(&genesis),
    );
    v.insert(
        "genesis_bincode_sha256".into(),
        sha(&bincode::serialize(&genesis).unwrap()),
    );
    v.insert("genesis_fingerprint".into(), chain.genesis_fingerprint());
    let block = fixed_block();
    v.insert("block_fixed_hash".into(), MethaloxChain::hash_block(&block));
    v.insert(
        "block_fixed_bincode_sha256".into(),
        sha(&bincode::serialize(&block).unwrap()),
    );
    v.insert(
        "block_signing_bytes_hex".into(),
        hex::encode(MethaloxChain::block_signing_bytes(
            &MethaloxChain::hash_block(&block),
        )),
    );
    let sync = SyncMessage::BlocksResponse {
        blocks: vec![block.clone()],
    };
    v.insert(
        "sync_blocks_response_bincode_sha256".into(),
        sha(&bincode::serialize(&sync).unwrap()),
    );
    v.insert(
        "sync_locator_bincode_hex".into(),
        hex::encode(
            bincode::serialize(&SyncMessage::RequestBlocksLocator {
                locators: vec!["aa".into(), "bb".into()],
            })
            .unwrap(),
        ),
    );
    v.insert(
        "tx_fee_123456789".into(),
        tx_fee(&transfer).unwrap().to_string(),
    );
    v
}

fn load_fixture() -> Map<String, String> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/vectors.json");
    let text = std::fs::read_to_string(path).expect("golden fixture tests/golden/vectors.json");
    serde_json::from_str(&text).expect("golden fixture json")
}

#[test]
fn deterministic_vectors_match_v13_5_1() {
    let fixture = load_fixture();
    let now = deterministic_vectors();
    for (k, val) in &now {
        assert_eq!(fixture.get(k), Some(val), "golden vector {k} changed");
    }
    assert_eq!(now["genesis_hash"], now["genesis_recomputed_hash"]);
    assert_eq!(
        now["founder_address"],
        now["founder_address_from_tagged_key"]
    );
}

#[test]
fn captured_signatures_still_verify() {
    let f = load_fixture();
    for key in [
        "signed_mldsa_tx_bincode_hex",
        "signed_secp256k1_tx_bincode_hex",
    ] {
        let bytes = hex::decode(&f[key]).unwrap();
        let tx: Transaction = bincode::deserialize(&bytes).unwrap();
        assert_eq!(
            bincode::serialize(&tx).unwrap(),
            bytes,
            "{key}: re-encoding is not byte-identical"
        );
        verify_tx_stateless(&tx).unwrap_or_else(|e| panic!("{key} no longer verifies: {e}"));
        let mut bad = tx.clone();
        bad.amount += 1;
        assert!(
            verify_tx_stateless(&bad).is_err(),
            "{key}: tampered tx verified"
        );
    }
    let pk =
        mldsa44::PublicKey::from_bytes(&hex::decode(&f["block_signer_mldsa_pubkey_hex"]).unwrap())
            .unwrap();
    let sig = mldsa44::DetachedSignature::from_bytes(
        &hex::decode(&f["block_fixed_mldsa_signature_hex"]).unwrap(),
    )
    .unwrap();
    let msg = MethaloxChain::block_signing_bytes(&f["block_fixed_hash"]);
    assert!(mldsa44::verify_detached_signature(&sig, &msg, &pk).is_ok());
    let wrong = MethaloxChain::block_signing_bytes(&f["genesis_hash"]);
    assert!(mldsa44::verify_detached_signature(&sig, &wrong, &pk).is_err());
}

#[test]
#[ignore = "capture mode: run only against the reference v13.5.1 source"]
fn capture() {
    let out = std::env::var("METHALOX_GOLDEN_OUT").expect("set METHALOX_GOLDEN_OUT");
    let mut v = deterministic_vectors();
    // ML-DSA-44 account (throwaway; secret dropped at end of scope, never written).
    let (pk, sk) = mldsa44::keypair();
    let key = AccountKey::mldsa44(pk);
    let signer = AccountSigner {
        key,
        mldsa_secret: Some(sk.clone()),
        secp_secret: None,
    };
    let mut tx = new_account_transaction(
        &key,
        &"ab".repeat(32),
        1_000,
        TransactionKind::Transfer,
        "XSX",
        3,
    );
    sign_transaction(&mut tx, &signer, None).unwrap();
    v.insert(
        "signed_mldsa_tx_bincode_hex".into(),
        hex::encode(bincode::serialize(&tx).unwrap()),
    );
    let block_hash = MethaloxChain::hash_block(&fixed_block());
    v.insert(
        "block_signer_mldsa_pubkey_hex".into(),
        hex::encode(pk.as_bytes()),
    );
    v.insert(
        "block_fixed_mldsa_signature_hex".into(),
        hex::encode(MethaloxChain::sign_block_hash(
            &block_hash,
            &MlDsaSigner::from(sk),
        )),
    );
    // secp256k1 account (throwaway).
    let ssk = generate_secp256k1_secret();
    let spk = secp256k1::PublicKey::from_secret_key(secp256k1::SECP256K1, &ssk);
    let skey = AccountKey {
        scheme: SigningScheme::Secp256k1,
        mldsa: None,
        secp: Some(spk),
    };
    let ssigner = AccountSigner {
        key: skey,
        mldsa_secret: None,
        secp_secret: Some(ssk),
    };
    let mut stx = new_account_transaction(
        &skey,
        &"ab".repeat(32),
        2_000,
        TransactionKind::Transfer,
        "XSX",
        1,
    );
    sign_transaction(&mut stx, &ssigner, None).unwrap();
    v.insert(
        "signed_secp256k1_tx_bincode_hex".into(),
        hex::encode(bincode::serialize(&stx).unwrap()),
    );
    std::fs::write(&out, serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

/// A chain recorded from node A of the 3-node simulation (public blocks + founder PUBLIC key).
#[derive(Deserialize)]
struct RecordedChain {
    founder_pubkey: String,
    height: u64,
    blocks: Vec<Block>,
}

fn load_recorded_chain() -> RecordedChain {
    // The committed fixture is blocks 0..=80 of the recorded run (ML-DSA-44, secp256k1 and dual
    // transfers). METHALOX_FULL_REPLAY may point at the full recording (anchor + stake blocks).
    let path = std::env::var("METHALOX_FULL_REPLAY").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/multinode_chain.json"
        )
        .to_string()
    });
    let text =
        std::fs::read_to_string(&path).expect("recorded chain tests/golden/multinode_chain.json");
    serde_json::from_str(&text).expect("recorded chain json")
}

#[test]
fn replay_recorded_multinode_chain_from_block_0() {
    let rec = load_recorded_chain();
    assert_eq!(
        rec.blocks.len() as u64,
        rec.height + 1,
        "recording must cover 0..=height"
    );
    assert!(rec.height >= 10, "recording too short to be meaningful");
    for b in &rec.blocks {
        assert_eq!(
            MethaloxChain::hash_block(b),
            b.hash,
            "block {} hash is not byte-identical",
            b.index
        );
    }
    let base = MethaloxChain::new_with_founder(String::new(), rec.founder_pubkey.clone());
    assert_eq!(
        base.store.blocks[0].hash, rec.blocks[0].hash,
        "genesis differs"
    );
    let replayed = base
        .replay_from_blocks(rec.blocks.clone())
        .expect("replay must accept every recorded block from genesis");
    assert_eq!(replayed.height(), rec.height);
    assert_eq!(
        replayed.store.blocks.last().unwrap().hash,
        rec.blocks.last().unwrap().hash
    );
    assert!(
        replayed
            .store
            .blocks
            .iter()
            .any(|b| !b.transactions.is_empty()),
        "recording has no transactions"
    );
}

#[test]
fn replay_rejects_a_tampered_recorded_chain() {
    let rec = load_recorded_chain();
    let mut blocks = rec.blocks.clone();
    let i = blocks
        .iter()
        .position(|b| !b.transactions.is_empty())
        .expect("a block with transactions");
    blocks[i].transactions[0].amount += 1;
    let base = MethaloxChain::new_with_founder(String::new(), rec.founder_pubkey);
    assert!(base.replay_from_blocks(blocks).is_none());
}

/// Escrow authorization bytes captured from v13.5.1 (positional-argument version) before the
/// arguments were grouped into EscrowAuthorization.
#[test]
fn escrow_authorization_bytes_match_v13_5_1() {
    let auth = EscrowAuthorization {
        source_domain: "bank-a",
        workflow_id: "wf-1",
        destination_domain: "bank-b",
        sender_id: "alice",
        recipient_id: "bob",
        asset: "XSX",
        amount: 250,
        expires_at: 1_900_000_000,
    };
    assert_eq!(hex::encode(escrow_authorization_signing_bytes(&auth).unwrap()), "20000000000000004d455448414c4f585f455343524f575f415554484f52495a4154494f4e5f5631060000000000000062616e6b2d61040000000000000077662d31060000000000000062616e6b2d620500000000000000616c6963650300000000000000626f620300000000000000585358fa0000000000000000b33f7100000000");
}

// יְהֹוָה יִרְאֶה
