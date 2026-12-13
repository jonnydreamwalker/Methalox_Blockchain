// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Compatibility evidence for the ML-DSA-44 backend switch (pqcrypto-mldsa -> RustCrypto ml-dsa).
//!
//! Every signature on the recorded chain and in the golden vectors was made by pqcrypto-mldsa
//! (v13.5.1) and must still verify under ml-dsa. A one-time cross-check run before pqcrypto was
//! removed (300 pqcrypto keypairs: secret key files load, derived public keys match, signatures
//! verify both ways) is recorded in WORKSPACE_STATUS.md.

use super::*;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Signature, VerifyingKey,
    B32,
};

/// Verify a raw (untagged) ML-DSA-44 public key + signature with RustCrypto ml-dsa, empty context.
fn rustcrypto_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(epk) = EncodedVerifyingKey::<MlDsa44>::try_from(pk) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa44>::decode(&epk);
    let Ok(esig) = EncodedSignature::<MlDsa44>::try_from(sig) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa44>::decode(&esig) else {
        return false;
    };
    vk.verify_with_context(msg, &[], &sig)
}

/// The ML-DSA-44 (pk, sig) parts of a tagged account key/signature, if it has one.
fn mldsa_parts(tx: &Transaction) -> Option<(&[u8], &[u8])> {
    match tx.public_key.first()? {
        0x01 | 0x03 => Some((
            &tx.public_key[1..1 + MLDSA44_PUBLIC_KEY_BYTES],
            &tx.signature[1..1 + MLDSA44_SIGNATURE_BYTES],
        )),
        _ => None,
    }
}

fn load_fixture() -> std::collections::BTreeMap<String, String> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn rustcrypto_verifies_golden_pqcrypto_signatures() {
    let f = load_fixture();
    let tx: Transaction =
        bincode::deserialize(&hex::decode(&f["signed_mldsa_tx_bincode_hex"]).unwrap()).unwrap();
    let (pk, sig) = mldsa_parts(&tx).unwrap();
    let msg = tx_signing_bytes(CHAIN_ID, &tx).unwrap();
    assert!(
        rustcrypto_verify(pk, &msg, sig),
        "golden tx signature rejected by ml-dsa"
    );
    let mut bad = msg.clone();
    bad[0] ^= 1;
    assert!(!rustcrypto_verify(pk, &bad, sig));
    let bpk = hex::decode(&f["block_signer_mldsa_pubkey_hex"]).unwrap();
    let bsig = hex::decode(&f["block_fixed_mldsa_signature_hex"]).unwrap();
    let bmsg = MethaloxChain::block_signing_bytes(&f["block_fixed_hash"]);
    assert!(
        rustcrypto_verify(&bpk, &bmsg, &bsig),
        "golden block signature rejected by ml-dsa"
    );
}

#[test]
fn rustcrypto_verifies_every_signature_on_the_recorded_chain() {
    let path = std::env::var("METHALOX_FULL_REPLAY").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/multinode_chain.json"
        )
        .to_string()
    });
    let rec: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let founder = hex::decode(rec["founder_pubkey"].as_str().unwrap()).unwrap();
    let blocks: Vec<Block> = serde_json::from_value(rec["blocks"].clone()).unwrap();
    let founder_vid = validator_id_from_pubkey_hex(rec["founder_pubkey"].as_str().unwrap());
    let (mut txs, mut blks) = (0, 0);
    for b in &blocks {
        for tx in &b.transactions {
            if let Some((pk, sig)) = mldsa_parts(tx) {
                let msg = tx_signing_bytes(CHAIN_ID, tx).unwrap();
                assert!(
                    rustcrypto_verify(pk, &msg, sig),
                    "tx in block {} rejected by ml-dsa",
                    b.index
                );
                txs += 1;
            }
        }
        if b.index > 0 && b.validator == founder_vid {
            let msg = MethaloxChain::block_signing_bytes(&b.hash);
            assert!(
                rustcrypto_verify(&founder, &msg, &b.validator_signature),
                "block {} rejected",
                b.index
            );
            blks += 1;
        }
    }
    assert!(txs > 0 && blks > 0);
    println!("ml-dsa verified {txs} ML-DSA tx signatures and {blks} founder block signatures");
}

#[test]
fn methalox_mldsa44_module_verifies_raw_ml_dsa_signatures_and_sizes_match() {
    let seed = B32::from([42u8; 32]); // fixed test seed, not a key of any account
    let sk = ExpandedSigningKey::<MlDsa44>::from_seed(&seed);
    let vk = sk.verifying_key().encode();
    assert_eq!(vk.len(), MLDSA44_PUBLIC_KEY_BYTES);
    let msg = b"METHALOX-COMPAT-PROBE";
    let sig = sk.sign_deterministic(msg, &[]).unwrap().encode();
    assert_eq!(sig.len(), MLDSA44_SIGNATURE_BYTES);
    let pk = mldsa44::PublicKey::from_bytes(&vk).unwrap();
    let ds = mldsa44::DetachedSignature::from_bytes(&sig).unwrap();
    assert!(mldsa44::verify_detached_signature(&ds, msg, &pk).is_ok());
    assert!(mldsa44::verify_detached_signature(&ds, b"other", &pk).is_err());
}

// יְהֹוָה יִרְאֶה
