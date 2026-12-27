// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. Licensed under BUSL-1.1 (see LICENSE).
//! Phase 2c gate tests, golden vectors, failure-mode tests, and property tests.

use methalox_cert::{
    cert_empty_leaf_hash, commit_contribution, fold_merkle_path, hash_merkle_node, hash_tx_leaf,
    prune_with_snapshot, replay_from_genesis, replay_from_snapshot, step_state_root, AlgSuiteId,
    CertError, DemiurgeState, DrawOutcome, DualHash, EpochSnapshot, LampCommitment, LampId,
    LampReveal, MerkleStep, ObjectKind, OutsidePrintDraw, OutsidePrintReceipt, PrefixedObject,
    SevenCertificate, SnapshotAnchor, SnapshotVerifier, TaggedDualHash, TxToCertInclusionProof,
    WitnessedDemiurgeRef, ALL_LAMPS_MASK, CERT_MERKLE_DEPTH, DEMIURGES_PER_CERT,
    DEMIURGE_MERKLE_DEPTH, DUAL_HASH_BYTES, LAMP_COUNT, TOTAL_INCLUSION_STEPS,
};
use proptest::prelude::*;

fn make_demiurge(id: u64, tag: u8) -> WitnessedDemiurgeRef {
    WitnessedDemiurgeRef::witnessed(
        id,
        DualHash::hash_domain(b"TEST-DEMIURGE-ROOT", &[tag, (id & 0xff) as u8]),
        DualHash::hash_domain(b"TEST-WITNESS-ATT", &[tag, ((id >> 8) & 0xff) as u8]),
    )
}

fn make_seven(start_id: u64, tag: u8) -> Vec<WitnessedDemiurgeRef> {
    (0..7u64)
        .map(|i| make_demiurge(start_id + i, tag))
        .collect()
}

fn make_contrib(lamp: LampId, seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed
            .wrapping_mul(31)
            .wrapping_add(lamp.number() * 17)
            .wrapping_add(i as u8);
    }
    out
}

/// Deterministic test-only verifier: accepts signatures matching `DualHash::hash_domain(b"TEST-SIG", signing_bytes)`.
/// No signing key material exists anywhere in this crate.
struct TestDigestVerifier;

impl SnapshotVerifier for TestDigestVerifier {
    fn verify(
        &self,
        _alg_suite: AlgSuiteId,
        signer_pubkey_hash: &DualHash,
        signing_bytes: &[u8],
        signature: &[u8],
    ) -> bool {
        let expected = DualHash::hash_parts(
            b"TEST-SNAPSHOT-SIG",
            &[&signer_pubkey_hash.to_bytes(), signing_bytes],
        );
        signature == expected.to_bytes().as_slice()
    }
}

fn test_sign(pubkey_hash: &DualHash, signing_bytes: &[u8]) -> Vec<u8> {
    DualHash::hash_parts(
        b"TEST-SNAPSHOT-SIG",
        &[&pubkey_hash.to_bytes(), signing_bytes],
    )
    .to_bytes()
    .to_vec()
}

// ---------------------------------------------------------------------------
// Named Phase 2c gate tests (docs/PHASED_PLAN.md)
// ---------------------------------------------------------------------------

#[test]
fn alg_suite_id_roundtrips_and_rejects_unknown() {
    for suite in AlgSuiteId::ALL {
        let raw = suite.to_u16();
        let bytes = suite.as_bytes();
        assert_eq!(AlgSuiteId::from_u16(raw).unwrap(), suite);
        assert_eq!(AlgSuiteId::from_bytes(bytes).unwrap(), suite);
        assert_eq!(AlgSuiteId::decode_exact(&bytes).unwrap(), suite);

        let payload = b"phase2c-payload";
        let prefixed = suite.encode_prefixed(payload);
        let (decoded, rest) = AlgSuiteId::decode_prefix(&prefixed).unwrap();
        assert_eq!(decoded, suite);
        assert_eq!(rest, payload);

        for kind in [
            ObjectKind::Address,
            ObjectKind::Signature,
            ObjectKind::Capsule,
            ObjectKind::Proof,
        ] {
            let obj = PrefixedObject::new(suite, kind, payload.to_vec()).unwrap();
            let enc = obj.encode().unwrap();
            assert_eq!(PrefixedObject::decode(&enc).unwrap(), obj);
        }
    }

    // Legacy SigningScheme tags 0x01..=0x03 map cleanly; unknown tag rejected.
    assert_eq!(
        AlgSuiteId::from_legacy_signing_tag(0x01).unwrap(),
        AlgSuiteId::V1MlDsa44DualHash
    );
    assert_eq!(
        AlgSuiteId::from_legacy_signing_tag(0x02).unwrap(),
        AlgSuiteId::V1Secp256k1DualHash
    );
    assert_eq!(
        AlgSuiteId::from_legacy_signing_tag(0x03).unwrap(),
        AlgSuiteId::V1DualSigDualHash
    );
    assert!(AlgSuiteId::from_legacy_signing_tag(0x00).is_err());
    assert!(AlgSuiteId::from_legacy_signing_tag(0x04).is_err());

    // Classical-only check.
    assert!(AlgSuiteId::V1Secp256k1DualHash.is_classical_only());
    assert!(!AlgSuiteId::V1MlDsa44DualHash.is_classical_only());
    assert!(!AlgSuiteId::V1SlhDsaDualHash.is_classical_only());

    // Reject unknown IDs, truncated input, and trailing bytes.
    for unknown in [0x0000u16, 0x0100, 0x0105, 0x010f, 0x01ff, 0x0201, 0xffff] {
        assert_eq!(
            AlgSuiteId::from_u16(unknown),
            Err(CertError::UnknownAlgSuite(unknown))
        );
        assert_eq!(
            AlgSuiteId::decode_exact(&unknown.to_be_bytes()),
            Err(CertError::UnknownAlgSuite(unknown))
        );
    }
    assert_eq!(AlgSuiteId::decode_exact(&[]), Err(CertError::Truncated));
    assert_eq!(AlgSuiteId::decode_exact(&[0x01]), Err(CertError::Truncated));
    assert_eq!(
        AlgSuiteId::decode_exact(&[0x01, 0x01, 0x00]),
        Err(CertError::TrailingBytes)
    );
    assert_eq!(
        AlgSuiteId::decode_prefix(&[0x01]),
        Err(CertError::Truncated)
    );

    // PrefixedObject rejects unknown kind and trailing bytes.
    let mut bad_kind = PrefixedObject::new(
        AlgSuiteId::V1MlDsa44DualHash,
        ObjectKind::Proof,
        b"x".to_vec(),
    )
    .unwrap()
    .encode()
    .unwrap();
    bad_kind[2] = 0x99;
    assert_eq!(
        PrefixedObject::decode(&bad_kind),
        Err(CertError::UnknownObjectKind(0x99))
    );
    let mut trailing = PrefixedObject::new(
        AlgSuiteId::V1MlDsa44DualHash,
        ObjectKind::Address,
        b"addr".to_vec(),
    )
    .unwrap()
    .encode()
    .unwrap();
    trailing.push(0x42);
    assert_eq!(
        PrefixedObject::decode(&trailing),
        Err(CertError::TrailingBytes)
    );
}

#[test]
fn dual_hash_golden_vectors() {
    // Standard FIPS 180-4 / FIPS 202 raw vectors for "" and "abc".
    let empty_raw = DualHash::hash_raw(b"");
    assert_eq!(
        hex::encode(empty_raw.sha256),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex::encode(empty_raw.sha3_256),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );

    let abc_raw = DualHash::hash_raw(b"abc");
    assert_eq!(
        hex::encode(abc_raw.sha256),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex::encode(abc_raw.sha3_256),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );

    // Domain-separated header and state-root golden vectors (cross-checked via Python hashlib).
    let hdr = DualHash::hash_header(b"methalox-phase2c-header-v1");
    assert_eq!(
        hex::encode(hdr.sha256),
        "a4cf8cc43350e47161b5e18509721554d519c1306b1b84d1a531631cfd040c0a"
    );
    assert_eq!(
        hex::encode(hdr.sha3_256),
        "e0bd1a2d468115ae7773348273cfabdceb209997b87075abe66ae982ffffaca8"
    );
    assert!(hdr.verify_domain(methalox_cert::DOMAIN_HEADER, b"methalox-phase2c-header-v1"));
    assert!(!hdr.verify_domain(
        methalox_cert::DOMAIN_STATE_ROOT,
        b"methalox-phase2c-header-v1"
    ));

    let st = DualHash::hash_state_root(b"methalox-phase2c-state-v1");
    assert_eq!(
        hex::encode(st.sha256),
        "ed222f9513fbf6c04f5540546047d378bcfd240d10bc786a707dcf75950d43b5"
    );
    assert_eq!(
        hex::encode(st.sha3_256),
        "1f92426bbd2b25ded87405ee52b8054590ea1707d94321fed1bd9ec5fffb61e2"
    );

    // Boundary-shift collision resistance: ("ab", "c") != ("a", "bc").
    assert_ne!(
        DualHash::hash_domain(b"ab", b"c"),
        DualHash::hash_domain(b"a", b"bc")
    );
    assert_ne!(
        DualHash::hash_parts(b"D", &[b"ab", b"c"]),
        DualHash::hash_parts(b"D", &[b"a", b"bc"])
    );

    // Round-trip bytes, hex, and TaggedDualHash.
    assert_eq!(DualHash::from_bytes(&hdr.to_bytes()).unwrap(), hdr);
    assert_eq!(DualHash::from_hex(&hdr.to_hex()).unwrap(), hdr);
    assert!(DualHash::from_bytes(&[0u8; DUAL_HASH_BYTES - 1]).is_err());
    assert!(DualHash::from_bytes(&[0u8; DUAL_HASH_BYTES + 1]).is_err());
    assert!(DualHash::from_hex("zz").is_err());

    let tagged = TaggedDualHash {
        suite: AlgSuiteId::V1SlhDsaDualHash,
        digest: hdr,
    };
    let enc = tagged.encode();
    assert_eq!(enc.len(), 2 + DUAL_HASH_BYTES);
    assert_eq!(TaggedDualHash::decode(&enc).unwrap(), tagged);
    let mut enc_extra = enc.clone();
    enc_extra.push(0);
    assert_eq!(
        TaggedDualHash::decode(&enc_extra),
        Err(CertError::TrailingBytes)
    );
}

#[test]
fn certificate_covers_exactly_seven_witnessed_demiurges() {
    // Reject every count != 7.
    for count in [0usize, 1, 2, 6, 8, 14] {
        let list: Vec<_> = (0..count).map(|i| make_demiurge(i as u64, 1)).collect();
        assert_eq!(
            SevenCertificate::build(AlgSuiteId::V1MlDsa44DualHash, 0, DualHash::ZERO, list),
            Err(CertError::InvalidDemiurgeCount(count))
        );
    }

    // Reject any Demiurge not in WITNESSED state.
    for bad_state in [
        DemiurgeState::Draft,
        DemiurgeState::Sealed,
        DemiurgeState::Crowned,
    ] {
        let mut d = make_seven(100, 2);
        d[3].state = bad_state;
        assert_eq!(
            SevenCertificate::build(AlgSuiteId::V1MlDsa44DualHash, 0, DualHash::ZERO, d),
            Err(CertError::DemiurgeNotWitnessed {
                demiurge_id: 103,
                state_tag: bad_state.tag(),
            })
        );
    }

    // Reject duplicate and non-ascending Demiurge IDs.
    let mut dup = make_seven(10, 3);
    dup[5].demiurge_id = dup[4].demiurge_id;
    assert_eq!(
        SevenCertificate::build(AlgSuiteId::V1MlDsa44DualHash, 0, DualHash::ZERO, dup),
        Err(CertError::DemiurgeIdsNotStrictlyAscending)
    );
    let mut desc = make_seven(10, 3);
    desc.swap(1, 2);
    assert_eq!(
        SevenCertificate::build(AlgSuiteId::V1MlDsa44DualHash, 0, DualHash::ZERO, desc),
        Err(CertError::DemiurgeIdsNotStrictlyAscending)
    );

    // Genesis rule and linked certificate chain.
    let nonzero = DualHash::hash_domain(b"NZ", b"1");
    assert_eq!(
        SevenCertificate::build(AlgSuiteId::V1MlDsa44DualHash, 0, nonzero, make_seven(1, 4)),
        Err(CertError::GenesisMustHaveZeroPrevHash)
    );
    assert_eq!(
        SevenCertificate::build(
            AlgSuiteId::V1MlDsa44DualHash,
            1,
            DualHash::ZERO,
            make_seven(8, 5)
        ),
        Err(CertError::NonGenesisZeroPrevHash)
    );

    let cert0 = SevenCertificate::build(
        AlgSuiteId::V1MlDsa44DualHash,
        0,
        DualHash::ZERO,
        make_seven(1, 4),
    )
    .unwrap();
    assert_eq!(cert0.demiurges.len(), DEMIURGES_PER_CERT);
    cert0.verify_link(None).unwrap();

    let cert1 = cert0
        .link_next(AlgSuiteId::V1MlDsa44DualHash, make_seven(8, 5))
        .unwrap();
    cert1.verify_link(Some(&cert0)).unwrap();
    assert_eq!(
        cert1.verify_link(None),
        Err(CertError::BrokenCertificateLink)
    );

    // Attach receipt bound to body_hash; body_hash stays unchanged!
    let body_before = cert0.body_hash();
    let mut cert0_printed = cert0.clone();
    let receipt = OutsidePrintReceipt::new(
        LampId::Btc,
        true,
        b"btc-tx:0001".to_vec(),
        880_000,
        body_before,
    )
    .unwrap();
    cert0_printed.add_receipt(receipt).unwrap();
    assert_eq!(cert0_printed.body_hash(), body_before);
    assert_ne!(
        cert0_printed.record_hash().unwrap(),
        cert0.record_hash().unwrap()
    );

    // Wrong receipt hash rejected.
    let bad_receipt = OutsidePrintReceipt::new(
        LampId::Eth,
        false,
        b"eth-tx:0002".to_vec(),
        21_000_000,
        nonzero,
    )
    .unwrap();
    assert_eq!(
        cert0_printed.add_receipt(bad_receipt),
        Err(CertError::ReceiptCertHashMismatch)
    );

    // Canonical encode/decode round-trip and tamper rejection.
    let enc = cert0_printed.encode().unwrap();
    let dec = SevenCertificate::decode(&enc).unwrap();
    assert_eq!(dec, cert0_printed);

    let mut tampered = enc.clone();
    let last_root_byte = 4 + 1 + 2 + 8 + DUAL_HASH_BYTES + 1 + 7 * (8 + DUAL_HASH_BYTES * 2 + 1);
    tampered[last_root_byte] ^= 0x01;
    assert_eq!(
        SevenCertificate::decode(&tampered),
        Err(CertError::MerkleRootMismatch)
    );

    // Trailing byte and bad magic rejected.
    let mut with_tail = enc.clone();
    with_tail.push(0xff);
    assert_eq!(
        SevenCertificate::decode(&with_tail),
        Err(CertError::TrailingBytes)
    );
    let mut bad_magic = enc;
    bad_magic[0] = b'X';
    assert_eq!(
        SevenCertificate::decode(&bad_magic),
        Err(CertError::BadMagic)
    );
}

#[test]
fn certificate_never_reaggregates_transactions() {
    // A Seven-Certificate carries ONLY 7 WitnessedDemiurgeRef entries (id + root + witness hash +
    // state tag) plus optional print receipts. Its encoded size without receipts is strictly
    // constant regardless of how many transactions each Demiurge committed inside its root.
    let cert_small = SevenCertificate::build(
        AlgSuiteId::V1MlDsa44DualHash,
        0,
        DualHash::ZERO,
        (0..7u64)
            .map(|i| {
                WitnessedDemiurgeRef::witnessed(
                    i + 1,
                    DualHash::hash_domain(b"TX-COUNT", b"1-tx"),
                    DualHash::hash_domain(b"WITNESS", &[i as u8]),
                )
            })
            .collect(),
    )
    .unwrap();

    let cert_huge = SevenCertificate::build(
        AlgSuiteId::V1MlDsa44DualHash,
        0,
        DualHash::ZERO,
        (0..7u64)
            .map(|i| {
                WitnessedDemiurgeRef::witnessed(
                    i + 1,
                    DualHash::hash_domain(b"TX-COUNT", b"144000-txs"),
                    DualHash::hash_domain(b"WITNESS", &[i as u8]),
                )
            })
            .collect(),
    )
    .unwrap();

    let expected_body_len = 4 // magic
        + 1 // version
        + 2 // AlgSuiteId
        + 8 // cert_index
        + DUAL_HASH_BYTES // prev_cert_hash
        + 1 // count (= 7)
        + 7 * (8 + DUAL_HASH_BYTES * 2 + 1) // 7 refs
        + DUAL_HASH_BYTES // demiurge_merkle_root
        + 1; // receipt count (= 0)

    let enc_small = cert_small.encode().unwrap();
    let enc_huge = cert_huge.encode().unwrap();
    assert_eq!(enc_small.len(), expected_body_len);
    assert_eq!(enc_huge.len(), expected_body_len);
    assert_eq!(enc_small.len(), enc_huge.len());

    // Empty pad leaf is fixed and deterministic for the 8th slot of the 7-leaf tree.
    assert_eq!(cert_empty_leaf_hash(), cert_empty_leaf_hash());
}

#[test]
fn inclusion_path_is_about_18_plus_3_steps() {
    assert_eq!(DEMIURGE_MERKLE_DEPTH, 18);
    assert_eq!(CERT_MERKLE_DEPTH, 3);
    assert_eq!(TOTAL_INCLUSION_STEPS, 21);

    let tx_hash = DualHash::hash_domain(b"TX", b"sample-transaction-42");
    let mut cur = hash_tx_leaf(&tx_hash);
    let mut tx_path = Vec::with_capacity(DEMIURGE_MERKLE_DEPTH);
    for level in 0..DEMIURGE_MERKLE_DEPTH {
        let sibling = DualHash::hash_domain(b"SIB", &[level as u8]);
        let sibling_is_left = (level & 1) == 1;
        cur = if sibling_is_left {
            hash_merkle_node(&sibling, &cur)
        } else {
            hash_merkle_node(&cur, &sibling)
        };
        tx_path.push(MerkleStep {
            sibling,
            sibling_is_left,
        });
    }
    let demiurge_root = cur;

    // Place that Demiurge at every possible slot 0..7 and verify exact 18 + 3 = 21 steps.
    for target_slot in 0..DEMIURGES_PER_CERT {
        let mut demiurges = make_seven(1000, 9);
        demiurges[target_slot] = WitnessedDemiurgeRef::witnessed(
            1000 + target_slot as u64,
            demiurge_root,
            DualHash::hash_domain(b"WIT", &[target_slot as u8]),
        );
        let cert =
            SevenCertificate::build(AlgSuiteId::V1MlDsa44DualHash, 0, DualHash::ZERO, demiurges)
                .unwrap();

        let demiurge_path = cert.prove_demiurge(target_slot).unwrap();
        assert_eq!(demiurge_path.len(), CERT_MERKLE_DEPTH);

        let proof = TxToCertInclusionProof {
            tx_hash,
            tx_path: tx_path.clone(),
            demiurge_index: target_slot as u8,
            demiurge_path,
        };
        assert_eq!(proof.tx_path.len(), 18);
        assert_eq!(proof.demiurge_path.len(), 3);
        assert_eq!(proof.total_steps(), 21);

        cert.verify_tx_inclusion(&proof).unwrap();

        // Canonical encode/decode round-trip.
        let enc = proof.encode().unwrap();
        assert_eq!(TxToCertInclusionProof::decode(&enc).unwrap(), proof);

        // Wrong tx_path length (17 or 19) rejected.
        let mut short_tx = proof.clone();
        short_tx.tx_path.pop();
        assert_eq!(
            cert.verify_tx_inclusion(&short_tx),
            Err(CertError::InvalidTxPathLength {
                expected: 18,
                actual: 17,
            })
        );
        assert!(short_tx.encode().is_err());

        let mut long_tx = proof.clone();
        long_tx.tx_path.push(MerkleStep {
            sibling: DualHash::ZERO,
            sibling_is_left: false,
        });
        assert_eq!(
            cert.verify_tx_inclusion(&long_tx),
            Err(CertError::InvalidTxPathLength {
                expected: 18,
                actual: 19,
            })
        );

        // Wrong demiurge_path length (2 or 4) rejected.
        let mut short_cert = proof.clone();
        short_cert.demiurge_path.pop();
        assert_eq!(
            cert.verify_tx_inclusion(&short_cert),
            Err(CertError::InvalidCertPathLength {
                expected: 3,
                actual: 2,
            })
        );

        // Flipping a sibling breaks verification.
        let mut bad_sib = proof.clone();
        bad_sib.tx_path[7].sibling.sha256[0] ^= 0x80;
        assert_eq!(
            cert.verify_tx_inclusion(&bad_sib),
            Err(CertError::InclusionProofMismatch)
        );
    }

    // Sanity check fold_merkle_path helper agrees with manual root.
    let manual = fold_merkle_path(hash_tx_leaf(&tx_hash), &tx_path);
    assert_eq!(manual, demiurge_root);
}

#[test]
fn epoch_snapshot_prune_then_replay_matches() {
    let initial_state = DualHash::hash_state_root(b"genesis-state-root");
    let supply: u128 = 21_000_000_000;

    // Build 6 linked Seven-Certificates (indices 0..=5).
    let mut certs = Vec::new();
    let c0 = SevenCertificate::build(
        AlgSuiteId::V1MlDsa44DualHash,
        0,
        DualHash::ZERO,
        make_seven(1, 1),
    )
    .unwrap();
    certs.push(c0);
    for i in 1..6u64 {
        let next = certs
            .last()
            .unwrap()
            .link_next(
                AlgSuiteId::V1MlDsa44DualHash,
                make_seven(1 + i * 7, (i + 1) as u8),
            )
            .unwrap();
        certs.push(next);
    }

    // Full replay from genesis.
    let full = replay_from_genesis(initial_state, supply, &certs).unwrap();

    // Snapshot at cert_index = 2.
    let snap_prefix = replay_from_genesis(initial_state, supply, &certs[..=2]).unwrap();
    assert_eq!(
        snap_prefix.state_root,
        certs[..=2]
            .iter()
            .fold(initial_state, |acc, c| step_state_root(&acc, c))
    );

    let signer_pk_hash = DualHash::hash_domain(b"SNAP-SIGNER", b"council-key-1");
    let unsigned = EpochSnapshot::unsigned(
        AlgSuiteId::V1MlDsa44DualHash,
        SnapshotAnchor {
            epoch: 1,
            height: 300,
            cert_index: snap_prefix.last_cert_index,
            last_cert_hash: snap_prefix.last_cert_hash,
            state_root: snap_prefix.state_root,
            total_supply: supply,
        },
        signer_pk_hash,
    );
    let sig = test_sign(&signer_pk_hash, &unsigned.signing_bytes());
    let snapshot = unsigned.with_signature(sig).unwrap();

    // Encode/decode round-trip.
    let enc = snapshot.encode().unwrap();
    let decoded_snap = EpochSnapshot::decode(&enc).unwrap();
    assert_eq!(decoded_snap, snapshot);

    let verifier = TestDigestVerifier;
    let tail =
        prune_with_snapshot(&certs, initial_state, supply, &decoded_snap, &verifier).unwrap();
    assert_eq!(tail.len(), 3); // certs 3, 4, 5

    let replayed = replay_from_snapshot(&decoded_snap, &verifier, &tail).unwrap();
    assert_eq!(replayed, full);

    // Tampered signature refuses both prune and replay.
    let mut bad_snap = decoded_snap.clone();
    bad_snap.signature[0] ^= 0xff;
    assert_eq!(
        prune_with_snapshot(&certs, initial_state, supply, &bad_snap, &verifier),
        Err(CertError::SnapshotSignatureInvalid)
    );
    assert_eq!(
        replay_from_snapshot(&bad_snap, &verifier, &tail),
        Err(CertError::SnapshotSignatureInvalid)
    );

    // Wrong anchor refuses prune.
    let bad_anchor = EpochSnapshot::unsigned(
        AlgSuiteId::V1MlDsa44DualHash,
        SnapshotAnchor {
            epoch: 1,
            height: 300,
            cert_index: 2,
            last_cert_hash: DualHash::hash_domain(b"WRONG", b"hash"),
            state_root: snap_prefix.state_root,
            total_supply: supply,
        },
        signer_pk_hash,
    );
    let bad_anchor_sig = test_sign(&signer_pk_hash, &bad_anchor.signing_bytes());
    let bad_anchor = bad_anchor.with_signature(bad_anchor_sig).unwrap();
    assert_eq!(
        prune_with_snapshot(&certs, initial_state, supply, &bad_anchor, &verifier),
        Err(CertError::SnapshotAnchorMismatch)
    );

    // Skipped cert in tail refuses replay.
    assert_eq!(
        replay_from_snapshot(&decoded_snap, &verifier, &tail[1..]),
        Err(CertError::SnapshotReplayMismatch)
    );
}

#[test]
fn outside_print_pick_needs_all_seven_contributions() {
    let target = DualHash::hash_domain(b"CERT-BODY", b"cert-42");
    let mut draw = OutsidePrintDraw::new(AlgSuiteId::V1MlDsa44DualHash, 42, target);

    // Finalizing with 0..=6 commitments MUST fail.
    assert_eq!(
        draw.finalize(),
        Err(CertError::IncompleteCommitments { count: 0 })
    );

    for (idx, lamp) in LampId::ALL.iter().copied().enumerate() {
        let contrib = make_contrib(lamp, 7);
        let commit = LampCommitment::from_contribution(42, lamp, &contrib);
        assert_eq!(LampCommitment::decode(&commit.encode()).unwrap(), commit);
        draw.submit_commit(commit).unwrap();

        if idx < LAMP_COUNT - 1 {
            assert!(!draw.commit_phase_complete());
            assert_eq!(
                draw.finalize(),
                Err(CertError::IncompleteCommitments { count: idx + 1 })
            );
        }
    }
    assert!(draw.commit_phase_complete());

    // Duplicate commit and wrong epoch rejected.
    let dup = LampCommitment::from_contribution(42, LampId::Btc, &[1u8; 32]);
    assert_eq!(
        draw.submit_commit(dup),
        Err(CertError::DuplicateCommitment(1))
    );
    let wrong_epoch = LampCommitment::from_contribution(99, LampId::Btc, &[1u8; 32]);
    assert_eq!(
        draw.submit_commit(wrong_epoch),
        Err(CertError::WrongDrawEpoch {
            expected: 42,
            actual: 99,
        })
    );

    // With all 7 commitments and 0 reveals, finalize rejects NoRevealsSubmitted.
    assert_eq!(draw.finalize(), Err(CertError::NoRevealsSubmitted));

    // Reveal all 7 and verify deterministic outcome + round-trip.
    for lamp in LampId::ALL {
        let reveal = LampReveal {
            draw_epoch: 42,
            lamp,
            contribution: make_contrib(lamp, 7),
        };
        assert_eq!(LampReveal::decode(&reveal.encode()).unwrap(), reveal);
        draw.submit_reveal(reveal).unwrap();
    }

    let outcome = draw.finalize().unwrap();
    assert!(!outcome.had_withheld_reveals);
    assert!(outcome.withheld_lamps.is_empty());
    assert_eq!(outcome.revealed_mask, ALL_LAMPS_MASK);
    assert_eq!(outcome.withheld_mask, 0);
    assert_eq!(outcome.ranked_chains[0], outcome.winning_lamp);
    assert_eq!(outcome.ranked_chains.len(), LAMP_COUNT);

    let enc = outcome.encode();
    assert_eq!(DrawOutcome::decode(&enc).unwrap(), outcome);

    // Golden commitment check helper: commitment depends on epoch and lamp id.
    assert_ne!(
        commit_contribution(42, LampId::Btc, &[5u8; 32]),
        commit_contribution(42, LampId::Eth, &[5u8; 32])
    );
    assert_ne!(
        commit_contribution(42, LampId::Btc, &[5u8; 32]),
        commit_contribution(43, LampId::Btc, &[5u8; 32])
    );
}

#[test]
fn withheld_reveal_is_flagged_and_pick_still_forms() {
    let target = DualHash::hash_domain(b"CERT-BODY", b"cert-77");
    let mut draw = OutsidePrintDraw::new(AlgSuiteId::V1MlDsa44DualHash, 77, target);

    for lamp in LampId::ALL {
        let contrib = make_contrib(lamp, 13);
        draw.submit_commit(LampCommitment::from_contribution(77, lamp, &contrib))
            .unwrap();
    }

    // Wrong reveal bytes rejected strictly before accepting.
    let bad_reveal = LampReveal {
        draw_epoch: 77,
        lamp: LampId::Xrp,
        contribution: [0xaa; 32],
    };
    assert_eq!(
        draw.submit_reveal(bad_reveal),
        Err(CertError::CommitmentMismatch(3))
    );

    // Lamps XRP and ALGO withhold their reveals; the other 5 reveal.
    let withheld = [LampId::Xrp, LampId::Algo];
    for lamp in LampId::ALL {
        if withheld.contains(&lamp) {
            continue;
        }
        draw.submit_reveal(LampReveal {
            draw_epoch: 77,
            lamp,
            contribution: make_contrib(lamp, 13),
        })
        .unwrap();
    }

    let outcome = draw.finalize().unwrap();
    assert!(outcome.had_withheld_reveals);
    assert_eq!(outcome.withheld_lamps, vec![LampId::Xrp, LampId::Algo]);
    assert_eq!(
        outcome.withheld_mask,
        LampId::Xrp.bit() | LampId::Algo.bit()
    );
    assert_eq!(
        outcome.revealed_mask,
        ALL_LAMPS_MASK ^ outcome.withheld_mask
    );
    assert_eq!(outcome.ranked_chains[0], outcome.winning_lamp);

    // Encoded outcome preserves withheld flags faithfully.
    let enc = outcome.encode();
    let dec = DrawOutcome::decode(&enc).unwrap();
    assert_eq!(dec, outcome);
    assert!(dec.had_withheld_reveals);
    assert_eq!(dec.withheld_lamps, vec![LampId::Xrp, LampId::Algo]);

    // Deterministic replay with reveals arriving in reverse order yields the identical outcome.
    let mut draw_rev = OutsidePrintDraw::new(AlgSuiteId::V1MlDsa44DualHash, 77, target);
    for lamp in LampId::ALL.into_iter().rev() {
        draw_rev
            .submit_commit(LampCommitment::from_contribution(
                77,
                lamp,
                &make_contrib(lamp, 13),
            ))
            .unwrap();
    }
    for lamp in LampId::ALL.into_iter().rev() {
        if withheld.contains(&lamp) {
            continue;
        }
        draw_rev
            .submit_reveal(LampReveal {
                draw_epoch: 77,
                lamp,
                contribution: make_contrib(lamp, 13),
            })
            .unwrap();
    }
    assert_eq!(draw_rev.finalize().unwrap(), outcome);
}

#[test]
fn phase2c_golden_vectors_cert_and_draw() {
    // AlgSuiteId canonical 2-byte big-endian wire prefixes.
    assert_eq!(AlgSuiteId::V1MlDsa44DualHash.as_bytes(), [0x01, 0x01]);
    assert_eq!(AlgSuiteId::V1Secp256k1DualHash.as_bytes(), [0x01, 0x02]);
    assert_eq!(AlgSuiteId::V1DualSigDualHash.as_bytes(), [0x01, 0x03]);
    assert_eq!(AlgSuiteId::V1SlhDsaDualHash.as_bytes(), [0x01, 0x04]);
    assert_eq!(AlgSuiteId::V1MlKem1024Capsule.as_bytes(), [0x01, 0x10]);

    // Deterministic genesis SevenCertificate golden vector (7 witnessed Demiurges, IDs 1..=7).
    let cert = SevenCertificate::build(
        AlgSuiteId::V1MlDsa44DualHash,
        0,
        DualHash::ZERO,
        make_seven(1, 0x2c),
    )
    .unwrap();
    let cert_enc = cert.encode().unwrap();
    assert_eq!(cert_enc.len(), 1104);
    assert_eq!(&cert_enc[..4], b"MX7C");
    assert_eq!(
        cert.body_hash().to_hex(),
        "68c4791a14627b080ae3d90c09b16060dc033b96eaa14437bf0519e8e86564516ba4ae5aefbe1d7cae46b7dbd57cc1934e74741a624562c0272f91d9985ba01b"
    );
    assert_eq!(
        cert.demiurge_merkle_root.to_hex(),
        "1fafefd202f3620a157b0d0643551ef50355e67b9577168a709d557c904b5320daaef9e9f2c5b093c9b073c309dfbfdb5d58f4160a0d98a0b38da960c2316d60"
    );

    // Deterministic 7-lamp commit-reveal golden draw vector (epoch 7, all 7 reveal).
    let target = DualHash::hash_domain(b"CERT-BODY", b"golden-draw-v1");
    let mut draw = OutsidePrintDraw::new(AlgSuiteId::V1MlDsa44DualHash, 7, target);
    for lamp in LampId::ALL {
        draw.submit_commit(LampCommitment::from_contribution(
            7,
            lamp,
            &make_contrib(lamp, 0x2c),
        ))
        .unwrap();
    }
    for lamp in LampId::ALL {
        draw.submit_reveal(LampReveal {
            draw_epoch: 7,
            lamp,
            contribution: make_contrib(lamp, 0x2c),
        })
        .unwrap();
    }
    let outcome = draw.finalize().unwrap();
    assert_eq!(outcome.winning_lamp.name(), "ALGO");
    assert_eq!(
        outcome.entropy.to_hex(),
        "1d562358fd72ac562a53d31e5070f0325c3a2a4a4ac78fe8ab6efc2354e552b068e7e783ddc16e3729fd8dbceba585afbed9b3dffcd4a85aa3e362d9b35d7881"
    );
}

// ---------------------------------------------------------------------------
// Property tests (arbitrary inputs, tamper detection, determinism)
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn prop_decoders_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = AlgSuiteId::decode_exact(&data);
        let _ = AlgSuiteId::decode_prefix(&data);
        let _ = PrefixedObject::decode(&data);
        let _ = DualHash::from_bytes(&data);
        let _ = TaggedDualHash::decode(&data);
        let _ = SevenCertificate::decode(&data);
        let _ = TxToCertInclusionProof::decode(&data);
        let _ = EpochSnapshot::decode(&data);
        let _ = LampCommitment::decode(&data);
        let _ = LampReveal::decode(&data);
        let _ = DrawOutcome::decode(&data);
    }

    #[test]
    fn prop_dual_hash_single_bit_flip_changes_both_families(
        payload in proptest::collection::vec(any::<u8>(), 1..128),
        bit_pos in any::<usize>(),
    ) {
        let h1 = DualHash::hash_domain(b"PROP", &payload);
        let mut flipped = payload;
        let idx = bit_pos % flipped.len();
        flipped[idx] ^= 1u8 << (bit_pos % 8);
        let h2 = DualHash::hash_domain(b"PROP", &flipped);
        prop_assert_ne!(h1.sha256, h2.sha256);
        prop_assert_ne!(h1.sha3_256, h2.sha3_256);
    }

    #[test]
    fn prop_cert_roundtrip_and_tamper_rejected(
        cert_index in 0u64..1000,
        seed in any::<u8>(),
        flip_idx in 0usize..1200,
    ) {
        let prev = if cert_index == 0 {
            DualHash::ZERO
        } else {
            DualHash::hash_domain(b"PREV", &[seed])
        };
        let cert = SevenCertificate::build(
            AlgSuiteId::V1MlDsa44DualHash,
            cert_index,
            prev,
            make_seven(10 + u64::from(seed), seed),
        ).unwrap();
        let enc = cert.encode().unwrap();
        prop_assert_eq!(&SevenCertificate::decode(&enc).unwrap(), &cert);

        let mut tampered = enc.clone();
        let pos = flip_idx % tampered.len();
        tampered[pos] ^= 0x01;
        // Every single-bit flip either fails strict decoding or strictly alters body_hash/record_hash.
        if let Ok(decoded) = SevenCertificate::decode(&tampered) {
            prop_assert_ne!(decoded.body_hash(), cert.body_hash());
            prop_assert_ne!(decoded.record_hash().unwrap(), cert.record_hash().unwrap());
        }
    }

    #[test]
    fn prop_draw_reveal_subset_is_flagged_and_deterministic(
        epoch in 1u64..10_000,
        seed in any::<u8>(),
        raw_mask in 1u8..=0x7fu8,
    ) {
        let target = DualHash::hash_domain(b"PROP-TARGET", &[seed]);
        let mut d1 = OutsidePrintDraw::new(AlgSuiteId::V1MlDsa44DualHash, epoch, target);
        let mut d2 = OutsidePrintDraw::new(AlgSuiteId::V1MlDsa44DualHash, epoch, target);

        for lamp in LampId::ALL {
            let c = make_contrib(lamp, seed);
            d1.submit_commit(LampCommitment::from_contribution(epoch, lamp, &c)).unwrap();
        }
        for lamp in LampId::ALL.into_iter().rev() {
            let c = make_contrib(lamp, seed);
            d2.submit_commit(LampCommitment::from_contribution(epoch, lamp, &c)).unwrap();
        }

        for lamp in LampId::ALL {
            if (raw_mask & lamp.bit()) != 0 {
                let r = LampReveal { draw_epoch: epoch, lamp, contribution: make_contrib(lamp, seed) };
                d1.submit_reveal(r).unwrap();
            }
        }
        for lamp in LampId::ALL.into_iter().rev() {
            if (raw_mask & lamp.bit()) != 0 {
                let r = LampReveal { draw_epoch: epoch, lamp, contribution: make_contrib(lamp, seed) };
                d2.submit_reveal(r).unwrap();
            }
        }

        let o1 = d1.finalize().unwrap();
        let o2 = d2.finalize().unwrap();
        prop_assert_eq!(&o1, &o2);
        prop_assert_eq!(o1.revealed_mask, raw_mask);
        prop_assert_eq!(o1.withheld_mask, ALL_LAMPS_MASK ^ raw_mask);
        prop_assert_eq!(o1.had_withheld_reveals, raw_mask != ALL_LAMPS_MASK);
    }
}

// יְהֹוָה יִרְאֶה
