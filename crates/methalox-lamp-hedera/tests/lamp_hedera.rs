// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Hedera lamp behavior: chain forks and rollbacks, tampered hashes and signatures,
//! stake thresholds, stamp decoding, confirmation depth, and equivocation.
//!
//! Stamp inclusion uses TEST-ONLY RSA-3072 signatures over synthetic record files, because
//! mainnet files do not contain MTHX stamps and the node private keys are not available.
//! Real mainnet signatures are checked in tests/vectors.rs.

use std::fs;
use std::path::{Path, PathBuf};

use methalox_lamp_hedera::chain::{BlockHeader, BlockStatus, HederaBlockChain, HederaChainConfig};
use methalox_lamp_hedera::error::LampHederaError;
use methalox_lamp_hedera::hash::Hash48;
use methalox_lamp_hedera::hcs::{verify_hcs_link, HcsMessage};
use methalox_lamp_hedera::merkle::{build_proof, verify_item_inclusion};
use methalox_lamp_hedera::record::{parse_record_file, verify_running_hash, EntityId};
use methalox_lamp_hedera::rsa::RsaPublicKey;
use methalox_lamp_hedera::sig::{
    attest_record_file, AddressBook, NodeEntry, NodeSignature, StakeThreshold,
};
use methalox_lamp_hedera::stamp::{
    decode_stamp_message, decode_stamp_payload, encode_stamp_payload, encode_stamp_text,
    DemiurgeStamp, Position, RecordOutcome, StampConfig, StampEvidence, StampLog, StampVerdict,
};
use proptest::prelude::*;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn read(name: &str) -> Vec<u8> {
    fs::read(fixtures().join(name)).unwrap()
}

fn h48(hex: &str) -> Hash48 {
    let v = hex::decode(hex).unwrap();
    let mut h = [0u8; 48];
    h.copy_from_slice(&v);
    h
}

fn book_2025() -> AddressBook {
    let mut book = AddressBook::new();
    let text = fs::read_to_string(fixtures().join("address_book_2025.txt")).unwrap();
    for line in text.lines() {
        let mut p = line.split_whitespace();
        let account_num: u64 = p.next().unwrap().parse().unwrap();
        let key = RsaPublicKey::from_spki_hex(p.next().unwrap()).unwrap();
        book.insert(NodeEntry {
            account_num,
            stake: 1,
            key,
        });
    }
    book
}

fn signatures() -> Vec<NodeSignature> {
    [3u64, 21, 25, 28, 29, 30, 31, 32, 33, 34, 35, 37]
        .iter()
        .map(|a| NodeSignature {
            account_num: *a,
            bytes: read(&format!("node_0.0.{a}.rcd_sig")),
        })
        .collect()
}

const SIGNED_FILE: &str = "2025-07-23T20_37_42.076472454Z.rcd";

fn header(number: u64, start: u8, end: u8) -> BlockHeader {
    BlockHeader {
        block_number: number,
        start_running_hash: [start; 48],
        end_running_hash: [end; 48],
    }
}

#[test]
fn chain_fork_orphan_and_rollback() {
    let anchor = header(10, 1, 2);
    let mut chain = HederaBlockChain::new(HederaChainConfig::new(anchor, 2)).unwrap();
    let a = header(11, 2, 3);
    let b = header(12, 3, 4);
    chain.insert_block(a).unwrap();
    chain.insert_block(b).unwrap();
    assert_eq!(chain.status(&b.end_running_hash), BlockStatus::Active);

    // Competing branch from the anchor, shorter, stays orphaned.
    let fork = header(11, 2, 9);
    let out = chain.insert_block(fork).unwrap();
    assert!(!out.new_best);
    assert_eq!(chain.status(&fork.end_running_hash), BlockStatus::Orphaned);

    // Longer competing branch rolls back the previous active tip.
    let fork2 = header(12, 9, 8);
    chain.insert_block(fork2).unwrap();
    let fork3 = header(13, 8, 7);
    let out = chain.insert_block(fork3).unwrap();
    assert!(out.reorg);
    assert!(out.rolled_back.contains(&a.end_running_hash));
    assert!(out.rolled_back.contains(&b.end_running_hash));
    assert_eq!(chain.status(&b.end_running_hash), BlockStatus::RolledBack);
    assert_eq!(chain.status(&fork3.end_running_hash), BlockStatus::Active);
    assert_eq!(chain.best_block_number(), 13);
}

#[test]
fn chain_rejects_broken_link_and_non_monotonic_number() {
    let anchor = header(10, 1, 2);
    let mut chain = HederaBlockChain::new(HederaChainConfig::new(anchor, 1)).unwrap();
    let broken = header(11, 5, 6);
    assert_eq!(
        chain.insert_block(broken).unwrap_err(),
        LampHederaError::UnknownParent
    );
    let skip = header(13, 2, 6);
    assert_eq!(
        chain.insert_block(skip).unwrap_err(),
        LampHederaError::BadBlockNumber
    );
    let same = header(10, 2, 6);
    assert_eq!(
        chain.insert_block(same).unwrap_err(),
        LampHederaError::BadBlockNumber
    );
    let ok = header(11, 2, 6);
    chain.insert_block(ok).unwrap();
    assert_eq!(
        chain.insert_block(ok).unwrap_err(),
        LampHederaError::DuplicateBlock
    );
}

#[test]
fn tampered_record_file_and_signature_are_rejected() {
    let book = book_2025();
    let sigs = signatures();
    let mut raw = read(SIGNED_FILE);
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    let err = attest_record_file(&raw, &sigs, &book, StakeThreshold::ONE_THIRD).unwrap_err();
    assert!(
        matches!(
            err,
            LampHederaError::FileHashMismatch
                | LampHederaError::RunningHashMismatch
                | LampHederaError::BadProtobuf(_)
                | LampHederaError::Truncated
        ),
        "{err:?}"
    );

    let raw = read(SIGNED_FILE);
    let mut bad = sigs.clone();
    bad[0].bytes[40] ^= 0x01;
    assert_eq!(
        attest_record_file(&raw, &bad, &book, StakeThreshold::ONE_THIRD).unwrap_err(),
        LampHederaError::BadSignature
    );
}

#[test]
fn duplicate_and_unknown_node_signatures_are_rejected() {
    let book = book_2025();
    let raw = read(SIGNED_FILE);
    let mut sigs = signatures();
    sigs.push(sigs[0].clone());
    assert_eq!(
        attest_record_file(&raw, &sigs, &book, StakeThreshold::ONE_THIRD).unwrap_err(),
        LampHederaError::DuplicateNode(3)
    );
    let unknown = vec![NodeSignature {
        account_num: 999,
        bytes: read("node_0.0.3.rcd_sig"),
    }];
    assert_eq!(
        attest_record_file(&raw, &unknown, &book, StakeThreshold::ONE_THIRD).unwrap_err(),
        LampHederaError::UnknownNode(999)
    );
}

#[test]
fn insufficient_stake_is_rejected() {
    let book = book_2025();
    let raw = read(SIGNED_FILE);
    let sigs = signatures();
    // 10 of 31 is not strictly more than one third (30/31 vs 31/31).
    let err = attest_record_file(&raw, &sigs[..10], &book, StakeThreshold::ONE_THIRD).unwrap_err();
    assert!(matches!(
        err,
        LampHederaError::InsufficientStake {
            signed: 10,
            total: 31
        }
    ));
    // 11 of 31 is more than one third.
    attest_record_file(&raw, &sigs[..11], &book, StakeThreshold::ONE_THIRD).unwrap();
}

#[test]
fn merkle_tamper_is_rejected() {
    let file = parse_record_file(&read(SIGNED_FILE)).unwrap();
    verify_running_hash(&file).unwrap();
    let proof = build_proof(&file.items, 3).unwrap();
    verify_item_inclusion(&file.items, &file.items[3], &proof).unwrap();
    let mut tampered = file.items[3].clone();
    tampered[0] ^= 1;
    assert_eq!(
        verify_item_inclusion(&file.items, &tampered, &proof).unwrap_err(),
        LampHederaError::ItemMismatch
    );
    let mut bad_proof = proof.clone();
    bad_proof.path[0].sibling[0] ^= 1;
    assert_eq!(
        verify_item_inclusion(&file.items, &file.items[3], &bad_proof).unwrap_err(),
        LampHederaError::MerkleRootMismatch
    );
}

fn sample_stamp(verdict: StampVerdict, index: u64, checkpoint: u64, root: u8) -> DemiurgeStamp {
    DemiurgeStamp {
        version: 1,
        verdict,
        position: Position {
            demiurge_index: index,
            checkpoint,
        },
        root: [root; 32],
    }
}

#[test]
fn stamp_payload_round_trip_and_malformed() {
    let s = sample_stamp(StampVerdict::Valid, 7, 3, 0x11);
    let payload = encode_stamp_payload(&s);
    assert_eq!(payload.len(), 54);
    assert_eq!(&payload[..4], b"MTHX");
    assert_eq!(decode_stamp_payload(&payload).unwrap(), s);
    let text = encode_stamp_text("MTHX:", &s);
    assert_eq!(decode_stamp_message("MTHX:", text.as_bytes()).unwrap(), s);
    assert_eq!(decode_stamp_message("MTHX:", &payload).unwrap(), s);

    let mut bad = payload.clone();
    bad[0] = b'X';
    assert!(matches!(
        decode_stamp_payload(&bad),
        Err(LampHederaError::StampMalformed(_))
    ));
    assert!(decode_stamp_payload(&payload[..53]).is_err());
    let mut bad_ver = payload.clone();
    bad_ver[4] = 2;
    assert!(decode_stamp_payload(&bad_ver).is_err());
    let upper = text.to_uppercase();
    assert!(decode_stamp_message("MTHX:", upper.as_bytes()).is_err());
}

struct TestOnly {
    book: AddressBook,
    sigs: Vec<NodeSignature>,
    file: Vec<u8>,
    child: Vec<u8>,
}

fn test_only() -> TestOnly {
    let text = fs::read_to_string(fixtures().join("testonly_stamp.json")).unwrap();
    let key_hex = text
        .split("\"spki_hex\": \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let mut book = AddressBook::new();
    book.insert(NodeEntry {
        account_num: 9000,
        stake: 1,
        key: RsaPublicKey::from_spki_hex(key_hex).unwrap(),
    });
    TestOnly {
        book,
        sigs: vec![NodeSignature {
            account_num: 9000,
            bytes: read("testonly_stamp.rcd_sig"),
        }],
        file: read("testonly_stamp.rcd"),
        child: read("testonly_child.rcd"),
    }
}

fn stamp_chain(t: &TestOnly, min_confirmations: u64, with_child: bool) -> HederaBlockChain {
    let file = parse_record_file(&t.file).unwrap();
    let anchor = BlockHeader {
        block_number: file.block_number - 1,
        start_running_hash: [0x01; 48],
        end_running_hash: file.start_running_hash,
    };
    let mut chain =
        HederaBlockChain::new(HederaChainConfig::new(anchor, min_confirmations)).unwrap();
    chain
        .insert_block(BlockHeader::from_record_file(&file))
        .unwrap();
    if with_child {
        let child = parse_record_file(&t.child).unwrap();
        chain
            .insert_block(BlockHeader::from_record_file(&child))
            .unwrap();
    }
    chain
}

#[test]
fn test_only_stamp_verifies_with_merkle_and_signature() {
    let t = test_only();
    attest_record_file(&t.file, &t.sigs, &t.book, StakeThreshold::ONE_THIRD).unwrap();
    let file = parse_record_file(&t.file).unwrap();
    assert_eq!(file.items.len(), 4);
    let chain = stamp_chain(&t, 2, true);
    let config = StampConfig {
        emitter_topic: EntityId {
            shard: 0,
            realm: 0,
            num: 9001,
        },
        prefix: "MTHX:".to_owned(),
        required_memo: Some("MTHX".to_owned()),
    };
    let proof = build_proof(&file.items, 0).unwrap();
    let evidence = StampEvidence {
        record_file: &t.file,
        signatures: &t.sigs,
        item_index: 0,
        merkle_proof: &proof,
    };
    let mut log = StampLog::new();
    let (v, outcome) = log
        .verify_and_record(
            &chain,
            &config,
            &t.book,
            StakeThreshold::ONE_THIRD,
            &evidence,
        )
        .unwrap();
    assert_eq!(outcome, RecordOutcome::Accepted);
    assert_eq!(v.stamp.position.demiurge_index, 7);
    assert_eq!(v.stamp.root, [0x11; 32]);
    assert_eq!(v.confirmations, 2);

    // Hex form in item 1.
    let proof1 = build_proof(&file.items, 1).unwrap();
    let evidence1 = StampEvidence {
        record_file: &t.file,
        signatures: &t.sigs,
        item_index: 1,
        merkle_proof: &proof1,
    };
    let v1 = methalox_lamp_hedera::stamp::verify_stamp(
        &chain,
        &config,
        &t.book,
        StakeThreshold::ONE_THIRD,
        &evidence1,
    )
    .unwrap();
    assert_eq!(v1.stamp.position.checkpoint, 1);

    // Conflicting root at the same position is equivocation.
    let proof2 = build_proof(&file.items, 2).unwrap();
    let evidence2 = StampEvidence {
        record_file: &t.file,
        signatures: &t.sigs,
        item_index: 2,
        merkle_proof: &proof2,
    };
    let (_, outcome2) = log
        .verify_and_record(
            &chain,
            &config,
            &t.book,
            StakeThreshold::ONE_THIRD,
            &evidence2,
        )
        .unwrap();
    assert!(matches!(outcome2, RecordOutcome::Equivocation { .. }));
    assert!(log.is_equivocated(&Position {
        demiurge_index: 7,
        checkpoint: 0
    }));

    // SEEN verdict is rejected.
    let proof3 = build_proof(&file.items, 3).unwrap();
    let evidence3 = StampEvidence {
        record_file: &t.file,
        signatures: &t.sigs,
        item_index: 3,
        merkle_proof: &proof3,
    };
    assert_eq!(
        methalox_lamp_hedera::stamp::verify_stamp(
            &chain,
            &config,
            &t.book,
            StakeThreshold::ONE_THIRD,
            &evidence3,
        )
        .unwrap_err(),
        LampHederaError::StampSaysSeen
    );
}

#[test]
fn stamp_rejects_wrong_topic_memo_and_depth() {
    let t = test_only();
    let file = parse_record_file(&t.file).unwrap();
    let proof = build_proof(&file.items, 0).unwrap();
    let evidence = StampEvidence {
        record_file: &t.file,
        signatures: &t.sigs,
        item_index: 0,
        merkle_proof: &proof,
    };
    let chain = stamp_chain(&t, 2, true);
    let mut config = StampConfig::new(EntityId {
        shard: 0,
        realm: 0,
        num: 1,
    });
    assert_eq!(
        methalox_lamp_hedera::stamp::verify_stamp(
            &chain,
            &config,
            &t.book,
            StakeThreshold::ONE_THIRD,
            &evidence,
        )
        .unwrap_err(),
        LampHederaError::WrongTopic
    );
    config.emitter_topic.num = 9001;
    config.required_memo = Some("other".to_owned());
    assert_eq!(
        methalox_lamp_hedera::stamp::verify_stamp(
            &chain,
            &config,
            &t.book,
            StakeThreshold::ONE_THIRD,
            &evidence,
        )
        .unwrap_err(),
        LampHederaError::WrongMemo
    );
    config.required_memo = None;
    let shallow = stamp_chain(&t, 2, false);
    assert!(matches!(
        methalox_lamp_hedera::stamp::verify_stamp(
            &shallow,
            &config,
            &t.book,
            StakeThreshold::ONE_THIRD,
            &evidence,
        )
        .unwrap_err(),
        LampHederaError::InsufficientConfirmations { have: 1, need: 2 }
    ));
}

#[test]
fn hcs_link_rejects_tampered_running_hash_and_wrong_topic() {
    let text = fs::read_to_string(fixtures().join("hcs_live_2026-12-26.txt")).unwrap();
    let mut msgs = Vec::new();
    for line in text.lines() {
        let p: Vec<_> = line.split_whitespace().collect();
        let parse_id = |id: &str| {
            let mut it = id.split('.');
            EntityId {
                shard: it.next().unwrap().parse().unwrap(),
                realm: it.next().unwrap().parse().unwrap(),
                num: it.next().unwrap().parse().unwrap(),
            }
        };
        msgs.push(HcsMessage {
            topic: parse_id(p[0]),
            payer: parse_id(p[1]),
            sequence_number: p[2].parse().unwrap(),
            consensus_seconds: p[4].parse().unwrap(),
            consensus_nanos: p[5].parse().unwrap(),
            message: if p[7] == "-" {
                Vec::new()
            } else {
                hex::decode(p[7]).unwrap()
            },
            running_hash: h48(p[6]),
            running_hash_version: p[3].parse().unwrap(),
        });
    }
    let mut group: Vec<_> = msgs
        .iter()
        .filter(|m| m.topic == msgs[0].topic)
        .cloned()
        .collect();
    group.sort_by_key(|m| m.sequence_number);
    verify_hcs_link(&group[0], &group[1]).unwrap();
    let mut bad = group[1].clone();
    bad.running_hash[0] ^= 1;
    assert_eq!(
        verify_hcs_link(&group[0], &bad).unwrap_err(),
        LampHederaError::HcsRunningHashMismatch
    );
    let mut other = group[1].clone();
    other.topic.num = other.topic.num.saturating_add(1);
    assert_eq!(
        verify_hcs_link(&group[0], &other).unwrap_err(),
        LampHederaError::WrongTopic
    );
    let mut gap = group[1].clone();
    gap.sequence_number += 2;
    assert_eq!(
        verify_hcs_link(&group[0], &gap).unwrap_err(),
        LampHederaError::SequenceNotConsecutive
    );
}

proptest! {
    #[test]
    fn stamp_round_trip(index in any::<u64>(), checkpoint in any::<u64>(), root in any::<[u8; 32]>(), valid in any::<bool>()) {
        let stamp = DemiurgeStamp {
            version: 1,
            verdict: if valid { StampVerdict::Valid } else { StampVerdict::Seen },
            position: Position { demiurge_index: index, checkpoint },
            root,
        };
        let payload = encode_stamp_payload(&stamp);
        prop_assert_eq!(payload.len(), 54);
        prop_assert_eq!(decode_stamp_payload(&payload).unwrap(), stamp);
        let text = encode_stamp_text("MTHX:", &stamp);
        prop_assert_eq!(decode_stamp_message("MTHX:", text.as_bytes()).unwrap(), stamp);
    }

    #[test]
    fn stamp_single_byte_tamper_changes_or_fails(index in any::<u64>(), pos in 0usize..54, delta in 1u8..=255) {
        let stamp = sample_stamp(StampVerdict::Valid, index, 0, 0x44);
        let mut payload = encode_stamp_payload(&stamp);
        payload[pos] ^= delta;
        if let Ok(decoded) = decode_stamp_payload(&payload) {
            prop_assert_ne!(decoded, stamp);
        }
    }

    #[test]
    fn stake_threshold_is_strict_integer(signed in 0u64..10_000, total in 1u64..10_000, numer in 1u32..5, denom in 2u32..8) {
        prop_assume!(numer < denom);
        let th = StakeThreshold { numerator: numer, denominator: denom };
        let left = u128::from(signed) * u128::from(denom);
        let right = u128::from(total) * u128::from(numer);
        prop_assert_eq!(th.is_met(u128::from(signed), u128::from(total)), left > right);
    }

    #[test]
    fn merkle_proofs_round_trip(count in 1usize..40, index in 0usize..40) {
        prop_assume!(index < count);
        let items: Vec<Vec<u8>> = (0..count).map(|i| vec![i as u8, (i >> 8) as u8, 7]).collect();
        let proof = build_proof(&items, index).unwrap();
        verify_item_inclusion(&items, &items[index], &proof).unwrap();
        let mut bad = items[index].clone();
        bad[0] ^= 0xff;
        prop_assert!(verify_item_inclusion(&items, &bad, &proof).is_err());
    }
}
// יְהֹוָה יִרְאֶה
