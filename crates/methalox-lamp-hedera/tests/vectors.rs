// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Real Hedera mainnet vectors: v6 record files, node signature files, the 2025 address
//! book, mirror node block hashes, and HCS running hashes from record receipts and from
//! live mirror node topic messages.

use std::fs;
use std::path::{Path, PathBuf};

use methalox_lamp_hedera::chain::{BlockHeader, HederaBlockChain, HederaChainConfig};
use methalox_lamp_hedera::hash::{hex_lower, Hash48};
use methalox_lamp_hedera::hcs::{verify_hcs_chain, verify_hcs_link, HcsMessage};
use methalox_lamp_hedera::merkle::{build_proof, merkle_root, verify_item_inclusion};
use methalox_lamp_hedera::record::{
    metadata_hash, parse_body, parse_record, parse_record_file, record_file_hash, split_item,
    transaction_body_bytes, verify_running_hash, verify_sidecars, EntityId, STATUS_SUCCESS,
};
use methalox_lamp_hedera::rsa::RsaPublicKey;
use methalox_lamp_hedera::sig::{
    attest_record_file, AddressBook, NodeEntry, NodeSignature, StakeThreshold,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn read(name: &str) -> Vec<u8> {
    fs::read(fixtures().join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn read_text(name: &str) -> String {
    fs::read_to_string(fixtures().join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn h48(hex: &str) -> Hash48 {
    let v = hex::decode(hex).expect("hex");
    let mut h = [0u8; 48];
    h.copy_from_slice(&v);
    h
}

fn entity(id: &str) -> EntityId {
    let mut parts = id.split('.');
    let shard = parts.next().unwrap().parse().unwrap();
    let realm = parts.next().unwrap().parse().unwrap();
    let num = parts.next().unwrap().parse().unwrap();
    EntityId { shard, realm, num }
}

fn book_2025() -> AddressBook {
    let mut book = AddressBook::new();
    for line in read_text("address_book_2025.txt").lines() {
        let mut p = line.split_whitespace();
        let account_num: u64 = p.next().unwrap().parse().unwrap();
        let key = RsaPublicKey::from_spki_hex(p.next().unwrap()).expect("address book key");
        assert_eq!(key.modulus_len(), 384);
        // Count-based stake: the December 2026 mirror stake snapshot no longer lists every
        // July 2025 node, so each node in the signing-era address book has stake 1.
        book.insert(NodeEntry {
            account_num,
            stake: 1,
            key,
        });
    }
    book
}

fn signatures_82297471() -> Vec<NodeSignature> {
    let accounts = [3u64, 21, 25, 28, 29, 30, 31, 32, 33, 34, 35, 37];
    accounts
        .iter()
        .map(|a| NodeSignature {
            account_num: *a,
            bytes: read(&format!("node_0.0.{a}.rcd_sig")),
        })
        .collect()
}

const SIGNED_FILE: &str = "2025-07-23T20_37_42.076472454Z.rcd";

#[test]
fn mainnet_signed_record_file_hashes_and_sidecar() {
    let raw = read(SIGNED_FILE);
    let file = parse_record_file(&raw).expect("parse");
    assert_eq!(file.version, 6);
    assert_eq!(file.block_number, 82_297_471);
    assert_eq!(
        (file.hapi_major, file.hapi_minor, file.hapi_patch),
        (0, 63, 9)
    );
    assert_eq!(file.items.len(), 47);
    assert_eq!(
        hex_lower(&file.start_running_hash),
        "cbd7a318fb7d0a023632002926857a1511953f6e1a6d162df1fe8b57f97d21389094f7a2bb31edd9d9859cc38c561bdd"
    );
    assert_eq!(
        hex_lower(&file.end_running_hash),
        "f3a71062087f6afb70754c32cca0dcb48d297b0b909a956cd2b6d22c782ed6054742584b0465865e1fb1adcfbda7f65d"
    );
    assert_eq!(
        hex_lower(&record_file_hash(&raw)),
        "c998dda6ca7216881d0c0037e2b19897078a561c46354cd69176eff4bc8b65666ca2ace1abd849d0970a237d128f6352"
    );
    assert_eq!(
        hex_lower(&metadata_hash(&file)),
        "3d51cc9c618dd7c72133d3f39bf0ecfa2473f3dc8bcc51b9b1cadea16df1a8d58d8360193f85e15f5791a41cc8a4d1dd"
    );
    verify_running_hash(&file).expect("running hash");
    let sidecar = read("2025-07-23T20_37_42.076472454Z_01.rcd");
    verify_sidecars(&file, &[&sidecar]).expect("sidecar");
    assert_eq!(file.sidecars.len(), 1);
    assert_eq!(
        hex_lower(&file.sidecars[0].hash),
        "e4cbf4516c964c8f9dbc5c46ee2956aa4cad468abfc74352f1146c7e40e81522e9528c943c9b9214faa43a6577d3d2f5"
    );
}

#[test]
fn mainnet_node_signatures_meet_one_third() {
    let raw = read(SIGNED_FILE);
    let book = book_2025();
    assert_eq!(book.len(), 31);
    let sigs = signatures_82297471();
    assert_eq!(sigs.len(), 12);
    let att = attest_record_file(&raw, &sigs, &book, StakeThreshold::ONE_THIRD).expect("attest");
    assert_eq!(att.signers.len(), 12);
    assert_eq!(att.signed_stake, 12);
    assert_eq!(att.total_stake, 31);
    assert_eq!(
        hex_lower(&att.file_hash),
        "c998dda6ca7216881d0c0037e2b19897078a561c46354cd69176eff4bc8b65666ca2ace1abd849d0970a237d128f6352"
    );
    let err = attest_record_file(&raw, &sigs, &book, StakeThreshold::TWO_THIRDS).unwrap_err();
    assert!(matches!(
        err,
        methalox_lamp_hedera::LampHederaError::InsufficientStake { .. }
    ));
}

#[test]
fn mainnet_merkle_inclusion_of_every_item() {
    let file = parse_record_file(&read(SIGNED_FILE)).unwrap();
    let root = merkle_root(&file.items);
    for i in 0..file.items.len() {
        let proof = build_proof(&file.items, i).unwrap();
        let got = verify_item_inclusion(&file.items, &file.items[i], &proof).unwrap();
        assert_eq!(got, root);
    }
}

#[test]
fn july_2026_record_files_replay_running_hash() {
    let mut files: Vec<_> = fs::read_dir(fixtures())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("2026-07-04") && n.ends_with(".rcd"))
        })
        .collect();
    files.sort();
    assert_eq!(files.len(), 19);
    let mut parsed = Vec::new();
    for p in &files {
        let raw = fs::read(p).unwrap();
        let file = parse_record_file(&raw).unwrap();
        verify_running_hash(&file).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        parsed.push(file);
    }
    parsed.sort_by_key(|f| f.block_number);
    let mut linked = 0usize;
    for pair in parsed.windows(2) {
        if pair[1].block_number == pair[0].block_number + 1 {
            assert_eq!(pair[1].start_running_hash, pair[0].end_running_hash);
            linked += 1;
        }
    }
    assert!(
        linked >= 5,
        "expected consecutive mainnet files, got {linked}"
    );

    // The sampled files are not one contiguous range. Anchor at the start of the longest
    // consecutive run (blocks 97201014 through 97201021) and extend along stored parents.
    let start_at = parsed
        .iter()
        .position(|f| f.block_number == 97_201_014)
        .expect("block 97201014");
    let anchor = BlockHeader::from_record_file(&parsed[start_at]);
    let mut chain = HederaBlockChain::new(HederaChainConfig::new(anchor, 2)).unwrap();
    let mut inserted = 0usize;
    let mut progress = true;
    while progress {
        progress = false;
        for file in &parsed {
            let header = BlockHeader::from_record_file(file);
            if chain.contains(&header.end_running_hash) {
                continue;
            }
            if chain.contains(&header.start_running_hash) && chain.insert_block(header).is_ok() {
                inserted += 1;
                progress = true;
            }
        }
    }
    assert!(inserted >= 7, "inserted {inserted}");
    assert!(chain.confirmations(&anchor.end_running_hash).unwrap() >= 8);
    assert!(chain.is_confirmed(&anchor.end_running_hash));
}

#[test]
fn mirror_block_headers_chain() {
    let text = read_text("mirror_blocks_82297469_82297473.txt");
    let mut headers = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let p: Vec<_> = line.split_whitespace().collect();
        headers.push(BlockHeader {
            block_number: p[0].parse().unwrap(),
            start_running_hash: h48(p[1]),
            end_running_hash: h48(p[2]),
        });
    }
    assert_eq!(headers.len(), 5);
    let signed = parse_record_file(&read(SIGNED_FILE)).unwrap();
    assert_eq!(headers[2].block_number, signed.block_number);
    assert_eq!(headers[2].start_running_hash, signed.start_running_hash);
    assert_eq!(headers[2].end_running_hash, signed.end_running_hash);

    let mut chain = HederaBlockChain::new(HederaChainConfig::new(headers[0], 3)).unwrap();
    for h in headers.iter().skip(1) {
        chain.insert_block(*h).unwrap();
    }
    assert_eq!(chain.best_block_number(), 82_297_473);
    assert_eq!(
        chain.confirmations(&headers[2].end_running_hash).unwrap(),
        3
    );
    assert!(chain.is_confirmed(&headers[2].end_running_hash));
    assert!(!chain.is_confirmed(&headers[3].end_running_hash));
    assert_eq!(
        chain.confirmations(&headers[4].end_running_hash).unwrap(),
        1
    );
}

fn parse_hcs_records() -> Vec<HcsMessage> {
    let mut out = Vec::new();
    for line in read_text("hcs_from_records.txt").lines() {
        let p: Vec<_> = line.split_whitespace().collect();
        let msg = if p[8] == "-" {
            Vec::new()
        } else {
            hex::decode(p[8]).unwrap()
        };
        out.push(HcsMessage {
            topic: entity(p[1]),
            payer: entity(p[2]),
            sequence_number: p[3].parse().unwrap(),
            consensus_seconds: p[5].parse().unwrap(),
            consensus_nanos: p[6].parse().unwrap(),
            message: msg,
            running_hash: h48(p[7]),
            running_hash_version: p[4].parse().unwrap(),
        });
    }
    out
}

#[test]
fn hcs_running_hash_v3_from_mainnet_record_receipts() {
    let msgs = parse_hcs_records();
    assert!(msgs.len() >= 20);
    let mut checked = 0usize;
    for pair in msgs.windows(2) {
        if pair[0].topic == pair[1].topic && pair[1].sequence_number == pair[0].sequence_number + 1
        {
            verify_hcs_link(&pair[0], &pair[1]).unwrap_or_else(|e| {
                panic!(
                    "topic {:?} seq {}: {e}",
                    pair[1].topic, pair[1].sequence_number
                )
            });
            checked += 1;
        }
    }
    assert!(checked >= 15, "checked {checked} consecutive HCS links");
}

#[test]
fn hcs_running_hash_v3_from_live_mirror_messages() {
    let mut msgs = Vec::new();
    for line in read_text("hcs_live_2026-12-26.txt").lines() {
        let p: Vec<_> = line.split_whitespace().collect();
        let msg = if p[7] == "-" {
            Vec::new()
        } else {
            hex::decode(p[7]).unwrap()
        };
        msgs.push(HcsMessage {
            topic: entity(p[0]),
            payer: entity(p[1]),
            sequence_number: p[2].parse().unwrap(),
            consensus_seconds: p[4].parse().unwrap(),
            consensus_nanos: p[5].parse().unwrap(),
            message: msg,
            running_hash: h48(p[6]),
            running_hash_version: p[3].parse().unwrap(),
        });
    }
    assert_eq!(msgs.len(), 8);
    let mut by_topic: Vec<Vec<HcsMessage>> = Vec::new();
    for m in msgs {
        if let Some(group) = by_topic.iter_mut().find(|g| g[0].topic == m.topic) {
            group.push(m);
        } else {
            by_topic.push(vec![m]);
        }
    }
    assert_eq!(by_topic.len(), 2);
    for mut group in by_topic {
        group.sort_by_key(|m| m.sequence_number);
        verify_hcs_chain(&group).expect("live running hash chain");
    }
}

#[test]
fn record_items_expose_hcs_submit_fields() {
    let file = parse_record_file(&read(SIGNED_FILE)).unwrap();
    let mut submits = 0usize;
    for item in &file.items {
        let parts = split_item(item).unwrap();
        let body = parse_body(transaction_body_bytes(parts.transaction).unwrap()).unwrap();
        let record = parse_record(parts.record).unwrap();
        if body.submit.is_some() && record.receipt.status == STATUS_SUCCESS {
            submits += 1;
            assert!(record.receipt.topic_running_hash.is_some());
        }
    }
    assert!(
        submits > 0,
        "signed mainnet file should contain HCS submits"
    );
}
// יְהֹוָה יִרְאֶה
