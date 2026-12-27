// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Tests for the NEAR Lampstand verifier: real mainnet golden vectors, strict Borsh,
//! header chain tracking with skipped heights, Merkle and light-client outcome proofs,
//! log stamp extraction, equivocation, and proptests.

mod vectors;

use methalox_lamp_near::borsh::{base58_decode, base58_decode_hash, base58_encode, BorshReader};
use methalox_lamp_near::chain::{HeaderStatus, NearChainConfig, NearHeaderChain};
use methalox_lamp_near::error::LampNearError;
use methalox_lamp_near::header::{sha256, BlockHeaderInnerLite, NearBlockHeader, INNER_LITE_LEN};
use methalox_lamp_near::merkle::{
    compute_root_from_path, decode_merkle_path, encode_merkle_path, verify_block_in_head,
    verify_merkle_path, verify_outcome_in_block, Direction, MerklePathItem, OutcomeProof,
};
use methalox_lamp_near::outcome::{ExecutionOutcomeWithId, ExecutionStatus};
use methalox_lamp_near::stamp::{
    decode_stamp_log, decode_stamp_payload, encode_stamp_log, encode_stamp_payload,
    stamp_from_outcome, verify_stamp, DemiurgeStamp, Position, RecordOutcome, StampConfig,
    StampLog, StampProof, StampVerdict, DEFAULT_LOG_PREFIX, VERDICT_SEEN,
};
use proptest::prelude::*;
use vectors::*;

fn header_of(v: &HdrVec) -> NearBlockHeader {
    NearBlockHeader::from_inner_rest_bytes(
        v.prev_hash,
        BlockHeaderInnerLite {
            height: v.height,
            epoch_id: v.epoch_id,
            next_epoch_id: v.next_epoch_id,
            prev_state_root: v.prev_state_root,
            outcome_root: v.outcome_root,
            timestamp: v.timestamp,
            next_bp_hash: v.next_bp_hash,
            block_merkle_root: v.block_merkle_root,
        },
        hex::decode(v.inner_rest).expect("inner_rest hex"),
    )
    .expect("header")
}

fn incl_of(name: &str) -> NearBlockHeader {
    let v: &HdrVec = match name {
        "INCL_230863691" => &INCL_230863691,
        "INCL_230863692" => &INCL_230863692,
        "INCL_230863693" => &INCL_230863693,
        "INCL_230863695" => &INCL_230863695,
        "INCL_230863696" => &INCL_230863696,
        "INCL_230863697" => &INCL_230863697,
        "INCL_230863698" => &INCL_230863698,
        "INCL_230863699" => &INCL_230863699,
        "INCL_230863705" => &INCL_230863705,
        _ => panic!("unknown inclusion header"),
    };
    header_of(v)
}

fn path_of(items: &[([u8; 32], bool)]) -> Vec<MerklePathItem> {
    items
        .iter()
        .map(|(h, left)| MerklePathItem {
            hash: *h,
            direction: if *left {
                Direction::Left
            } else {
                Direction::Right
            },
        })
        .collect()
}

fn outcome_of(p: &ProofVec) -> ExecutionOutcomeWithId {
    let status = match p.status_kind {
        0 => ExecutionStatus::Unknown,
        1 => ExecutionStatus::Failure,
        2 => ExecutionStatus::SuccessValue(hex::decode(p.status_value).expect("value hex")),
        _ => ExecutionStatus::SuccessReceiptId(p.status_receipt),
    };
    ExecutionOutcomeWithId {
        id: base58_decode_hash(p.id_b58).expect("id"),
        logs: p.logs.iter().map(|s| s.to_string()).collect(),
        receipt_ids: p.receipt_ids.to_vec(),
        gas_burnt: p.gas_burnt,
        tokens_burnt: p.tokens_burnt,
        executor_id: p.executor_id.to_string(),
        status,
    }
}

fn proof_of(p: &ProofVec) -> OutcomeProof {
    let incl = incl_of(p.inclusion);
    OutcomeProof {
        block_hash: incl.block_hash(),
        outcome: outcome_of(p),
        outcome_proof: path_of(p.outcome_proof),
        outcome_root_proof: path_of(p.outcome_root_proof),
        block_proof: Some(path_of(p.block_proof)),
    }
}

// ---------------------------------------------------------------- real header vectors

#[test]
fn real_mainnet_headers_match_rpc_hashes() {
    let mut all: Vec<&HdrVec> = vec![&GENESIS, &HEAD];
    all.extend(CONSECUTIVE.iter());
    all.extend(SKIPPED.iter());
    for v in [
        &INCL_230863691,
        &INCL_230863692,
        &INCL_230863693,
        &INCL_230863695,
        &INCL_230863696,
        &INCL_230863697,
        &INCL_230863698,
        &INCL_230863699,
        &INCL_230863705,
    ] {
        if !all.iter().any(|a| a.height == v.height) {
            all.push(v);
        }
    }
    assert!(all.len() >= 16);
    for v in all {
        let h = header_of(v);
        assert_eq!(h.inner_lite.encode().len(), INNER_LITE_LEN);
        assert_eq!(
            base58_encode(&h.inner_lite_hash()),
            v.inner_lite_hash_b58,
            "inner_lite_hash at height {}",
            v.height
        );
        let rest = hex::decode(v.inner_rest).unwrap();
        assert_eq!(base58_encode(&sha256(&rest)), v.inner_rest_hash_b58);
        assert_eq!(base58_encode(&h.inner_hash()), v.inner_hash_b58);
        assert_eq!(
            base58_encode(&h.block_hash()),
            v.hash_b58,
            "block hash at {}",
            v.height
        );
        let pre = NearBlockHeader::from_inner_rest_hash(v.prev_hash, h.inner_lite, sha256(&rest));
        assert_eq!(pre.block_hash(), h.block_hash());
        let enc = h.encode();
        assert_eq!(NearBlockHeader::decode(&enc).unwrap(), h);
    }
    assert_eq!(GENESIS.height, 9_820_210);
    assert_eq!(
        GENESIS.hash_b58,
        "EPnLgE7iEq9s7yTkos96M3cWymH5avBAPm3qx3NXqR8H"
    );
}

#[test]
fn real_mainnet_consecutive_headers_link() {
    assert_eq!(CONSECUTIVE.len(), 12);
    for w in CONSECUTIVE.windows(2) {
        let a = header_of(&w[0]);
        let b = header_of(&w[1]);
        assert_eq!(b.prev_hash, a.block_hash());
        assert_eq!(b.height(), a.height() + 1);
    }
}

#[test]
fn real_mainnet_skipped_height_links_with_gap() {
    let a = header_of(&SKIPPED[0]);
    let b = header_of(&SKIPPED[1]);
    let c = header_of(&SKIPPED[2]);
    assert_eq!(a.height(), 230_845_500);
    assert_eq!(b.height(), 230_845_502);
    assert_eq!(b.prev_hash, a.block_hash());
    assert_eq!(c.prev_hash, b.block_hash());
}

#[test]
fn base58_roundtrip_matches_near_hashes() {
    let h = base58_decode_hash(GENESIS.hash_b58).unwrap();
    assert_eq!(base58_encode(&h), GENESIS.hash_b58);
    assert_eq!(base58_decode("111").unwrap(), vec![0, 0, 0]);
    assert_eq!(base58_encode(&[0, 0, 1]), "112");
    assert_eq!(base58_decode("0OIl"), Err(LampNearError::Base58Invalid));
    assert_eq!(
        base58_decode_hash("1"),
        Err(LampNearError::Base58HashLength { got: 1 })
    );
}

#[test]
fn inner_rest_bytes_must_match_hash() {
    let v = &BLOCK_230863690;
    let h = header_of(v);
    let bad = NearBlockHeader::from_inner_rest_bytes_and_hash(
        v.prev_hash,
        h.inner_lite,
        hex::decode(v.inner_rest).unwrap(),
        [0u8; 32],
    );
    assert_eq!(bad, Err(LampNearError::InnerRestHashMismatch));
    let mut enc = h.encode();
    let last = enc.len() - 1;
    enc[last] ^= 1;
    assert_eq!(
        NearBlockHeader::decode(&enc),
        Err(LampNearError::InnerRestHashMismatch)
    );
}

// ---------------------------------------------------------------- Borsh

#[test]
fn borsh_strict_rules() {
    let mut r = BorshReader::new(&[2]);
    assert_eq!(
        r.read_bool(),
        Err(LampNearError::BorshInvalidBool { got: 2 })
    );
    let mut r = BorshReader::new(&[1, 0]);
    assert!(r.read_bool().unwrap());
    assert_eq!(
        r.finish(),
        Err(LampNearError::BorshTrailingBytes { extra: 1 })
    );
    let mut r = BorshReader::new(&[1, 2, 3]);
    assert_eq!(r.read_u64(), Err(LampNearError::BorshTruncated));
    let mut r = BorshReader::new(&[0xff, 0xff, 0xff, 0xff]);
    assert!(matches!(
        r.read_byte_vec(1 << 20),
        Err(LampNearError::BorshLengthExceedsCap { .. })
    ));
    let mut r = BorshReader::new(&[10, 0, 0, 0, 1]);
    assert_eq!(r.read_byte_vec(1 << 20), Err(LampNearError::BorshTruncated));
    let mut data = vec![5, 0, 0, 0];
    data.extend_from_slice(b"abcde");
    let mut r = BorshReader::new(&data);
    assert_eq!(
        r.read_byte_vec(4),
        Err(LampNearError::BorshLengthExceedsCap { len: 5, cap: 4 })
    );
    let mut r = BorshReader::new(&[1, 0, 0, 0, 0xff]);
    assert_eq!(r.read_string(10), Err(LampNearError::BorshInvalidUtf8));
    let mut r = BorshReader::new(&[1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(r.read_u64().unwrap(), 1);
    let mut r = BorshReader::new(&[0x02, 0x01]);
    assert_eq!(r.read_u16().unwrap(), 0x0102);
    let mut r = BorshReader::new(&[4, 3, 2, 1]);
    assert_eq!(r.read_u32().unwrap(), 0x0102_0304);
    let mut v = vec![0u8; 16];
    v[0] = 7;
    let mut r = BorshReader::new(&v);
    assert_eq!(r.read_u128().unwrap(), 7);
    let mut r = BorshReader::new(&[9u8; 64]);
    assert_eq!(r.read_array64().unwrap(), [9u8; 64]);
    let mut r = BorshReader::new(&[2, 0, 0, 0]);
    assert_eq!(
        r.read_option(|r| r.read_u8()),
        Err(LampNearError::BorshInvalidEnum { got: 2 })
    );
}

#[test]
fn inner_lite_length_is_strict() {
    let h = header_of(&GENESIS);
    let enc = h.inner_lite.encode();
    assert_eq!(BlockHeaderInnerLite::decode(&enc).unwrap(), h.inner_lite);
    assert_eq!(
        BlockHeaderInnerLite::decode(&enc[..207]),
        Err(LampNearError::InnerLiteLength { got: 207 })
    );
    let mut long = enc.clone();
    long.push(0);
    assert_eq!(
        BlockHeaderInnerLite::decode(&long),
        Err(LampNearError::InnerLiteLength { got: 209 })
    );
}

// ---------------------------------------------------------------- chain

fn chain_from(anchor: &HdrVec, w: u64) -> NearHeaderChain {
    NearHeaderChain::new(NearChainConfig::new(header_of(anchor), w)).unwrap()
}

#[test]
fn chain_config_rejects_zero_confirmations() {
    assert!(matches!(
        NearHeaderChain::new(NearChainConfig::new(header_of(&GENESIS), 0)),
        Err(LampNearError::InvalidConfig(_))
    ));
}

#[test]
fn chain_tracks_real_consecutive_blocks_and_depth() {
    let mut c = chain_from(&CONSECUTIVE[0], 3);
    for v in &CONSECUTIVE[1..] {
        let o = c.insert_header(header_of(v)).unwrap();
        assert!(o.new_best);
        assert!(!o.reorg);
    }
    assert_eq!(c.len(), CONSECUTIVE.len());
    let first = header_of(&CONSECUTIVE[0]).block_hash();
    assert_eq!(c.confirmations(&first).unwrap(), CONSECUTIVE.len() as u64);
    let tip = c.best_tip();
    assert_eq!(c.confirmations(&tip).unwrap(), 1);
    assert!(c.is_confirmed(&first));
    assert!(!c.is_confirmed(&tip));
    assert_eq!(c.status(&tip), HeaderStatus::Active);
    assert_eq!(c.status(&[7u8; 32]), HeaderStatus::Unknown);
    assert_eq!(c.active_chain().len(), CONSECUTIVE.len());
    assert_eq!(
        c.insert_header(header_of(&CONSECUTIVE[3])).unwrap_err(),
        LampNearError::DuplicateHeader
    );
    assert_eq!(
        c.insert_header(header_of(&GENESIS)).unwrap_err(),
        LampNearError::UnknownParent
    );
    // Bytes insertion path.
    let mut c2 = chain_from(&CONSECUTIVE[0], 1);
    let o = c2
        .insert_bytes(&header_of(&CONSECUTIVE[1]).encode())
        .unwrap();
    assert_eq!(o.hash, header_of(&CONSECUTIVE[1]).block_hash());
}

#[test]
fn chain_accepts_real_skipped_heights_and_counts_blocks_not_heights() {
    let mut c = chain_from(&SKIPPED[0], 3);
    c.insert_header(header_of(&SKIPPED[1])).unwrap();
    c.insert_header(header_of(&SKIPPED[2])).unwrap();
    let a = header_of(&SKIPPED[0]).block_hash();
    // Three blocks, but the height delta is 4 because 230845501 was skipped.
    assert_eq!(c.confirmations(&a).unwrap(), 3);
    assert_eq!(c.height_depth(&a).unwrap(), 4);
    assert!(c.is_confirmed(&a));
    let b = header_of(&SKIPPED[1]).block_hash();
    assert_eq!(c.confirmations(&b).unwrap(), 2);
    assert!(!c.is_confirmed(&b));
}

#[test]
fn chain_rejects_bad_linkage() {
    let mut c = chain_from(&CONSECUTIVE[0], 1);
    let mut same_height = header_of(&CONSECUTIVE[1]);
    same_height.inner_lite.height = CONSECUTIVE[0].height;
    assert_eq!(
        c.insert_header(same_height).unwrap_err(),
        LampNearError::BadHeight
    );
    let mut old_time = header_of(&CONSECUTIVE[1]);
    old_time.inner_lite.timestamp = CONSECUTIVE[0].timestamp;
    assert_eq!(
        c.insert_header(old_time).unwrap_err(),
        LampNearError::TimestampNotIncreasing
    );
    let mut cfg = NearChainConfig::new(header_of(&CONSECUTIVE[0]), 1);
    cfg.require_increasing_timestamp = false;
    let mut c2 = NearHeaderChain::new(cfg).unwrap();
    let mut old_time = header_of(&CONSECUTIVE[1]);
    old_time.inner_lite.timestamp = CONSECUTIVE[0].timestamp;
    assert!(c2.insert_header(old_time).is_ok());
    let mut wrong_prev = header_of(&CONSECUTIVE[1]);
    wrong_prev.prev_hash = [1u8; 32];
    assert_eq!(
        c.insert_header(wrong_prev).unwrap_err(),
        LampNearError::UnknownParent
    );
}

/// Synthetic child of a parent with the given height and a distinguishing nonce.
fn child(parent: &NearBlockHeader, height: u64, nonce: u8) -> NearBlockHeader {
    let mut lite = parent.inner_lite;
    lite.height = height;
    lite.timestamp = parent.timestamp() + 1;
    lite.next_bp_hash[0] = nonce;
    NearBlockHeader::from_inner_rest_hash(parent.block_hash(), lite, [nonce; 32])
}

#[test]
fn chain_detects_orphans_rollbacks_and_breaks_ties_deterministically() {
    let anchor = header_of(&CONSECUTIVE[0]);
    let a1 = child(&anchor, anchor.height() + 1, 1);
    let b1 = child(&anchor, anchor.height() + 1, 2);
    let (winner, loser) = if a1.block_hash() < b1.block_hash() {
        (a1.clone(), b1.clone())
    } else {
        (b1.clone(), a1.clone())
    };

    let mut c = NearHeaderChain::new(NearChainConfig::new(anchor.clone(), 1)).unwrap();
    c.insert_header(winner.clone()).unwrap();
    let o = c.insert_header(loser.clone()).unwrap();
    assert!(!o.new_best);
    assert_eq!(c.best_tip(), winner.block_hash());
    assert_eq!(c.status(&loser.block_hash()), HeaderStatus::Orphaned);

    // Opposite arrival order gives the same winner.
    let mut d = NearHeaderChain::new(NearChainConfig::new(anchor.clone(), 1)).unwrap();
    d.insert_header(loser.clone()).unwrap();
    d.insert_header(winner.clone()).unwrap();
    assert_eq!(d.best_tip(), winner.block_hash());
    // The loser arrived first, so it was active before the winner replaced it.
    assert_eq!(d.status(&loser.block_hash()), HeaderStatus::RolledBack);
    assert_eq!(d.status(&winner.block_hash()), HeaderStatus::Active);

    // Extend the losing branch until it is taller: the winner is rolled back.
    let l2 = child(&loser, loser.height() + 1, 3);
    let o = c.insert_header(l2.clone()).unwrap();
    assert!(o.new_best);
    assert!(o.reorg);
    assert_eq!(o.rolled_back, vec![winner.block_hash()]);
    assert_eq!(c.status(&winner.block_hash()), HeaderStatus::RolledBack);
    assert_eq!(c.status(&loser.block_hash()), HeaderStatus::Active);
    assert_eq!(
        c.confirmations(&winner.block_hash()),
        Err(LampNearError::HeaderNotActive)
    );
    assert_eq!(c.confirmations(&loser.block_hash()).unwrap(), 2);
}

// ---------------------------------------------------------------- Merkle and proofs

#[test]
fn merkle_direction_rules_match_nearcore() {
    let item = [1u8; 32];
    let sib = [2u8; 32];
    let left = [MerklePathItem {
        hash: sib,
        direction: Direction::Left,
    }];
    let right = [MerklePathItem {
        hash: sib,
        direction: Direction::Right,
    }];
    assert_eq!(
        compute_root_from_path(&left, item),
        sha256(&[sib, item].concat())
    );
    assert_eq!(
        compute_root_from_path(&right, item),
        sha256(&[item, sib].concat())
    );
    assert_eq!(compute_root_from_path(&[], item), item);
    let enc = encode_merkle_path(&left);
    assert_eq!(enc.len(), 4 + 33);
    assert_eq!(enc[36], 0);
    assert_eq!(decode_merkle_path(&enc).unwrap(), left.to_vec());
    let mut bad = encode_merkle_path(&right);
    bad[36] = 2;
    assert_eq!(
        decode_merkle_path(&bad),
        Err(LampNearError::BorshInvalidEnum { got: 2 })
    );
    let mut trailing = encode_merkle_path(&right);
    trailing.push(0);
    assert_eq!(
        decode_merkle_path(&trailing),
        Err(LampNearError::BorshTrailingBytes { extra: 1 })
    );
    let long = vec![
        MerklePathItem {
            hash: sib,
            direction: Direction::Left
        };
        65
    ];
    assert!(!verify_merkle_path(
        &compute_root_from_path(&long, item),
        &long,
        item
    ));
}

#[test]
fn real_mainnet_outcome_proofs_verify() {
    let head = header_of(&HEAD);
    assert_eq!(PROOFS.len(), 7);
    let mut with_logs = 0;
    let mut nonempty_value = 0;
    for p in PROOFS {
        let incl = incl_of(p.inclusion);
        assert!(p.kind == "tx" || p.kind == "receipt");
        let proof = proof_of(p);
        let inc = verify_outcome_in_block(&incl, &proof).expect("outcome proof");
        assert_eq!(inc.block_hash, incl.block_hash());
        verify_block_in_head(&head, &inc.block_hash, proof.block_proof.as_ref().unwrap())
            .expect("block proof");
        if !p.logs.is_empty() {
            with_logs += 1;
        }
        if !p.status_value.is_empty() {
            nonempty_value += 1;
        }
        let enc = proof.outcome.encode();
        assert_eq!(ExecutionOutcomeWithId::decode(&enc).unwrap(), proof.outcome);

        if !proof.outcome_proof.is_empty() {
            let mut bad = proof.clone();
            bad.outcome_proof[0].hash[0] ^= 1;
            assert_eq!(
                verify_outcome_in_block(&incl, &bad),
                Err(LampNearError::MerkleRootMismatch)
            );
            let mut flipped = proof.clone();
            flipped.outcome_proof[0].direction = match flipped.outcome_proof[0].direction {
                Direction::Left => Direction::Right,
                Direction::Right => Direction::Left,
            };
            assert_eq!(
                verify_outcome_in_block(&incl, &flipped),
                Err(LampNearError::MerkleRootMismatch)
            );
        }
        let mut bad = proof.clone();
        bad.outcome.logs.push("extra".to_string());
        assert_eq!(
            verify_outcome_in_block(&incl, &bad),
            Err(LampNearError::MerkleRootMismatch)
        );
        let mut bad = proof.clone();
        bad.outcome.executor_id.push('x');
        assert_eq!(
            verify_outcome_in_block(&incl, &bad),
            Err(LampNearError::MerkleRootMismatch)
        );
        let mut bad = proof.clone();
        bad.block_hash[0] ^= 1;
        assert_eq!(
            verify_outcome_in_block(&incl, &bad),
            Err(LampNearError::OutcomeBlockMismatch)
        );
        let mut bp = proof.block_proof.clone().unwrap();
        bp[0].hash[3] ^= 0x80;
        assert_eq!(
            verify_block_in_head(&head, &inc.block_hash, &bp),
            Err(LampNearError::MerkleRootMismatch)
        );
        // The inclusion block's own block_merkle_root is not the head's.
        assert_ne!(
            incl.inner_lite.block_merkle_root,
            head.inner_lite.block_merkle_root
        );
    }
    assert!(with_logs >= 4);
    assert!(nonempty_value >= 1);
}

#[test]
fn outcome_codec_rejects_bad_status_and_trailing_bytes() {
    let o = outcome_of(&PROOFS[0]);
    let mut enc = o.encode();
    enc.push(0);
    assert_eq!(
        ExecutionOutcomeWithId::decode(&enc),
        Err(LampNearError::BorshTrailingBytes { extra: 1 })
    );
    let enc = o.encode();
    let cut = &enc[..enc.len() - 1];
    assert!(ExecutionOutcomeWithId::decode(cut).is_err());
}

// ---------------------------------------------------------------- stamps

fn stamp(i: u64, root: u8, verdict: StampVerdict) -> DemiurgeStamp {
    DemiurgeStamp {
        version: 1,
        verdict,
        position: Position::record(i),
        root: [root; 32],
    }
}

#[test]
fn stamp_payload_layout_matches_other_lamps() {
    let s = stamp(0x0102_0304_0506_0708, 0xab, StampVerdict::Valid);
    let p = encode_stamp_payload(&s);
    assert_eq!(p.len(), 54);
    assert_eq!(&p[0..4], b"MTHX");
    assert_eq!(p[4], 1);
    assert_eq!(p[5], 1);
    assert_eq!(&p[6..14], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(&p[14..22], &[0u8; 8]);
    assert_eq!(&p[22..54], &[0xab; 32]);
    assert_eq!(decode_stamp_payload(&p).unwrap(), s);
    let line = encode_stamp_log(DEFAULT_LOG_PREFIX, &s);
    assert_eq!(line.len(), 5 + 108);
    assert_eq!(decode_stamp_log(DEFAULT_LOG_PREFIX, &line).unwrap(), s);
    let upper = format!("MTHX:{}", line[5..].to_uppercase());
    assert!(decode_stamp_log(DEFAULT_LOG_PREFIX, &upper).is_err());
    assert!(decode_stamp_log(DEFAULT_LOG_PREFIX, &line[..line.len() - 1]).is_err());
    assert!(decode_stamp_log(DEFAULT_LOG_PREFIX, &(line.clone() + "00")).is_err());
    assert!(decode_stamp_log("OTHER:", &line).is_err());
}

fn stamp_outcome(
    logs: Vec<String>,
    status: ExecutionStatus,
    executor: &str,
) -> ExecutionOutcomeWithId {
    ExecutionOutcomeWithId {
        id: [0x55; 32],
        logs,
        receipt_ids: vec![[0x66; 32]],
        gas_burnt: 123,
        tokens_burnt: 456,
        executor_id: executor.to_string(),
        status,
    }
}

/// Child header whose outcome_root commits exactly this outcome through empty paths:
/// outcome_root = SHA-256(leaf).
fn header_committing(
    parent: &NearBlockHeader,
    outcome: &ExecutionOutcomeWithId,
    nonce: u8,
) -> NearBlockHeader {
    let mut h = child(parent, parent.height() + 1, nonce);
    h.inner_lite.outcome_root = sha256(&outcome.leaf_hash());
    h
}

fn stamp_proof_for(h: &NearBlockHeader, outcome: &ExecutionOutcomeWithId) -> StampProof {
    StampProof {
        outcome_proof: OutcomeProof {
            block_hash: h.block_hash(),
            outcome: outcome.clone(),
            outcome_proof: vec![],
            outcome_root_proof: vec![],
            block_proof: None,
        },
        head_hash: None,
    }
}

struct Fixture {
    chain: NearHeaderChain,
    incl: NearBlockHeader,
}

/// Anchor, the inclusion header committing the outcome, then extra blocks on top.
fn fixture(outcome: &ExecutionOutcomeWithId, extra: u64, w: u64) -> Fixture {
    let anchor = header_of(&CONSECUTIVE[0]);
    let mut chain = NearHeaderChain::new(NearChainConfig::new(anchor.clone(), w)).unwrap();
    let incl = header_committing(&anchor, outcome, 42);
    chain.insert_header(incl.clone()).unwrap();
    let mut prev = incl.clone();
    for i in 0..extra {
        let n = child(&prev, prev.height() + 1, (100 + i) as u8);
        chain.insert_header(n.clone()).unwrap();
        prev = n;
    }
    Fixture { chain, incl }
}

#[test]
fn stamp_verifies_when_confirmed_and_valid() {
    let s = stamp(7, 0xaa, StampVerdict::Valid);
    let line = encode_stamp_log(DEFAULT_LOG_PREFIX, &s);
    let o = stamp_outcome(
        vec!["EVENT_JSON:{}".to_string(), line],
        ExecutionStatus::SuccessValue(vec![]),
        "emitter.near",
    );
    let f = fixture(&o, 2, 3);
    let cfg = StampConfig::new("emitter.near");
    let p = stamp_proof_for(&f.incl, &o);
    let v = verify_stamp(&f.chain, &cfg, &p).unwrap();
    assert_eq!(v.stamp, s);
    assert_eq!(v.log_index, 1);
    assert_eq!(v.confirmations, 3);
    assert_eq!(v.block_hash, f.incl.block_hash());

    let o2 = stamp_outcome(
        vec![encode_stamp_log(DEFAULT_LOG_PREFIX, &s)],
        ExecutionStatus::SuccessReceiptId([1; 32]),
        "emitter.near",
    );
    let f2 = fixture(&o2, 2, 3);
    assert!(verify_stamp(&f2.chain, &cfg, &stamp_proof_for(&f2.incl, &o2)).is_ok());
}

#[test]
fn stamp_rejects_insufficient_depth_wrong_emitter_failure_seen_and_malformed() {
    let s = stamp(7, 0xaa, StampVerdict::Valid);
    let line = encode_stamp_log(DEFAULT_LOG_PREFIX, &s);
    let o = stamp_outcome(
        vec![line.clone()],
        ExecutionStatus::SuccessValue(vec![]),
        "emitter.near",
    );
    let cfg = StampConfig::new("emitter.near");

    let f = fixture(&o, 1, 3);
    assert_eq!(
        verify_stamp(&f.chain, &cfg, &stamp_proof_for(&f.incl, &o)),
        Err(LampNearError::InsufficientConfirmations { have: 2, need: 3 })
    );

    let f = fixture(&o, 3, 3);
    let p = stamp_proof_for(&f.incl, &o);
    assert_eq!(
        verify_stamp(&f.chain, &StampConfig::new("other.near"), &p),
        Err(LampNearError::WrongEmitter)
    );

    for status in [ExecutionStatus::Failure, ExecutionStatus::Unknown] {
        let bad = stamp_outcome(vec![line.clone()], status, "emitter.near");
        let f = fixture(&bad, 3, 3);
        assert_eq!(
            verify_stamp(&f.chain, &cfg, &stamp_proof_for(&f.incl, &bad)),
            Err(LampNearError::ExecutionNotSuccessful)
        );
    }

    let seen = stamp(7, 0xaa, StampVerdict::Seen);
    let so = stamp_outcome(
        vec![encode_stamp_log(DEFAULT_LOG_PREFIX, &seen)],
        ExecutionStatus::SuccessValue(vec![]),
        "emitter.near",
    );
    let f = fixture(&so, 3, 3);
    assert_eq!(
        verify_stamp(&f.chain, &cfg, &stamp_proof_for(&f.incl, &so)),
        Err(LampNearError::StampSaysSeen)
    );
    assert_eq!(encode_stamp_payload(&seen)[5], VERDICT_SEEN);

    let mo = stamp_outcome(
        vec!["MTHX:zz".to_string()],
        ExecutionStatus::SuccessValue(vec![]),
        "emitter.near",
    );
    let f = fixture(&mo, 3, 3);
    assert!(matches!(
        verify_stamp(&f.chain, &cfg, &stamp_proof_for(&f.incl, &mo)),
        Err(LampNearError::StampMalformed(_))
    ));

    let no = stamp_outcome(
        vec!["hello".to_string()],
        ExecutionStatus::SuccessValue(vec![]),
        "emitter.near",
    );
    assert_eq!(
        stamp_from_outcome(&no, &cfg),
        Err(LampNearError::StampLogNotFound)
    );

    let other = stamp(7, 0xbb, StampVerdict::Valid);
    let co = stamp_outcome(
        vec![line.clone(), encode_stamp_log(DEFAULT_LOG_PREFIX, &other)],
        ExecutionStatus::SuccessValue(vec![]),
        "emitter.near",
    );
    assert_eq!(
        stamp_from_outcome(&co, &cfg),
        Err(LampNearError::StampLogsConflict)
    );
    let same = stamp_outcome(
        vec![line.clone(), line.clone()],
        ExecutionStatus::SuccessValue(vec![]),
        "emitter.near",
    );
    assert_eq!(stamp_from_outcome(&same, &cfg).unwrap().0, 0);

    let f = fixture(&o, 3, 3);
    let mut p = stamp_proof_for(&f.incl, &o);
    p.outcome_proof.outcome.gas_burnt += 1;
    assert_eq!(
        verify_stamp(&f.chain, &cfg, &p),
        Err(LampNearError::MerkleRootMismatch)
    );

    // Unknown inclusion block.
    let mut p = stamp_proof_for(&f.incl, &o);
    p.outcome_proof.block_hash = [9u8; 32];
    assert_eq!(
        verify_stamp(&f.chain, &cfg, &p),
        Err(LampNearError::UnknownHeader)
    );
}

#[test]
fn stamp_block_proof_is_checked_against_head() {
    let head = header_of(&HEAD);
    let p = &PROOFS[2];
    let incl = incl_of(p.inclusion);
    let real = proof_of(p);
    verify_block_in_head(
        &head,
        &incl.block_hash(),
        real.block_proof.as_ref().unwrap(),
    )
    .unwrap();

    // The chain is anchored at the inclusion block. Its own block_merkle_root does not
    // contain itself, so the real block proof (which reaches the later head) must fail
    // against it, and a corrupted proof must fail too.
    let chain = NearHeaderChain::new(NearChainConfig::new(incl.clone(), 1)).unwrap();
    let cfg = StampConfig::new(p.executor_id);
    let sp = StampProof {
        outcome_proof: real.clone(),
        head_hash: Some(incl.block_hash()),
    };
    assert_eq!(
        verify_stamp(&chain, &cfg, &sp),
        Err(LampNearError::MerkleRootMismatch)
    );
    let sp = StampProof {
        outcome_proof: real.clone(),
        head_hash: None,
    };
    assert!(matches!(
        verify_stamp(&chain, &cfg, &sp),
        Err(LampNearError::InvalidConfig(_))
    ));
    let sp = StampProof {
        outcome_proof: real.clone(),
        head_hash: Some([4u8; 32]),
    };
    assert_eq!(
        verify_stamp(&chain, &cfg, &sp),
        Err(LampNearError::UnknownHeader)
    );

    // A head that does commit the inclusion block: use the real head as the anchor and
    // check the block proof directly, then through verify_stamp with a synthetic stamp log
    // is not possible without changing the committed logs, so check the head path here.
    let head_chain = NearHeaderChain::new(NearChainConfig::new(head.clone(), 1)).unwrap();
    assert!(head_chain.is_active(&head.block_hash()));
}

#[test]
fn equivocation_is_flagged_for_conflicting_roots_at_same_position() {
    let a = stamp(9, 0x01, StampVerdict::Valid);
    let b = stamp(9, 0x02, StampVerdict::Valid);
    let oa = stamp_outcome(
        vec![encode_stamp_log(DEFAULT_LOG_PREFIX, &a)],
        ExecutionStatus::SuccessValue(vec![]),
        "emitter.near",
    );
    let ob = stamp_outcome(
        vec![encode_stamp_log(DEFAULT_LOG_PREFIX, &b)],
        ExecutionStatus::SuccessReceiptId([2; 32]),
        "emitter.near",
    );
    let fa = fixture(&oa, 3, 2);
    let fb = fixture(&ob, 3, 2);
    let cfg = StampConfig::new("emitter.near");
    let mut log = StampLog::new();
    let (_, r1) = log
        .verify_and_record(&fa.chain, &cfg, &stamp_proof_for(&fa.incl, &oa))
        .unwrap();
    assert_eq!(r1, RecordOutcome::Accepted);
    let (_, r2) = log
        .verify_and_record(&fa.chain, &cfg, &stamp_proof_for(&fa.incl, &oa))
        .unwrap();
    assert_eq!(r2, RecordOutcome::Duplicate);
    let (_, r3) = log
        .verify_and_record(&fb.chain, &cfg, &stamp_proof_for(&fb.incl, &ob))
        .unwrap();
    match r3 {
        RecordOutcome::Equivocation { position, roots } => {
            assert_eq!(position, Position::record(9));
            assert_eq!(roots, vec![[0x01; 32], [0x02; 32]]);
        }
        other => panic!("expected equivocation, got {other:?}"),
    }
    assert!(log.is_equivocated(&Position::record(9)));
    assert_eq!(log.equivocated_positions(), vec![Position::record(9)]);
    assert_eq!(log.stamps_at(&Position::record(9)).len(), 3);
    assert_eq!(
        log.conflicting_roots(&Position::record(9)),
        Some(&[[0x01; 32], [0x02; 32]][..])
    );
    assert!(!log.is_equivocated(&Position::record(10)));

    let mut p = stamp_proof_for(&fa.incl, &oa);
    p.outcome_proof.outcome.gas_burnt += 1;
    assert!(log.verify_and_record(&fa.chain, &cfg, &p).is_err());
    assert_eq!(log.stamps_at(&Position::record(9)).len(), 3);
}

#[test]
fn stamp_on_rolled_back_header_is_rejected_and_reported() {
    let s = stamp(3, 0x33, StampVerdict::Valid);
    let o = stamp_outcome(
        vec![encode_stamp_log(DEFAULT_LOG_PREFIX, &s)],
        ExecutionStatus::SuccessValue(vec![]),
        "emitter.near",
    );
    let anchor = header_of(&CONSECUTIVE[0]);
    let mut chain = NearHeaderChain::new(NearChainConfig::new(anchor.clone(), 1)).unwrap();
    let incl = header_committing(&anchor, &o, 42);
    chain.insert_header(incl.clone()).unwrap();
    let cfg = StampConfig::new("emitter.near");
    let mut log = StampLog::new();
    let (v, _) = log
        .verify_and_record(&chain, &cfg, &stamp_proof_for(&incl, &o))
        .unwrap();
    assert!(StampLog::still_confirmed(&chain, &v));

    let rival = child(&anchor, anchor.height() + 1, 77);
    chain.insert_header(rival.clone()).unwrap();
    let r2 = child(&rival, rival.height() + 1, 78);
    chain.insert_header(r2.clone()).unwrap();
    assert_eq!(chain.best_tip(), r2.block_hash());
    assert_eq!(chain.status(&incl.block_hash()), HeaderStatus::RolledBack);
    assert_eq!(
        verify_stamp(&chain, &cfg, &stamp_proof_for(&incl, &o)),
        Err(LampNearError::HeaderNotActive)
    );
    assert_eq!(log.stamps_invalidated_by_reorg(&chain).len(), 1);
    assert!(!StampLog::still_confirmed(&chain, &v));
}

// ---------------------------------------------------------------- proptests

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn prop_borsh_reader_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let mut r = BorshReader::new(&bytes);
        let _ = r.read_u128();
        let _ = r.read_bool();
        let _ = r.read_byte_vec(64);
        let _ = r.read_string(64);
        let _ = r.read_vec(16, |r| r.read_array32());
        let _ = r.finish();
        let _ = NearBlockHeader::decode(&bytes);
        let _ = ExecutionOutcomeWithId::decode(&bytes);
        let _ = decode_merkle_path(&bytes);
    }

    #[test]
    fn prop_base58_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        let s = base58_encode(&bytes);
        prop_assert_eq!(base58_decode(&s).unwrap(), bytes);
    }

    #[test]
    fn prop_inner_lite_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 208..=208)) {
        let l = BlockHeaderInnerLite::decode(&bytes).unwrap();
        prop_assert_eq!(l.encode(), bytes);
    }

    #[test]
    fn prop_header_bit_flip_changes_block_hash(i in 0usize..208, bit in 0u8..8) {
        let h = header_of(&BLOCK_230863691);
        let mut lite = h.inner_lite.encode();
        lite[i] ^= 1 << bit;
        let changed = BlockHeaderInnerLite::decode(&lite).unwrap();
        let h2 = NearBlockHeader::from_inner_rest_hash(h.prev_hash, changed, h.inner_rest_hash);
        prop_assert_ne!(h2.block_hash(), h.block_hash());
    }

    #[test]
    fn prop_bad_merkle_path_rejected(i in 0usize..20, bit in 0u8..8, which in 0usize..7) {
        let head = header_of(&HEAD);
        let p = &PROOFS[which];
        let incl = incl_of(p.inclusion);
        let mut proof = proof_of(p);
        let bp = proof.block_proof.clone().unwrap();
        let idx = i % bp.len();
        let mut bad = bp.clone();
        bad[idx].hash[0] ^= 1 << bit;
        prop_assert!(verify_block_in_head(&head, &incl.block_hash(), &bad).is_err());
        let j = i % proof.outcome_root_proof.len();
        proof.outcome_root_proof[j].hash[1] ^= 1 << bit;
        prop_assert!(verify_outcome_in_block(&incl, &proof).is_err());
    }

    #[test]
    fn prop_outcome_bit_flip_rejected(which in 0usize..7, field in 0usize..4, bit in 0u8..8) {
        let p = &PROOFS[which];
        let incl = incl_of(p.inclusion);
        let mut proof = proof_of(p);
        match field {
            0 => proof.outcome.gas_burnt ^= 1 << bit,
            1 => proof.outcome.tokens_burnt ^= 1u128 << bit,
            2 => proof.outcome.id[0] ^= 1 << bit,
            _ => {
                if proof.outcome.receipt_ids.is_empty() {
                    proof.outcome.receipt_ids.push([1 << bit; 32]);
                } else {
                    proof.outcome.receipt_ids[0][0] ^= 1 << bit;
                }
            }
        }
        prop_assert!(verify_outcome_in_block(&incl, &proof).is_err());
    }

    #[test]
    fn prop_confirmation_depth_threshold(extra in 0u64..8, w in 1u64..8) {
        let s = stamp(1, 0x44, StampVerdict::Valid);
        let o = stamp_outcome(
            vec![encode_stamp_log(DEFAULT_LOG_PREFIX, &s)],
            ExecutionStatus::SuccessValue(vec![]),
            "emitter.near",
        );
        let f = fixture(&o, extra, w);
        let cfg = StampConfig::new("emitter.near");
        let res = verify_stamp(&f.chain, &cfg, &stamp_proof_for(&f.incl, &o));
        if extra + 1 >= w {
            prop_assert!(res.is_ok());
            prop_assert_eq!(res.unwrap().confirmations, extra + 1);
        } else {
            prop_assert_eq!(
                res,
                Err(LampNearError::InsufficientConfirmations { have: extra + 1, need: w })
            );
        }
    }

    #[test]
    fn prop_equivocation_detected_iff_roots_differ(r1 in any::<u8>(), r2 in any::<u8>(), i in any::<u64>()) {
        let mk = |root: u8| {
            let s = stamp(i, root, StampVerdict::Valid);
            stamp_outcome(
                vec![encode_stamp_log(DEFAULT_LOG_PREFIX, &s)],
                ExecutionStatus::SuccessValue(vec![]),
                "emitter.near",
            )
        };
        let oa = mk(r1);
        let ob = mk(r2);
        let fa = fixture(&oa, 1, 1);
        let fb = fixture(&ob, 1, 1);
        let cfg = StampConfig::new("emitter.near");
        let mut log = StampLog::new();
        log.verify_and_record(&fa.chain, &cfg, &stamp_proof_for(&fa.incl, &oa)).unwrap();
        let (_, second) = log.verify_and_record(&fb.chain, &cfg, &stamp_proof_for(&fb.incl, &ob)).unwrap();
        if r1 == r2 {
            prop_assert_eq!(second, RecordOutcome::Duplicate);
            prop_assert!(!log.is_equivocated(&Position::record(i)));
        } else {
            prop_assert!(matches!(second, RecordOutcome::Equivocation { .. }), "expected equivocation");
            prop_assert!(log.is_equivocated(&Position::record(i)));
        }
    }

    #[test]
    fn prop_stamp_log_hex_roundtrip(i in any::<u64>(), k in any::<u64>(), root in proptest::collection::vec(any::<u8>(), 32), valid in any::<bool>()) {
        let mut r = [0u8; 32];
        r.copy_from_slice(&root);
        let s = DemiurgeStamp {
            version: 1,
            verdict: if valid { StampVerdict::Valid } else { StampVerdict::Seen },
            position: Position { demiurge_index: i, checkpoint: k },
            root: r,
        };
        let line = encode_stamp_log(DEFAULT_LOG_PREFIX, &s);
        prop_assert_eq!(decode_stamp_log(DEFAULT_LOG_PREFIX, &line).unwrap(), s);
    }
}
// יְהֹוָה יִרְאֶה
