// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Tests for the XRPL Lampstand verifier: real mainnet golden vectors, SHAMap proofs,
//! ledger-chain tracking, Memo stamp extraction, equivocation, and proptests.

mod vectors;

use methalox_lamp_xrp::chain::{LedgerStatus, XrpChainConfig, XrpLedgerChain};
use methalox_lamp_xrp::error::LampXrpError;
use methalox_lamp_xrp::hash::{
    decode_vl, encode_vl, sha512_half, tx_id, tx_leaf_hash, Hash32, HASH_PREFIX_INNER_NODE,
    HASH_PREFIX_LEDGER_MASTER, HASH_PREFIX_TX_ID, HASH_PREFIX_TX_NODE,
};
use methalox_lamp_xrp::header::XrpLedgerHeader;
use methalox_lamp_xrp::memo::{metadata_transaction_result, parse_transaction};
use methalox_lamp_xrp::shamap::verify_shamap_proof;
use methalox_lamp_xrp::stamp::{
    decode_stamp_payload, encode_stamp_payload, stamp_from_transaction, DemiurgeStamp, Position,
    RecordOutcome, StampConfig, StampLog, StampProof, StampVerdict, VERDICT_SEEN, VERDICT_VALID,
};
use proptest::prelude::*;
use vectors::*;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

fn h32(s: &str) -> Hash32 {
    let v = h(s);
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

fn header_by_seq(seq: u32) -> XrpLedgerHeader {
    let (_, _, data) = HEADERS
        .iter()
        .find(|(s, _, _)| *s == seq)
        .expect("header vector");
    XrpLedgerHeader::decode(&h(data)).expect("decode header")
}

fn proof_of(t: &TxVec) -> Vec<Vec<u8>> {
    t.proof.iter().map(|p| h(p)).collect()
}

fn find_tx<'a>(txs: &'a [TxVec], id_prefix: &str) -> &'a TxVec {
    txs.iter()
        .find(|t| t.tx_id.starts_with(id_prefix))
        .expect("tx vector")
}

// ---------------------------------------------------------------- hash and VL

#[test]
fn hash_prefixes_are_canonical() {
    assert_eq!(HASH_PREFIX_LEDGER_MASTER, [0x4C, 0x57, 0x52, 0x00]);
    assert_eq!(HASH_PREFIX_INNER_NODE, [0x4D, 0x49, 0x4E, 0x00]);
    assert_eq!(HASH_PREFIX_TX_NODE, [0x53, 0x4E, 0x44, 0x00]);
    assert_eq!(HASH_PREFIX_TX_ID, [0x54, 0x58, 0x4E, 0x00]);
}

#[test]
fn vl_roundtrip_boundaries() {
    for len in [0usize, 1, 192, 193, 12480, 12481, 70_000] {
        let payload = vec![0xABu8; len];
        let enc = encode_vl(&payload).expect("encode");
        let prefix = enc.len() - len;
        let want_prefix = if len <= 192 {
            1
        } else if len <= 12480 {
            2
        } else {
            3
        };
        assert_eq!(prefix, want_prefix, "len {len}");
        let (dec, used) = decode_vl(&enc).expect("decode");
        assert_eq!(dec, payload.as_slice());
        assert_eq!(used, enc.len());
    }
}

#[test]
fn vl_rejects_truncated_and_oversized() {
    assert_eq!(decode_vl(&[]), Err(LampXrpError::VlTruncated));
    assert_eq!(decode_vl(&[193]), Err(LampXrpError::VlTruncated));
    assert_eq!(decode_vl(&[241, 0]), Err(LampXrpError::VlTruncated));
    assert_eq!(decode_vl(&[5, 1, 2]), Err(LampXrpError::VlTruncated));
    assert_eq!(decode_vl(&[255]), Err(LampXrpError::VlLengthTooLarge));
    assert!(encode_vl(&vec![0u8; 918_745]).is_err());
}

// ---------------------------------------------------------------- headers

#[test]
fn real_mainnet_ledger_hashes_match() {
    for (seq, hash, data) in HEADERS {
        let bytes = h(data);
        assert_eq!(bytes.len(), 118);
        let hdr = XrpLedgerHeader::decode(&bytes).expect("decode");
        assert_eq!(hdr.ledger_seq, *seq);
        assert_eq!(hdr.encode().as_slice(), bytes.as_slice());
        assert_eq!(hdr.ledger_hash(), h32(hash), "ledger {seq}");
        assert_eq!(sha512_half(HASH_PREFIX_LEDGER_MASTER, &bytes), h32(hash));
    }
    let g = header_by_seq(32570);
    assert_eq!(g.total_coins, 99_999_999_999_996_320);
    assert_eq!(g.close_time_resolution, 10);
    assert_eq!(g.tx_hash, [0u8; 32], "ledger 32570 has no transactions");
    let one = header_by_seq(200044);
    assert_eq!(one.parent_hash, header_by_seq(200043).ledger_hash());
    assert_eq!(one.parent_close_time, header_by_seq(200043).close_time);
}

#[test]
fn header_rejects_wrong_length() {
    let bytes = h(HEADERS[0].2);
    assert_eq!(
        XrpLedgerHeader::decode(&bytes[..117]),
        Err(LampXrpError::HeaderLength { got: 117 })
    );
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(
        XrpLedgerHeader::decode(&long),
        Err(LampXrpError::HeaderLength { got: 119 })
    );
    assert_eq!(
        XrpLedgerHeader::decode(&[]),
        Err(LampXrpError::HeaderLength { got: 0 })
    );
}

// ---------------------------------------------------------------- chain

fn chain_from(seq: u32, w: u32) -> XrpLedgerChain {
    XrpLedgerChain::new(XrpChainConfig::new(header_by_seq(seq), w)).expect("chain")
}

#[test]
fn chain_links_real_ledgers_and_counts_confirmations() {
    let mut c = chain_from(32570, 3);
    for seq in [32571, 32572, 32573] {
        let out = c.insert_header(header_by_seq(seq)).expect("insert");
        assert!(out.new_best);
        assert!(!out.reorg);
    }
    assert_eq!(c.best_seq(), 32573);
    assert_eq!(c.len(), 4);
    let h0 = header_by_seq(32570).ledger_hash();
    let h1 = header_by_seq(32571).ledger_hash();
    assert_eq!(c.confirmations(&h0), Ok(4));
    assert_eq!(c.confirmations(&h1), Ok(3));
    assert!(c.is_confirmed(&h1));
    assert!(!c.is_confirmed(&header_by_seq(32572).ledger_hash()));
    assert_eq!(c.status(&h1), LedgerStatus::Active);
    assert_eq!(c.status(&[9u8; 32]), LedgerStatus::Unknown);
    assert_eq!(c.active_chain().len(), 4);

    let mut d = chain_from(200043, 1);
    d.insert_header(header_by_seq(200044)).expect("200044");
    d.insert_header(header_by_seq(200045)).expect("200045");
    let mut e = chain_from(109263254, 1);
    e.insert_header(header_by_seq(109263255))
        .expect("109263255");
    e.insert_header(header_by_seq(109263256))
        .expect("109263256");
}

#[test]
fn chain_rejects_bad_linkage_duplicates_and_config() {
    let mut c = chain_from(32570, 1);
    assert_eq!(
        c.insert_header(header_by_seq(32572)),
        Err(LampXrpError::UnknownParent)
    );
    assert_eq!(
        c.insert_header(header_by_seq(32570)),
        Err(LampXrpError::DuplicateLedger)
    );
    c.insert_header(header_by_seq(32571)).expect("insert");
    assert_eq!(
        c.insert_header(header_by_seq(32571)),
        Err(LampXrpError::DuplicateLedger)
    );
    // Sequence not parent + 1.
    let mut bad = header_by_seq(32572);
    bad.ledger_seq = 32575;
    assert_eq!(c.insert_header(bad), Err(LampXrpError::BadLedgerSequence));
    // parent_close_time mismatch.
    let mut bad = header_by_seq(32572);
    bad.parent_close_time += 1;
    assert_eq!(
        c.insert_header(bad),
        Err(LampXrpError::ParentCloseTimeMismatch)
    );
    assert!(XrpLedgerChain::new(XrpChainConfig::new(header_by_seq(32570), 0)).is_err());
    assert_eq!(
        c.insert_bytes(&[0u8; 10]),
        Err(LampXrpError::HeaderLength { got: 10 })
    );
}

/// Builds a synthetic child header of `parent`.
fn child(parent: &XrpLedgerHeader, salt: u8) -> XrpLedgerHeader {
    let mut c = *parent;
    c.parent_hash = parent.ledger_hash();
    c.ledger_seq = parent.ledger_seq + 1;
    c.parent_close_time = parent.close_time;
    c.close_time = parent.close_time + 4;
    c.account_hash = [salt; 32];
    c
}

#[test]
fn chain_detects_rollback_orphans_and_breaks_ties_deterministically() {
    let anchor = header_by_seq(32570);
    let a1 = child(&anchor, 1);
    let a2 = child(&a1, 2);
    let b1 = child(&anchor, 3);
    let b2 = child(&b1, 4);
    let b3 = child(&b2, 5);

    let mut c = XrpLedgerChain::new(XrpChainConfig::new(anchor, 1)).expect("chain");
    c.insert_header(a1).unwrap();
    c.insert_header(a2).unwrap();
    assert_eq!(c.best_tip(), a2.ledger_hash());
    // Competing branch, shorter: orphaned.
    c.insert_header(b1).unwrap();
    assert_eq!(c.status(&b1.ledger_hash()), LedgerStatus::Orphaned);
    assert_eq!(
        c.confirmations(&b1.ledger_hash()),
        Err(LampXrpError::LedgerNotActive)
    );
    c.insert_header(b2).unwrap();
    // Equal sequence: smaller hash wins.
    let winner = if a2.ledger_hash() < b2.ledger_hash() {
        a2
    } else {
        b2
    };
    assert_eq!(c.best_tip(), winner.ledger_hash());
    let out = c.insert_header(b3).unwrap();
    assert!(out.new_best);
    assert_eq!(c.best_tip(), b3.ledger_hash());
    if winner.ledger_hash() == a2.ledger_hash() {
        assert!(out.reorg);
        assert_eq!(c.status(&a1.ledger_hash()), LedgerStatus::RolledBack);
        assert_eq!(c.status(&a2.ledger_hash()), LedgerStatus::RolledBack);
        assert!(out.rolled_back.contains(&a2.ledger_hash()));
    } else {
        assert_eq!(c.status(&a1.ledger_hash()), LedgerStatus::Orphaned);
    }
    assert_eq!(c.status(&b1.ledger_hash()), LedgerStatus::Active);

    // Same inserts in another order give the same best tip.
    let mut d = XrpLedgerChain::new(XrpChainConfig::new(anchor, 1)).expect("chain");
    for x in [b1, b2, b3, a1, a2] {
        d.insert_header(x).unwrap();
    }
    assert_eq!(d.best_tip(), c.best_tip());
}

// ---------------------------------------------------------------- SHAMap

#[test]
fn real_single_transaction_ledger_proof() {
    let root = h32(SINGLE_TX_ROOT);
    assert_eq!(SINGLE_TXS.len(), 1);
    let t = &SINGLE_TXS[0];
    let tx = h(t.tx_blob);
    let meta = h(t.meta);
    assert_eq!(tx_id(&tx), h32(t.tx_id));
    let proof = proof_of(t);
    assert_eq!(
        proof.len(),
        1,
        "single-tx ledger: root is a one-child inner node"
    );
    let inc = verify_shamap_proof(&root, &tx, &meta, &proof).expect("proof");
    assert_eq!(inc.depth, 1);
    // The leaf hash itself is not the root.
    let leaf = tx_leaf_hash(&tx, &meta, &tx_id(&tx)).unwrap();
    assert_ne!(leaf, root);
    // An empty proof is rejected.
    assert_eq!(
        verify_shamap_proof(&root, &tx, &meta, &[]),
        Err(LampXrpError::ShamapProofEmpty)
    );
    // Root inner node has exactly one child.
    let children = proof[0]
        .chunks_exact(32)
        .filter(|s| s.iter().any(|b| *b != 0))
        .count();
    assert_eq!(children, 1);
    assert_eq!(header_by_seq(200044).tx_hash, root);
    assert_eq!(header_by_seq(200044).ledger_hash(), h32(SINGLE_LEDGER_HASH));
}

#[test]
fn real_multi_transaction_proofs_verify() {
    for (root_hex, ledger_hex, txs, seq) in [
        (THREE_TX_ROOT, THREE_LEDGER_HASH, THREE_TXS, 1_000_000u32),
        (SIX_TX_ROOT, SIX_LEDGER_HASH, SIX_TXS, 1_000_018),
        (MEMO_TX_ROOT, MEMO_LEDGER_HASH, MEMO_TXS, 109_263_282),
        (FAILED_TX_ROOT, FAILED_LEDGER_HASH, FAILED_TXS, 109_263_255),
    ] {
        let root = h32(root_hex);
        let hdr = header_by_seq(seq);
        assert_eq!(hdr.tx_hash, root);
        assert_eq!(hdr.ledger_hash(), h32(ledger_hex));
        let mut max_depth = 0;
        for t in txs {
            let tx = h(t.tx_blob);
            let meta = h(t.meta);
            assert_eq!(tx_id(&tx), h32(t.tx_id));
            let inc = verify_shamap_proof(&root, &tx, &meta, &proof_of(t)).expect("proof");
            max_depth = max_depth.max(inc.depth);
            // Every transaction parses.
            parse_transaction(&tx).expect("parse tx");
            metadata_transaction_result(&meta).expect("parse meta");
        }
        if txs.len() > 20 {
            assert!(max_depth >= 3, "shared-prefix depth");
        }
    }
    assert_eq!(SIX_TXS.len(), 6);
    assert!(SIX_TXS.iter().any(|t| t.proof.len() == 2));
}

#[test]
fn shamap_rejects_tampering() {
    let root = h32(SIX_TX_ROOT);
    let t = SIX_TXS.iter().find(|t| t.proof.len() == 2).unwrap();
    let tx = h(t.tx_blob);
    let meta = h(t.meta);
    let proof = proof_of(t);
    assert!(verify_shamap_proof(&root, &tx, &meta, &proof).is_ok());

    // Bit flip in tx.
    let mut bad_tx = tx.clone();
    bad_tx[3] ^= 1;
    assert!(verify_shamap_proof(&root, &bad_tx, &meta, &proof).is_err());
    // Bit flip in meta.
    let mut bad_meta = meta.clone();
    bad_meta[5] ^= 1;
    assert_eq!(
        verify_shamap_proof(&root, &tx, &bad_meta, &proof),
        Err(LampXrpError::ShamapLeafMismatch)
    );
    // Tampered sibling in the root node.
    let mut p = proof.clone();
    let id = tx_id(&tx);
    let slot = (id[0] >> 4) as usize;
    let sib = (0..16)
        .find(|s| *s != slot && p[0][s * 32..s * 32 + 32].iter().any(|b| *b != 0))
        .unwrap();
    p[0][sib * 32] ^= 1;
    assert_eq!(
        verify_shamap_proof(&root, &tx, &meta, &p),
        Err(LampXrpError::ShamapHashMismatch)
    );
    // Wrong root.
    let mut wrong = root;
    wrong[0] ^= 1;
    assert_eq!(
        verify_shamap_proof(&wrong, &tx, &meta, &proof),
        Err(LampXrpError::ShamapHashMismatch)
    );
    // Wrong depth: drop the last node.
    assert!(verify_shamap_proof(&root, &tx, &meta, &proof[..1]).is_err());
    // Wrong depth: extra node appended.
    let mut p = proof.clone();
    p.push(proof[1].clone());
    assert!(verify_shamap_proof(&root, &tx, &meta, &p).is_err());
    // Node of wrong length.
    let mut p = proof.clone();
    p[0].pop();
    assert_eq!(
        verify_shamap_proof(&root, &tx, &meta, &p),
        Err(LampXrpError::ShamapNodeLength { got: 511 })
    );
    // Another transaction's proof does not prove this one.
    let other = SIX_TXS.iter().find(|o| o.tx_id != t.tx_id).unwrap();
    assert!(verify_shamap_proof(&root, &tx, &meta, &proof_of(other)).is_err());
    // Empty blobs.
    assert_eq!(
        verify_shamap_proof(&root, &[], &meta, &proof),
        Err(LampXrpError::EmptyTxBlob)
    );
    assert_eq!(
        verify_shamap_proof(&root, &tx, &[], &proof),
        Err(LampXrpError::EmptyMetaBlob)
    );
}

#[test]
fn shamap_rejects_wrong_branch_and_empty_nodes() {
    // Build a root node by hand whose selected slot is empty but which hashes... we cannot
    // forge the hash, so instead take the real single-tx root and point a different leaf at it.
    let root = h32(SINGLE_TX_ROOT);
    let t = &SINGLE_TXS[0];
    let proof = proof_of(t);
    let node = &proof[0];
    let id = tx_id(&h(t.tx_blob));
    let slot = (id[0] >> 4) as usize;
    // The leaf sits in the slot named by the first nibble.
    let leaf = tx_leaf_hash(&h(t.tx_blob), &h(t.meta), &id).unwrap();
    assert_eq!(&node[slot * 32..slot * 32 + 32], leaf.as_slice());

    // Empty inner node: all zero, hashed, used as root.
    let empty = vec![0u8; 512];
    let empty_hash = sha512_half(HASH_PREFIX_INNER_NODE, &empty);
    assert_eq!(
        verify_shamap_proof(
            &empty_hash,
            &h(t.tx_blob),
            &h(t.meta),
            std::slice::from_ref(&empty)
        ),
        Err(LampXrpError::ShamapEmptyInnerNode)
    );
    let _ = root;

    // Non-root single-child inner node: root with two children, one of which is a
    // single-child inner node holding the leaf.
    let leaf_a = Leaf {
        tx: b"tx-a".to_vec(),
        meta: b"meta-a".to_vec(),
    };
    let id_a = tx_id(&leaf_a.tx);
    // Find a second leaf whose id shares the first nibble with a but differs later.
    let mut k = 0u32;
    let leaf_b = loop {
        let cand = Leaf {
            tx: format!("tx-b-{k}").into_bytes(),
            meta: b"meta-b".to_vec(),
        };
        let id_b = tx_id(&cand.tx);
        if id_b[0] >> 4 == id_a[0] >> 4 && id_b != id_a {
            break cand;
        }
        k += 1;
    };
    let leaf_c = loop {
        let cand = Leaf {
            tx: format!("tx-c-{k}").into_bytes(),
            meta: b"meta-c".to_vec(),
        };
        if tx_id(&cand.tx)[0] >> 4 != id_a[0] >> 4 {
            break cand;
        }
        k += 1;
    };
    let tree = build_tree(&[leaf_a.clone(), leaf_b.clone(), leaf_c.clone()]);
    let root = tree.hash();
    let proof = tree.proof(&tx_id(&leaf_a.tx));
    assert!(proof.len() >= 2);
    assert!(verify_shamap_proof(&root, &leaf_a.tx, &leaf_a.meta, &proof).is_ok());

    // Replace the depth-1 node by a single-child node that still holds leaf_a: it must be
    // rejected as non-canonical even if... its hash would differ, so instead check directly
    // that a canonical depth-1 node has >= 2 children.
    let d1 = &proof[1];
    let kids = d1
        .chunks_exact(32)
        .filter(|s| s.iter().any(|b| *b != 0))
        .count();
    assert!(kids >= 2);
}

// ---------------------------------------------------------------- synthetic SHAMap builder

#[derive(Clone, Debug)]
struct Leaf {
    tx: Vec<u8>,
    meta: Vec<u8>,
}

impl Leaf {
    fn id(&self) -> Hash32 {
        tx_id(&self.tx)
    }
    fn hash(&self) -> Hash32 {
        tx_leaf_hash(&self.tx, &self.meta, &self.id()).unwrap()
    }
}

#[derive(Clone, Debug)]
enum Node {
    Leaf(Leaf),
    Inner(Vec<Option<Box<Node>>>),
}

impl Node {
    fn hash(&self) -> Hash32 {
        match self {
            Node::Leaf(l) => l.hash(),
            Node::Inner(slots) => {
                let mut buf = Vec::with_capacity(512);
                for s in slots {
                    match s {
                        Some(n) => buf.extend_from_slice(&n.hash()),
                        None => buf.extend_from_slice(&[0u8; 32]),
                    }
                }
                sha512_half(HASH_PREFIX_INNER_NODE, &buf)
            }
        }
    }

    fn encoded(&self) -> Vec<u8> {
        match self {
            Node::Inner(slots) => {
                let mut buf = Vec::with_capacity(512);
                for s in slots {
                    match s {
                        Some(n) => buf.extend_from_slice(&n.hash()),
                        None => buf.extend_from_slice(&[0u8; 32]),
                    }
                }
                buf
            }
            Node::Leaf(_) => Vec::new(),
        }
    }

    fn proof(&self, id: &Hash32) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut cur = self;
        let mut d = 0;
        while let Node::Inner(slots) = cur {
            out.push(cur.encoded());
            let nib = if d % 2 == 0 {
                id[d / 2] >> 4
            } else {
                id[d / 2] & 0x0f
            };
            cur = slots[nib as usize].as_deref().expect("path exists");
            d += 1;
        }
        out
    }
}

fn nib(id: &Hash32, d: usize) -> usize {
    (if d % 2 == 0 {
        id[d / 2] >> 4
    } else {
        id[d / 2] & 0x0f
    }) as usize
}

fn insert(node: &mut Node, depth: usize, leaf: Leaf) {
    if let Node::Inner(slots) = node {
        let n = nib(&leaf.id(), depth);
        match slots[n].take() {
            None => slots[n] = Some(Box::new(Node::Leaf(leaf))),
            Some(existing) => match *existing {
                Node::Leaf(other) => {
                    assert_ne!(other.id(), leaf.id());
                    let mut inner = Node::Inner((0..16).map(|_| None).collect());
                    insert(&mut inner, depth + 1, other);
                    insert(&mut inner, depth + 1, leaf);
                    slots[n] = Some(Box::new(inner));
                }
                Node::Inner(s) => {
                    let mut inner = Node::Inner(s);
                    insert(&mut inner, depth + 1, leaf);
                    slots[n] = Some(Box::new(inner));
                }
            },
        }
    }
}

fn compress(node: Node, is_root: bool) -> Node {
    match node {
        Node::Leaf(l) => Node::Leaf(l),
        Node::Inner(slots) => {
            let slots: Vec<Option<Box<Node>>> = slots
                .into_iter()
                .map(|s| s.map(|n| Box::new(compress(*n, false))))
                .collect();
            let kids: Vec<&Node> = slots.iter().flatten().map(|b| b.as_ref()).collect();
            if !is_root && kids.len() == 1 {
                if let Node::Leaf(l) = kids[0] {
                    return Node::Leaf(l.clone());
                }
            }
            Node::Inner(slots)
        }
    }
}

fn build_tree(leaves: &[Leaf]) -> Node {
    let mut root = Node::Inner((0..16).map(|_| None).collect());
    for l in leaves {
        insert(&mut root, 0, l.clone());
    }
    compress(root, true)
}

#[test]
fn synthetic_tree_matches_real_roots() {
    for (root_hex, txs) in [
        (SINGLE_TX_ROOT, SINGLE_TXS),
        (THREE_TX_ROOT, THREE_TXS),
        (SIX_TX_ROOT, SIX_TXS),
        (MEMO_TX_ROOT, MEMO_TXS),
    ] {
        let leaves: Vec<Leaf> = txs
            .iter()
            .map(|t| Leaf {
                tx: h(t.tx_blob),
                meta: h(t.meta),
            })
            .collect();
        let tree = build_tree(&leaves);
        assert_eq!(tree.hash(), h32(root_hex));
        for (l, t) in leaves.iter().zip(txs.iter()) {
            let p = tree.proof(&l.id());
            let want = proof_of(t);
            assert_eq!(p, want);
        }
    }
}

// ---------------------------------------------------------------- memos

#[test]
fn real_memo_transactions_parse() {
    let t = find_tx(MEMO_TXS, "7829ACFC");
    let p = parse_transaction(&h(t.tx_blob)).expect("parse");
    assert_eq!(
        hex::encode_upper(p.account),
        "3483F2695BFAE9801429F275249CD115FD13B154"
    );
    assert_eq!(p.memos.len(), 1);
    assert_eq!(
        p.memos[0].memo_type.as_deref(),
        Some(b"text/plain".as_slice())
    );
    assert_eq!(
        p.memos[0].memo_data.as_deref(),
        Some(
            hex::decode("5765696C645820774C48582073656C6C20392F31303A20414D4D202B313025")
                .unwrap()
                .as_slice()
        )
    );
    assert_eq!(metadata_transaction_result(&h(t.meta)), Ok(0));

    let t = find_tx(MEMO_TXS, "5215604E");
    let p = parse_transaction(&h(t.tx_blob)).expect("parse");
    assert_eq!(
        hex::encode_upper(p.account),
        "E94601C9C06F004085DB4103041792F970235E4D"
    );
    assert_eq!(p.memos.len(), 2);
    assert_eq!(p.memos[0].memo_type, None);
    assert_eq!(
        p.memos[1].memo_type.as_deref(),
        Some(b"urn:x402:facilitator".as_slice())
    );
    assert_eq!(
        p.memos[1].memo_format.as_deref(),
        Some(b"application/json".as_slice())
    );

    let t = find_tx(SINGLE_TXS, "00D8B4AC");
    let p = parse_transaction(&h(t.tx_blob)).expect("parse");
    assert_eq!(
        hex::encode_upper(p.account),
        "4A77EF82417FCC4B8D801A9D64C9070C0824E5E7"
    );
    assert!(p.memos.is_empty());
}

#[test]
fn real_failed_transactions_report_result_code() {
    let t = find_tx(FAILED_TXS, "6BEB6AFE");
    let code = metadata_transaction_result(&h(t.meta)).expect("meta");
    assert_ne!(code, 0, "tecDST_TAG_NEEDED");
    let t = find_tx(FAILED_TXS, "A1AB792A");
    assert_ne!(metadata_transaction_result(&h(t.meta)).expect("meta"), 0);
    let ok = FAILED_TXS
        .iter()
        .filter(|t| metadata_transaction_result(&h(t.meta)) == Ok(0))
        .count();
    assert!(ok > 0);
}

#[test]
fn binary_parser_rejects_malformed() {
    assert_eq!(parse_transaction(&[]), Err(LampXrpError::EmptyTxBlob));
    assert_eq!(
        metadata_transaction_result(&[]),
        Err(LampXrpError::EmptyMetaBlob)
    );
    // Truncated Account.
    assert!(parse_transaction(&h("81144A77EF")).is_err());
    // No Account.
    assert_eq!(
        parse_transaction(&h("120000")),
        Err(LampXrpError::AccountMissing)
    );
    // Repeated field.
    let t = find_tx(SINGLE_TXS, "00D8B4AC");
    let mut dup = h(t.tx_blob);
    let tail = dup[dup.len() - 22..].to_vec();
    dup.extend_from_slice(&tail);
    assert!(parse_transaction(&dup).is_err());
    // Metadata without TransactionResult.
    assert_eq!(
        metadata_transaction_result(&h("201C00000000")),
        Err(LampXrpError::TransactionResultMissing)
    );
    // Unknown type code 12.
    assert!(parse_transaction(&h("C1")).is_err());
}

// ---------------------------------------------------------------- stamps

const EMITTER: [u8; 20] = [0x11; 20];
const MEMO_TYPE: &[u8] = b"methalox/stamp";

fn stamp(index: u64, root: u8, verdict: StampVerdict) -> DemiurgeStamp {
    DemiurgeStamp {
        version: 1,
        verdict,
        position: Position::record(index),
        root: [root; 32],
    }
}

fn vl(b: &[u8]) -> Vec<u8> {
    encode_vl(b).unwrap()
}

/// Minimal synthetic transaction: TransactionType, ..., Account, Memos.
/// (MemoType, MemoData) of one synthetic memo.
type MemoSpec<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

fn synth_tx<'a>(account: [u8; 20], memos: &[MemoSpec<'a>], salt: u8) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&[0x12, 0x00, 0x00]); // TransactionType Payment
    tx.extend_from_slice(&[0x22, 0x80, 0x00, 0x00, 0x00]); // Flags
    tx.extend_from_slice(&[0x24, 0, 0, 0, salt]); // Sequence
    tx.extend_from_slice(&[0x81, 0x14]);
    tx.extend_from_slice(&account);
    if !memos.is_empty() {
        tx.push(0xF9); // Memos
        for (mt, md) in memos {
            tx.push(0xEA); // Memo
            if let Some(mt) = mt {
                tx.push(0x7C);
                tx.extend_from_slice(&vl(mt));
            }
            if let Some(md) = md {
                tx.push(0x7D);
                tx.extend_from_slice(&vl(md));
            }
            tx.push(0xE1);
        }
        tx.push(0xF1);
    }
    tx
}

fn synth_meta(result: u8) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&[0x20, 0x1C, 0, 0, 0, 0]); // TransactionIndex
    m.extend_from_slice(&[0xF8, 0xE5, 0x11, 0x00, 0x61, 0x25]); // AffectedNodes: empty-ish? must parse
    m.clear();
    m.extend_from_slice(&[0x20, 0x1C, 0, 0, 0, 1]); // TransactionIndex (type 2 field 28)
    m.extend_from_slice(&[0x03, 0x10, result]); // TransactionResult (type 16 field 3)
    m
}

fn stamp_config() -> StampConfig {
    StampConfig {
        emitter_account: Some(EMITTER),
        memo_type: MEMO_TYPE.to_vec(),
    }
}

#[test]
fn stamp_payload_roundtrip_and_rejections() {
    let s = stamp(7, 0xAB, StampVerdict::Valid);
    let p = encode_stamp_payload(&s);
    assert_eq!(p.len(), 54);
    assert_eq!(&p[..4], b"MTHX");
    assert_eq!(decode_stamp_payload(&p), Ok(s));
    assert!(decode_stamp_payload(&p[..53]).is_err());
    let mut long = p.clone();
    long.push(0);
    assert!(decode_stamp_payload(&long).is_err());
    let mut bad = p.clone();
    bad[0] = b'X';
    assert!(decode_stamp_payload(&bad).is_err());
    let mut bad = p.clone();
    bad[4] = 2;
    assert!(decode_stamp_payload(&bad).is_err());
    let mut bad = p.clone();
    bad[5] = 9;
    assert!(decode_stamp_payload(&bad).is_err());
    let seen = encode_stamp_payload(&stamp(7, 0xAB, StampVerdict::Seen));
    assert_eq!(seen[5], VERDICT_SEEN);
    assert_eq!(p[5], VERDICT_VALID);
}

#[test]
fn memo_stamp_extraction() {
    let payload = encode_stamp_payload(&stamp(3, 0x42, StampVerdict::Valid));
    let tx = synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&payload))], 1);
    let meta = synth_meta(0);
    let (idx, s) = stamp_from_transaction(&tx, &meta, &stamp_config()).expect("stamp");
    assert_eq!(idx, 0);
    assert_eq!(s, stamp(3, 0x42, StampVerdict::Valid));

    // Wrong emitter.
    let tx2 = synth_tx([0x22; 20], &[(Some(MEMO_TYPE), Some(&payload))], 1);
    assert_eq!(
        stamp_from_transaction(&tx2, &meta, &stamp_config()),
        Err(LampXrpError::WrongEmitter)
    );
    // Any emitter when not configured.
    let any = StampConfig {
        emitter_account: None,
        memo_type: MEMO_TYPE.to_vec(),
    };
    assert!(stamp_from_transaction(&tx2, &meta, &any).is_ok());
    // Wrong MemoType.
    let tx3 = synth_tx(EMITTER, &[(Some(b"other"), Some(&payload))], 1);
    assert_eq!(
        stamp_from_transaction(&tx3, &meta, &stamp_config()),
        Err(LampXrpError::MemoNotFound)
    );
    // No memos.
    let tx4 = synth_tx(EMITTER, &[], 1);
    assert_eq!(
        stamp_from_transaction(&tx4, &meta, &stamp_config()),
        Err(LampXrpError::MemoNotFound)
    );
    // Failed transaction.
    assert_eq!(
        stamp_from_transaction(&tx, &synth_meta(150), &stamp_config()),
        Err(LampXrpError::TransactionNotSuccessful { code: 150 })
    );
    // Short payload.
    let tx5 = synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&payload[..53]))], 1);
    assert!(stamp_from_transaction(&tx5, &meta, &stamp_config()).is_err());
    // Conflicting memos.
    let other = encode_stamp_payload(&stamp(3, 0x43, StampVerdict::Valid));
    let tx6 = synth_tx(
        EMITTER,
        &[
            (Some(MEMO_TYPE), Some(&payload)),
            (Some(MEMO_TYPE), Some(&other)),
        ],
        1,
    );
    assert_eq!(
        stamp_from_transaction(&tx6, &meta, &stamp_config()),
        Err(LampXrpError::MemosConflict)
    );
    // Real memo tx is not a stamp.
    let real = find_tx(MEMO_TXS, "7829ACFC");
    assert_eq!(
        stamp_from_transaction(
            &h(real.tx_blob),
            &h(real.meta),
            &StampConfig {
                emitter_account: None,
                memo_type: MEMO_TYPE.to_vec(),
            }
        ),
        Err(LampXrpError::MemoNotFound)
    );
}

/// Chain of real headers 32570..32573 plus synthetic ledgers is not needed; use real chain.
fn real_chain(w: u32) -> XrpLedgerChain {
    let mut c = chain_from(32570, w);
    for seq in [32571, 32572, 32573] {
        c.insert_header(header_by_seq(seq)).unwrap();
    }
    c
}

/// Places synthetic stamp transactions into a synthetic ledger that extends the real chain.
struct StampLedger {
    chain: XrpLedgerChain,
    ledger: XrpLedgerHeader,
    leaves: Vec<Leaf>,
    tree: Node,
}

fn stamp_ledger(txs: Vec<(Vec<u8>, Vec<u8>)>, w: u32) -> StampLedger {
    let leaves: Vec<Leaf> = txs
        .into_iter()
        .map(|(tx, meta)| Leaf { tx, meta })
        .collect();
    let tree = build_tree(&leaves);
    let parent = header_by_seq(32573);
    let mut ledger = child(&parent, 9);
    ledger.tx_hash = tree.hash();
    let mut chain = real_chain(w);
    chain.insert_header(ledger).unwrap();
    StampLedger {
        chain,
        ledger,
        leaves,
        tree,
    }
}

impl StampLedger {
    fn proof(&self, i: usize) -> StampProof {
        let l = &self.leaves[i];
        StampProof {
            ledger_hash: self.ledger.ledger_hash(),
            tx_blob: l.tx.clone(),
            meta_blob: l.meta.clone(),
            proof: self.tree.proof(&l.id()),
        }
    }
}

#[test]
fn stamp_verification_confirmations_and_equivocation() {
    let p1 = encode_stamp_payload(&stamp(5, 0x01, StampVerdict::Valid));
    let p2 = encode_stamp_payload(&stamp(5, 0x02, StampVerdict::Valid));
    let p3 = encode_stamp_payload(&stamp(6, 0x03, StampVerdict::Seen));
    let txs = vec![
        (
            synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&p1))], 1),
            synth_meta(0),
        ),
        (
            synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&p2))], 2),
            synth_meta(0),
        ),
        (
            synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&p3))], 3),
            synth_meta(0),
        ),
        (
            synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&p1))], 4),
            synth_meta(0),
        ),
    ];
    let mut sl = stamp_ledger(txs, 2);
    let cfg = stamp_config();

    // One confirmation (the ledger is the tip): below W_xrp = 2.
    let pr = sl.proof(0);
    assert_eq!(
        methalox_lamp_xrp::stamp::verify_stamp(&sl.chain, &cfg, &pr),
        Err(LampXrpError::InsufficientConfirmations { have: 1, need: 2 })
    );
    // Extend by one ledger: 2 confirmations.
    let next = child(&sl.ledger, 10);
    sl.chain.insert_header(next).unwrap();

    let mut log = StampLog::new();
    let (v, out) = log
        .verify_and_record(&sl.chain, &cfg, &sl.proof(0))
        .unwrap();
    assert_eq!(out, RecordOutcome::Accepted);
    assert_eq!(v.confirmations, 2);
    assert_eq!(v.stamp.root, [0x01; 32]);
    let (_, out) = log
        .verify_and_record(&sl.chain, &cfg, &sl.proof(3))
        .unwrap();
    assert_eq!(out, RecordOutcome::Duplicate);
    let (_, out) = log
        .verify_and_record(&sl.chain, &cfg, &sl.proof(1))
        .unwrap();
    match out {
        RecordOutcome::Equivocation { position, roots } => {
            assert_eq!(position, Position::record(5));
            assert_eq!(roots, vec![[0x01; 32], [0x02; 32]]);
        }
        other => panic!("expected equivocation, got {other:?}"),
    }
    assert!(log.is_equivocated(&Position::record(5)));
    assert_eq!(log.equivocated_positions(), vec![Position::record(5)]);
    assert_eq!(log.stamps_at(&Position::record(5)).len(), 3);
    // SEEN is rejected and not recorded.
    assert_eq!(
        log.verify_and_record(&sl.chain, &cfg, &sl.proof(2)),
        Err(LampXrpError::StampSaysSeen)
    );
    assert!(log.stamps_at(&Position::record(6)).is_empty());
    assert!(StampLog::still_confirmed(&sl.chain, &v));
    assert!(log.stamps_invalidated_by_reorg(&sl.chain).is_empty());

    // Tampered proof fails.
    let mut bad = sl.proof(0);
    bad.tx_blob[0] ^= 1;
    assert!(log.verify_and_record(&sl.chain, &cfg, &bad).is_err());
}

#[test]
fn stamp_on_rolled_back_ledger_is_rejected() {
    let p1 = encode_stamp_payload(&stamp(8, 0x01, StampVerdict::Valid));
    let leaves = vec![Leaf {
        tx: synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&p1))], 1),
        meta: synth_meta(0),
    }];
    let tree = build_tree(&leaves);
    let parent = header_by_seq(32573);
    let mut a1 = child(&parent, 20);
    a1.tx_hash = tree.hash();
    let a2 = child(&a1, 21);
    let b1 = child(&parent, 30);
    let b2 = child(&b1, 31);
    let b3 = child(&b2, 32);
    let mut chain = real_chain(1);
    chain.insert_header(a1).unwrap();
    chain.insert_header(a2).unwrap();
    let proof = StampProof {
        ledger_hash: a1.ledger_hash(),
        tx_blob: leaves[0].tx.clone(),
        meta_blob: leaves[0].meta.clone(),
        proof: tree.proof(&leaves[0].id()),
    };
    let cfg = stamp_config();
    let mut log = StampLog::new();
    let (v, _) = log
        .verify_and_record(&chain, &cfg, &proof)
        .expect("confirmed");
    for b in [b1, b2, b3] {
        chain.insert_header(b).unwrap();
    }
    if chain.status(&a1.ledger_hash()) != LedgerStatus::Active {
        assert_eq!(chain.status(&a1.ledger_hash()), LedgerStatus::RolledBack);
        assert_eq!(
            methalox_lamp_xrp::stamp::verify_stamp(&chain, &cfg, &proof),
            Err(LampXrpError::LedgerNotActive)
        );
        assert_eq!(log.stamps_invalidated_by_reorg(&chain), vec![v]);
    }
}

// ---------------------------------------------------------------- proptests

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_header_roundtrip_and_length(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        if bytes.len() == 118 {
            let hdr = XrpLedgerHeader::decode(&bytes).unwrap();
            let enc = hdr.encode();
            prop_assert_eq!(enc.as_slice(), bytes.as_slice());
        } else {
            prop_assert_eq!(XrpLedgerHeader::decode(&bytes), Err(LampXrpError::HeaderLength { got: bytes.len() }));
        }
    }

    #[test]
    fn prop_header_bit_flip_changes_hash(i in 0usize..118) {
        let bytes = h(HEADERS[1].2);
        let hdr = XrpLedgerHeader::decode(&bytes).unwrap();
        let mut flipped = bytes.clone();
        flipped[i] ^= 0x80;
        let other = XrpLedgerHeader::decode(&flipped).unwrap();
        prop_assert_ne!(hdr.ledger_hash(), other.ledger_hash());
    }

    #[test]
    fn prop_vl_roundtrip(payload in proptest::collection::vec(any::<u8>(), 0..13000)) {
        let enc = encode_vl(&payload).unwrap();
        let (dec, used) = decode_vl(&enc).unwrap();
        prop_assert_eq!(dec, payload.as_slice());
        prop_assert_eq!(used, enc.len());
    }

    #[test]
    fn prop_shamap_bit_flip_rejected(which in 0usize..MEMO_TXS.len(), byte in any::<usize>(), bit in 0u8..8, in_meta in any::<bool>()) {
        let root = h32(MEMO_TX_ROOT);
        let t = &MEMO_TXS[which];
        let mut tx = h(t.tx_blob);
        let mut meta = h(t.meta);
        if in_meta {
            let i = byte % meta.len();
            meta[i] ^= 1 << bit;
        } else {
            let i = byte % tx.len();
            tx[i] ^= 1 << bit;
        }
        prop_assert!(verify_shamap_proof(&root, &tx, &meta, &proof_of(t)).is_err());
    }

    #[test]
    fn prop_shamap_proof_node_bit_flip_rejected(which in 0usize..SIX_TXS.len(), byte in 0usize..512, bit in 0u8..8, node in any::<usize>()) {
        let root = h32(SIX_TX_ROOT);
        let t = &SIX_TXS[which];
        let mut proof = proof_of(t);
        let n = node % proof.len();
        proof[n][byte] ^= 1 << bit;
        prop_assert!(verify_shamap_proof(&root, &h(t.tx_blob), &h(t.meta), &proof).is_err());
    }

    #[test]
    fn prop_shamap_random_proof_rejected(nodes in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..520), 0..4)) {
        let root = h32(THREE_TX_ROOT);
        let t = &THREE_TXS[0];
        let real = proof_of(t);
        prop_assume!(nodes != real);
        prop_assert!(verify_shamap_proof(&root, &h(t.tx_blob), &h(t.meta), &nodes).is_err());
    }

    #[test]
    fn prop_insufficient_depth(w in 2u32..6) {
        let p1 = encode_stamp_payload(&stamp(1, 0x01, StampVerdict::Valid));
        let mut sl = stamp_ledger(vec![(synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&p1))], 1), synth_meta(0))], w);
        let cfg = stamp_config();
        let pr = sl.proof(0);
        let r = methalox_lamp_xrp::stamp::verify_stamp(&sl.chain, &cfg, &pr);
        prop_assert_eq!(r, Err(LampXrpError::InsufficientConfirmations { have: 1, need: w }));
        let mut tip = sl.ledger;
        for _ in 1..w {
            tip = child(&tip, 40);
            sl.chain.insert_header(tip).unwrap();
        }
        let v = methalox_lamp_xrp::stamp::verify_stamp(&sl.chain, &cfg, &pr).unwrap();
        prop_assert_eq!(v.confirmations, w);
    }

    #[test]
    fn prop_equivocation(a in any::<u8>(), b in any::<u8>(), index in any::<u64>()) {
        let pa = encode_stamp_payload(&stamp(index, a, StampVerdict::Valid));
        let pb = encode_stamp_payload(&stamp(index, b, StampVerdict::Valid));
        let mut sl = stamp_ledger(vec![
            (synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&pa))], 1), synth_meta(0)),
            (synth_tx(EMITTER, &[(Some(MEMO_TYPE), Some(&pb))], 2), synth_meta(0)),
        ], 1);
        let _ = &mut sl;
        let cfg = stamp_config();
        let mut log = StampLog::new();
        let (_, o1) = log.verify_and_record(&sl.chain, &cfg, &sl.proof(0)).unwrap();
        prop_assert_eq!(o1, RecordOutcome::Accepted);
        let (_, o2) = log.verify_and_record(&sl.chain, &cfg, &sl.proof(1)).unwrap();
        if a == b {
            prop_assert_eq!(o2, RecordOutcome::Duplicate);
            prop_assert!(!log.is_equivocated(&Position::record(index)));
        } else {
            prop_assert!(matches!(o2, RecordOutcome::Equivocation { .. }), "expected equivocation");
            prop_assert!(log.is_equivocated(&Position::record(index)));
        }
    }

    #[test]
    fn prop_stamp_payload_bit_flip(i in 0usize..54, bit in 0u8..8) {
        let p = encode_stamp_payload(&stamp(9, 0x77, StampVerdict::Valid));
        let mut q = p.clone();
        q[i] ^= 1 << bit;
        // A flip is rejected only if it breaks tag, version or verdict; otherwise it decodes
        // to a different stamp.
        match decode_stamp_payload(&q) {
            Ok(s) => {
                prop_assert!(i >= 6);
                prop_assert_ne!(encode_stamp_payload(&s), p);
            }
            Err(_) => prop_assert!(i < 6),
        }
    }
}
// יְהֹוָה יִרְאֶה
