// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Phase 4a tests for methalox-lamp-btc: real Bitcoin mainnet golden vectors, synthetic
//! Merkle and OP_RETURN vectors, confirmation depth, reorg/rollback and equivocation, plus
//! proptest suites. All keys and stamps here are synthetic test data.

use methalox_lamp_btc::chain::HeaderStatus;
use methalox_lamp_btc::*;
use proptest::prelude::*;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

fn h32(s: &str) -> Hash32 {
    let v = h(s);
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

// Real Bitcoin mainnet headers (80 bytes each), fetched from public block explorers.
const GENESIS: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
const BLOCK1: &str = "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299";
const BLOCK2: &str = "010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd61";
const BLOCK3: &str = "01000000bddd99ccfda39da1b108ce1a5d70038d0a967bacb68b6b63065f626a0000000044f672226090d85db9a9f2fbfe5f0f9609b387af7be5b7fbb7a1767c831c9e995dbe6649ffff001d05e0ed6d";
const BLOCK170: &str = "0100000055bd840a78798ad0da853f68974f3d183e2bd1db6a842c1feecf222a00000000ff104ccb05421ab93e63f8c3ce5c2c2e9dbb37de2764b3a3175c8166562cac7d51b96a49ffff001d283e9e70";
const BLOCK49995: &str = "010000004bb9cb92ce617eb294e5bc09fdb09f686f312f2f9ae1195dc59f4f00000000005371aa8ae11997c2d59a7d71cdc95775649d8299fc472fc6b2b87cf605f7a80d1ba1c04b15112a1c22dfad0d";

// Real signet header and transaction from the Methalox_Witness draft fixtures.
const SIGNET_HEADER: &str = "000000204d39641c648043f23dcc263cf8bd71302a147acadea57a249932daad0c000000590c16c23d2b9dcd72b810ecfd32bbc60f980614eb0ff245643902bf94d0314d8427176b8b82141daffe7608";
const SIGNET_TX: &str = "0200000000010107a0db0670fa13fb44dae75df00b6cda7d8a0a4d8be8c2b693d32931c67b64da0100000000fdffffff0300000000000000000d6a0b636f696e62696e2e6f726760ea000000000000160014dd5c533f7f4eac0b0e8387f195cf971fdb5026f3e814aeb500000000160014cd4b61a6955a0193077fbb993a60d45b6404a6cd0247304402207b907e2c58503fda5f4129a95c3b27167729e8742e8618b73cbe72253f71c27602203ec34701a95db667ce8afd28393bef9353557b7319b43ca29c158b1dadeedc420121020de78e9bf205e9af9c4b888c093f95e10469ac3321f8044f4e9e892c9c055c1a00000000";
const SIGNET_BRANCH_DISPLAY: [&str; 6] = [
    "8c78b9b6f053215e90730f6d61ed3fb724f2491cc22903198897929c11c7d8a4",
    "2533df5369c49d8535f8bbf971063387d0ebf75dcc2fb15adcb583759ff3b6a3",
    "a4a13190a07c4d1b663fcbb2af24fc7622a1c382d3825f7c6af05b565db41169",
    "c43a1ee46ca3df30ffdcd3743d221500151f0f0b6e4822346eedb39cf9df92f3",
    "e17621c06ca3494dbd886bc3df190687bd4f732f1172e7df1d9e84a61a28bc74",
    "f2118e16af2322659444fe79b9b100e1fe5b04a9b0ea8fc6157e1eae5932e3a4",
];

// Block 170 transactions (2 txs).
const B170_TX0: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0102ffffffff0100f2052a01000000434104d46c4968bde02899d2aa0963367c7a6ce34eec332b32e42e5f3407e052d64ac625da6f0718e7b302140434bd725706957c092db53805b821a85b23a7ac61725bac00000000";
const B170_TX1: &str = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";

// Block 49995 transactions (3 txs, odd count).
const B49995_TX0: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff080415112a1c028901ffffffff0100f2052a010000004341045a64da7bf3501b5584555ddd26d985587055bc7ce525ad4751af7c4b56f1e492122cbb176e560b791ea246e9755a37190323b5526eff42b403bb58323d8f1bd2ac00000000";
const B49995_TX1: &str = "010000000177147adf55ea68452bd0c3ab3fd6d2b3b30fa72398faca158d182fafb378c8a4000000004a493046022100c92dc3098dfe31b44212034c0ab377c7ed8f4a4d91157f0ea766810d1bfe09b4022100ba38f9200f2dd6ed718428b26031c9d4d750c0bc359aafb3c5d43e00c73d81d501ffffffff0200286bee000000004341040e13dcf8e480cff3e17b1b7d4f485948ce35f18f346ad19e24c53eeb678e0e0a1117a58ba5995946502c8b1769883a5f39d956360dd8a251f355eb7828c4480aac00ca9a3b000000001976a914e37ee9615be229af1a4d4f5489c79744ea659b0588ac00000000";
const B49995_TX2: &str = "01000000020d3d2258c9ec96bb539adc96fe0bd28ceb06e14e8e641e4c22ea12780c7340950000000049483045022100ec1edab39bb9b930e55ab758f4d766c6504d426629f6363f7f009710022251fa02203f1878518359c6bd9f397f4df697c5c19de94ccf7aba03aeb03094b850eb2c4b01ffffffff7ad990baf59168f0bf20e5ce6d42abd0c526bc7ae2627c95b64a87550c441ab7000000004948304502203f5265778d60e6237e659ecde878542f87f2d4c0efd84606014a21cf9a8c74cb02210090ca0d37753cd443af485a079976c24af7220939ca1cdf8d535f0ac169e58ce201ffffffff0100e40b54020000001976a91431f19a7d0379f56cb3be0761c21f1f0c9553a47f88ac00000000";

fn header(s: &str) -> BtcHeader {
    BtcHeader::decode(&h(s)).expect("header")
}

#[test]
fn lamp_btc_verifies_real_vectors() {
    let cases = [
        (
            GENESIS,
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        ),
        (
            BLOCK1,
            "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048",
        ),
        (
            BLOCK2,
            "000000006a625f06636b8bb6ac7b960a8d03705d1ace08b1a19da3fdcc99ddbd",
        ),
        (
            BLOCK3,
            "0000000082b5015589a3fdf2d4baff403e6f0be035a5d9742c1cae6295464449",
        ),
        (
            BLOCK170,
            "00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee",
        ),
        (
            BLOCK49995,
            "000000001ef66634b2419482ca3bc8ed401e493b102e3fc09f41459f0e5fcb34",
        ),
    ];
    for (raw, display) in cases {
        let bytes = h(raw);
        assert_eq!(bytes.len(), 80);
        let hd = BtcHeader::decode(&bytes).unwrap();
        assert_eq!(hd.encode().to_vec(), bytes, "round trip");
        assert_eq!(hd.block_hash_display(), display);
        let target = hd.target().unwrap();
        if raw != BLOCK49995 {
            assert_eq!(hd.bits, 0x1d00_ffff);
            assert_eq!(
                hex::encode(target.to_be_bytes()),
                "00000000ffff0000000000000000000000000000000000000000000000000000"
            );
            // Bitcoin Core chainwork of a difficulty-1 block is 0x100010001.
            assert_eq!(hd.work().unwrap(), U256::from_u64(0x1_0001_0001));
        } else {
            // Block 49995 is past the first difficulty retarget.
            assert_eq!(hd.bits, 0x1c2a_1115);
            assert_eq!(
                hex::encode(target.to_be_bytes()),
                "000000002a111500000000000000000000000000000000000000000000000000"
            );
        }
        assert_eq!(encode_compact(&target), hd.bits);
        hd.check_pow(Some(&mainnet_pow_limit())).unwrap();
    }
    let g = header(GENESIS);
    assert_eq!(g.version, 1);
    assert_eq!(g.time, 1231006505);
    assert_eq!(g.nonce, 2083236893);
    assert_eq!(g.prev_block, [0u8; 32]);
    // Genesis coinbase txid equals the Merkle root.
    assert_eq!(
        display_hex(&g.merkle_root),
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
    );
}

#[test]
fn real_mainnet_chain_linkage_and_work_accumulation() {
    let g = header(GENESIS);
    let mut cfg = BtcChainConfig::new(g, 0, 6);
    cfg.pow_limit = Some(mainnet_pow_limit());
    let mut chain = BtcHeaderChain::new(cfg).unwrap();
    let unit = U256::from_u64(0x1_0001_0001);
    assert_eq!(chain.chainwork_of(&g.block_hash()), Some(unit));
    for (i, raw) in [BLOCK1, BLOCK2, BLOCK3].iter().enumerate() {
        let out = chain.insert_header(header(raw)).unwrap();
        assert_eq!(out.height, i as u32 + 1);
        assert!(out.new_best);
        assert!(!out.reorg);
        assert_eq!(
            chain.chainwork_of(&out.hash),
            Some({
                let mut acc = unit;
                for _ in 0..=i {
                    acc = acc.checked_add(&unit).unwrap();
                }
                acc
            })
        );
    }
    assert_eq!(chain.best_height(), 3);
    assert_eq!(chain.confirmations(&g.block_hash()).unwrap(), 4);
    assert_eq!(
        chain.confirmations(&header(BLOCK3).block_hash()).unwrap(),
        1
    );
    assert_eq!(chain.active_chain().len(), 4);
    // A header whose parent is unknown is rejected.
    let mut orphan = header(BLOCK170);
    orphan.prev_block = [9u8; 32];
    assert_eq!(
        chain.insert_header(orphan),
        Err(LampBtcError::UnknownParent)
    );
    assert_eq!(
        chain.insert_header(header(BLOCK1)),
        Err(LampBtcError::DuplicateHeader)
    );
}

#[test]
fn header_length_is_strict() {
    let bytes = h(GENESIS);
    for n in [0usize, 1, 79, 81] {
        let mut b = bytes.clone();
        b.resize(n, 0);
        assert_eq!(
            BtcHeader::decode(&b),
            Err(LampBtcError::HeaderLength { got: n })
        );
    }
}

#[test]
fn compact_bits_rules() {
    assert_eq!(
        checked_target_from_compact(0x1d80_ffff),
        Err(LampBtcError::NegativeTarget)
    );
    assert_eq!(
        checked_target_from_compact(0x2212_3456),
        Err(LampBtcError::TargetOverflow)
    );
    assert_eq!(
        checked_target_from_compact(0xff12_3456),
        Err(LampBtcError::TargetOverflow)
    );
    assert_eq!(
        checked_target_from_compact(0x1d00_0000),
        Err(LampBtcError::ZeroTarget)
    );
    assert_eq!(
        checked_target_from_compact(0x0100_0000),
        Err(LampBtcError::ZeroTarget)
    );
    assert_eq!(
        checked_target_from_compact(0x0112_3456).unwrap(),
        U256::from_u64(0x12)
    );
    assert_eq!(
        checked_target_from_compact(0x0212_3456).unwrap(),
        U256::from_u64(0x1234)
    );
    assert_eq!(
        checked_target_from_compact(0x0312_3456).unwrap(),
        U256::from_u64(0x12_3456)
    );
    assert!(!decode_compact(0x1d80_0000).negative);
    for bits in [0x1d00_ffffu32, 0x1b04_04cb, 0x207f_ffff, 0x1703_5a9e] {
        let t = checked_target_from_compact(bits).unwrap();
        assert_eq!(encode_compact(&t), bits, "{bits:08x}");
    }
}

#[test]
fn u256_division_and_work() {
    let a = U256::from_be_bytes(&h32(
        "00000000000000000000000000000000ffffffffffffffffffffffffffffffff",
    ));
    let b = U256::from_u64(0x1_0000_0001);
    let (q, r) = a.div_rem(&b).unwrap();
    assert!(r < b);
    assert_eq!(mul(&q, &b).checked_add(&r), Some(a));
    assert!(a.div_rem(&U256::ZERO).is_none());
    let t = checked_target_from_compact(0x1d00_ffff).unwrap();
    assert_eq!(block_work(&t), U256::from_u64(0x1_0001_0001));
    assert_eq!(block_work(&U256::MAX), U256::ONE);
    let mut expect = [0u8; 32];
    expect[0] = 0x80;
    assert_eq!(block_work(&U256::ONE), U256::from_be_bytes(&expect));
}

#[test]
fn bad_pow_and_pow_limit_rejected() {
    let mut g = header(GENESIS);
    g.nonce ^= 1;
    assert_eq!(
        g.check_pow(Some(&mainnet_pow_limit())),
        Err(LampBtcError::InvalidPow)
    );
    let mut easy = header(GENESIS);
    easy.bits = 0x207f_ffff;
    assert_eq!(
        easy.check_pow(Some(&mainnet_pow_limit())),
        Err(LampBtcError::TargetAbovePowLimit)
    );
    let s = header(SIGNET_HEADER);
    assert_eq!(
        s.block_hash_display(),
        "000000028b4b09c7afcc1e421be581198040b22e82519c98d280ff8bffccde55"
    );
    s.check_pow(None).unwrap();
    assert_eq!(
        s.check_pow(Some(&mainnet_pow_limit())),
        Err(LampBtcError::TargetAbovePowLimit)
    );
}

// ---------- Merkle ----------

fn txid_of(raw: &str) -> Hash32 {
    parse_tx(&h(raw)).unwrap().txid
}

#[test]
fn real_block_170_merkle_proof_two_txs() {
    let t0 = txid_of(B170_TX0);
    let t1 = txid_of(B170_TX1);
    assert_eq!(
        display_hex(&t0),
        "b1fea52486ce0c62bb442b530a3f0132b826c74e473d1f2c220bfa78111c5082"
    );
    assert_eq!(
        display_hex(&t1),
        "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
    );
    let root = header(BLOCK170).merkle_root;
    assert_eq!(merkle_root(&[t0, t1]), Some(root));
    for (i, (leaf, sib)) in [(t0, t1), (t1, t0)].iter().enumerate() {
        let p = MerkleProof {
            txid: *leaf,
            siblings: vec![*sib],
            index: i as u32,
            tx_count: 2,
        };
        verify_merkle_proof(&p, &root).unwrap();
        let mut bad = p.clone();
        bad.index = 1 - i as u32;
        assert!(verify_merkle_proof(&bad, &root).is_err());
    }
    assert_eq!(merkle_branch(&[t0, t1], 1), Some(vec![t0]));
}

#[test]
fn real_block_49995_merkle_proof_odd_count() {
    let ids = [
        txid_of(B49995_TX0),
        txid_of(B49995_TX1),
        txid_of(B49995_TX2),
    ];
    assert_eq!(
        display_hex(&ids[2]),
        "d08324c419d9c515319e7d20a2cdc8bc545008562bd58d31c57c7ae92c75138f"
    );
    let root = header(BLOCK49995).merkle_root;
    assert_eq!(
        display_hex(&root),
        "0da8f705f67cb8b2c62f47fc99829d647557c9cd717d9ad5c29719e18aaa7153"
    );
    assert_eq!(merkle_root(&ids), Some(root));
    for i in 0..3u32 {
        let p = MerkleProof {
            txid: ids[i as usize],
            siblings: merkle_branch(&ids, i).unwrap(),
            index: i,
            tx_count: 3,
        };
        assert_eq!(p.siblings.len(), 2);
        verify_merkle_proof(&p, &root).unwrap();
    }
    // The odd last leaf is paired with itself.
    let b2 = merkle_branch(&ids, 2).unwrap();
    assert_eq!(b2[0], ids[2]);
    // Claiming the odd last node was paired with something else fails.
    let mut p = MerkleProof {
        txid: ids[2],
        siblings: b2.clone(),
        index: 2,
        tx_count: 3,
    };
    p.siblings[0] = ids[0];
    assert!(verify_merkle_proof(&p, &root).is_err());
}

#[test]
fn real_signet_merkle_proof_and_segwit_txid() {
    let tx = parse_tx(&h(SIGNET_TX)).unwrap();
    assert!(tx.segwit);
    assert_eq!(
        display_hex(&tx.txid),
        "10093ebce7025a750e956b5cf39a9334e6bc73c7916b086635d512242ee4de56"
    );
    let hdr = header(SIGNET_HEADER);
    let siblings: Vec<Hash32> = SIGNET_BRANCH_DISPLAY
        .iter()
        .map(|s| reversed(&h32(s)))
        .collect();
    // The Esplora proof does not carry tx_count; depth 6 means 33..=64 transactions, and
    // position 2 is never an odd-last node in that range.
    let p = MerkleProof {
        txid: tx.txid,
        siblings,
        index: 2,
        tx_count: 64,
    };
    verify_merkle_proof(&p, &hdr.merkle_root).unwrap();
    let mut flipped = p.clone();
    flipped.siblings[3][0] ^= 1;
    assert!(verify_merkle_proof(&flipped, &hdr.merkle_root).is_err());
    let mut short = p.clone();
    short.siblings.pop();
    short.tx_count = 32;
    assert!(verify_merkle_proof(&short, &hdr.merkle_root).is_err());
    // The signet tx has an OP_RETURN, but not a Methalox stamp.
    assert_eq!(stamp_from_tx(&tx), Err(LampBtcError::NoStampOutput));
}

fn synthetic_ids(n: usize) -> Vec<Hash32> {
    (0..n).map(|i| sha256d(&(i as u32).to_le_bytes())).collect()
}

#[test]
fn synthetic_merkle_all_sizes_and_positions() {
    for n in 1..=40usize {
        let ids = synthetic_ids(n);
        let root = merkle_root(&ids).unwrap();
        for i in 0..n {
            let p = MerkleProof {
                txid: ids[i],
                siblings: merkle_branch(&ids, i as u32).unwrap(),
                index: i as u32,
                tx_count: n as u32,
            };
            verify_merkle_proof(&p, &root).unwrap_or_else(|e| panic!("n={n} i={i}: {e}"));
        }
    }
}

#[test]
fn single_tx_block_merkle() {
    let ids = synthetic_ids(1);
    let p = MerkleProof {
        txid: ids[0],
        siblings: vec![],
        index: 0,
        tx_count: 1,
    };
    verify_merkle_proof(&p, &ids[0]).unwrap();
    let mut extra = p.clone();
    extra.siblings.push(ids[0]);
    assert!(verify_merkle_proof(&extra, &ids[0]).is_err());
    let mut wrong = p.clone();
    wrong.txid[0] ^= 1;
    assert!(verify_merkle_proof(&wrong, &ids[0]).is_err());
}

#[test]
fn merkle_rejects_duplicate_sibling_cve_2012_2459() {
    // Tree of 4 leaves where leaves 2 and 3 are equal: the sibling of index 2 equals the
    // node, but index 2 is not an odd-last node, so this is the duplicated-subtree pattern.
    let mut ids = synthetic_ids(4);
    ids[3] = ids[2];
    let root = merkle_root(&ids).unwrap();
    let p = MerkleProof {
        txid: ids[2],
        siblings: merkle_branch(&ids, 2).unwrap(),
        index: 2,
        tx_count: 4,
    };
    assert_eq!(p.siblings[0], ids[2]);
    assert_eq!(
        verify_merkle_proof(&p, &root),
        Err(LampBtcError::MerkleProofInvalid(
            "duplicate sibling (CVE-2012-2459)"
        ))
    );
    let ids = synthetic_ids(4);
    let root = merkle_root(&ids).unwrap();
    let good = MerkleProof {
        txid: ids[1],
        siblings: merkle_branch(&ids, 1).unwrap(),
        index: 1,
        tx_count: 4,
    };
    let mut p = good.clone();
    p.index = 4;
    assert!(verify_merkle_proof(&p, &root).is_err());
    let mut p = good.clone();
    p.tx_count = 0;
    assert!(verify_merkle_proof(&p, &root).is_err());
    let mut p = good.clone();
    p.siblings = vec![[0u8; 32]; 33];
    assert!(verify_merkle_proof(&p, &root).is_err());
    let mut r2 = root;
    r2[31] ^= 0x80;
    assert!(verify_merkle_proof(&good, &r2).is_err());
}

// ---------- Transactions ----------

#[test]
fn tx_parser_rejects_malformed() {
    let raw = h(B170_TX1);
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(matches!(
        parse_tx(&trailing),
        Err(LampBtcError::TxMalformed(_))
    ));
    assert!(parse_tx(&raw[..raw.len() - 1]).is_err());
    assert!(parse_tx(&[]).is_err());
    // Exactly 64 bytes: 4 + 1 + 36 + 1 + 0 + 4 + 1 + 8 + 1 + 4 + 4 = 64.
    let mut tx64 = Vec::new();
    tx64.extend_from_slice(&1u32.to_le_bytes());
    tx64.push(1);
    tx64.extend_from_slice(&[0u8; 36]);
    tx64.push(0);
    tx64.extend_from_slice(&[0xff; 4]);
    tx64.push(1);
    tx64.extend_from_slice(&0u64.to_le_bytes());
    tx64.push(4);
    tx64.extend_from_slice(&[0x6a, 0x02, 0x01, 0x02]);
    tx64.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(tx64.len(), 64);
    assert_eq!(parse_tx(&tx64), Err(LampBtcError::TxIs64Bytes));
}

// ---------- OP_RETURN ----------

fn sample_stamp(index: u64, root_byte: u8, verdict: StampVerdict) -> DemiurgeStamp {
    DemiurgeStamp {
        version: STAMP_VERSION,
        verdict,
        position: Position::record(index),
        root: [root_byte; 32],
    }
}

#[test]
fn stamp_encoding_golden_vector() {
    let mut root = [0u8; 32];
    for (i, b) in root.iter_mut().enumerate() {
        *b = i as u8;
    }
    let s = DemiurgeStamp {
        version: 1,
        verdict: StampVerdict::Valid,
        position: Position {
            demiurge_index: 0x0102_0304_0506_0708,
            checkpoint: 0,
        },
        root,
    };
    let script = encode_stamp_script(&s);
    assert_eq!(script.len(), 56);
    let expected = format!(
        "6a36{}{}{}{}{}{}",
        hex::encode(b"MTHX"),
        "01",
        "01",
        "0807060504030201",
        "0000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    );
    assert_eq!(hex::encode(&script), expected);
    assert_eq!(extract_stamp(&script).unwrap(), s);
}

#[test]
fn op_return_extraction_vectors() {
    let s = sample_stamp(7, 0xaa, StampVerdict::Valid);
    let good = encode_stamp_script(&s);
    assert_eq!(extract_stamp(&good).unwrap(), s);

    let mut wrong_tag = good.clone();
    wrong_tag[2] = b'X';
    assert_eq!(
        extract_stamp(&wrong_tag),
        Err(LampBtcError::StampMalformed("wrong anchor tag"))
    );
    let mut bad_ver = good.clone();
    bad_ver[6] = 2;
    assert!(extract_stamp(&bad_ver).is_err());
    let mut bad_verdict = good.clone();
    bad_verdict[7] = 9;
    assert!(extract_stamp(&bad_verdict).is_err());
    let mut trailing = good.clone();
    trailing.push(0x00);
    assert_eq!(
        extract_stamp(&trailing),
        Err(LampBtcError::StampMalformed(
            "trailing bytes after stamp push"
        ))
    );
    let payload = encode_stamp_payload(&s);
    let mut nonmin = vec![0x6a, 0x4c, 54];
    nonmin.extend_from_slice(&payload);
    assert_eq!(
        extract_stamp(&nonmin),
        Err(LampBtcError::StampMalformed("non-minimal OP_PUSHDATA1"))
    );
    let mut nonmin2 = vec![0x6a, 0x4d, 54, 0];
    nonmin2.extend_from_slice(&payload);
    assert!(extract_stamp(&nonmin2).is_err());
    let mut big_payload = payload.clone();
    big_payload.extend_from_slice(&[0u8; 30]);
    let mut big = vec![0x6a, big_payload.len() as u8];
    big.extend_from_slice(&big_payload);
    assert!(big.len() > 80);
    assert_eq!(
        extract_stamp(&big),
        Err(LampBtcError::StampMalformed(
            "OP_RETURN script over 80 bytes"
        ))
    );
    let mut short = vec![0x6a, 53];
    short.extend_from_slice(&payload[..53]);
    assert!(extract_stamp(&short).is_err());
    let mut not_or = good.clone();
    not_or[0] = 0x51;
    assert!(extract_stamp(&not_or).is_err());
    assert!(extract_stamp(&[0x6a]).is_err());
    assert!(extract_stamp(&[0x6a, 0x10, 0x01]).is_err());
    assert!(extract_stamp(&[0x6a, 0x00]).is_err());
    let seen = encode_stamp_script(&sample_stamp(7, 0xaa, StampVerdict::Seen));
    assert_eq!(extract_stamp(&seen).unwrap().verdict, StampVerdict::Seen);
}

#[test]
fn stamp_fingerprint_matches_spec_domain() {
    let fp = stamp_fingerprint("methalox-v13", 1, &[1u8; 32], &[2u8; 32]);
    use sha2::{Digest, Sha256};
    let mut d = Sha256::new();
    d.update(b"METHALOX-STAMP-V1");
    d.update((12u64).to_le_bytes());
    d.update(b"methalox-v13");
    d.update(1u64.to_le_bytes());
    d.update([1u8; 32]);
    d.update([2u8; 32]);
    let e: [u8; 32] = d.finalize().into();
    assert_eq!(fp, e);
    assert_ne!(
        fp,
        stamp_fingerprint("methalox-v13", 2, &[1u8; 32], &[2u8; 32])
    );
}

// ---------- Synthetic chain and stamps ----------

const EASY_BITS: u32 = 0x207f_ffff;

fn mine(prev: Hash32, merkle_root: Hash32, tag: u32) -> BtcHeader {
    let mut hd = BtcHeader {
        version: 1,
        prev_block: prev,
        merkle_root,
        time: 1_700_000_000 + tag,
        bits: EASY_BITS,
        nonce: 0,
    };
    while hd.check_pow(None).is_err() {
        hd.nonce += 1;
    }
    hd
}

/// Builds a legacy transaction with one input and the given output scripts.
fn make_tx(seed: u8, scripts: &[Vec<u8>]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&2u32.to_le_bytes());
    t.push(1);
    t.extend_from_slice(&[seed; 32]);
    t.extend_from_slice(&0u32.to_le_bytes());
    t.push(0);
    t.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    t.push(scripts.len() as u8);
    for s in scripts {
        t.extend_from_slice(&0u64.to_le_bytes());
        t.push(s.len() as u8);
        t.extend_from_slice(s);
    }
    t.extend_from_slice(&0u32.to_le_bytes());
    t
}

struct Fixture {
    chain: BtcHeaderChain,
    hashes: Vec<Hash32>,
    stamp_tx: Vec<u8>,
    proof_siblings: Vec<Hash32>,
    stamp_block: Hash32,
}

/// Anchor plus a chain of extra blocks. The block at height 1 carries a stamp tx at
/// position 1 of 3 transactions.
fn fixture(extra: u32, min_conf: u32, stamp: &DemiurgeStamp) -> Fixture {
    let anchor = mine([0u8; 32], [1u8; 32], 0);
    let mut chain = BtcHeaderChain::new(BtcChainConfig::new(anchor, 0, min_conf)).unwrap();
    let mut hashes = vec![anchor.block_hash()];
    let stamp_tx = make_tx(0x51, &[encode_stamp_script(stamp), vec![0x51]]);
    let stamp_id = parse_tx(&stamp_tx).unwrap().txid;
    let ids = vec![sha256d(b"coinbase"), stamp_id, sha256d(b"other")];
    let root = merkle_root(&ids).unwrap();
    let b1 = mine(anchor.block_hash(), root, 1);
    chain.insert_header(b1).unwrap();
    hashes.push(b1.block_hash());
    let mut prev = b1.block_hash();
    for k in 2..=extra {
        let b = mine(prev, sha256d(&k.to_le_bytes()), k);
        chain.insert_header(b).unwrap();
        hashes.push(b.block_hash());
        prev = b.block_hash();
    }
    Fixture {
        chain,
        hashes,
        stamp_tx,
        proof_siblings: merkle_branch(&ids, 1).unwrap(),
        stamp_block: b1.block_hash(),
    }
}

fn proof_for(f: &Fixture) -> StampProof {
    StampProof {
        raw_tx: f.stamp_tx.clone(),
        block_hash: f.stamp_block,
        siblings: f.proof_siblings.clone(),
        tx_index: 1,
        tx_count: 3,
    }
}

#[test]
fn confirmation_depth_against_w_btc() {
    let s = sample_stamp(3, 0x11, StampVerdict::Valid);
    // Stamp block at height 1; with heights 0..=4 it has 4 confirmations.
    let f = fixture(4, 6, &s);
    assert_eq!(f.chain.confirmations(&f.stamp_block).unwrap(), 4);
    assert_eq!(
        verify_stamp(&f.chain, &proof_for(&f)),
        Err(LampBtcError::InsufficientConfirmations { have: 4, need: 6 })
    );
    let f = fixture(5, 6, &s);
    assert_eq!(
        verify_stamp(&f.chain, &proof_for(&f)),
        Err(LampBtcError::InsufficientConfirmations { have: 5, need: 6 })
    );
    let f = fixture(6, 6, &s);
    let v = verify_stamp(&f.chain, &proof_for(&f)).unwrap();
    assert_eq!(v.confirmations, 6);
    assert_eq!(v.stamp, s);
    assert_eq!(v.block_height, 1);
    // W_btc is parameterized: with W_btc = 2 the 4-confirmation stamp passes.
    let f = fixture(4, 2, &s);
    assert!(verify_stamp(&f.chain, &proof_for(&f)).is_ok());
    let anchor = mine([0u8; 32], [1u8; 32], 0);
    assert!(BtcHeaderChain::new(BtcChainConfig::new(anchor, 0, 0)).is_err());
}

#[test]
fn lamp_btc_stamp_must_say_valid_not_seen() {
    let s = sample_stamp(3, 0x11, StampVerdict::Seen);
    let f = fixture(8, 6, &s);
    assert_eq!(
        verify_stamp(&f.chain, &proof_for(&f)),
        Err(LampBtcError::StampSaysSeen)
    );
}

#[test]
fn lamp_btc_rejects_tampered_proof() {
    let s = sample_stamp(3, 0x11, StampVerdict::Valid);
    let f = fixture(8, 6, &s);
    let mut p = proof_for(&f);
    p.siblings[0][5] ^= 1;
    assert!(matches!(
        verify_stamp(&f.chain, &p),
        Err(LampBtcError::MerkleProofInvalid(_))
    ));
    let mut p = proof_for(&f);
    p.tx_index = 2;
    assert!(verify_stamp(&f.chain, &p).is_err());
    // A different transaction with the same stamp is not the included txid.
    let mut p = proof_for(&f);
    p.raw_tx = make_tx(0x52, &[encode_stamp_script(&s), vec![0x51]]);
    assert!(verify_stamp(&f.chain, &p).is_err());
    let mut p = proof_for(&f);
    p.block_hash = [0x77; 32];
    assert_eq!(verify_stamp(&f.chain, &p), Err(LampBtcError::UnknownHeader));
    let two = make_tx(0x53, &[encode_stamp_script(&s), encode_stamp_script(&s)]);
    assert_eq!(
        stamp_from_tx(&parse_tx(&two).unwrap()),
        Err(LampBtcError::MultipleStampOutputs)
    );
}

#[test]
fn reorg_rolls_back_stamp_block() {
    let s = sample_stamp(3, 0x11, StampVerdict::Valid);
    let mut f = fixture(6, 3, &s);
    let v = verify_stamp(&f.chain, &proof_for(&f)).unwrap();
    assert!(StampLog::still_confirmed(&f.chain, &v));
    assert_eq!(f.chain.status(&f.stamp_block), HeaderStatus::Active);

    // Competing branch from the anchor, eventually longer than the active chain.
    let anchor = f.hashes[0];
    let mut prev = anchor;
    let mut last = None;
    let mut branch = Vec::new();
    for k in 0..9u32 {
        let b = mine(prev, sha256d(&[0xee, k as u8]), 100 + k);
        let out = f.chain.insert_header(b).unwrap();
        branch.push(out.clone());
        last = Some(out);
        prev = b.block_hash();
    }
    let last = last.unwrap();
    assert!(last.new_best);
    assert_eq!(f.chain.best_tip(), prev);
    // The reorg is reported on the insertion that first overtook the old chain.
    assert!(branch.iter().any(|o| o.reorg));
    let rolled: Vec<Hash32> = branch.iter().flat_map(|o| o.rolled_back.clone()).collect();
    // Old heights 1..=6 rolled back.
    assert_eq!(rolled.len(), 6);
    assert!(rolled.contains(&f.stamp_block));
    assert_eq!(f.chain.status(&f.stamp_block), HeaderStatus::RolledBack);
    assert_eq!(
        f.chain.confirmations(&f.stamp_block),
        Err(LampBtcError::HeaderNotActive)
    );
    assert_eq!(
        verify_stamp(&f.chain, &proof_for(&f)),
        Err(LampBtcError::HeaderNotActive)
    );
    assert!(!StampLog::still_confirmed(&f.chain, &v));
    let mut log = StampLog::new();
    log.record(v);
    assert_eq!(log.stamps_invalidated_by_reorg(&f.chain).len(), 1);

    // A side branch that never became best is orphaned, not rolled back.
    let side = mine(anchor, sha256d(b"side"), 999);
    f.chain.insert_header(side).unwrap();
    assert_eq!(f.chain.status(&side.block_hash()), HeaderStatus::Orphaned);
    assert_eq!(f.chain.status(&[1u8; 32]), HeaderStatus::Unknown);
}

#[test]
fn equal_work_tie_break_is_deterministic() {
    let anchor = mine([0u8; 32], [1u8; 32], 0);
    let a = mine(anchor.block_hash(), sha256d(b"a"), 1);
    let b = mine(anchor.block_hash(), sha256d(b"b"), 2);
    let (lo, hi) = if a.block_hash() < b.block_hash() {
        (a, b)
    } else {
        (b, a)
    };
    let mut c1 = BtcHeaderChain::new(BtcChainConfig::new(anchor, 0, 1)).unwrap();
    c1.insert_header(lo).unwrap();
    c1.insert_header(hi).unwrap();
    let mut c2 = BtcHeaderChain::new(BtcChainConfig::new(anchor, 0, 1)).unwrap();
    c2.insert_header(hi).unwrap();
    c2.insert_header(lo).unwrap();
    assert_eq!(c1.best_tip(), lo.block_hash());
    assert_eq!(c2.best_tip(), lo.block_hash());
}

#[test]
fn equivocation_detected_at_same_position() {
    let s1 = sample_stamp(5, 0x11, StampVerdict::Valid);
    let s2 = sample_stamp(5, 0x22, StampVerdict::Valid);
    let f1 = fixture(8, 6, &s1);
    let mut log = StampLog::new();
    let (_, o) = log.verify_and_record(&f1.chain, &proof_for(&f1)).unwrap();
    assert_eq!(o, RecordOutcome::Accepted);
    let (_, o) = log.verify_and_record(&f1.chain, &proof_for(&f1)).unwrap();
    assert_eq!(o, RecordOutcome::Duplicate);
    assert!(!log.is_equivocated(&Position::record(5)));

    let f2 = fixture(8, 6, &s2);
    let (_, o) = log.verify_and_record(&f2.chain, &proof_for(&f2)).unwrap();
    match o {
        RecordOutcome::Equivocation { position, roots } => {
            assert_eq!(position, Position::record(5));
            assert_eq!(roots, vec![[0x11; 32], [0x22; 32]]);
        }
        other => panic!("expected equivocation, got {other:?}"),
    }
    assert!(log.is_equivocated(&Position::record(5)));
    assert_eq!(log.equivocated_positions(), vec![Position::record(5)]);
    assert_eq!(
        log.conflicting_roots(&Position::record(5)),
        Some(&[[0x11; 32], [0x22; 32]][..])
    );
    assert_eq!(log.stamps_at(&Position::record(5)).len(), 3);

    // Same root at a different position is not equivocation.
    let s3 = sample_stamp(6, 0x22, StampVerdict::Valid);
    let f3 = fixture(8, 6, &s3);
    let (_, o) = log.verify_and_record(&f3.chain, &proof_for(&f3)).unwrap();
    assert_eq!(o, RecordOutcome::Accepted);

    // A stamp that fails verification is not recorded.
    let mut bad = proof_for(&f3);
    bad.siblings[1][0] ^= 1;
    assert!(log.verify_and_record(&f3.chain, &bad).is_err());
    assert_eq!(log.stamps_at(&Position::record(6)).len(), 1);
}

#[test]
fn checkpoint_positions_are_distinct() {
    let a = sample_stamp(9, 0x33, StampVerdict::Valid);
    let mut b = a;
    b.position.checkpoint = 1;
    b.root = [0x44; 32];
    let mut log = StampLog::new();
    let mk = |s: DemiurgeStamp| VerifiedStamp {
        stamp: s,
        txid: [0; 32],
        block_hash: [0; 32],
        block_height: 1,
        confirmations: 6,
    };
    assert_eq!(log.record(mk(a)), RecordOutcome::Accepted);
    assert_eq!(log.record(mk(b)), RecordOutcome::Accepted);
    assert!(log.equivocated_positions().is_empty());
}

// ---------- proptests ----------

/// Schoolbook 256-bit multiply modulo 2^256, for checking division.
fn mul(a: &U256, b: &U256) -> U256 {
    let mut out = U256::ZERO;
    for i in 0..256u32 {
        if b.bit(i) {
            if let Some(s) = a.checked_shl(i) {
                out = out.wrapping_add(&s);
            }
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_malformed_header_lengths(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        prop_assume!(bytes.len() != 80);
        let n = bytes.len();
        prop_assert_eq!(BtcHeader::decode(&bytes), Err(LampBtcError::HeaderLength { got: n }));
    }

    #[test]
    fn prop_header_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 80..=80)) {
        let hd = BtcHeader::decode(&bytes).unwrap();
        prop_assert_eq!(hd.encode().to_vec(), bytes);
    }

    #[test]
    fn prop_bad_pow_rejected(nonce_delta in 1u32..1000) {
        let mut g = header(GENESIS);
        g.nonce = g.nonce.wrapping_add(nonce_delta);
        // A changed nonce changes the hash; at difficulty 1 a random hash meets the target
        // with probability about 2^-32.
        match g.check_pow(None) {
            Ok(t) => prop_assert!(U256::from_le_bytes(&g.block_hash()) <= t),
            Err(e) => prop_assert_eq!(e, LampBtcError::InvalidPow),
        }
    }

    #[test]
    fn prop_merkle_bit_flip_rejected(n in 2usize..33, leaf_sel in any::<usize>(), level in any::<usize>(), bit in 0usize..256) {
        let ids = synthetic_ids(n);
        let root = merkle_root(&ids).unwrap();
        let i = leaf_sel % n;
        let mut p = MerkleProof {
            txid: ids[i],
            siblings: merkle_branch(&ids, i as u32).unwrap(),
            index: i as u32,
            tx_count: n as u32,
        };
        let lv = level % p.siblings.len();
        p.siblings[lv][bit / 8] ^= 1 << (bit % 8);
        prop_assert!(verify_merkle_proof(&p, &root).is_err());
    }

    #[test]
    fn prop_merkle_leaf_bit_flip_rejected(n in 1usize..33, leaf_sel in any::<usize>(), bit in 0usize..256) {
        let ids = synthetic_ids(n);
        let root = merkle_root(&ids).unwrap();
        let i = leaf_sel % n;
        let mut p = MerkleProof {
            txid: ids[i],
            siblings: merkle_branch(&ids, i as u32).unwrap(),
            index: i as u32,
            tx_count: n as u32,
        };
        p.txid[bit / 8] ^= 1 << (bit % 8);
        prop_assert!(verify_merkle_proof(&p, &root).is_err());
    }

    #[test]
    fn prop_wrong_merkle_index_rejected(n in 2usize..33, leaf_sel in any::<usize>(), other in any::<usize>()) {
        let ids = synthetic_ids(n);
        let root = merkle_root(&ids).unwrap();
        let i = leaf_sel % n;
        let j = other % n;
        prop_assume!(i != j);
        let p = MerkleProof {
            txid: ids[i],
            siblings: merkle_branch(&ids, i as u32).unwrap(),
            index: j as u32,
            tx_count: n as u32,
        };
        prop_assert!(verify_merkle_proof(&p, &root).is_err());
    }

    #[test]
    fn prop_insufficient_confirmations(extra in 1u32..6, w in 7u32..12) {
        // Stamp block at height 1, so it has extra confirmations when the tip is at height extra.
        let s = sample_stamp(1, 0x55, StampVerdict::Valid);
        let f = fixture(extra, w, &s);
        let have = f.chain.confirmations(&f.stamp_block).unwrap();
        prop_assert_eq!(have, extra);
        prop_assert!(have < w);
        prop_assert_eq!(
            verify_stamp(&f.chain, &proof_for(&f)),
            Err(LampBtcError::InsufficientConfirmations { have, need: w })
        );
    }

    #[test]
    fn prop_stamp_script_bit_flip(bit in 0usize..(54 * 8)) {
        let s = sample_stamp(42, 0x5a, StampVerdict::Valid);
        let mut script = encode_stamp_script(&s);
        prop_assert_eq!(extract_stamp(&script).unwrap(), s);
        let byte = 2 + bit / 8;
        script[byte] ^= 1 << (bit % 8);
        // Position and root bit flips give a different well-formed stamp; tag, version and
        // verdict flips are rejected. Either way the result is not the original stamp.
        if let Ok(d) = extract_stamp(&script) {
            prop_assert_ne!(d, s);
        }
    }

    #[test]
    fn prop_u256_div_rem(a in any::<[u64; 4]>(), b in any::<[u64; 4]>()) {
        let a = U256(a);
        let b = U256(b);
        if b.is_zero() {
            prop_assert!(a.div_rem(&b).is_none());
        } else {
            let (q, r) = a.div_rem(&b).unwrap();
            prop_assert!(r < b);
            prop_assert_eq!(mul(&q, &b).checked_add(&r), Some(a));
        }
    }
}
// יְהֹוָה יִרְאֶה
