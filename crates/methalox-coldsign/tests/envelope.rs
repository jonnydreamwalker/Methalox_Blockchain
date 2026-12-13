// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Envelope tests: round trip, golden vectors, strict rejection, tamper detection on every field,
//! and mutation-based parsing robustness (the fuzz target in fuzz/ covers the same parsers).

mod common;

use common::*;
use methalox_coldsign::*;
use methalox_crypto::slhdsa::MajorAction;
use methalox_crypto::tx_signing_bytes;
use methalox_env::{with_entropy, SeededEntropy};
use methalox_types::{PublicSettlementAnchor, TransactionKind};
use sha2::{Digest, Sha256};

/// A key from a fixed seed, so the golden vector is reproducible. TEST ONLY: not anyone's key.
fn golden_keys() -> DevicePublicKeys {
    let (pk, _sk) = with_entropy(
        SeededEntropy::new(0x4D58_4353),
        methalox_crypto::mldsa44::keypair,
    );
    DevicePublicKeys {
        mldsa44: pk,
        slh_dsa: None,
    }
}

fn golden_request(required: RequiredSignatures) -> SigningRequest {
    let keys = golden_keys();
    let tx = transfer_for(&keys, RECIPIENT, 1_000_000, 7);
    SigningRequest::new(&tx, KeyReference::slot(3), required).unwrap()
}

fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn base_request() -> (SigningRequest, Vec<u8>) {
    let req = golden_request(RequiredSignatures::MlDsa44);
    let wire = req.encode();
    (req, wire)
}

#[test]
fn request_round_trips_and_is_canonical() {
    for required in [
        RequiredSignatures::MlDsa44,
        RequiredSignatures::MlDsa44AndSlhDsa(MajorAction::FounderRotation),
    ] {
        let req = golden_request(required);
        let wire = req.encode();
        let back = SigningRequest::parse(&wire).unwrap();
        assert_eq!(back, req);
        assert_eq!(back.encode(), wire, "one valid byte string per request");
        assert_eq!(back.required(), required);
        assert_eq!(back.summary().amount, 1_000_000);
        assert_eq!(
            back.summary().fee,
            1_000,
            "fee comes from the ledger rule (10 bps)"
        );
        assert_eq!(back.request_hash(), hash_request_bytes(&wire));
    }
}

#[test]
fn request_encoding_golden_vector() {
    let (req, wire) = base_request();
    assert_eq!(wire.len(), GOLDEN_REQUEST_LEN);
    // header, chain id, key reference (slot 3), flags, no major action, kind, amount, fee
    let prefix = hex::encode(&wire[..Layout::of(&wire).from]);
    assert_eq!(prefix, GOLDEN_REQUEST_PREFIX_HEX);
    assert_eq!(sha_hex(&wire), GOLDEN_REQUEST_SHA256);
    assert_eq!(hex::encode(req.request_hash()), GOLDEN_REQUEST_HASH);
    // the signing bytes inside are exactly what the chain verifies
    let l = Layout::of(&wire);
    assert_eq!(
        &wire[l.signing..],
        tx_signing_bytes(methalox_types::CHAIN_ID, req.transaction())
            .unwrap()
            .as_slice()
    );
}

#[test]
fn response_encoding_golden_vectors() {
    let hash = [0x11u8; 32];
    let refused = SigningResponse::Refused {
        request_hash: hash,
        reason: RefusalReason::UserDeclined,
    };
    assert_eq!(
        hex::encode(refused.encode()),
        "4d5843530201111111111111111111111111111111111111111111111111111111111111111101"
    );
    // synthetic key and signature patterns: layout and lengths, not cryptographic validity
    let signed = SignedResponse::new(hash, vec![0xAA; 1312], vec![0xBB; 2420], None).unwrap();
    let wire = SigningResponse::Signed(signed).encode();
    assert_eq!(wire.len(), RESPONSE_MLDSA_ONLY_BYTES);
    assert_eq!(&wire[..6], &[b'M', b'X', b'C', b'S', 0x02, 0x01]);
    assert_eq!(wire[38], methalox_coldsign::envelope::STATUS_SIGNED);
    assert_eq!(wire[39], 0x01);
    assert_eq!(sha_hex(&wire), GOLDEN_SIGNED_RESPONSE_SHA256);
    let dual = SignedResponse::new(
        hash,
        vec![0xAA; 1312],
        vec![0xBB; 2420],
        Some((vec![0xCC; 48], vec![0xDD; 16224])),
    )
    .unwrap();
    let wire = SigningResponse::Signed(dual).encode();
    assert_eq!(wire.len(), RESPONSE_DUAL_BYTES);
    assert_eq!(wire[39], 0x03);
    assert_eq!(sha_hex(&wire), GOLDEN_DUAL_RESPONSE_SHA256);
}

#[test]
fn protocol_constants_are_pinned() {
    assert_eq!(ENVELOPE_MAGIC, *b"MXCS");
    assert_eq!(ENVELOPE_VERSION, 1);
    assert_eq!(MAX_SIGNING_BYTES, 16_384);
    assert_eq!(MAX_KEY_REF_BYTES, 32);
    assert_eq!(MAX_REQUEST_BYTES, 16_384 + 482);
    assert_eq!(MAX_RESPONSE_BYTES, 20_044);
    assert_eq!(RESPONSE_MLDSA_ONLY_BYTES, 40 + 1312 + 2420);
    assert_eq!(RESPONSE_DUAL_BYTES, 40 + 1312 + 2420 + 48 + 16_224);
    assert_eq!(FRAME_OVERHEAD_BYTES, 17);
    assert_eq!(MAX_MESSAGE_BYTES, 32_768);
}

#[test]
fn unknown_versions_are_rejected() {
    let (_, wire) = base_request();
    for v in [0u8, 2, 3, 0xFF] {
        let mut bad = wire.clone();
        bad[5] = v;
        assert_eq!(
            SigningRequest::parse(&bad),
            Err(EnvelopeError::UnsupportedVersion(v))
        );
    }
    let resp = SigningResponse::Refused {
        request_hash: [0; 32],
        reason: RefusalReason::Busy,
    }
    .encode();
    for v in [0u8, 2, 0xFF] {
        let mut bad = resp.clone();
        bad[5] = v;
        assert_eq!(
            SigningResponse::parse(&bad),
            Err(EnvelopeError::UnsupportedVersion(v))
        );
    }
}

#[test]
fn wrong_magic_and_message_type_are_rejected() {
    let (_, wire) = base_request();
    let mut bad = wire.clone();
    bad[0] ^= 0x01;
    assert_eq!(SigningRequest::parse(&bad), Err(EnvelopeError::BadMagic));
    let mut bad = wire.clone();
    bad[4] = MSG_TYPE_RESPONSE;
    assert_eq!(
        SigningRequest::parse(&bad),
        Err(EnvelopeError::WrongMessageType {
            expected: MSG_TYPE_REQUEST,
            got: MSG_TYPE_RESPONSE
        })
    );
    // a request is not a response and the reverse
    assert!(SigningResponse::parse(&wire).is_err());
    let resp = SigningResponse::Refused {
        request_hash: [0; 32],
        reason: RefusalReason::Busy,
    }
    .encode();
    assert!(SigningRequest::parse(&resp).is_err());
}

#[test]
fn wrong_chain_id_in_the_envelope_is_rejected() {
    let (_, wire) = base_request();
    let l = Layout::of(&wire);
    // same length, different network
    let mut bad = wire.clone();
    bad[l.chain..l.chain + 12].copy_from_slice(b"methalox-v12");
    assert_eq!(
        SigningRequest::parse(&bad),
        Err(EnvelopeError::WrongChainId)
    );
    // one byte off
    let mut bad = wire.clone();
    bad[l.chain + 11] = b'4';
    assert_eq!(
        SigningRequest::parse(&bad),
        Err(EnvelopeError::WrongChainId)
    );
    // empty and over-long chain id
    let mut bad = wire.clone();
    bad.splice(l.chain_len..l.chain + 12, [0u8]);
    assert_eq!(
        SigningRequest::parse(&bad),
        Err(EnvelopeError::WrongChainId)
    );
}

#[test]
fn wrong_chain_id_in_the_signing_bytes_is_rejected() {
    let (req, wire) = base_request();
    let other = tx_signing_bytes("methalox-v12", req.transaction()).unwrap();
    assert_eq!(
        parse_signing_bytes(&other).unwrap_err(),
        EnvelopeError::WrongChainId
    );
    // splice a valid-looking foreign-chain payload into an otherwise valid request
    let l = Layout::of(&wire);
    assert_eq!(other.len(), wire.len() - l.signing, "same-length chain ids");
    let mut bad = wire[..l.signing].to_vec();
    bad.extend_from_slice(&other);
    assert_eq!(
        SigningRequest::parse(&bad),
        Err(EnvelopeError::WrongChainId)
    );
}

#[test]
fn oversize_inputs_are_rejected() {
    let (_, wire) = base_request();
    let mut big = wire.clone();
    big.resize(MAX_REQUEST_BYTES + 1, 0);
    assert!(matches!(
        SigningRequest::parse(&big),
        Err(EnvelopeError::Oversize {
            field: "request",
            ..
        })
    ));
    // a declared signing-bytes length over the limit, even if the input is short
    let l = Layout::of(&wire);
    let mut bad = wire[..l.signing].to_vec();
    bad[l.signing_len..l.signing].copy_from_slice(&((MAX_SIGNING_BYTES as u32) + 1).to_be_bytes());
    assert!(matches!(
        SigningRequest::parse(&bad),
        Err(EnvelopeError::Oversize { .. })
    ));
    // the signing bytes alone
    let sb = vec![0u8; MAX_SIGNING_BYTES + 1];
    assert!(matches!(
        parse_signing_bytes(&sb),
        Err(EnvelopeError::Oversize { .. })
    ));
    // responses and key references
    let mut resp = SigningResponse::Refused {
        request_hash: [0; 32],
        reason: RefusalReason::Busy,
    }
    .encode();
    resp.resize(MAX_RESPONSE_BYTES + 1, 0);
    assert!(matches!(
        SigningResponse::parse(&resp),
        Err(EnvelopeError::Oversize { .. })
    ));
    assert!(KeyReference::new(vec![0; MAX_KEY_REF_BYTES]).is_ok());
    assert!(matches!(
        KeyReference::new(vec![0; MAX_KEY_REF_BYTES + 1]),
        Err(EnvelopeError::Oversize { .. })
    ));
}

#[test]
fn truncation_at_every_length_and_trailing_bytes_are_rejected() {
    let (_, wire) = base_request();
    for n in 0..wire.len() {
        assert!(
            SigningRequest::parse(&wire[..n]).is_err(),
            "prefix of {n} bytes parsed"
        );
    }
    let mut longer = wire.clone();
    longer.push(0);
    assert_eq!(
        SigningRequest::parse(&longer),
        Err(EnvelopeError::TrailingBytes)
    );
    let resp = SigningResponse::Refused {
        request_hash: [7; 32],
        reason: RefusalReason::Busy,
    }
    .encode();
    for n in 0..resp.len() {
        assert!(SigningResponse::parse(&resp[..n]).is_err());
    }
    let mut longer = resp.clone();
    longer.push(0);
    assert_eq!(
        SigningResponse::parse(&longer),
        Err(EnvelopeError::TrailingBytes)
    );
}

#[test]
fn every_summary_field_is_checked_against_the_signing_bytes() {
    let (_, wire) = base_request();
    let l = Layout::of(&wire);
    let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut w = wire.clone();
        f(&mut w);
        SigningRequest::parse(&w)
    };
    assert_eq!(
        mutate(&|w| w[l.kind] = 2),
        Err(EnvelopeError::SummaryMismatch("kind"))
    );
    assert_eq!(
        mutate(&|w| w[l.kind] = 9),
        Err(EnvelopeError::UnknownKind(9))
    );
    assert_eq!(
        mutate(&|w| w[l.amount + 7] ^= 1),
        Err(EnvelopeError::SummaryMismatch("amount"))
    );
    assert_eq!(
        mutate(&|w| w[l.amount] ^= 0x80),
        Err(EnvelopeError::SummaryMismatch("amount"))
    );
    assert_eq!(
        mutate(&|w| w[l.fee + 7] ^= 1),
        Err(EnvelopeError::SummaryMismatch("fee"))
    );
    assert_eq!(
        mutate(&|w| w[l.from] = b'0'),
        Err(EnvelopeError::SummaryMismatch("from"))
    );
    assert_eq!(
        mutate(&|w| w[l.to] = b'0'),
        Err(EnvelopeError::SummaryMismatch("to"))
    );
    assert_eq!(
        mutate(&|w| w[l.asset + 2] = b'Y'),
        Err(EnvelopeError::SummaryMismatch("asset"))
    );
    // a display string with a control character or non-ASCII byte never reaches the comparison
    assert_eq!(
        mutate(&|w| w[l.to] = 0x07),
        Err(EnvelopeError::InvalidDisplayText("to"))
    );
    assert_eq!(
        mutate(&|w| w[l.to] = 0xC3),
        Err(EnvelopeError::InvalidDisplayText("to"))
    );
}

#[test]
fn every_byte_flip_is_rejected_or_makes_a_different_request() {
    let (req, wire) = base_request();
    let original = req.request_hash();
    let mut accepted = 0usize;
    for i in 0..wire.len() {
        for bit in [0x01u8, 0x80] {
            let mut bad = wire.clone();
            bad[i] ^= bit;
            match SigningRequest::parse(&bad) {
                Err(_) => {}
                Ok(other) => {
                    // only fields no other field cross-checks (key reference, nonce, timestamp)
                    // can change and still parse; the result is then a different request
                    accepted += 1;
                    assert_ne!(
                        other.request_hash(),
                        original,
                        "byte {i} flip kept the same request"
                    );
                    assert_eq!(other.encode(), bad, "an accepted request is canonical");
                }
            }
        }
    }
    // key reference (4 bytes x 2 flips) + timestamp, nonce and blinding-free fields are inside the
    // signing bytes; the count is bounded far below the request size
    assert!(accepted < 60, "{accepted} flips were accepted");
}

#[test]
fn signature_flags_and_major_action_must_agree() {
    let (_, wire) = base_request();
    let l = Layout::of(&wire);
    let try_with = |flags: u8, action: u8| {
        let mut w = wire.clone();
        w[l.flags] = flags;
        w[l.action] = action;
        SigningRequest::parse(&w)
    };
    assert!(try_with(0b01, 0).is_ok());
    assert!(try_with(0b11, 1).is_ok());
    assert!(try_with(0b11, 7).is_ok());
    for (flags, action) in [
        (0b11, 0),
        (0b01, 1),
        (0b10, 1),
        (0b00, 0),
        (0b101, 0),
        (0b111, 1),
        (0xFF, 1),
    ] {
        assert!(
            matches!(try_with(flags, action), Err(EnvelopeError::InvalidField(_))),
            "flags {flags:#b} action {action}"
        );
    }
    assert_eq!(try_with(0b11, 8), Err(EnvelopeError::UnknownMajorAction(8)));
    assert_eq!(
        try_with(0b11, 255),
        Err(EnvelopeError::UnknownMajorAction(255))
    );
}

#[test]
fn transactions_the_user_could_not_fully_see_are_not_cold_signable() {
    let keys = golden_keys();
    let good = transfer_for(&keys, RECIPIENT, 5, 1);
    let new = |tx: &methalox_types::Transaction| {
        SigningRequest::new(tx, KeyReference::default_key(), RequiredSignatures::MlDsa44)
    };
    assert!(new(&good).is_ok());

    let mut tx = good.clone();
    tx.signature = vec![1, 2, 3];
    assert!(matches!(
        new(&tx),
        Err(EnvelopeError::UnsupportedTransaction(_))
    ));
    let mut tx = good.clone();
    tx.commitment = "00".into();
    assert!(matches!(
        new(&tx),
        Err(EnvelopeError::UnsupportedTransaction(_))
    ));
    let mut tx = good.clone();
    tx.blinding_factor = 1;
    assert!(matches!(
        new(&tx),
        Err(EnvelopeError::UnsupportedTransaction(_))
    ));
    let mut tx = good.clone();
    tx.from = "00".repeat(32);
    assert!(matches!(
        new(&tx),
        Err(EnvelopeError::UnsupportedTransaction(_))
    ));
    let mut tx = good.clone();
    tx.public_key[0] = 0x02; // not an ML-DSA-44-only key
    assert!(matches!(
        new(&tx),
        Err(EnvelopeError::UnsupportedTransaction(_))
    ));
    let mut tx = good.clone();
    tx.kind = TransactionKind::AnchorPrivate {
        anchor: PublicSettlementAnchor {
            domain_id: "d".into(),
            transaction_id: "t".into(),
            amount_commitment: "c".into(),
            event_hash: "e".into(),
        },
    };
    assert!(matches!(
        new(&tx),
        Err(EnvelopeError::UnsupportedTransaction(_))
    ));
    let mut tx = good.clone();
    tx.kind = TransactionKind::Stake {
        amount: 5,
        vrf_pubkey: vec![1],
    };
    assert!(matches!(
        new(&tx),
        Err(EnvelopeError::UnsupportedTransaction(_))
    ));
    let mut tx = good.clone();
    tx.kind = TransactionKind::Stake {
        amount: 4,
        vrf_pubkey: vec![],
    };
    assert!(matches!(
        new(&tx),
        Err(EnvelopeError::UnsupportedTransaction(_))
    ));
    let mut tx = good.clone();
    tx.kind = TransactionKind::Stake {
        amount: 5,
        vrf_pubkey: vec![],
    };
    let stake = new(&tx).unwrap();
    assert_eq!(stake.summary().kind, DisplayKind::Stake);
    assert_eq!(stake.summary().fee, 0);
}

#[test]
fn display_text_must_be_short_printable_ascii() {
    let keys = golden_keys();
    let new = |to: &str, asset: &str| {
        let mut tx = transfer_for(&keys, to, 5, 1);
        tx.asset = asset.to_string();
        SigningRequest::new(
            &tx,
            KeyReference::default_key(),
            RequiredSignatures::MlDsa44,
        )
    };
    assert!(new("bob", "XSX").is_ok());
    for bad in [
        "",
        "caf\u{e9}",
        "line\nbreak",
        "tab\there",
        "rtl\u{202e}override",
        "del\x7f",
    ] {
        assert_eq!(
            new(bad, "XSX").unwrap_err(),
            EnvelopeError::InvalidDisplayText("to"),
            "{bad:?}"
        );
        assert_eq!(
            new("bob", bad).unwrap_err(),
            EnvelopeError::InvalidDisplayText("asset"),
            "{bad:?}"
        );
    }
    assert!(new(&"a".repeat(MAX_DISPLAY_TEXT_BYTES), "XSX").is_ok());
    assert!(new(&"a".repeat(MAX_DISPLAY_TEXT_BYTES + 1), "XSX").is_err());
}

#[test]
fn display_lines_show_every_field_a_user_must_check() {
    let (req, _) = base_request();
    let lines = req.summary().display_lines().join("\n");
    for needle in [
        "TRANSFER",
        RECIPIENT,
        "1000000 XSX",
        "1000 XSX",
        &req.transaction().from,
    ] {
        assert!(lines.contains(needle), "{needle} missing from {lines}");
    }
}

#[test]
fn parsers_survive_mutation_and_garbage_without_panicking() {
    let (_, req_wire) = base_request();
    let resp_wire = SigningResponse::Signed(
        SignedResponse::new(
            [5; 32],
            vec![1; 1312],
            vec![2; 2420],
            Some((vec![3; 48], vec![4; 16224])),
        )
        .unwrap(),
    )
    .encode();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for round in 0..4000 {
        let base = if round % 2 == 0 {
            &req_wire
        } else {
            &resp_wire
        };
        let mut m = base.clone();
        for _ in 0..1 + rng.below(4) {
            match rng.below(4) {
                0 => {
                    let i = rng.below(m.len());
                    m[i] = rng.next() as u8;
                }
                1 => {
                    let i = rng.below(m.len());
                    m.truncate(i);
                    if m.is_empty() {
                        m.push(0);
                    }
                }
                2 => m.push(rng.next() as u8),
                _ => {
                    let i = rng.below(m.len());
                    m.insert(i, rng.next() as u8);
                }
            }
        }
        if let Ok(r) = SigningRequest::parse(&m) {
            assert_eq!(r.encode(), m);
        }
        if let Ok(r) = SigningResponse::parse(&m) {
            assert_eq!(r.encode(), m);
        }
    }
    for len in [0usize, 1, 5, 6, 7, 39, 40, 100, 5000] {
        let junk: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        assert!(SigningRequest::parse(&junk).is_err());
        assert!(SigningResponse::parse(&junk).is_err());
        let _ = parse_signing_bytes(&junk);
    }
}

const GOLDEN_REQUEST_LEN: usize = 1745;
const GOLDEN_REQUEST_PREFIX_HEX: &str =
    "4d58435301010c6d657468616c6f782d763133040000000301000100000000000f424000000000000003e840";
const GOLDEN_REQUEST_SHA256: &str =
    "3703f1630344565a64a5c4d4d68a36d2caabf1a380dc0cf5837ec9a334e8e7f2";
const GOLDEN_REQUEST_HASH: &str =
    "d7edfff3c1426b17b1a609ed50d7e8b2dbb73bb4cd8d4a947df78d0da5ff0d04";
const GOLDEN_SIGNED_RESPONSE_SHA256: &str =
    "27a3afff35d842d73a4cf55e52a1a454a38483afb8f50e1fd9553c15c3bddc31";
const GOLDEN_DUAL_RESPONSE_SHA256: &str =
    "bcbc78fb33337b7e5edf2fa4e80aeff4734d8c76a95179ba8561c0b2cc14235c";

// יְהֹוָה יִרְאֶה
