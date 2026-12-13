// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Wallet-flow tests against the software emulator and against hostile or faulty devices:
//! round trips, capability checks, wrong keys, replay, tampering with every response field.

mod common;

use common::*;
use methalox_coldsign::emulator::{
    ConfirmPolicy, EmulatedDevice, EmulatorConfig, ATTESTATION_FORMAT_TEST_EMULATOR,
};
use methalox_coldsign::envelope::STATUS_SIGNED;
use methalox_coldsign::*;
use methalox_crypto::slhdsa::{
    verify_major_action_signer, DualSignature, MajorAction, SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES,
    SLH_DSA_SHA2_192S_SIGNATURE_BYTES,
};
use methalox_crypto::{tx_signing_bytes, verify_tx_stateless, MlDsaSigner};
use methalox_types::{Transaction, TransactionKind, CHAIN_ID};

const PLAIN: RequiredSignatures = RequiredSignatures::MlDsa44;
const MAJOR: RequiredSignatures = RequiredSignatures::MlDsa44AndSlhDsa(MajorAction::CexSwitch);

fn sign(
    dev: &mut dyn HardwareSigner,
    tx: Transaction,
    required: RequiredSignatures,
) -> Result<ColdSigned, ColdSignError> {
    cold_sign(
        tx,
        &KeyReference::default_key(),
        required,
        dev,
        &ColdSignOptions::default(),
    )
}

/// The response bytes a real emulated device gives for `tx`.
fn response_bytes(
    dev: &mut EmulatedDevice,
    tx: &Transaction,
    required: RequiredSignatures,
) -> Vec<u8> {
    let req = SigningRequest::new(tx, KeyReference::default_key(), required).unwrap();
    dev.handle_request(&req.encode()).unwrap()
}

#[test]
fn round_trip_assembles_a_transaction_the_node_accepts() {
    let mut dev = device(false);
    let keys = dev.public_keys_now();
    let tx = transfer_for(&keys, RECIPIENT, 2_500_000, 1);
    let before = tx_signing_bytes(CHAIN_ID, &tx).unwrap();
    let done = sign(&mut dev, tx.clone(), PLAIN).unwrap();
    assert!(done.major_action.is_none());

    let signed = done.transaction;
    assert_eq!(
        signed.signature.len(),
        2421,
        "scheme tag 0x01 then the 2420-byte ML-DSA-44 signature"
    );
    assert_eq!(signed.signature[0], 0x01);
    verify_tx_stateless(&signed).expect("the node's own stateless check passes");
    // nothing but the signature changed, and the signing bytes are the same
    let mut cleared = signed.clone();
    cleared.signature.clear();
    assert_eq!(
        bincode::serialize(&cleared).unwrap(),
        bincode::serialize(&tx).unwrap()
    );
    assert_eq!(tx_signing_bytes(CHAIN_ID, &cleared).unwrap(), before);

    // the screen showed what the bytes say
    assert_eq!(dev.displayed().len(), 1);
    let shown = &dev.displayed()[0];
    assert_eq!(shown.summary.amount, 2_500_000);
    assert_eq!(shown.summary.to, RECIPIENT);
    assert_eq!(shown.summary.fee, 2_500);
    assert_eq!(shown.major_action, None);
}

#[test]
fn a_stake_round_trips() {
    let mut dev = device(false);
    let keys = dev.public_keys_now();
    let mut tx = transfer_for(&keys, &keys.address(), 9_000, 2);
    tx.kind = TransactionKind::Stake {
        amount: 9_000,
        vrf_pubkey: Vec::new(),
    };
    let done = sign(&mut dev, tx, PLAIN).unwrap();
    verify_tx_stateless(&done.transaction).unwrap();
    assert_eq!(dev.displayed()[0].summary.kind, DisplayKind::Stake);
}

/// A device behind real frames: the request and response are split, delivered out of order with
/// one frame lost and resent, and reassembled on each side.
struct FramedLink {
    dev: EmulatedDevice,
    profile: FrameProfile,
    frames_seen: usize,
}

impl FramedLink {
    fn carry(&mut self, id: u32, message: &[u8], max: usize) -> Vec<u8> {
        let frames = split_message(self.profile, id, message).unwrap();
        self.frames_seen += frames.len();
        let mut rx = Reassembler::new(max);
        let lost = frames.len() / 2;
        for f in frames.iter().rev().filter(|f| **f != frames[lost]) {
            assert!(
                matches!(rx.push(f).unwrap(), Progress::Incomplete { .. }) || frames.len() == 1
            );
        }
        if frames.len() > 1 {
            assert_eq!(rx.missing(), vec![lost as u16]);
        }
        match rx.push(&frames[lost]).unwrap() {
            Progress::Complete(m) => m,
            other => panic!("not complete: {other:?}"),
        }
    }
}

impl HardwareSigner for FramedLink {
    fn capabilities(&mut self) -> Result<DeviceCapabilities, DeviceError> {
        self.dev.capabilities()
    }
    fn public_keys(&mut self, k: &KeyReference) -> Result<DevicePublicKeys, DeviceError> {
        self.dev.public_keys(k)
    }
    fn sign(&mut self, request: &SigningRequest) -> Result<SigningResponse, DeviceError> {
        let at_device = self.carry(1, &request.encode(), MAX_REQUEST_BYTES);
        let answer = self.dev.handle_request(&at_device)?;
        let at_wallet = self.carry(2, &answer, MAX_RESPONSE_BYTES);
        SigningResponse::parse(&at_wallet).map_err(DeviceError::InvalidResponse)
    }
}

#[test]
fn round_trip_over_qr_usb_and_nfc_frames_with_loss_and_reordering() {
    for (profile, with_slh) in [
        (FrameProfile::QR, false),
        (FrameProfile::USB_HID, false),
        (FrameProfile::NFC_SHORT_APDU, true),
    ] {
        let dev = device(with_slh);
        let keys = dev.public_keys_now();
        let mut link = FramedLink {
            dev,
            profile,
            frames_seen: 0,
        };
        let required = if with_slh { MAJOR } else { PLAIN };
        let done = sign(&mut link, transfer_for(&keys, RECIPIENT, 77, 5), required).unwrap();
        verify_tx_stateless(&done.transaction).unwrap();
        assert_eq!(done.major_action.is_some(), with_slh);
        assert!(
            link.frames_seen > 4,
            "{profile:?} carried the messages in several frames"
        );
    }
}

#[test]
fn major_action_returns_both_signatures_and_both_verify() {
    let mut dev = device(true);
    let keys = dev.public_keys_now();
    let tx = transfer_for(&keys, RECIPIENT, 1, 3);
    let done = sign(&mut dev, tx, MAJOR).unwrap();
    let major = done.major_action.expect("second signature present");
    assert_eq!(major.action, MajorAction::CexSwitch);
    assert_eq!(major.slh_public_key, keys.slh_dsa.unwrap());
    assert_eq!(major.slh_signature.len(), SLH_DSA_SHA2_192S_SIGNATURE_BYTES);
    assert_eq!(
        major.slh_public_key.len(),
        SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES
    );
    // an independent check with the chain's own dual-signature verifier
    let mut unsigned = done.transaction.clone();
    unsigned.signature.clear();
    let signing_bytes = tx_signing_bytes(CHAIN_ID, &unsigned).unwrap();
    verify_major_action_signer(
        MajorAction::CexSwitch,
        &signing_bytes,
        &DualSignature {
            mldsa_public_key: keys.mldsa44.as_bytes(),
            mldsa_signature: &done.transaction.signature[1..],
            slh_public_key: &major.slh_public_key,
            slh_signature: &major.slh_signature,
        },
    )
    .unwrap();
    assert_eq!(
        dev.displayed()[0].major_action,
        Some(MajorAction::CexSwitch)
    );
    // the same signature does not pass as another action
    assert!(verify_major_action_signer(
        MajorAction::LampRetirement,
        &signing_bytes,
        &DualSignature {
            mldsa_public_key: keys.mldsa44.as_bytes(),
            mldsa_signature: &done.transaction.signature[1..],
            slh_public_key: &major.slh_public_key,
            slh_signature: &major.slh_signature,
        },
    )
    .is_err());
}

#[test]
fn a_major_action_is_refused_before_signing_on_a_device_without_slh_dsa() {
    let dev = device(false);
    let keys = dev.public_keys_now();
    let mut counting = Counting {
        inner: dev,
        sign_calls: 0,
    };
    let err = sign(&mut counting, transfer_for(&keys, RECIPIENT, 1, 1), MAJOR).unwrap_err();
    assert_eq!(
        err,
        ColdSignError::MissingCapability(Algorithm::SlhDsaSha2_192s)
    );
    assert_eq!(
        counting.sign_calls, 0,
        "the request never reached the device"
    );
    assert!(counting.inner.displayed().is_empty());

    // and a device that is asked anyway refuses on its own
    let req = SigningRequest::new(
        &transfer_for(&keys, RECIPIENT, 1, 1),
        KeyReference::default_key(),
        MAJOR,
    )
    .unwrap();
    let answer =
        SigningResponse::parse(&counting.inner.handle_request(&req.encode()).unwrap()).unwrap();
    assert_eq!(
        answer,
        SigningResponse::Refused {
            request_hash: req.request_hash(),
            reason: RefusalReason::Unsupported
        }
    );
    assert!(
        counting.inner.displayed().is_empty(),
        "nothing is shown for a request that cannot be signed"
    );
}

#[test]
fn a_device_that_advertises_slh_dsa_without_a_key_is_refused() {
    let mut dev = device(false);
    let keys = dev.public_keys_now();
    let mut canned = Canned::from_device(&mut dev, Vec::new());
    canned.caps.algorithms.push(Algorithm::SlhDsaSha2_192s);
    assert_eq!(
        sign(&mut canned, transfer_for(&keys, RECIPIENT, 1, 1), MAJOR).unwrap_err(),
        ColdSignError::MissingCapability(Algorithm::SlhDsaSha2_192s)
    );
    assert_eq!(canned.sign_calls, 0);
}

#[test]
fn capability_failures_stop_the_flow_before_signing() {
    let mut dev = device(false);
    let keys = dev.public_keys_now();
    let tx = transfer_for(&keys, RECIPIENT, 1, 1);
    let mut canned = Canned::from_device(&mut dev, Vec::new());
    canned.caps.algorithms.clear();
    assert_eq!(
        sign(&mut canned, tx.clone(), PLAIN).unwrap_err(),
        ColdSignError::MissingCapability(Algorithm::MlDsa44)
    );

    let mut canned = Canned::from_device(&mut dev, Vec::new());
    canned.caps.envelope_version = 2;
    assert_eq!(
        sign(&mut canned, tx.clone(), PLAIN).unwrap_err(),
        ColdSignError::VersionMismatch { device: 2 }
    );

    let mut canned = Canned::from_device(&mut dev, Vec::new());
    canned.caps.max_message_bytes = 100;
    assert!(matches!(
        sign(&mut canned, tx, PLAIN).unwrap_err(),
        ColdSignError::Device(DeviceError::RequestTooLarge { max: 100, .. })
    ));
    assert_eq!(canned.sign_calls, 0);

    let small = EmulatedDevice::new(EmulatorConfig {
        max_message_bytes: 100,
        ..EmulatorConfig::default()
    });
    let mut small = small;
    assert!(matches!(
        small.handle_request(&[0u8; 101]),
        Err(DeviceError::RequestTooLarge { .. })
    ));
}

#[test]
fn a_device_with_a_different_key_than_the_sender_is_rejected() {
    let other = device(false);
    let mut mine = device(false);
    let tx = transfer_for(&other.public_keys_now(), RECIPIENT, 1, 1);
    assert_eq!(
        sign(&mut mine, tx, PLAIN).unwrap_err(),
        ColdSignError::DeviceKeyMismatch
    );
    assert!(mine.displayed().is_empty());

    // an unknown key reference is a device error, not a silent default
    let tx = transfer_for(&mine.public_keys_now(), RECIPIENT, 1, 1);
    let err = cold_sign(
        tx,
        &KeyReference::slot(9),
        PLAIN,
        &mut mine,
        &ColdSignOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        ColdSignError::Device(DeviceError::Refused(RefusalReason::KeyUnavailable))
    );
    // a device asked to sign for a key it does not hold refuses
    let foreign = transfer_for(&other.public_keys_now(), RECIPIENT, 1, 1);
    let req = SigningRequest::new(&foreign, KeyReference::default_key(), PLAIN).unwrap();
    let answer = SigningResponse::parse(&mine.handle_request(&req.encode()).unwrap()).unwrap();
    assert!(matches!(
        answer,
        SigningResponse::Refused {
            reason: RefusalReason::KeyUnavailable,
            ..
        }
    ));
}

#[test]
fn a_response_signed_by_another_key_is_rejected_either_way_it_is_labelled() {
    let mut honest = device(false);
    let keys = honest.public_keys_now();
    let tx = transfer_for(&keys, RECIPIENT, 10, 1);
    let req = SigningRequest::new(&tx, KeyReference::default_key(), PLAIN).unwrap();
    let (impostor_pk, impostor) = MlDsaSigner::generate();
    let forged_sig = impostor.sign(req.signing_bytes());

    // labelled with the impostor's own key: differs from the key the device reported
    let own = SignedResponse::new(
        req.request_hash(),
        impostor_pk.as_bytes().to_vec(),
        forged_sig.clone(),
        None,
    )
    .unwrap();
    let mut canned = Canned::from_device(&mut honest, SigningResponse::Signed(own).encode());
    assert_eq!(
        sign(&mut canned, tx.clone(), PLAIN).unwrap_err(),
        ColdSignError::ResponseKeyMismatch
    );

    // labelled with the sender's key: the signature does not verify under it
    let lie = SignedResponse::new(
        req.request_hash(),
        keys.mldsa44.as_bytes().to_vec(),
        forged_sig,
        None,
    )
    .unwrap();
    let mut canned = Canned::from_device(&mut honest, SigningResponse::Signed(lie).encode());
    assert_eq!(
        sign(&mut canned, tx, PLAIN).unwrap_err(),
        ColdSignError::InvalidSignature(Algorithm::MlDsa44)
    );
}

#[test]
fn a_response_for_another_transaction_is_rejected() {
    let mut dev = device(false);
    let keys = dev.public_keys_now();
    let first = transfer_for(&keys, RECIPIENT, 100, 1);
    let second = transfer_for(&keys, RECIPIENT, 100, 2); // differs only in nonce
    let recorded = response_bytes(&mut dev, &first, PLAIN);
    assert!(sign(
        &mut Canned::from_device(&mut dev, recorded.clone()),
        first,
        PLAIN
    )
    .is_ok());

    // replayed as the answer to the second transaction: bound to the wrong request
    let mut canned = Canned::from_device(&mut dev, recorded.clone());
    assert_eq!(
        sign(&mut canned, second.clone(), PLAIN).unwrap_err(),
        ColdSignError::RequestHashMismatch
    );

    // an attacker who also rewrites the request hash still fails: the signature covers the bytes
    let req2 = SigningRequest::new(&second, KeyReference::default_key(), PLAIN).unwrap();
    let mut patched = recorded;
    patched[6..38].copy_from_slice(&req2.request_hash());
    let mut canned = Canned::from_device(&mut dev, patched);
    assert_eq!(
        sign(&mut canned, second, PLAIN).unwrap_err(),
        ColdSignError::InvalidSignature(Algorithm::MlDsa44)
    );
}

#[test]
fn refusals_are_errors_and_must_be_bound_to_the_request_too() {
    let mut dev = device(false);
    let keys = dev.public_keys_now();
    let tx = transfer_for(&keys, RECIPIENT, 5, 1);
    dev.set_confirm(ConfirmPolicy::Decline);
    assert_eq!(
        sign(&mut dev, tx.clone(), PLAIN).unwrap_err(),
        ColdSignError::DeviceRefused(RefusalReason::UserDeclined)
    );
    assert_eq!(
        dev.displayed().len(),
        1,
        "the user was shown the transaction and said no"
    );

    let stale = SigningResponse::Refused {
        request_hash: [9; 32],
        reason: RefusalReason::UserDeclined,
    }
    .encode();
    let mut canned = Canned::from_device(&mut dev, stale);
    assert_eq!(
        sign(&mut canned, tx, PLAIN).unwrap_err(),
        ColdSignError::RequestHashMismatch
    );
}

#[test]
fn every_response_field_is_covered_by_a_check() {
    let mut dev = device(true);
    let keys = dev.public_keys_now();
    let tx = transfer_for(&keys, RECIPIENT, 42, 1);
    let good = response_bytes(&mut dev, &tx, MAJOR);
    assert_eq!(good.len(), RESPONSE_DUAL_BYTES);
    assert!(sign(
        &mut Canned::from_device(&mut dev, good.clone()),
        tx.clone(),
        MAJOR
    )
    .is_ok());

    let flags = 39;
    let pk = 40;
    let sig = pk + 1312;
    let slh_pk = sig + 2420;
    let slh_sig = slh_pk + 48;
    let run = |offset: usize| {
        let mut bad = good.clone();
        bad[offset] ^= 0x01;
        sign(&mut Canned::with_keys(keys.clone(), bad), tx.clone(), MAJOR).unwrap_err()
    };
    // request hash (6..38), status (38), flags (39): the hash and any structure change
    for i in 6..38 {
        assert_eq!(run(i), ColdSignError::RequestHashMismatch, "hash byte {i}");
    }
    for i in [0usize, 1, 2, 3, 4, 5, 38, flags] {
        assert!(
            matches!(
                run(i),
                ColdSignError::Device(DeviceError::InvalidResponse(_))
                    | ColdSignError::DeviceRefused(_)
            ),
            "header byte {i}"
        );
    }
    for i in [pk, pk + 1, pk + 700, sig - 1] {
        assert_eq!(
            run(i),
            ColdSignError::ResponseKeyMismatch,
            "ML-DSA key byte {i}"
        );
    }
    for i in [sig, sig + 1, sig + 1200, slh_pk - 1] {
        assert_eq!(
            run(i),
            ColdSignError::InvalidSignature(Algorithm::MlDsa44),
            "ML-DSA signature byte {i}"
        );
    }
    for i in [slh_pk, slh_pk + 47] {
        assert_eq!(
            run(i),
            ColdSignError::ResponseKeyMismatch,
            "SLH-DSA key byte {i}"
        );
    }
    for i in [slh_sig, slh_sig + 8000, good.len() - 1] {
        assert_eq!(
            run(i),
            ColdSignError::InvalidSignature(Algorithm::SlhDsaSha2_192s),
            "SLH-DSA signature byte {i}"
        );
    }
    // truncated or extended responses do not parse
    for cut in [1usize, 48, 2420, 16224] {
        let short = good[..good.len() - cut].to_vec();
        assert!(matches!(
            sign(
                &mut Canned::with_keys(keys.clone(), short),
                tx.clone(),
                MAJOR
            )
            .unwrap_err(),
            ColdSignError::Device(DeviceError::InvalidResponse(_))
        ));
    }
    assert_eq!(good[38], STATUS_SIGNED);
}

#[test]
fn the_signature_set_must_match_what_was_requested() {
    let mut dev = device(true);
    let keys = dev.public_keys_now();
    let tx = transfer_for(&keys, RECIPIENT, 8, 1);
    // plain request answered with an extra SLH-DSA part
    let plain_req = SigningRequest::new(&tx, KeyReference::default_key(), PLAIN).unwrap();
    let major_req = SigningRequest::new(&tx, KeyReference::default_key(), MAJOR).unwrap();
    let plain =
        match SigningResponse::parse(&dev.handle_request(&plain_req.encode()).unwrap()).unwrap() {
            SigningResponse::Signed(s) => s,
            other => panic!("{other:?}"),
        };
    let major =
        match SigningResponse::parse(&dev.handle_request(&major_req.encode()).unwrap()).unwrap() {
            SigningResponse::Signed(s) => s,
            other => panic!("{other:?}"),
        };
    let (slh_pk, slh_sig) = major.slh_dsa().unwrap();
    let extra = SignedResponse::new(
        plain_req.request_hash(),
        plain.mldsa_public_key().to_vec(),
        plain.mldsa_signature().to_vec(),
        Some((slh_pk.to_vec(), slh_sig.to_vec())),
    )
    .unwrap();
    let mut canned = Canned::from_device(&mut dev, SigningResponse::Signed(extra).encode());
    assert_eq!(
        sign(&mut canned, tx.clone(), PLAIN).unwrap_err(),
        ColdSignError::SignatureSetMismatch
    );

    // major request answered without the SLH-DSA part
    let missing = SignedResponse::new(
        major_req.request_hash(),
        major.mldsa_public_key().to_vec(),
        major.mldsa_signature().to_vec(),
        None,
    )
    .unwrap();
    let mut canned = Canned::from_device(&mut dev, SigningResponse::Signed(missing).encode());
    assert_eq!(
        sign(&mut canned, tx, MAJOR).unwrap_err(),
        ColdSignError::SignatureSetMismatch
    );
}

#[test]
fn hedged_signing_uses_fresh_randomness_and_every_signature_verifies() {
    let mut dev = device(false);
    let k = dev.public_keys_now();
    let a = sign(&mut dev, transfer_for(&k, RECIPIENT, 11, 4), PLAIN)
        .unwrap()
        .transaction
        .signature;
    let b = sign(&mut dev, transfer_for(&k, RECIPIENT, 11, 4), PLAIN)
        .unwrap()
        .transaction
        .signature;
    assert_ne!(
        a, b,
        "hedged mode: fresh randomness per signature, both accepted by cold_sign"
    );
}

struct ExpectEmulator;
impl AttestationVerifier for ExpectEmulator {
    fn verify(
        &self,
        challenge: &[u8; 32],
        keys: &DevicePublicKeys,
        a: &Attestation,
    ) -> Result<(), String> {
        if a.format != ATTESTATION_FORMAT_TEST_EMULATOR {
            return Err("unknown attestation format".into());
        }
        if a.statement != EmulatedDevice::test_attestation_statement(challenge, keys) {
            return Err("statement does not match challenge and key".into());
        }
        Ok(())
    }
}

struct RejectAll;
impl AttestationVerifier for RejectAll {
    fn verify(&self, _c: &[u8; 32], _k: &DevicePublicKeys, _a: &Attestation) -> Result<(), String> {
        Err("not a device we trust".into())
    }
}

#[test]
fn attestation_is_an_optional_hook_the_wallet_can_require() {
    let go = |dev: &mut EmulatedDevice, options: &ColdSignOptions<'_>| {
        let tx = transfer_for(&dev.public_keys_now(), RECIPIENT, 3, 1);
        cold_sign(tx, &KeyReference::default_key(), PLAIN, dev, options)
    };
    // not required: works with or without
    assert!(go(&mut device(false), &ColdSignOptions::default()).is_ok());
    assert!(go(
        &mut device(false).with_attestation(),
        &ColdSignOptions::default()
    )
    .is_ok());
    // required and given
    let verifier = ExpectEmulator;
    let opts = ColdSignOptions {
        attestation: Some(&verifier),
    };
    assert!(go(&mut device(false).with_attestation(), &opts).is_ok());
    // required, device has none
    let err = go(&mut device(false), &opts).unwrap_err();
    assert_eq!(
        err,
        ColdSignError::Attestation("device gave no attestation".into())
    );
    // required, verifier rejects
    let reject = RejectAll;
    let opts = ColdSignOptions {
        attestation: Some(&reject),
    };
    let err = go(&mut device(false).with_attestation(), &opts).unwrap_err();
    assert_eq!(
        err,
        ColdSignError::Attestation("not a device we trust".into())
    );
}

#[test]
fn the_device_shows_what_the_bytes_say_and_never_what_the_request_claims() {
    let mut dev = device(false);
    let keys = dev.public_keys_now();
    let tx = transfer_for(&keys, RECIPIENT, 1_000, 1);
    let req = SigningRequest::new(&tx, KeyReference::default_key(), PLAIN).unwrap();
    let wire = req.encode();
    let l = Layout::of(&wire);

    // a request whose summary says a small amount while the bytes move a large one
    let mut lying = wire.clone();
    lying[l.amount..l.amount + 8].copy_from_slice(&1u64.to_be_bytes());
    assert_eq!(
        dev.handle_request(&lying).unwrap_err(),
        DeviceError::InvalidRequest(EnvelopeError::SummaryMismatch("amount"))
    );
    // and one that names another recipient
    let mut lying = wire.clone();
    lying[l.to] = b'f';
    assert_eq!(
        dev.handle_request(&lying).unwrap_err(),
        DeviceError::InvalidRequest(EnvelopeError::SummaryMismatch("to"))
    );
    assert!(dev.displayed().is_empty(), "no prompt, no signature");

    dev.handle_request(&wire).unwrap();
    assert_eq!(dev.displayed().len(), 1);
    assert_eq!(dev.displayed()[0].summary, *req.summary());
}

#[test]
fn short_addresses_and_distinct_in_memory_keys() {
    let mut a = device(false);
    let b = device(false);
    let keys = a.public_keys_now();
    let short = a.short_address(&KeyReference::default_key()).unwrap();
    assert_eq!(short, short_address(&keys.address()));
    assert_eq!(short.len(), 8 + 2 + 6);
    assert!(keys.address().starts_with(&short[..8]) && keys.address().ends_with(&short[10..]));
    assert_eq!(short_address("short"), "short");
    assert_ne!(
        keys.mldsa44.as_bytes(),
        b.public_keys_now().mldsa44.as_bytes()
    );
}

// יְהֹוָה יִרְאֶה
