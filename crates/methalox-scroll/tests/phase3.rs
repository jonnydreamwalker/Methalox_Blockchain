// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Phase 3 gate tests, spec 7.3a / 14.1 / 18.2 behavior tests, golden vectors,
//! and property-based tests for standalone `methalox-scroll`.
//!
//! TEST-ONLY KEYS: All keys and signatures below are synthetic, deterministic
//! test fixtures derived from short ASCII labels. NO real founder, recovery,
//! witness, or council private keys exist anywhere in this repository.

use methalox_scroll::{
    auth::{
        slh_dsa_signing_digest, MlKemPublicKey, PublicKey, Signature, SignatureVerifier,
        SlhDsaPublicKey, SlhDsaSignature, MLDSA44_PUBLIC_KEY_BYTES, MLDSA44_SIGNATURE_BYTES,
        MLKEM1024_PUBLIC_KEY_BYTES,
    },
    codec::domain_hash,
    council::{
        compute_high_sovereign_commitment, ArchangelBurnApproval, ArchangelId, ArchangelSignature,
        CouncilRegistry, HighSovereignCommitment, SeraphimAttestation, SeraphimId,
        SeraphimSignature,
    },
    error::ScrollError,
    founder::{
        begin_recovery_signing_bytes, cancel_recovery_signing_bytes,
        register_recovery_signing_bytes, register_slh_key_signing_bytes,
        rotate_founder_signing_bytes, schedule_signing_bytes, FounderAction, FounderConfig,
        FounderRotationReason, FounderState, FOUNDER_NOTICE_BLOCKS_DEFAULT,
        FOUNDER_RECOVERY_DELAY_SECS_DEFAULT,
    },
    witness::{
        commit_half, verify_half_commitment, witness_begin_recovery_bytes,
        witness_cancel_recovery_bytes, witness_missing_statement_bytes,
        witness_register_recovery_bytes, witness_replace_object_bytes,
        witness_replace_propose_bytes, witness_rotate_bytes, MissingDeclaration, OpeningReceipt,
        RecordLifecycleState, ReplacementAttestation, WitnessConfig, WitnessId, WitnessRegistry,
        WitnessSignature, WITNESS_RECOVERY_DELAY_SECS_DEFAULT,
        WITNESS_REPLACEMENT_DELAY_SECS_DEFAULT,
    },
};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// TEST-ONLY deterministic mock signer & verifier (NOT real cryptography!)
// ---------------------------------------------------------------------------

const TEST_ONLY_PUB_DOMAIN: &[u8] = b"TEST-ONLY-MOCK-PUBKEY-V1";
const TEST_ONLY_KEM_DOMAIN: &[u8] = b"TEST-ONLY-MOCK-KEM-PUBKEY-V1";
const TEST_ONLY_SIG_DOMAIN: &[u8] = b"TEST-ONLY-MOCK-SIG-V1";
const TEST_ONLY_SLH_PUB_DOMAIN: &[u8] = b"TEST-ONLY-MOCK-SLH-PUBKEY-V1";
const TEST_ONLY_SLH_SIG_DOMAIN: &[u8] = b"TEST-ONLY-MOCK-SLH-SIG-V1";

fn expand_bytes(domain: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(domain);
        h.update([0x00]);
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn test_pubkey(label: &str) -> PublicKey {
    PublicKey::from_bytes(expand_bytes(
        TEST_ONLY_PUB_DOMAIN,
        label.as_bytes(),
        MLDSA44_PUBLIC_KEY_BYTES,
    ))
    .expect("valid test-only ML-DSA-44 public key")
}

fn test_kem_pubkey(label: &str) -> MlKemPublicKey {
    MlKemPublicKey::from_bytes(expand_bytes(
        TEST_ONLY_KEM_DOMAIN,
        label.as_bytes(),
        MLKEM1024_PUBLIC_KEY_BYTES,
    ))
    .expect("valid test-only ML-KEM-1024 public key")
}

fn test_slh_pubkey(label: &str) -> SlhDsaPublicKey {
    SlhDsaPublicKey::from_bytes(expand_bytes(TEST_ONLY_SLH_PUB_DOMAIN, label.as_bytes(), 64))
        .expect("valid test-only SLH-DSA public key")
}

fn test_sign(pubkey: &PublicKey, message: &[u8]) -> Signature {
    let mut seed = Vec::with_capacity(pubkey.as_bytes().len() + message.len());
    seed.extend_from_slice(pubkey.as_bytes());
    seed.extend_from_slice(message);
    Signature::from_bytes(expand_bytes(
        TEST_ONLY_SIG_DOMAIN,
        &seed,
        MLDSA44_SIGNATURE_BYTES,
    ))
    .expect("valid test-only ML-DSA-44 signature")
}

fn test_slh_sign(slh_pubkey: &SlhDsaPublicKey, digest: &[u8; 32]) -> SlhDsaSignature {
    let mut seed = Vec::with_capacity(slh_pubkey.as_bytes().len() + digest.len());
    seed.extend_from_slice(slh_pubkey.as_bytes());
    seed.extend_from_slice(digest);
    SlhDsaSignature::from_bytes(expand_bytes(TEST_ONLY_SLH_SIG_DOMAIN, &seed, 128))
        .expect("valid test-only SLH-DSA signature")
}

/// TEST-ONLY verifier matching `test_sign` and `test_slh_sign`.
struct TestOnlyVerifier;

impl SignatureVerifier for TestOnlyVerifier {
    fn verify_mldsa44(&self, pubkey: &PublicKey, message: &[u8], signature: &Signature) -> bool {
        &test_sign(pubkey, message) == signature
    }

    fn verify_slh_dsa(
        &self,
        pubkey: &SlhDsaPublicKey,
        message_digest: &[u8; 32],
        signature: &SlhDsaSignature,
    ) -> bool {
        &test_slh_sign(pubkey, message_digest) == signature
    }
}

fn setup_activated_founder() -> (FounderState, PublicKey, [PublicKey; 3]) {
    let verifier = TestOnlyVerifier;
    let genesis = test_pubkey("TEST-ONLY-GENESIS-FOUNDER");
    let rec = [
        test_pubkey("TEST-ONLY-FOUNDER-REC-1"),
        test_pubkey("TEST-ONLY-FOUNDER-REC-2"),
        test_pubkey("TEST-ONLY-FOUNDER-REC-3"),
    ];
    let mut state = FounderState::new(genesis.clone(), FounderConfig::default()).unwrap();
    let activation = 100 + FOUNDER_NOTICE_BLOCKS_DEFAULT;
    let sched_msg = schedule_signing_bytes(0, activation);
    state
        .apply_action(
            100,
            1_700_000_000,
            &FounderAction::ScheduleFounderRules {
                activation_height: activation,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &sched_msg),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap();
    let reg_msg = register_recovery_signing_bytes(0, &rec).unwrap();
    state
        .apply_action(
            activation,
            1_700_010_000,
            &FounderAction::RegisterFounderRecoveryKeys {
                recovery_keys: rec.clone(),
                signer: genesis.clone(),
                signature: test_sign(&genesis, &reg_msg),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap();
    (state, genesis, rec)
}

fn setup_witness_registry(config: WitnessConfig) -> WitnessRegistry {
    WitnessRegistry::new(
        config,
        test_pubkey("TEST-ONLY-ENOCH-SIGN"),
        test_kem_pubkey("TEST-ONLY-ENOCH-KEM"),
        test_pubkey("TEST-ONLY-ELIJAH-SIGN"),
        test_kem_pubkey("TEST-ONLY-ELIJAH-KEM"),
    )
    .unwrap()
}

fn setup_council_registry() -> CouncilRegistry {
    CouncilRegistry::new(
        [
            test_pubkey("TEST-ONLY-ARCHANGEL-1"),
            test_pubkey("TEST-ONLY-ARCHANGEL-2"),
        ],
        [
            test_pubkey("TEST-ONLY-SERAPHIM-1"),
            test_pubkey("TEST-ONLY-SERAPHIM-2"),
        ],
        test_pubkey("TEST-ONLY-HIGH-SOVEREIGN"),
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// Required Phase 3 gate tests (15 verbatim names)
// ---------------------------------------------------------------------------

#[test]
fn founder_schedule_needs_10000_blocks_notice() {
    let verifier = TestOnlyVerifier;
    let genesis = test_pubkey("TEST-ONLY-GENESIS-FOUNDER");
    let mut state = FounderState::new(genesis.clone(), FounderConfig::default()).unwrap();

    // 9,999 blocks notice -> rejected.
    let too_soon = 500 + FOUNDER_NOTICE_BLOCKS_DEFAULT - 1;
    let msg_bad = schedule_signing_bytes(0, too_soon);
    let err = state
        .apply_action(
            500,
            1_700_000_000,
            &FounderAction::ScheduleFounderRules {
                activation_height: too_soon,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &msg_bad),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap_err();
    assert!(matches!(err, ScrollError::NoticePeriodTooShort { .. }));

    // Exactly 10,000 blocks notice -> accepted.
    let exact = 500 + FOUNDER_NOTICE_BLOCKS_DEFAULT;
    let msg_ok = schedule_signing_bytes(0, exact);
    state
        .apply_action(
            500,
            1_700_000_000,
            &FounderAction::ScheduleFounderRules {
                activation_height: exact,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &msg_ok),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap();
    assert_eq!(state.activation_height(), Some(exact));

    // Second schedule -> rejected.
    let err2 = state
        .apply_action(
            501,
            1_700_000_010,
            &FounderAction::ScheduleFounderRules {
                activation_height: exact + 20_000,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &schedule_signing_bytes(0, exact + 20_000)),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap_err();
    assert!(matches!(
        err2,
        ScrollError::FounderRulesAlreadyScheduled { .. }
    ));

    // Action before activation height -> rejected.
    let rec = [
        test_pubkey("TEST-ONLY-FOUNDER-REC-1"),
        test_pubkey("TEST-ONLY-FOUNDER-REC-2"),
        test_pubkey("TEST-ONLY-FOUNDER-REC-3"),
    ];
    let reg_msg = register_recovery_signing_bytes(0, &rec).unwrap();
    let err_early = state
        .apply_action(
            exact - 1,
            1_700_001_000,
            &FounderAction::RegisterFounderRecoveryKeys {
                recovery_keys: rec,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &reg_msg),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap_err();
    assert!(matches!(
        err_early,
        ScrollError::FounderActionBeforeActivation { .. }
    ));
}

#[test]
fn rotate_requires_current_founder_signature() {
    let verifier = TestOnlyVerifier;
    let (mut state, genesis, _rec) = setup_activated_founder();
    let h = state.activation_height().unwrap() + 1;
    let new_key = test_pubkey("TEST-ONLY-FOUNDER-NEW");
    let impostor = test_pubkey("TEST-ONLY-IMPOSTOR");
    let msg = rotate_founder_signing_bytes(0, &new_key).unwrap();

    // Impostor signer -> rejected.
    let err = state
        .apply_action(
            h,
            1_700_020_000,
            &FounderAction::RotateFounderKey {
                new_founder_key: new_key.clone(),
                signer: impostor.clone(),
                signature: test_sign(&impostor, &msg),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap_err();
    assert_eq!(err, ScrollError::UnauthorizedFounder);

    // Current founder with invalid signature -> rejected.
    let bad_sig = test_sign(&impostor, &msg);
    let err_sig = state
        .apply_action(
            h,
            1_700_020_000,
            &FounderAction::RotateFounderKey {
                new_founder_key: new_key.clone(),
                signer: genesis.clone(),
                signature: bad_sig,
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap_err();
    assert!(matches!(err_sig, ScrollError::InvalidSignature { .. }));

    // Current founder with valid signature -> accepted.
    state
        .apply_action(
            h,
            1_700_020_000,
            &FounderAction::RotateFounderKey {
                new_founder_key: new_key.clone(),
                signer: genesis,
                signature: test_sign(&test_pubkey("TEST-ONLY-GENESIS-FOUNDER"), &msg),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap();
    assert_eq!(state.founder_pubkey(), &new_key);
    assert_eq!(state.founder_epoch(), 1);
}

#[test]
fn old_founder_key_rejected_after_rotation() {
    let verifier = TestOnlyVerifier;
    let (mut state, genesis, _rec) = setup_activated_founder();
    let h = state.activation_height().unwrap() + 1;
    let rotated = test_pubkey("TEST-ONLY-FOUNDER-V2");
    let rotated_v3 = test_pubkey("TEST-ONLY-FOUNDER-V3");

    let msg = rotate_founder_signing_bytes(0, &rotated).unwrap();
    state
        .apply_action(
            h,
            1_700_020_000,
            &FounderAction::RotateFounderKey {
                new_founder_key: rotated.clone(),
                signer: genesis.clone(),
                signature: test_sign(&genesis, &msg),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap();

    // Genesis binding stays pinned to genesis key even after rotation.
    assert_eq!(state.genesis_founder_pubkey(), &genesis);
    assert_eq!(state.founder_pubkey(), &rotated);

    // Old founder key rejected for rotation.
    let msg_old = rotate_founder_signing_bytes(1, &rotated_v3).unwrap();
    let err_rotate = state
        .apply_action(
            h + 1,
            1_700_020_100,
            &FounderAction::RotateFounderKey {
                new_founder_key: rotated_v3,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &msg_old),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap_err();
    assert_eq!(err_rotate, ScrollError::UnauthorizedFounder);

    // Old founder key rejected for founder-authorized actions (e.g. issuance).
    let issuance_msg = b"TEST-ONLY-ISSUANCE-CHECK";
    let err_issue = state
        .verify_current_founder_signature(
            &genesis,
            issuance_msg,
            &test_sign(&genesis, issuance_msg),
            &verifier,
        )
        .unwrap_err();
    assert_eq!(err_issue, ScrollError::UnauthorizedFounder);

    // New founder key succeeds.
    state
        .verify_current_founder_signature(
            &rotated,
            issuance_msg,
            &test_sign(&rotated, issuance_msg),
            &verifier,
        )
        .unwrap();
}

#[test]
fn recovery_needs_two_distinct_recovery_keys() {
    let verifier = TestOnlyVerifier;
    let (mut state, _genesis, rec) = setup_activated_founder();
    let h = state.activation_height().unwrap() + 1;
    let target = test_pubkey("TEST-ONLY-FOUNDER-RECOVERED");
    let other_target = test_pubkey("TEST-ONLY-FOUNDER-CONFLICT");

    // First approval from rec[0].
    let m0 = begin_recovery_signing_bytes(0, &rec[0], &target).unwrap();
    state
        .apply_action(
            h,
            1_700_020_000,
            &FounderAction::BeginFounderRecovery {
                new_founder_key: target.clone(),
                signer: rec[0].clone(),
                signature: test_sign(&rec[0], &m0),
            },
            &verifier,
        )
        .unwrap();
    let id = state.pending_recovery().unwrap().recovery_id;
    assert_eq!(state.pending_recovery().unwrap().started_ts, None);

    // Duplicate approval from rec[0] -> rejected.
    let err_dup = state
        .apply_action(
            h + 1,
            1_700_020_100,
            &FounderAction::BeginFounderRecovery {
                new_founder_key: target.clone(),
                signer: rec[0].clone(),
                signature: test_sign(&rec[0], &m0),
            },
            &verifier,
        )
        .unwrap_err();
    assert_eq!(err_dup, ScrollError::DuplicateRecoveryApproval);

    // Conflicting new_founder_key from rec[1] -> rejected.
    let m_conflict = begin_recovery_signing_bytes(0, &rec[1], &other_target).unwrap();
    let err_conflict = state
        .apply_action(
            h + 1,
            1_700_020_100,
            &FounderAction::BeginFounderRecovery {
                new_founder_key: other_target,
                signer: rec[1].clone(),
                signature: test_sign(&rec[1], &m_conflict),
            },
            &verifier,
        )
        .unwrap_err();
    assert_eq!(err_conflict, ScrollError::ConflictingRecoveryKey);

    // Complete with only 1 approval -> rejected even after 30 days.
    let err_one = state
        .apply_action(
            h + 100,
            1_700_020_000 + FOUNDER_RECOVERY_DELAY_SECS_DEFAULT + 10,
            &FounderAction::CompleteFounderRecovery { recovery_id: id },
            &verifier,
        )
        .unwrap_err();
    assert!(matches!(
        err_one,
        ScrollError::InsufficientRecoveryApprovals { have: 1, need: 2 }
    ));

    // Second distinct approval from rec[1] starts the 30-day timer.
    let m1 = begin_recovery_signing_bytes(0, &rec[1], &target).unwrap();
    state
        .apply_action(
            h + 2,
            1_700_020_200,
            &FounderAction::BeginFounderRecovery {
                new_founder_key: target,
                signer: rec[1].clone(),
                signature: test_sign(&rec[1], &m1),
            },
            &verifier,
        )
        .unwrap();
    assert_eq!(state.pending_recovery().unwrap().approvals, vec![0, 1]);
    assert_eq!(
        state.pending_recovery().unwrap().started_ts,
        Some(1_700_020_200)
    );
}

#[test]
fn recovery_cannot_complete_before_30_days() {
    let verifier = TestOnlyVerifier;
    let (mut state, _genesis, rec) = setup_activated_founder();
    let h = state.activation_height().unwrap() + 1;
    let target = test_pubkey("TEST-ONLY-FOUNDER-RECOVERED");
    let t_start = 1_700_020_000u64;

    for (i, r) in [0usize, 2usize].into_iter().enumerate() {
        let m = begin_recovery_signing_bytes(0, &rec[r], &target).unwrap();
        state
            .apply_action(
                h + i as u64,
                t_start,
                &FounderAction::BeginFounderRecovery {
                    new_founder_key: target.clone(),
                    signer: rec[r].clone(),
                    signature: test_sign(&rec[r], &m),
                },
                &verifier,
            )
            .unwrap();
    }
    let id = state.pending_recovery().unwrap().recovery_id;
    let err = state
        .apply_action(
            h + 50,
            t_start + FOUNDER_RECOVERY_DELAY_SECS_DEFAULT - 1,
            &FounderAction::CompleteFounderRecovery { recovery_id: id },
            &verifier,
        )
        .unwrap_err();
    assert!(matches!(err, ScrollError::RecoveryDelayNotElapsed { .. }));
    assert!(state.pending_recovery().is_some());
}

#[test]
fn recovery_completes_after_30_days() {
    let verifier = TestOnlyVerifier;
    let (mut state, genesis, rec) = setup_activated_founder();
    let h = state.activation_height().unwrap() + 1;
    let target = test_pubkey("TEST-ONLY-FOUNDER-RECOVERED");
    let t_start = 1_700_020_000u64;

    for r in [0usize, 1usize] {
        let m = begin_recovery_signing_bytes(0, &rec[r], &target).unwrap();
        state
            .apply_action(
                h,
                t_start,
                &FounderAction::BeginFounderRecovery {
                    new_founder_key: target.clone(),
                    signer: rec[r].clone(),
                    signature: test_sign(&rec[r], &m),
                },
                &verifier,
            )
            .unwrap();
    }
    let id = state.pending_recovery().unwrap().recovery_id;
    state
        .apply_action(
            h + 100,
            t_start + FOUNDER_RECOVERY_DELAY_SECS_DEFAULT,
            &FounderAction::CompleteFounderRecovery { recovery_id: id },
            &verifier,
        )
        .unwrap();

    assert_eq!(state.founder_pubkey(), &target);
    assert_eq!(state.genesis_founder_pubkey(), &genesis);
    assert_eq!(state.founder_epoch(), 1);
    assert!(state.pending_recovery().is_none());
    assert_eq!(state.history().len(), 1);
    assert_eq!(state.history()[0].reason, FounderRotationReason::Recovered);
}

#[test]
fn rotation_clears_pending_recovery() {
    let verifier = TestOnlyVerifier;
    let (mut state, genesis, rec) = setup_activated_founder();
    let h = state.activation_height().unwrap() + 1;
    let target = test_pubkey("TEST-ONLY-FOUNDER-RECOVERED");
    let rotated = test_pubkey("TEST-ONLY-FOUNDER-ROTATED");
    let t_start = 1_700_020_000u64;

    for r in [0usize, 1usize] {
        let m = begin_recovery_signing_bytes(0, &rec[r], &target).unwrap();
        state
            .apply_action(
                h,
                t_start,
                &FounderAction::BeginFounderRecovery {
                    new_founder_key: target.clone(),
                    signer: rec[r].clone(),
                    signature: test_sign(&rec[r], &m),
                },
                &verifier,
            )
            .unwrap();
    }
    let id = state.pending_recovery().unwrap().recovery_id;

    // Even after the 30-day window has elapsed, a valid rotation clears pending recovery.
    let rot_msg = rotate_founder_signing_bytes(0, &rotated).unwrap();
    state
        .apply_action(
            h + 100,
            t_start + FOUNDER_RECOVERY_DELAY_SECS_DEFAULT + 10,
            &FounderAction::RotateFounderKey {
                new_founder_key: rotated.clone(),
                signer: genesis.clone(),
                signature: test_sign(&genesis, &rot_msg),
                slh_sig: None,
            },
            &verifier,
        )
        .unwrap();
    assert_eq!(state.founder_pubkey(), &rotated);
    assert!(state.pending_recovery().is_none());

    let err = state
        .apply_action(
            h + 101,
            t_start + FOUNDER_RECOVERY_DELAY_SECS_DEFAULT + 20,
            &FounderAction::CompleteFounderRecovery { recovery_id: id },
            &verifier,
        )
        .unwrap_err();
    assert_eq!(err, ScrollError::NoPendingRecovery);
}

#[test]
fn recovery_cancelled_by_current_founder_during_window() {
    let verifier = TestOnlyVerifier;
    let (mut state, genesis, rec) = setup_activated_founder();
    let h = state.activation_height().unwrap() + 1;
    let target = test_pubkey("TEST-ONLY-FOUNDER-RECOVERED");
    let t_start = 1_700_020_000u64;

    for r in [1usize, 2usize] {
        let m = begin_recovery_signing_bytes(0, &rec[r], &target).unwrap();
        state
            .apply_action(
                h,
                t_start,
                &FounderAction::BeginFounderRecovery {
                    new_founder_key: target.clone(),
                    signer: rec[r].clone(),
                    signature: test_sign(&rec[r], &m),
                },
                &verifier,
            )
            .unwrap();
    }
    let id = state.pending_recovery().unwrap().recovery_id;
    let cancel_msg = cancel_recovery_signing_bytes(0, id);

    // Non-founder cannot cancel.
    let err = state
        .apply_action(
            h + 1,
            t_start + 50,
            &FounderAction::CancelFounderRecovery {
                recovery_id: id,
                signer: rec[0].clone(),
                signature: test_sign(&rec[0], &cancel_msg),
            },
            &verifier,
        )
        .unwrap_err();
    assert_eq!(err, ScrollError::UnauthorizedFounder);

    // Current founder cancels successfully.
    state
        .apply_action(
            h + 2,
            t_start + 100,
            &FounderAction::CancelFounderRecovery {
                recovery_id: id,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &cancel_msg),
            },
            &verifier,
        )
        .unwrap();
    assert!(state.pending_recovery().is_none());
    assert_eq!(state.founder_pubkey(), &genesis);
}

#[test]
fn rotation_and_completion_in_same_block_deterministic() {
    let verifier = TestOnlyVerifier;
    let (base_state, genesis, rec) = setup_activated_founder();
    let h = base_state.activation_height().unwrap() + 1;
    let t_start = 1_700_020_000u64;
    let recovered = test_pubkey("TEST-ONLY-FOUNDER-REC-TARGET");
    let rotated = test_pubkey("TEST-ONLY-FOUNDER-ROT-TARGET");

    let mut ready_state = base_state;
    for r in [0usize, 1usize] {
        let m = begin_recovery_signing_bytes(0, &rec[r], &recovered).unwrap();
        ready_state
            .apply_action(
                h,
                t_start,
                &FounderAction::BeginFounderRecovery {
                    new_founder_key: recovered.clone(),
                    signer: rec[r].clone(),
                    signature: test_sign(&rec[r], &m),
                },
                &verifier,
            )
            .unwrap();
    }
    let id = ready_state.pending_recovery().unwrap().recovery_id;
    let rot_msg = rotate_founder_signing_bytes(0, &rotated).unwrap();
    let rotate_act = FounderAction::RotateFounderKey {
        new_founder_key: rotated.clone(),
        signer: genesis.clone(),
        signature: test_sign(&genesis, &rot_msg),
        slh_sig: None,
    };
    let complete_act = FounderAction::CompleteFounderRecovery { recovery_id: id };
    let ready_ts = t_start + FOUNDER_RECOVERY_DELAY_SECS_DEFAULT;

    // Order A: [Rotate, Complete] -> rotation applies, clears recovery, completion fails.
    let mut s_a1 = ready_state.clone();
    let mut s_a2 = ready_state.clone();
    let out_a1 = s_a1.apply_block(
        h + 100,
        ready_ts,
        &[rotate_act.clone(), complete_act.clone()],
        &verifier,
    );
    let out_a2 = s_a2.apply_block(
        h + 100,
        ready_ts,
        &[rotate_act.clone(), complete_act.clone()],
        &verifier,
    );
    assert_eq!(out_a1, vec![Ok(()), Err(ScrollError::NoPendingRecovery)]);
    assert_eq!(out_a1, out_a2);
    assert_eq!(s_a1.founder_pubkey(), &rotated);
    assert_eq!(s_a1.state_hash().unwrap(), s_a2.state_hash().unwrap());

    // Order B: [Complete, Rotate] -> completion applies, old-key rotation fails.
    let mut s_b1 = ready_state.clone();
    let mut s_b2 = ready_state;
    let out_b1 = s_b1.apply_block(
        h + 100,
        ready_ts,
        &[complete_act.clone(), rotate_act.clone()],
        &verifier,
    );
    let out_b2 = s_b2.apply_block(h + 100, ready_ts, &[complete_act, rotate_act], &verifier);
    assert_eq!(out_b1, vec![Ok(()), Err(ScrollError::UnauthorizedFounder)]);
    assert_eq!(out_b1, out_b2);
    assert_eq!(s_b1.founder_pubkey(), &recovered);
    assert_eq!(s_b1.state_hash().unwrap(), s_b2.state_hash().unwrap());
}

#[test]
fn witness_recovery_needs_two_of_three() {
    let verifier = TestOnlyVerifier;
    let mut reg = setup_witness_registry(WitnessConfig::default());
    let enoch = test_pubkey("TEST-ONLY-ENOCH-SIGN");
    let rec = [
        test_pubkey("TEST-ONLY-ENOCH-REC-1"),
        test_pubkey("TEST-ONLY-ENOCH-REC-2"),
        test_pubkey("TEST-ONLY-ENOCH-REC-3"),
    ];
    let reg_msg = witness_register_recovery_bytes(WitnessId::Enoch, 0, &rec).unwrap();
    reg.register_recovery_keys(
        10,
        WitnessId::Enoch,
        rec.clone(),
        &enoch,
        &test_sign(&enoch, &reg_msg),
        &verifier,
    )
    .unwrap();

    let new_sign = test_pubkey("TEST-ONLY-ENOCH-NEW-SIGN");
    let new_kem = test_kem_pubkey("TEST-ONLY-ENOCH-NEW-KEM");
    let t0 = 1_700_050_000u64;

    // 1st approval.
    let m0 =
        witness_begin_recovery_bytes(WitnessId::Enoch, 0, &rec[0], &new_sign, &new_kem).unwrap();
    let id = reg
        .begin_recovery(
            11,
            t0,
            WitnessId::Enoch,
            new_sign.clone(),
            new_kem.clone(),
            &rec[0],
            &test_sign(&rec[0], &m0),
            &verifier,
        )
        .unwrap();

    // Duplicate approval rejected.
    let err_dup = reg
        .begin_recovery(
            12,
            t0,
            WitnessId::Enoch,
            new_sign.clone(),
            new_kem.clone(),
            &rec[0],
            &test_sign(&rec[0], &m0),
            &verifier,
        )
        .unwrap_err();
    assert_eq!(err_dup, ScrollError::DuplicateRecoveryApproval);

    // Completing with only 1 approval rejected even after delay.
    let err_one = reg
        .complete_recovery(
            20,
            t0 + WITNESS_RECOVERY_DELAY_SECS_DEFAULT,
            WitnessId::Enoch,
            id,
        )
        .unwrap_err();
    assert!(matches!(
        err_one,
        ScrollError::InsufficientRecoveryApprovals { have: 1, need: 2 }
    ));

    // 2nd distinct approval starts delay timer.
    let m2 =
        witness_begin_recovery_bytes(WitnessId::Enoch, 0, &rec[2], &new_sign, &new_kem).unwrap();
    reg.begin_recovery(
        13,
        t0,
        WitnessId::Enoch,
        new_sign.clone(),
        new_kem.clone(),
        &rec[2],
        &test_sign(&rec[2], &m2),
        &verifier,
    )
    .unwrap();

    // Before delay -> rejected.
    let err_early = reg
        .complete_recovery(
            20,
            t0 + WITNESS_RECOVERY_DELAY_SECS_DEFAULT - 1,
            WitnessId::Enoch,
            id,
        )
        .unwrap_err();
    assert!(matches!(
        err_early,
        ScrollError::RecoveryDelayNotElapsed { .. }
    ));

    // At delay -> succeeds.
    reg.complete_recovery(
        21,
        t0 + WITNESS_RECOVERY_DELAY_SECS_DEFAULT,
        WitnessId::Enoch,
        id,
    )
    .unwrap();
    assert_eq!(reg.seat(WitnessId::Enoch).signing_key, new_sign);
    assert_eq!(reg.seat(WitnessId::Enoch).kem_key, new_kem);
    assert_eq!(reg.seat(WitnessId::Enoch).epoch, 1);
}

#[test]
fn replacement_needs_founder_and_other_witness() {
    let verifier = TestOnlyVerifier;
    let mut reg = setup_witness_registry(WitnessConfig::default());
    let founder = test_pubkey("TEST-ONLY-CURRENT-FOUNDER");
    let elijah = test_pubkey("TEST-ONLY-ELIJAH-SIGN");
    let impostor = test_pubkey("TEST-ONLY-IMPOSTOR");

    let new_enoch = test_pubkey("TEST-ONLY-ENOCH-REPLACEMENT");
    let new_kem = test_kem_pubkey("TEST-ONLY-ENOCH-REPLACEMENT-KEM");
    let new_rec = [
        test_pubkey("TEST-ONLY-ENOCH-REP-REC-1"),
        test_pubkey("TEST-ONLY-ENOCH-REP-REC-2"),
        test_pubkey("TEST-ONLY-ENOCH-REP-REC-3"),
    ];
    let msg =
        witness_replace_propose_bytes(WitnessId::Enoch, 0, &new_enoch, &new_kem, &new_rec).unwrap();
    let missing = MissingDeclaration::WindowExpired {
        crowned_height: 100,
    };

    // Wrong founder -> rejected.
    let err_founder = reg
        .propose_replacement(
            1_100,
            1_700_100_000,
            WitnessId::Enoch,
            new_enoch.clone(),
            new_kem.clone(),
            new_rec.clone(),
            &founder,
            &impostor,
            &test_sign(&impostor, &msg),
            &elijah,
            &test_sign(&elijah, &msg),
            &missing,
            &verifier,
        )
        .unwrap_err();
    assert_eq!(
        err_founder,
        ScrollError::ReplacementRequiresFounderAndOtherWitness
    );

    // Wrong other witness (e.g. impostor or founder trying to double-sign) -> rejected.
    let err_other = reg
        .propose_replacement(
            1_100,
            1_700_100_000,
            WitnessId::Enoch,
            new_enoch.clone(),
            new_kem.clone(),
            new_rec.clone(),
            &founder,
            &founder,
            &test_sign(&founder, &msg),
            &founder,
            &test_sign(&founder, &msg),
            &missing,
            &verifier,
        )
        .unwrap_err();
    assert_eq!(
        err_other,
        ScrollError::ReplacementRequiresFounderAndOtherWitness
    );

    // Valid founder + Elijah after W_open -> accepted.
    let rep_id = reg
        .propose_replacement(
            1_100,
            1_700_100_000,
            WitnessId::Enoch,
            new_enoch,
            new_kem,
            new_rec,
            &founder,
            &founder,
            &test_sign(&founder, &msg),
            &elijah,
            &test_sign(&elijah, &msg),
            &missing,
            &verifier,
        )
        .unwrap();
    assert_eq!(
        reg.seat(WitnessId::Enoch)
            .pending_replacement
            .as_ref()
            .unwrap()
            .replacement_id,
        rep_id
    );
}

#[test]
fn opening_receipts_need_both_witness_signatures() {
    let verifier = TestOnlyVerifier;
    let reg = setup_witness_registry(WitnessConfig::default());
    let enoch = test_pubkey("TEST-ONLY-ENOCH-SIGN");
    let elijah = test_pubkey("TEST-ONLY-ELIJAH-SIGN");

    let r_e = b"TEST-ONLY-ENOCH-HALF".to_vec();
    let r_l = b"TEST-ONLY-ELIJAH-HALF".to_vec();
    let c_e = commit_half(&r_e);
    let c_l = commit_half(&r_l);
    let root = domain_hash(b"TEST-ONLY-ROOT", b"demiurge-7");

    let mut receipt = OpeningReceipt {
        demiurge_index: 7,
        demiurge_root: root,
        enoch_half: r_e,
        elijah_half: r_l,
        signatures: Vec::new(),
    };
    let digest = receipt.signing_bytes().unwrap();

    // Only Enoch -> rejected.
    receipt.signatures = vec![WitnessSignature {
        witness: WitnessId::Enoch,
        signer: enoch.clone(),
        signature: test_sign(&enoch, &digest),
    }];
    assert_eq!(
        reg.verify_opening_receipt(&receipt, &c_e, &c_l, &verifier),
        Err(ScrollError::OpeningReceiptMissingWitness)
    );

    // Duplicate Enoch -> rejected.
    receipt.signatures.push(WitnessSignature {
        witness: WitnessId::Enoch,
        signer: enoch.clone(),
        signature: test_sign(&enoch, &digest),
    });
    assert_eq!(
        reg.verify_opening_receipt(&receipt, &c_e, &c_l, &verifier),
        Err(ScrollError::OpeningReceiptDuplicateWitness)
    );

    // Both Enoch and Elijah -> accepted.
    receipt.signatures = vec![
        WitnessSignature {
            witness: WitnessId::Enoch,
            signer: enoch.clone(),
            signature: test_sign(&enoch, &digest),
        },
        WitnessSignature {
            witness: WitnessId::Elijah,
            signer: elijah.clone(),
            signature: test_sign(&elijah, &digest),
        },
    ];
    reg.verify_opening_receipt(&receipt, &c_e, &c_l, &verifier)
        .unwrap();

    // Tampered half -> rejected by commitment check.
    let mut bad_receipt = receipt;
    bad_receipt.enoch_half[0] ^= 0x01;
    assert_eq!(
        reg.verify_opening_receipt(&bad_receipt, &c_e, &c_l, &verifier),
        Err(ScrollError::HalfCommitmentMismatch)
    );
}

#[test]
fn archangels_burn_needs_both() {
    let verifier = TestOnlyVerifier;
    let council = setup_council_registry();
    let a1 = council.archangels()[0].clone();
    let a2 = council.archangels()[1].clone();
    let root = domain_hash(b"TEST-ONLY-ROOT", b"burn-1");

    let mut approval = ArchangelBurnApproval {
        demiurge_index: 3,
        demiurge_root: root,
        dust_amount_atoms: 42_000,
        signatures: Vec::new(),
    };
    let digest = approval.signing_bytes();

    // Single Archangel -> rejected.
    approval.signatures = vec![ArchangelSignature {
        id: ArchangelId::First,
        signer: a1.clone(),
        signature: test_sign(&a1, &digest),
    }];
    assert_eq!(
        council.verify_archangel_burn(&approval, &verifier),
        Err(ScrollError::ArchangelsBurnNeedsBoth)
    );

    // Duplicate Archangel -> rejected.
    approval.signatures.push(ArchangelSignature {
        id: ArchangelId::First,
        signer: a1.clone(),
        signature: test_sign(&a1, &digest),
    });
    assert_eq!(
        council.verify_archangel_burn(&approval, &verifier),
        Err(ScrollError::ArchangelsBurnDuplicate)
    );

    // Both distinct Archangels -> accepted.
    approval.signatures = vec![
        ArchangelSignature {
            id: ArchangelId::First,
            signer: a1.clone(),
            signature: test_sign(&a1, &digest),
        },
        ArchangelSignature {
            id: ArchangelId::Second,
            signer: a2.clone(),
            signature: test_sign(&a2, &digest),
        },
    ];
    council.verify_archangel_burn(&approval, &verifier).unwrap();
}

#[test]
fn seraphim_cannot_replace_the_crypto_check() {
    let verifier = TestOnlyVerifier;
    let council = setup_council_registry();
    let s1 = council.seraphim()[0].clone();
    let s2 = council.seraphim()[1].clone();
    let root = domain_hash(b"TEST-ONLY-ROOT", b"seraphim-1");

    let mut att = SeraphimAttestation {
        demiurge_index: 9,
        demiurge_root: root,
        sound_commitment: domain_hash(b"TEST-ONLY-SOUND", b"s1"),
        shape_commitment: domain_hash(b"TEST-ONLY-SHAPE", b"p1"),
        signatures: Vec::new(),
    };
    let digest = att.signing_bytes();
    att.signatures = vec![
        SeraphimSignature {
            id: SeraphimId::First,
            signer: s1.clone(),
            signature: test_sign(&s1, &digest),
        },
        SeraphimSignature {
            id: SeraphimId::Second,
            signer: s2.clone(),
            signature: test_sign(&s2, &digest),
        },
    ];
    let seraphim_res = council
        .verify_seraphim_attestation(&att, &verifier)
        .unwrap();
    assert!(seraphim_res.both_verified);

    // Even with BOTH valid Seraphim attestations, failed crypto check MUST fail the gate!
    assert_eq!(
        CouncilRegistry::enforce_crown_gate(false, 9, &root, &seraphim_res),
        Err(ScrollError::CryptoCheckFailed)
    );

    // With crypto check passing AND both Seraphim verified -> passes.
    CouncilRegistry::enforce_crown_gate(true, 9, &root, &seraphim_res).unwrap();
}

#[test]
fn high_sovereign_commits_root_without_contents() {
    let verifier = TestOnlyVerifier;
    let council = setup_council_registry();
    let hs = council.high_sovereign().clone();
    let root = domain_hash(b"TEST-ONLY-FINAL-ROOT", b"demiurge-12");
    let commit_hash = compute_high_sovereign_commitment(12, &root);
    let sig_digest = HighSovereignCommitment::signing_bytes(12, &root, &commit_hash, 55_000);
    let commitment = HighSovereignCommitment::from_root_only(
        12,
        root,
        55_000,
        hs.clone(),
        test_sign(&hs, &sig_digest),
    );

    council
        .verify_high_sovereign_commitment(&commitment, 12, &root, &verifier)
        .unwrap();

    // Canonical encoded size holds ONLY fixed metadata + pubkey + signature (no payload bytes).
    let encoded = commitment.encode().unwrap();
    let expected_len =
        8 + 32 + 32 + 8 + (4 + MLDSA44_PUBLIC_KEY_BYTES) + (4 + MLDSA44_SIGNATURE_BYTES);
    assert_eq!(encoded.len(), expected_len);
    assert_eq!(
        HighSovereignCommitment::decode(&encoded).unwrap(),
        commitment
    );

    // Appending extra/content bytes MUST be rejected by strict canonical decode.
    let mut with_contents = encoded;
    with_contents.extend_from_slice(b"forbidden-plaintext-payload");
    assert!(matches!(
        HighSovereignCommitment::decode(&with_contents),
        Err(ScrollError::TrailingBytes { .. })
    ));
}

// ---------------------------------------------------------------------------
// Additional spec 7.3a, 14.1, and 18.2 tests
// ---------------------------------------------------------------------------

#[test]
fn witness_rotation_clears_pending_recovery_and_keeps_half_commitment() {
    let verifier = TestOnlyVerifier;
    let mut reg = setup_witness_registry(WitnessConfig::default());
    let enoch = test_pubkey("TEST-ONLY-ENOCH-SIGN");
    let rec = [
        test_pubkey("TEST-ONLY-ENOCH-REC-1"),
        test_pubkey("TEST-ONLY-ENOCH-REC-2"),
        test_pubkey("TEST-ONLY-ENOCH-REC-3"),
    ];
    let half = b"TEST-ONLY-SEAL-TIME-HALF";
    let half_commit = commit_half(half);

    let reg_msg = witness_register_recovery_bytes(WitnessId::Enoch, 0, &rec).unwrap();
    reg.register_recovery_keys(
        1,
        WitnessId::Enoch,
        rec.clone(),
        &enoch,
        &test_sign(&enoch, &reg_msg),
        &verifier,
    )
    .unwrap();

    let rec_sign = test_pubkey("TEST-ONLY-ENOCH-REC-TARGET");
    let rec_kem = test_kem_pubkey("TEST-ONLY-ENOCH-REC-KEM");
    let bm =
        witness_begin_recovery_bytes(WitnessId::Enoch, 0, &rec[0], &rec_sign, &rec_kem).unwrap();
    reg.begin_recovery(
        2,
        1_700_000_000,
        WitnessId::Enoch,
        rec_sign,
        rec_kem,
        &rec[0],
        &test_sign(&rec[0], &bm),
        &verifier,
    )
    .unwrap();
    assert!(reg.seat(WitnessId::Enoch).pending_recovery.is_some());

    // Current witness rotates -> clears pending recovery, old key rejected, half commitment still valid.
    let rot_sign = test_pubkey("TEST-ONLY-ENOCH-ROT-SIGN");
    let rot_kem = test_kem_pubkey("TEST-ONLY-ENOCH-ROT-KEM");
    let rm = witness_rotate_bytes(WitnessId::Enoch, 0, &rot_sign, &rot_kem).unwrap();
    reg.rotate_key(
        3,
        WitnessId::Enoch,
        rot_sign.clone(),
        rot_kem.clone(),
        &enoch,
        &test_sign(&enoch, &rm),
        &verifier,
    )
    .unwrap();
    assert!(reg.seat(WitnessId::Enoch).pending_recovery.is_none());
    assert!(verify_half_commitment(&half_commit, half));

    // Old witness key rejected after rotation.
    let err = reg
        .rotate_key(
            4,
            WitnessId::Enoch,
            test_pubkey("TEST-ONLY-ENOCH-V3"),
            test_kem_pubkey("TEST-ONLY-ENOCH-V3-KEM"),
            &enoch,
            &test_sign(&enoch, &rm),
            &verifier,
        )
        .unwrap_err();
    assert_eq!(err, ScrollError::UnauthorizedWitness);

    // Capsule resend allowed ONLY to the newly registered KEM key and ONLY when unopened.
    let old_kem = test_kem_pubkey("TEST-ONLY-ENOCH-KEM");
    assert_eq!(
        reg.authorize_capsule_resend(
            RecordLifecycleState::Crowned {
                crowned_height: 10,
                witness_half_lost: false,
            },
            WitnessId::Enoch,
            &old_kem,
        ),
        Err(ScrollError::CapsuleResendUnregisteredKemKey)
    );
    reg.authorize_capsule_resend(
        RecordLifecycleState::Crowned {
            crowned_height: 10,
            witness_half_lost: false,
        },
        WitnessId::Enoch,
        &rot_kem,
    )
    .unwrap();
    assert_eq!(
        reg.authorize_capsule_resend(RecordLifecycleState::Witnessed, WitnessId::Enoch, &rot_kem),
        Err(ScrollError::CapsuleResendAlreadyWitnessed)
    );
}

#[test]
fn witness_recovery_cancel_and_replacement_objection_and_delay() {
    let verifier = TestOnlyVerifier;
    let mut reg = setup_witness_registry(WitnessConfig::default());
    let enoch = test_pubkey("TEST-ONLY-ENOCH-SIGN");
    let elijah = test_pubkey("TEST-ONLY-ELIJAH-SIGN");
    let founder = test_pubkey("TEST-ONLY-CURRENT-FOUNDER");
    let rec = [
        test_pubkey("TEST-ONLY-ENOCH-REC-1"),
        test_pubkey("TEST-ONLY-ENOCH-REC-2"),
        test_pubkey("TEST-ONLY-ENOCH-REC-3"),
    ];
    let reg_msg = witness_register_recovery_bytes(WitnessId::Enoch, 0, &rec).unwrap();
    reg.register_recovery_keys(
        1,
        WitnessId::Enoch,
        rec.clone(),
        &enoch,
        &test_sign(&enoch, &reg_msg),
        &verifier,
    )
    .unwrap();

    // Start & cancel witness recovery.
    let new_s = test_pubkey("TEST-ONLY-ENOCH-S2");
    let new_k = test_kem_pubkey("TEST-ONLY-ENOCH-K2");
    let bm = witness_begin_recovery_bytes(WitnessId::Enoch, 0, &rec[0], &new_s, &new_k).unwrap();
    let rec_id = reg
        .begin_recovery(
            2,
            1_700_000_000,
            WitnessId::Enoch,
            new_s,
            new_k,
            &rec[0],
            &test_sign(&rec[0], &bm),
            &verifier,
        )
        .unwrap();
    let cm = witness_cancel_recovery_bytes(WitnessId::Enoch, 0, rec_id);
    reg.cancel_recovery(
        3,
        WitnessId::Enoch,
        rec_id,
        &enoch,
        &test_sign(&enoch, &cm),
        &verifier,
    )
    .unwrap();
    assert!(reg.seat(WitnessId::Enoch).pending_recovery.is_none());

    // Propose replacement using signed missing statement, then object with recovery key.
    let rep_s = test_pubkey("TEST-ONLY-ENOCH-REP-S");
    let rep_k = test_kem_pubkey("TEST-ONLY-ENOCH-REP-K");
    let rep_rec = [
        test_pubkey("TEST-ONLY-ENOCH-RR-1"),
        test_pubkey("TEST-ONLY-ENOCH-RR-2"),
        test_pubkey("TEST-ONLY-ENOCH-RR-3"),
    ];
    let miss_msg = witness_missing_statement_bytes(WitnessId::Enoch, 0, 5);
    let rep_msg =
        witness_replace_propose_bytes(WitnessId::Enoch, 0, &rep_s, &rep_k, &rep_rec).unwrap();
    let t_prop = 1_700_100_000u64;
    let rep_id = reg
        .propose_replacement(
            50,
            t_prop,
            WitnessId::Enoch,
            rep_s.clone(),
            rep_k.clone(),
            rep_rec.clone(),
            &founder,
            &founder,
            &test_sign(&founder, &rep_msg),
            &elijah,
            &test_sign(&elijah, &rep_msg),
            &MissingDeclaration::SignedStatement {
                demiurge_index: 5,
                signature: test_sign(&enoch, &miss_msg),
            },
            &verifier,
        )
        .unwrap();

    // Missing witness's recovery key objects -> replacement cancelled.
    let obj_msg = witness_replace_object_bytes(WitnessId::Enoch, 0, rep_id);
    reg.object_replacement(
        55,
        WitnessId::Enoch,
        rep_id,
        &rec[1],
        &test_sign(&rec[1], &obj_msg),
        &verifier,
    )
    .unwrap();
    assert!(reg.seat(WitnessId::Enoch).pending_replacement.is_none());

    // Re-propose and verify full delay + old unopened records flagged + Silver Cord unblocked.
    let rep_id2 = reg
        .propose_replacement(
            60,
            t_prop,
            WitnessId::Enoch,
            rep_s.clone(),
            rep_k,
            rep_rec,
            &founder,
            &founder,
            &test_sign(&founder, &rep_msg),
            &elijah,
            &test_sign(&elijah, &rep_msg),
            &MissingDeclaration::SignedStatement {
                demiurge_index: 5,
                signature: test_sign(&enoch, &miss_msg),
            },
            &verifier,
        )
        .unwrap();
    assert!(matches!(
        reg.complete_replacement(
            61,
            t_prop + WITNESS_REPLACEMENT_DELAY_SECS_DEFAULT - 1,
            WitnessId::Enoch,
            rep_id2,
            &[5],
        ),
        Err(ScrollError::ReplacementDelayNotElapsed { .. })
    ));
    let flagged = reg
        .complete_replacement(
            100,
            t_prop + WITNESS_REPLACEMENT_DELAY_SECS_DEFAULT,
            WitnessId::Enoch,
            rep_id2,
            &[5, 6],
        )
        .unwrap();
    assert_eq!(flagged, vec![5, 6]);
    assert_eq!(reg.seat(WitnessId::Enoch).signing_key, rep_s);
    assert_eq!(reg.seat(WitnessId::Enoch).lost_half_records, vec![5, 6]);
    assert!(WitnessRegistry::can_seal_next_record(
        RecordLifecycleState::Crowned {
            crowned_height: 40,
            witness_half_lost: true,
        }
    ));

    // Replacement attestation is OFF by default.
    let att = ReplacementAttestation {
        demiurge_index: 5,
        demiurge_root: [0x11; 32],
        missing_witness: WitnessId::Enoch,
        signatures: vec![],
    };
    assert_eq!(
        reg.verify_replacement_attestation(&att, &verifier),
        Err(ScrollError::ReplacementAttestationDisabled)
    );
}

#[test]
fn dual_family_major_action_hook_requires_both_signatures() {
    let verifier = TestOnlyVerifier;
    let genesis = test_pubkey("TEST-ONLY-GENESIS-FOUNDER");
    let slh_pk = test_slh_pubkey("TEST-ONLY-FOUNDER-SLH");
    let cfg = FounderConfig {
        require_dual_family_major_actions: true,
        ..FounderConfig::default()
    };
    let mut state = FounderState::new(genesis.clone(), cfg).unwrap();

    let reg_slh_msg = register_slh_key_signing_bytes(0, &slh_pk).unwrap();
    state
        .apply_action(
            1,
            1_700_000_000,
            &FounderAction::RegisterFounderSlhDsaKey {
                slh_pubkey: slh_pk.clone(),
                signer: genesis.clone(),
                signature: test_sign(&genesis, &reg_slh_msg),
            },
            &verifier,
        )
        .unwrap();

    let act_h = 100 + FOUNDER_NOTICE_BLOCKS_DEFAULT;
    let sched_msg = schedule_signing_bytes(0, act_h);

    // Missing SLH-DSA signature -> rejected.
    assert_eq!(
        state.apply_action(
            100,
            1_700_000_010,
            &FounderAction::ScheduleFounderRules {
                activation_height: act_h,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &sched_msg),
                slh_sig: None,
            },
            &verifier,
        ),
        Err(ScrollError::DualFamilySignatureMissing)
    );

    // Valid SLH-DSA signature over domain-separated digest -> accepted.
    let slh_digest = slh_dsa_signing_digest(&sched_msg);
    state
        .apply_action(
            100,
            1_700_000_010,
            &FounderAction::ScheduleFounderRules {
                activation_height: act_h,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &sched_msg),
                slh_sig: Some(test_slh_sign(&slh_pk, &slh_digest)),
            },
            &verifier,
        )
        .unwrap();
    assert_eq!(state.activation_height(), Some(act_h));
}

#[test]
fn golden_vectors_and_replay_determinism() {
    let verifier = TestOnlyVerifier;
    let (state, genesis, rec) = setup_activated_founder();
    let activation = state.activation_height().unwrap();
    let blocks = [
        (
            100u64,
            1_700_000_000u64,
            vec![FounderAction::ScheduleFounderRules {
                activation_height: activation,
                signer: genesis.clone(),
                signature: test_sign(&genesis, &schedule_signing_bytes(0, activation)),
                slh_sig: None,
            }],
        ),
        (
            activation,
            1_700_010_000u64,
            vec![FounderAction::RegisterFounderRecoveryKeys {
                recovery_keys: rec.clone(),
                signer: genesis.clone(),
                signature: test_sign(&genesis, &register_recovery_signing_bytes(0, &rec).unwrap()),
                slh_sig: None,
            }],
        ),
    ];
    let replayed = FounderState::replay(
        genesis,
        FounderConfig::default(),
        blocks.iter().map(|(h, t, a)| (*h, *t, a.as_slice())),
        &verifier,
    )
    .unwrap();
    assert_eq!(replayed, state);
    assert_eq!(replayed.state_hash().unwrap(), state.state_hash().unwrap());

    // Exact canonical round-trip.
    let encoded = state.encode().unwrap();
    assert_eq!(FounderState::decode(&encoded).unwrap(), state);

    // Deterministic golden vectors pinned against independent domain-separated SHA-256.
    let founder_hash_hex = hex::encode(state.state_hash().unwrap());
    let witness_hash_hex = hex::encode(
        setup_witness_registry(WitnessConfig::default())
            .state_hash()
            .unwrap(),
    );
    let council_hash_hex = hex::encode(setup_council_registry().state_hash().unwrap());
    // Independently cross-checked against canonical big-endian wire encoding + domain-separated SHA-256.
    assert_eq!(
        founder_hash_hex,
        "69cb0249ed9c063731432773d8cb645ed86964e5a62218dc2bad7df2997252c2"
    );
    assert_eq!(
        witness_hash_hex,
        "356cd4dc2f72e824b6ece6894ee099b47b10be69726f4c946d6ed84319d8a75e"
    );
    assert_eq!(
        council_hash_hex,
        "ce272b8a26a6963c221558afb25fe4ffe66c1eda000d118fbc0375d0f6b439f6"
    );
}

// ---------------------------------------------------------------------------
// Property-based tests (proptest)
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn prop_decoders_never_panic_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = FounderState::decode(&data);
        let _ = WitnessRegistry::decode(&data);
        let _ = CouncilRegistry::decode(&data);
        let _ = HighSovereignCommitment::decode(&data);
    }

    #[test]
    fn prop_founder_state_tamper_changes_hash_or_fails_decode(bit_index in 0usize..2048) {
        let (state, _, _) = setup_activated_founder();
        let original = state.encode().unwrap();
        let original_hash = state.state_hash().unwrap();
        let mut tampered = original.clone();
        let byte_idx = bit_index % tampered.len();
        tampered[byte_idx] ^= 1 << (bit_index % 8);
        if let Ok(decoded) = FounderState::decode(&tampered) {
            prop_assert_ne!(decoded.state_hash().unwrap(), original_hash);
        }
    }

    #[test]
    fn prop_recovery_delay_boundary_is_exact(delta in -10_000i64..10_000i64) {
        let verifier = TestOnlyVerifier;
        let (mut state, _, rec) = setup_activated_founder();
        let h = state.activation_height().unwrap() + 1;
        let t_start = 1_700_020_000u64;
        let target = test_pubkey("TEST-ONLY-FOUNDER-PROP-TARGET");
        for r in [0usize, 1usize] {
            let m = begin_recovery_signing_bytes(0, &rec[r], &target).unwrap();
            state
                .apply_action(
                    h,
                    t_start,
                    &FounderAction::BeginFounderRecovery {
                        new_founder_key: target.clone(),
                        signer: rec[r].clone(),
                        signature: test_sign(&rec[r], &m),
                    },
                    &verifier,
                )
                .unwrap();
        }
        let id = state.pending_recovery().unwrap().recovery_id;
        let ready = (t_start + FOUNDER_RECOVERY_DELAY_SECS_DEFAULT) as i64;
        let probe_ts = (ready + delta) as u64;
        let res = state.apply_action(
            h + 100,
            probe_ts,
            &FounderAction::CompleteFounderRecovery { recovery_id: id },
            &verifier,
        );
        if delta < 0 {
            let delayed = matches!(res, Err(ScrollError::RecoveryDelayNotElapsed { .. }));
            prop_assert!(delayed);
        } else {
            prop_assert!(res.is_ok());
            prop_assert_eq!(state.founder_pubkey(), &target);
        }
    }

    #[test]
    fn prop_high_sovereign_rejects_any_trailing_bytes(extra in proptest::collection::vec(any::<u8>(), 1..128)) {
        let council = setup_council_registry();
        let hs = council.high_sovereign().clone();
        let root = [0x42u8; 32];
        let commit_hash = compute_high_sovereign_commitment(1, &root);
        let sig_digest = HighSovereignCommitment::signing_bytes(1, &root, &commit_hash, 100);
        let commitment = HighSovereignCommitment::from_root_only(
            1,
            root,
            100,
            hs.clone(),
            test_sign(&hs, &sig_digest),
        );
        let mut bytes = commitment.encode().unwrap();
        bytes.extend_from_slice(&extra);
        let rejected = matches!(
            HighSovereignCommitment::decode(&bytes),
            Err(ScrollError::TrailingBytes { .. })
        );
        prop_assert!(rejected);
    }
}
// יְהֹוָה יִרְאֶה
