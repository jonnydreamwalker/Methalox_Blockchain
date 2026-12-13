// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Write-ahead log restart, deterministic signing, slashing split conservation. TEST-ONLY keys.

mod common;

use common::*;
use methalox_bft::evidence::*;
use methalox_bft::signer::{ConsensusSigner, SharedSigner, SignMode, Signer};
use methalox_bft::switch::*;
use methalox_bft::wal::{VoteWal, WalError};
use methalox_bft::*;
use proptest::prelude::*;

fn vote(id: ValidatorId, h: u64, r: u32, kind: VoteKind, block: Option<BlockId>) -> Vote {
    Vote {
        engine: EngineId::MALACHITE,
        kind,
        height: Height(h),
        round: Round(r),
        block,
        validator: id,
    }
}

#[test]
fn wal_restart_prevents_double_sign() {
    let d = domain();
    let dir = temp_dir("wal");
    let path = dir.join("v.wal");
    let signer = test_signer();
    let id = signer.validator_id();
    let a = vote(id, 5, 0, VoteKind::Precommit, Some(BlockId([1; 32])));
    let b = vote(id, 5, 0, VoteKind::Precommit, Some(BlockId([2; 32])));
    let sig_a = {
        let mut wal = VoteWal::open(&path, &d).unwrap();
        wal.sign_vote(&d, &signer, &a).unwrap()
        // Simulated crash: the WAL is dropped without any shutdown step.
    };
    let mut wal = VoteWal::open(&path, &d).unwrap();
    assert_eq!(wal.vote_count(), 1);
    // Same vote again: the stored signature comes back (re-broadcast, not a new vote).
    assert_eq!(wal.sign_vote(&d, &signer, &a).unwrap(), sig_a);
    // A conflicting vote for the same slot is refused after the restart.
    assert!(matches!(
        wal.sign_vote(&d, &signer, &b),
        Err(WalError::DoubleSign { .. })
    ));
    // Another round is a different slot.
    assert!(wal
        .sign_vote(
            &d,
            &signer,
            &vote(id, 5, 1, VoteKind::Precommit, Some(BlockId([2; 32])))
        )
        .is_ok());
}

#[test]
fn wal_cuts_a_torn_tail_and_keeps_earlier_records() {
    let d = domain();
    let path = temp_dir("torn").join("v.wal");
    let signer = test_signer();
    let id = signer.validator_id();
    {
        let mut wal = VoteWal::open(&path, &d).unwrap();
        wal.sign_vote(&d, &signer, &vote(id, 1, 0, VoteKind::Prevote, None))
            .unwrap();
        wal.sign_vote(&d, &signer, &vote(id, 1, 0, VoteKind::Precommit, None))
            .unwrap();
    }
    // Crash mid-write: append half a record.
    let len = std::fs::metadata(&path).unwrap().len();
    let mut bytes = std::fs::read(&path).unwrap();
    let tail: Vec<u8> = bytes[..(len as usize / 3)].to_vec();
    bytes.extend_from_slice(&tail);
    std::fs::write(&path, &bytes).unwrap();
    let wal = VoteWal::open(&path, &d).unwrap();
    assert_eq!(wal.vote_count(), 2);
    assert!(wal.truncated_bytes > 0);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
}

#[test]
fn deterministic_mode_and_engine_bytes_variant() {
    let d = domain();
    let path = temp_dir("det").join("v.wal");
    let signer = test_signer();
    let id = signer.validator_id();
    let shared = SharedSigner::new(
        d.clone(),
        VoteWal::open(&path, &d).unwrap(),
        Box::new(signer),
    );
    // Deterministic signatures repeat byte for byte.
    let nullify = Vote {
        engine: EngineId::COMMONWARE,
        kind: VoteKind::Nullify,
        height: Height(9),
        round: Round(0),
        block: None,
        validator: id,
    };
    let s1 = shared.sign_vote(&nullify, SignMode::Deterministic).unwrap();
    let s2 = shared.sign_vote(&nullify, SignMode::Deterministic).unwrap();
    assert_eq!(s1, s2);
    // Engine-specific bytes: identical bytes re-sign, different bytes for the slot are refused.
    let slot = Vote {
        kind: VoteKind::Notarize,
        block: Some(BlockId([3; 32])),
        ..nullify.clone()
    };
    let e1 = shared
        .sign_engine_bytes(&slot, b"engine-notarize-view-9", SignMode::Deterministic)
        .unwrap();
    let e2 = shared
        .sign_engine_bytes(&slot, b"engine-notarize-view-9", SignMode::Deterministic)
        .unwrap();
    assert_eq!(e1, e2);
    assert!(shared
        .sign_engine_bytes(
            &slot,
            b"engine-notarize-view-9-other",
            SignMode::Deterministic
        )
        .is_err());
    // Callable from another thread at any time.
    let s = shared.clone();
    let h = std::thread::spawn(move || s.sign_vote(&nullify, SignMode::Deterministic).unwrap());
    assert_eq!(h.join().unwrap(), s1);
}

#[test]
fn nullify_and_finalize_in_one_view_is_evidence() {
    let d = domain();
    let signer = test_signer();
    let set = ValidatorSet::new(vec![Validator::new(signer.public_key().to_vec(), 1)]).unwrap();
    let id = signer.validator_id();
    let mk = |kind, block| {
        let v = Vote {
            engine: EngineId::COMMONWARE,
            kind,
            height: Height(4),
            round: Round(0),
            block,
            validator: id,
        };
        let s = signer.sign(&v.signing_bytes(&d));
        SignedVote {
            vote: v,
            signature: s,
        }
    };
    let e = NullifyFinalizeEvidence {
        nullify: mk(VoteKind::Nullify, None),
        finalize: mk(VoteKind::Finalize, Some(BlockId([7; 32]))),
    };
    assert_eq!(e.verify(&d, &set), Ok(id));
    let wrong = NullifyFinalizeEvidence {
        nullify: mk(VoteKind::Notarize, Some(BlockId([7; 32]))),
        finalize: e.finalize.clone(),
    };
    assert_eq!(wrong.verify(&d, &set), Err(EvidenceError::WrongKinds));
    let mut reg = SlashRegistry::default();
    let m = Misbehavior::NullifyAndFinalize(e);
    assert!(reg.process(&d, &set, &m, 100, 100).is_ok());
    assert_eq!(
        reg.process(&d, &set, &m, 100, 100).unwrap_err(),
        EvidenceError::AlreadySlashed
    );
}

#[test]
fn slash_split_is_85_15_with_remainder_to_treasury() {
    assert_eq!(
        slash_split(100),
        SlashSplit {
            slashed: 100,
            treasury: 85,
            reporter: 15
        }
    );
    assert_eq!(
        slash_split(1),
        SlashSplit {
            slashed: 1,
            treasury: 1,
            reporter: 0
        }
    );
    assert_eq!(
        slash_split(7),
        SlashSplit {
            slashed: 7,
            treasury: 6,
            reporter: 1
        }
    );
    assert_eq!(
        slash_split(0),
        SlashSplit {
            slashed: 0,
            treasury: 0,
            reporter: 0
        }
    );
    let max = slash_split(u64::MAX);
    assert_eq!(
        max.treasury as u128 + max.reporter as u128,
        u64::MAX as u128
    );
    assert_eq!(apply_slash(50, 80).stake_after, 0);
    assert_eq!(apply_slash(50, 80).split.slashed, 50);
}

proptest! {
    #[test]
    fn slash_split_conserves_supply(stake in any::<u64>(), amount in any::<u64>()) {
        let o = apply_slash(stake, amount);
        prop_assert_eq!(o.stake_after as u128 + o.split.treasury as u128 + o.split.reporter as u128, stake as u128);
        prop_assert_eq!(o.split.treasury + o.split.reporter, o.split.slashed);
        prop_assert!(o.split.reporter as u128 * 100 <= o.split.slashed as u128 * 15);
        prop_assert!((o.split.reporter as u128 + 1) * 100 > o.split.slashed as u128 * 15);
    }
}

#[test]
fn validator_weighting_flag_is_visible() {
    let a = test_signer();
    let b = test_signer();
    let eq = ValidatorSet::new(vec![
        Validator::new(a.public_key().to_vec(), 5),
        Validator::new(b.public_key().to_vec(), 5),
    ])
    .unwrap();
    assert_eq!(eq.weighting(), ValidatorWeighting::Equal);
    let st = ValidatorSet::new(vec![
        Validator::new(a.public_key().to_vec(), 5),
        Validator::new(b.public_key().to_vec(), 9),
    ])
    .unwrap();
    assert_eq!(st.weighting(), ValidatorWeighting::Stake);
}

#[test]
fn wal_fences_old_engine_after_switch_signature() {
    let d = domain();
    let path = temp_dir("fence").join("v.wal");
    let signer = test_signer();
    let id = signer.validator_id();
    let p = SwitchProposal {
        sequence: 0,
        from: EngineId::MALACHITE,
        to: EngineId::TEST_MOCK,
        reason: SwitchReason::Stall,
        activation_height: Height(10),
        last_finalized_height: Height(9),
        last_finalized_time_secs: 100,
        proposed_at_secs: 700,
    };
    {
        let mut wal = VoteWal::open(&path, &d).unwrap();
        wal.sign_vote(
            &d,
            &signer,
            &vote(id, 10, 0, VoteKind::Prevote, Some(BlockId([1; 32]))),
        )
        .unwrap();
        let s = wal.sign_switch(&d, &signer, &p).unwrap();
        assert_eq!(
            wal.sign_switch(&d, &signer, &p).unwrap(),
            s,
            "identical switch re-sign"
        );
    }
    let mut wal = VoteWal::open(&path, &d).unwrap(); // crash + restart
    let pc = vote(id, 10, 1, VoteKind::Precommit, Some(BlockId([1; 32])));
    assert_eq!(
        wal.sign_vote(&d, &signer, &pc),
        Err(WalError::FencedBySwitch {
            activation_height: Height(10)
        })
    );
    assert!(
        wal.sign_vote(&d, &signer, &vote(id, 9, 3, VoteKind::Precommit, None))
            .is_ok(),
        "below the activation height"
    );
    let mut other = p.clone();
    other.to = EngineId::COMMONWARE;
    assert!(matches!(
        wal.sign_switch(&d, &signer, &other),
        Err(WalError::ConflictingSwitch { .. })
    ));
    // A validator that already precommitted a block at the height refuses to sign the switch.
    let path2 = temp_dir("fence2").join("v.wal");
    let mut wal2 = VoteWal::open(&path2, &d).unwrap();
    wal2.sign_vote(
        &d,
        &signer,
        &vote(id, 10, 0, VoteKind::Precommit, Some(BlockId([1; 32]))),
    )
    .unwrap();
    assert!(matches!(
        wal2.sign_switch(&d, &signer, &p),
        Err(WalError::PrecommitConflict { .. })
    ));
}
// יְהֹוָה יִרְאֶה
