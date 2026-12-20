// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Cheater hound tests. All keys are TEST-ONLY, generated at run time and never written anywhere.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use methalox_bft::evidence::{slash_split, EvidenceError, Misbehavior, SlashRegistry};
use methalox_bft::penalty::UNBONDING_LOCK_SECS;
use methalox_bft::signer::{MlDsaValidatorSigner, Signer};
use methalox_bft::*;
use methalox_guardian::wallets::Direction;
use methalox_guardian::*;

const DAY: u64 = 24 * 60 * 60;

fn domain() -> Domain {
    Domain::new("methalox-guardian-test-not-a-chain")
}

fn signer() -> MlDsaValidatorSigner {
    let (pk, inner) = methalox_crypto::MlDsaSigner::generate();
    MlDsaValidatorSigner::new(pk.as_bytes().to_vec(), inner)
}

struct Net {
    signers: Vec<MlDsaValidatorSigner>,
    set: ValidatorSet,
}

impl Net {
    fn new(n: usize) -> Net {
        let signers: Vec<_> = (0..n).map(|_| signer()).collect();
        let set = ValidatorSet::new(
            signers
                .iter()
                .map(|s| Validator::new(s.public_key().to_vec(), 1))
                .collect(),
        )
        .unwrap();
        Net { signers, set }
    }
    fn id(&self, i: usize) -> ValidatorId {
        self.signers[i].validator_id()
    }
    fn vote(
        &self,
        i: usize,
        engine: EngineId,
        kind: VoteKind,
        h: u64,
        r: u32,
        block: Option<u8>,
    ) -> SignedVote {
        let v = Vote {
            engine,
            kind,
            height: Height(h),
            round: Round(r),
            block: block.map(|b| BlockId([b; 32])),
            validator: self.id(i),
        };
        // Hedged signing: every call gives different signature bytes for the same vote.
        let signature = self.signers[i].sign(&v.signing_bytes(&domain()));
        SignedVote { vote: v, signature }
    }
}

fn hound() -> CheaterHound {
    CheaterHound::new(ReporterAddress("reporter-hound-address".into()))
}

fn filed(report: &VoteReport) -> Vec<FiledEvidence> {
    report
        .advice
        .iter()
        .filter_map(|a| match a.get() {
            HoundAdvice::EvidenceFiled(f) => Some(f.clone()),
            _ => None,
        })
        .collect()
}

use methalox_guardian::hound::{HoundAdvice, VoteReport};

#[test]
fn hound_detects_double_vote_and_files_verified_evidence() {
    let d = domain();
    let net = Net::new(4);
    let mut h = hound();
    let a = net.vote(1, EngineId::MALACHITE, VoteKind::Precommit, 7, 0, Some(1));
    let b = net.vote(1, EngineId::MALACHITE, VoteKind::Precommit, 7, 0, Some(2));
    assert!(h.observe_vote(&d, &net.set, &a).advice.is_empty());
    let r = h.observe_vote(&d, &net.set, &b);
    let f = filed(&r);
    assert_eq!(f.len(), 1);
    assert!(matches!(f[0].evidence, Misbehavior::Equivocation(_)));
    assert_eq!(
        f[0].reporter,
        ReporterAddress("reporter-hound-address".into())
    );
    // Accepted by methalox-bft's own verification.
    assert_eq!(f[0].evidence.verify(&d, &net.set), Ok(net.id(1)));
    assert_eq!(f[0].verify(&d, &net.set), Ok(net.id(1)));
    // methalox-bft slashing accepts it once; reporter share is 15%.
    let mut reg = SlashRegistry::default();
    let (_, out) = reg
        .process(&d, &net.set, &f[0].evidence, 1_000, 1_000)
        .unwrap();
    assert_eq!((out.split.treasury, out.split.reporter), (850, 150));
    assert_eq!(
        reg.process(&d, &net.set, &f[0].evidence, 1_000, 1_000),
        Err(EvidenceError::AlreadySlashed)
    );
    assert_eq!(FiledEvidence::split_preview(7), slash_split(7));
    assert_eq!(h.filed_against(&net.id(1)).len(), 1);
    // A third conflicting vote does not file the same offence again.
    let c = net.vote(1, EngineId::MALACHITE, VoteKind::Precommit, 7, 0, Some(3));
    assert!(h.observe_vote(&d, &net.set, &c).advice.is_empty());
    // Vote for nil against a block is also a double vote.
    let n1 = net.vote(2, EngineId::MALACHITE, VoteKind::Prevote, 8, 1, Some(1));
    let n2 = net.vote(2, EngineId::MALACHITE, VoteKind::Prevote, 8, 1, None);
    h.observe_vote(&d, &net.set, &n1);
    assert_eq!(filed(&h.observe_vote(&d, &net.set, &n2)).len(), 1);
    // Different rounds, kinds or engines are different slots: no offence.
    let x = net.vote(3, EngineId::MALACHITE, VoteKind::Prevote, 9, 0, Some(1));
    let y = net.vote(3, EngineId::MALACHITE, VoteKind::Prevote, 9, 1, Some(2));
    let z = net.vote(3, EngineId::MALACHITE, VoteKind::Precommit, 9, 0, Some(2));
    for v in [&x, &y, &z] {
        assert!(h.observe_vote(&d, &net.set, v).advice.is_empty());
    }
}

#[test]
fn hound_detects_nullify_plus_finalize_in_one_view() {
    let d = domain();
    let net = Net::new(3);
    let mut h = hound();
    let fin = net.vote(0, EngineId::COMMONWARE, VoteKind::Finalize, 4, 0, Some(5));
    let nul = net.vote(0, EngineId::COMMONWARE, VoteKind::Nullify, 4, 0, None);
    assert!(h.observe_vote(&d, &net.set, &fin).advice.is_empty());
    let f = filed(&h.observe_vote(&d, &net.set, &nul));
    assert_eq!(f.len(), 1);
    assert!(matches!(f[0].evidence, Misbehavior::NullifyAndFinalize(_)));
    assert_eq!(f[0].verify(&d, &net.set), Ok(net.id(0)));
    // Other order, another validator.
    let nul = net.vote(1, EngineId::COMMONWARE, VoteKind::Nullify, 6, 0, None);
    let fin = net.vote(1, EngineId::COMMONWARE, VoteKind::Finalize, 6, 0, Some(5));
    h.observe_vote(&d, &net.set, &nul);
    let f = filed(&h.observe_vote(&d, &net.set, &fin));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].evidence.verify(&d, &net.set), Ok(net.id(1)));
    // Different views: fine.
    let nul = net.vote(2, EngineId::COMMONWARE, VoteKind::Nullify, 6, 0, None);
    let fin = net.vote(2, EngineId::COMMONWARE, VoteKind::Finalize, 7, 0, Some(5));
    h.observe_vote(&d, &net.set, &nul);
    assert!(h.observe_vote(&d, &net.set, &fin).advice.is_empty());
    // Notarize plus nullify in one view is not a defined offence here.
    let not = net.vote(2, EngineId::COMMONWARE, VoteKind::Notarize, 6, 0, Some(5));
    assert!(h.observe_vote(&d, &net.set, &not).advice.is_empty());
}

#[test]
fn identical_resigned_vote_is_not_flagged() {
    let d = domain();
    let net = Net::new(2);
    let mut h = hound();
    let a1 = net.vote(0, EngineId::MALACHITE, VoteKind::Precommit, 3, 0, Some(1));
    let a2 = net.vote(0, EngineId::MALACHITE, VoteKind::Precommit, 3, 0, Some(1));
    assert_ne!(
        a1.signature, a2.signature,
        "hedged re-sign differs in bytes"
    );
    h.observe_vote(&d, &net.set, &a1);
    let r = h.observe_vote(&d, &net.set, &a2);
    assert!(r.advice.is_empty() && r.identical_repeat);
    let r = h.observe_vote(&d, &net.set, &a1);
    assert!(r.advice.is_empty() && r.identical_repeat);
    // Deterministic re-sign: identical bytes, also not flagged.
    let v = a1.vote.clone();
    let s = net.signers[0].sign_deterministic(&v.signing_bytes(&d));
    let det = SignedVote {
        vote: v,
        signature: s,
    };
    let r = h.observe_vote(&d, &net.set, &det);
    assert!(r.advice.is_empty() && r.identical_repeat);
    // Repeated nullify, repeated finalize: fine.
    let n1 = net.vote(1, EngineId::COMMONWARE, VoteKind::Nullify, 2, 0, None);
    let n2 = net.vote(1, EngineId::COMMONWARE, VoteKind::Nullify, 2, 0, None);
    let f1 = net.vote(0, EngineId::COMMONWARE, VoteKind::Finalize, 2, 0, Some(9));
    let f2 = net.vote(0, EngineId::COMMONWARE, VoteKind::Finalize, 2, 0, Some(9));
    for x in [&n1, &n2, &f1, &f2, &n1] {
        assert!(h.observe_vote(&d, &net.set, x).advice.is_empty());
    }
    assert!(h.offenders().next().is_none());
}

#[test]
fn forged_or_malformed_votes_are_ignored() {
    let d = domain();
    let net = Net::new(2);
    let mut h = hound();
    let a = net.vote(0, EngineId::MALACHITE, VoteKind::Precommit, 3, 0, Some(1));
    let mut forged = net.vote(0, EngineId::MALACHITE, VoteKind::Precommit, 3, 0, Some(2));
    forged.signature = net.signers[1].sign(&forged.vote.signing_bytes(&d));
    h.observe_vote(&d, &net.set, &a);
    let r = h.observe_vote(&d, &net.set, &forged);
    assert_eq!(r.ignored, Some(IgnoredVote::BadSignature));
    assert!(r.advice.is_empty());
    let bad_nullify = net.vote(1, EngineId::COMMONWARE, VoteKind::Nullify, 1, 0, Some(3));
    assert_eq!(
        h.observe_vote(&d, &net.set, &bad_nullify).ignored,
        Some(IgnoredVote::Malformed)
    );
    // Empty reporter is refused.
    let b = net.vote(0, EngineId::MALACHITE, VoteKind::Precommit, 3, 0, Some(2));
    let f = filed(&h.observe_vote(&d, &net.set, &b));
    let mut no_reporter = f[0].clone();
    no_reporter.reporter = ReporterAddress("  ".into());
    assert!(no_reporter.verify(&d, &net.set).is_err());
}

fn wallets() -> KnownWallets {
    KnownWallets {
        stake: "stake-wallet".into(),
        reward: "reward-wallet".into(),
        withdrawal: "withdrawal-wallet".into(),
    }
}

fn mv(tx: &str, from: &str, to: &str, amount: u64, at: u64) -> FundMovement {
    FundMovement {
        tx_id: tx.into(),
        from: from.into(),
        to: to.into(),
        amount,
        at_secs: at,
    }
}

/// Make validator 0 an offender.
fn offender(net: &Net, h: &mut CheaterHound) -> ValidatorId {
    let d = domain();
    h.observe_vote(
        &d,
        &net.set,
        &net.vote(0, EngineId::MALACHITE, VoteKind::Precommit, 1, 0, Some(1)),
    );
    h.observe_vote(
        &d,
        &net.set,
        &net.vote(0, EngineId::MALACHITE, VoteKind::Precommit, 1, 0, Some(2)),
    );
    net.id(0)
}

fn alerts(a: &[methalox_guardian::Advisory<HoundAdvice>]) -> Vec<MovementAlert> {
    a.iter()
        .filter_map(|x| match x.get() {
            HoundAdvice::WalletMovement(m) => Some(m.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn wallet_movement_alert_during_jail_freeze_and_unbonding_lock() {
    let net = Net::new(2);
    let mut h = hound();
    let id = offender(&net, &mut h);
    // A validator with no evidence is not watched.
    assert!(!h.watch_offender_wallets(net.id(1), wallets(), PenaltyStatus::default()));

    // Jailed and frozen.
    assert!(h.watch_offender_wallets(
        id,
        wallets(),
        PenaltyStatus {
            jailed: true,
            frozen: true,
            unbonding_started_secs: vec![],
        }
    ));
    let a = alerts(&h.observe_movement(&mv("t1", "stake-wallet", "outside-1", 50, 10)));
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].roles, vec![WalletRole::Stake]);
    assert_eq!(a[0].direction, Direction::Outgoing);
    assert_eq!(
        a[0].reasons,
        vec![wallets::WatchReason::Jailed, wallets::WatchReason::Frozen]
    );
    // Same tx seen again: no duplicate alert.
    assert!(h
        .observe_movement(&mv("t1", "stake-wallet", "outside-1", 50, 10))
        .is_empty());
    // Reward wallet receiving funds.
    let a = alerts(&h.observe_movement(&mv("t2", "outside-2", "reward-wallet", 5, 11)));
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].direction, Direction::Incoming);
    // Unrelated wallets: nothing.
    assert!(h
        .observe_movement(&mv("t3", "someone", "someone-else", 5, 11))
        .is_empty());

    // Slashed: unfrozen, still jailed, stake in the 21-day lock.
    h.update_penalty_status(
        &id,
        PenaltyStatus {
            jailed: true,
            frozen: false,
            unbonding_started_secs: vec![100],
        },
    );
    let a = alerts(&h.observe_movement(&mv(
        "t4",
        "withdrawal-wallet",
        "outside-3",
        9,
        100 + 20 * DAY,
    )));
    assert_eq!(a.len(), 1);
    assert!(a[0]
        .reasons
        .contains(&wallets::WatchReason::InUnbondingLock));

    // Not jailed, not frozen, but unbonding inside the lock: still watched.
    h.update_penalty_status(
        &id,
        PenaltyStatus {
            jailed: false,
            frozen: false,
            unbonding_started_secs: vec![100],
        },
    );
    let a = alerts(&h.observe_movement(&mv(
        "t5",
        "stake-wallet",
        "reward-wallet",
        1,
        100 + 21 * DAY - 1,
    )));
    assert_eq!(a.len(), 2, "internal move alerts on both known wallets");
    assert!(a.iter().all(|x| x.direction == Direction::Internal));

    // Lock over, not jailed, not frozen: no alert.
    h.update_penalty_status(
        &id,
        PenaltyStatus {
            jailed: false,
            frozen: false,
            unbonding_started_secs: vec![100],
        },
    );
    assert!(h
        .observe_movement(&mv(
            "t6",
            "stake-wallet",
            "outside-4",
            1,
            100 + UNBONDING_LOCK_SECS
        ))
        .is_empty());
}

#[test]
fn suspected_link_is_review_only_with_reason_and_confidence() {
    let net = Net::new(2);
    let mut h = hound();
    let id = offender(&net, &mut h);
    h.watch_offender_wallets(
        id,
        wallets(),
        PenaltyStatus {
            jailed: true,
            frozen: true,
            unbonding_started_secs: vec![],
        },
    );
    let out = h.observe_movement(&mv("a1", "stake-wallet", "mystery", 10, 5));
    let flags: Vec<ReviewFlag> = out
        .iter()
        .filter_map(|x| match x.get() {
            HoundAdvice::SuspectedLink(f) => Some(f.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(flags.len(), 1);
    assert_eq!(flags[0].wallet, "mystery");
    assert_eq!(flags[0].confidence, Confidence::Low);
    assert!(flags[0].human_review_only);
    assert!(out.iter().all(|x| x.is_advisory_only()));
    assert_eq!(
        flags[0].reasons,
        vec![LinkReason::ReceivedFromKnownWallet {
            from: "stake-wallet".into(),
            transfers: 1
        }]
    );
    // Second transfer one way: medium.
    h.observe_movement(&mv("a2", "stake-wallet", "mystery", 10, 6));
    assert_eq!(h.review_flags()[0].confidence, Confidence::Medium);
    // Sends back: both ways, high.
    h.observe_movement(&mv("a3", "mystery", "reward-wallet", 3, 7));
    let f = h.review_flags();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].confidence, Confidence::High);
    assert_eq!(f[0].reasons.len(), 2);
    // Known wallets are never flagged as links to themselves.
    h.observe_movement(&mv("a4", "stake-wallet", "withdrawal-wallet", 3, 8));
    assert_eq!(h.review_flags().len(), 1);
}

fn crate_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Structural guarantee: the Guardian cannot move funds, slash or jail, because it has no
/// dependency path to the ledger, store, consensus or node, and its source names no mutating
/// ledger or penalty call.
#[test]
fn hound_has_no_path_to_mutate_ledger_or_penalties() {
    let manifest = std::fs::read_to_string(crate_dir().join("Cargo.toml")).unwrap();
    let deps: Vec<String> = manifest
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("methalox-"))
        .map(|l| l.split([' ', '=']).next().unwrap().to_string())
        .collect();
    assert_eq!(
        deps,
        vec!["methalox-bft".to_string(), "methalox-crypto".to_string()]
    );

    // Full workspace dependency closure of methalox-guardian from cargo metadata-free manifests.
    let crates = crate_dir().parent().unwrap().to_path_buf();
    let mut stack = vec!["methalox-guardian".to_string()];
    let mut seen = std::collections::BTreeSet::new();
    while let Some(c) = stack.pop() {
        if !seen.insert(c.clone()) {
            continue;
        }
        let m = std::fs::read_to_string(crates.join(&c).join("Cargo.toml")).unwrap();
        for l in m.lines().map(str::trim) {
            if l.starts_with("methalox-") {
                stack.push(l.split([' ', '=']).next().unwrap().to_string());
            }
        }
    }
    for forbidden in [
        "methalox-ledger",
        "methalox-store",
        "methalox-consensus",
        "methalox-node",
        "methalox-mempool",
        "methalox-spiritgraph",
    ] {
        assert!(!seen.contains(forbidden), "guardian reaches {forbidden}");
    }

    let mut files = Vec::new();
    rs_files(&crate_dir().join("src"), &mut files);
    assert!(!files.is_empty());
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        for bad in [
            "LedgerState",
            "apply_tx_effects",
            "apply_slash",
            "jail_and_freeze",
            "SlashRegistry",
            "get_balance_mut",
            "&mut StakeAccount",
        ] {
            assert!(!text.contains(bad), "{} names {bad}", f.display());
        }
    }
}

/// The hound only reads penalty state: a snapshot it is given is copied, and the chain's own
/// account is untouched by watching, alerting and flagging.
#[test]
fn watching_never_changes_the_stake_account() {
    use methalox_bft::penalty::StakeAccount;
    let net = Net::new(1);
    let mut h = hound();
    let id = offender(&net, &mut h);
    let mut acct = StakeAccount::new(1_000);
    acct.begin_unbond(400, 0).unwrap();
    acct.jail_and_freeze();
    let before = acct.clone();
    let snapshot = PenaltyStatus {
        jailed: acct.jailed,
        frozen: acct.frozen,
        unbonding_started_secs: acct.unbonding.iter().map(|u| u.started_at_secs).collect(),
    };
    h.watch_offender_wallets(id, wallets(), snapshot);
    let out = h.observe_movement(&mv("s1", "stake-wallet", "elsewhere", 100, 5));
    assert!(!out.is_empty());
    assert_eq!(acct, before);
}
// יְהֹוָה יִרְאֶה
