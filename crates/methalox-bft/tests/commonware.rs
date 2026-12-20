// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Stake-weighted Commonware Simplex adapter tests:
//! - Real async commonware_consensus::simplex::Engine (engine-hosted mode) under equal and uneven
//!   stakes, measuring latency and certificate size.
//! - Step-driven CommonwareEngine under uneven stakes, bad proposers, equivocation +
//!   nullify/finalize evidence (85/15 slash split), deterministic ML-DSA-44 WAL re-sign, and
//!   HostedEngine lifecycle.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use methalox_bft::evidence::{Misbehavior, SlashRegistry};
use methalox_bft::signer::{ConsensusSigner, SharedSigner, SignMode, Signer};
use methalox_bft::switch::SwitchRules;
use methalox_bft::wal::{VoteWal, WalError};
use methalox_bft::*;

struct TestBlocks;

impl BlockService for TestBlocks {
    fn build_block(&self, height: Height, round: Round) -> Vec<u8> {
        format!("cw-block h{} r{}", height.0, round.0).into_bytes()
    }
    fn validate_block(&self, _height: Height, payload: &[u8]) -> bool {
        !payload.starts_with(b"INVALID")
    }
}

fn cw_only_rules() -> SwitchRules {
    SwitchRules {
        primary: EngineId::COMMONWARE,
        backup: EngineId::MALACHITE,
        ..SwitchRules::standard()
    }
}

fn hosted_fixture(powers: &[u64], tag: &str) -> (Domain, ValidatorSet, Vec<SharedSigner>) {
    let dir = temp_dir(tag);
    let d = domain();
    let raw_signers: Vec<_> = (0..powers.len()).map(|_| test_signer()).collect();
    let set = ValidatorSet::new(
        raw_signers
            .iter()
            .zip(powers)
            .map(|(s, &p)| Validator::new(s.public_key().to_vec(), p))
            .collect(),
    )
    .unwrap();
    let shared: Vec<SharedSigner> = raw_signers
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            let wal = VoteWal::open(dir.join(format!("node{i}.wal")), &d).unwrap();
            SharedSigner::new(d.clone(), wal, Box::new(s))
        })
        .collect();
    (d, set, shared)
}

#[test]
fn hosted_simplex_equal_stakes_finalizes_and_measures() {
    let (d, set, signers) = hosted_fixture(&[1, 1, 1, 1], "cw-hosted-equal");
    let res = run_hosted_simulation(HostedSimConfig {
        domain: d.clone(),
        validators: set.clone(),
        signers,
        behaviors: vec![HostedNodeBehavior::Honest; 4],
        blocks: Arc::new(TestBlocks),
        start_height: Height(1),
        target_finalized_blocks: 10,
        link_latency: Duration::from_millis(50),
        max_sim: Duration::from_secs(60),
        seed: 42,
    });

    for (i, blocks) in res.finalized.iter().enumerate() {
        assert!(
            blocks.len() >= 10,
            "node {i} finalized only {} blocks",
            blocks.len()
        );
        for fb in blocks {
            assert_eq!(fb.certificate.engine, EngineId::COMMONWARE);
            fb.certificate.verify(&d, &set).unwrap();
        }
    }
    // No conflicting commits across nodes at any height.
    let mut by_height = std::collections::BTreeMap::new();
    for blocks in &res.finalized {
        for fb in blocks {
            if let Some(prev) = by_height.insert(fb.height.0, fb.block) {
                assert_eq!(prev, fb.block, "conflicting commit at height {}", fb.height);
            }
        }
    }
    let all_meas: Vec<_> = res.measurements.iter().flatten().collect();
    let avg_sim_ms = if all_meas.is_empty() {
        0.0
    } else {
        all_meas
            .iter()
            .map(|(_, dur, _)| dur.as_secs_f64() * 1000.0)
            .sum::<f64>()
            / all_meas.len() as f64
    };
    let min_cert = all_meas.iter().map(|(_, _, sz)| *sz).min().unwrap_or(0);
    let max_cert = all_meas.iter().map(|(_, _, sz)| *sz).max().unwrap_or(0);
    println!(
        "[measured] hosted Commonware Simplex (4 equal validators, 50ms link): >=10 blocks finalized, avg sim latency={avg_sim_ms:.1} ms, wall={:?}, cert={min_cert}..={max_cert} bytes",
        res.wall_elapsed
    );
}

#[test]
fn hosted_simplex_uneven_stakes_two_high_stake_nodes_finalize() {
    // [60, 20, 10, 10]: 2 nodes [60, 20] hold 80/100 > 2/3 stake.
    // Under Commonware's native equal-weight N3f1 (3 of 4), this would HALT.
    // Under our stake-weighted adapter, it MUST finalize.
    let (d, set, signers) = hosted_fixture(&[60, 20, 10, 10], "cw-hosted-uneven-go");
    let res = run_hosted_simulation(HostedSimConfig {
        domain: d.clone(),
        validators: set.clone(),
        signers,
        behaviors: vec![
            HostedNodeBehavior::Honest,
            HostedNodeBehavior::Honest,
            HostedNodeBehavior::Offline,
            HostedNodeBehavior::Offline,
        ],
        blocks: Arc::new(TestBlocks),
        start_height: Height(1),
        target_finalized_blocks: 5,
        link_latency: Duration::from_millis(20),
        max_sim: Duration::from_secs(60),
        seed: 7,
    });

    for (i, blocks) in res.finalized.iter().enumerate().take(2) {
        assert!(
            blocks.len() >= 5,
            "high-stake node {i} finalized only {} blocks (expected >= 5)",
            blocks.len()
        );
        for fb in blocks {
            assert_eq!(fb.certificate.engine, EngineId::COMMONWARE);
            assert_eq!(
                fb.certificate.signatures.len(),
                2,
                "certificate built from the 2 high-stake nodes (80% stake)"
            );
            fb.certificate.verify(&d, &set).unwrap();
        }
    }
    assert!(res.finalized[2].is_empty());
    assert!(res.finalized[3].is_empty());
    let cert_bytes = res.finalized[0][0].certificate.encoded_len();
    println!(
        "[measured] hosted Commonware Simplex uneven stakes [60,20,10,10] with [60,20] online (80%): {} blocks finalized, 2-signer cert={} bytes, wall={:?}",
        res.finalized[0].len(),
        cert_bytes,
        res.wall_elapsed
    );
}

#[test]
fn hosted_simplex_uneven_stakes_three_low_stake_nodes_halt_safely() {
    // [60, 20, 10, 10]: 3 nodes [20, 10, 10] hold 40/100 <= 2/3 stake.
    // Under Commonware's native equal-weight N3f1 (3 of 4), this would either finalize a bogus
    // certificate or panic in batcher::Verifier::try_construct.
    // Under our stake-weighted adapter, it MUST halt safely with 0 blocks finalized.
    let (d, set, signers) = hosted_fixture(&[60, 20, 10, 10], "cw-hosted-uneven-halt");
    let res = run_hosted_simulation(HostedSimConfig {
        domain: d,
        validators: set,
        signers,
        behaviors: vec![
            HostedNodeBehavior::Offline,
            HostedNodeBehavior::Honest,
            HostedNodeBehavior::Honest,
            HostedNodeBehavior::Honest,
        ],
        blocks: Arc::new(TestBlocks),
        start_height: Height(1),
        target_finalized_blocks: 1,
        link_latency: Duration::from_millis(20),
        max_sim: Duration::from_secs(10),
        seed: 9,
    });

    for (i, blocks) in res.finalized.iter().enumerate() {
        assert!(
            blocks.is_empty(),
            "node {i} finalized {} blocks with only 40% stake online!",
            blocks.len()
        );
    }
}

#[test]
fn stepped_commonware_uneven_stakes_quorum_outcomes() {
    // Case 1: [60, 20, 10, 10] with [60, 20] online (80% > 2/3) -> finalizes.
    let mut net_go = Net::new_weighted(
        &[Behavior::Honest; 4],
        &[60, 20, 10, 10],
        cw_only_rules(),
        "cw-step-uneven-go",
    );
    net_go.virtual_only = true;
    net_go.stall_checks = false;
    net_go.delay = Duration::from_millis(20);
    net_go.target_height = 6;
    net_go.nodes[2].online = false;
    net_go.nodes[3].online = false;
    net_go.start_all();
    net_go.run_until(Duration::from_secs(60));
    for i in 0..2 {
        assert_eq!(
            net_go.nodes[i].finalized.len(),
            6,
            "high-stake node {i} should finalize 6 blocks"
        );
        for fb in net_go.nodes[i].finalized.values() {
            assert_eq!(fb.certificate.engine, EngineId::COMMONWARE);
            assert_eq!(fb.certificate.signatures.len(), 2);
            fb.certificate.verify(&net_go.domain, &net_go.set).unwrap();
        }
    }
    net_go.assert_no_conflicting_commits();

    // Case 2: [60, 20, 10, 10] with [20, 10, 10] online (40% <= 2/3) -> halts safely.
    let mut net_halt = Net::new_weighted(
        &[Behavior::Honest; 4],
        &[60, 20, 10, 10],
        cw_only_rules(),
        "cw-step-uneven-halt",
    );
    net_halt.virtual_only = true;
    net_halt.stall_checks = false;
    net_halt.delay = Duration::from_millis(20);
    net_halt.target_height = 3;
    net_halt.nodes[0].online = false;
    net_halt.start_all();
    net_halt.run_until(Duration::from_secs(15));
    for n in &net_halt.nodes {
        assert!(
            n.finalized.is_empty(),
            "node {} finalized with only 40% stake!",
            n.index
        );
    }
}

#[test]
fn stepped_commonware_rejects_invalid_proposal_and_commits_next_view() {
    let mut net = Net::new(
        &[
            Behavior::BadProposer,
            Behavior::Honest,
            Behavior::Honest,
            Behavior::Honest,
        ],
        cw_only_rules(),
        "cw-bad-proposer",
    );
    net.virtual_only = true;
    net.stall_checks = false;
    net.delay = Duration::from_millis(20);
    net.target_height = 8;
    net.start_all();
    net.run_until(Duration::from_secs(120));
    for n in &net.nodes {
        assert_eq!(n.finalized.len(), 8, "node {}", n.index);
        for fb in n.finalized.values() {
            assert!(
                !fb.payload.starts_with(b"INVALID"),
                "invalid block must never finalize"
            );
            fb.certificate.verify(&net.domain, &net.set).unwrap();
        }
    }
    net.assert_no_conflicting_commits();
}

#[test]
fn stepped_commonware_detects_equivocation_and_nullify_finalize_and_slashes_85_15() {
    let d = domain();
    let signers: Vec<_> = (0..4).map(|_| test_signer()).collect();
    let set = ValidatorSet::new(
        signers
            .iter()
            .map(|s| Validator::new(s.public_key().to_vec(), 100))
            .collect(),
    )
    .unwrap();
    let dir = temp_dir("cw-evidence");
    let wal = VoteWal::open(dir.join("host.wal"), &d).unwrap();
    let mut host = TestHost {
        domain: d.clone(),
        signer: test_signer(),
        wal,
        behavior: Behavior::Honest,
        conflicting: vec![],
        refused: 0,
    };
    let mut engine = CommonwareEngine::new(d.clone(), signers[0].validator_id(), fast_commonware());
    let _ = engine.start_height(
        &mut host,
        HeightStart {
            height: Height(1),
            validators: set.clone(),
        },
    );

    let culprit = &signers[1];
    let mk = |kind: VoteKind, round: u32, block: Option<BlockId>| {
        let vote = Vote {
            engine: EngineId::COMMONWARE,
            kind,
            height: Height(1),
            round: Round(round),
            block,
            validator: culprit.validator_id(),
        };
        let sig = culprit.sign_deterministic(&vote.signing_bytes(&d));
        EngineMessage::new(
            EngineId::COMMONWARE,
            SignedVote {
                vote,
                signature: sig,
            },
        )
    };

    // 1. Conflicting Notarize votes in view 0 -> Equivocation.
    let _ = engine.on_message(
        &mut host,
        &mk(VoteKind::Notarize, 0, Some(BlockId([1; 32]))),
    );
    let out1 = engine.on_message(
        &mut host,
        &mk(VoteKind::Notarize, 0, Some(BlockId([2; 32]))),
    );
    let eq = out1
        .into_iter()
        .find_map(|o| match o {
            EngineOutput::Evidence(m @ Misbehavior::Equivocation(_)) => Some(m),
            _ => None,
        })
        .expect("conflicting Notarize must emit Equivocation evidence");

    // 2. Nullify + Finalize in view 1 -> NullifyAndFinalize.
    let _ = engine.on_message(&mut host, &mk(VoteKind::Nullify, 1, None));
    let out2 = engine.on_message(
        &mut host,
        &mk(VoteKind::Finalize, 1, Some(BlockId([3; 32]))),
    );
    let nf = out2
        .into_iter()
        .find_map(|o| match o {
            EngineOutput::Evidence(m @ Misbehavior::NullifyAndFinalize(_)) => Some(m),
            _ => None,
        })
        .expect("Nullify + Finalize in same view must emit NullifyAndFinalize evidence");

    // Verify both through SlashRegistry with 85/15 split.
    let mut reg = SlashRegistry::default();
    let (who1, res1) = reg.process(&d, &set, &eq, 1_000, 100).unwrap();
    assert_eq!(who1, culprit.validator_id());
    assert_eq!(res1.split.treasury, 85);
    assert_eq!(res1.split.reporter, 15);
    assert_eq!(res1.stake_after, 900);

    let (who2, res2) = reg.process(&d, &set, &nf, res1.stake_after, 100).unwrap();
    assert_eq!(who2, culprit.validator_id());
    assert_eq!(res2.split.treasury, 85);
    assert_eq!(res2.split.reporter, 15);
    assert_eq!(res2.stake_after, 800);
}

#[test]
fn deterministic_wal_resign_and_hosted_engine_lifecycle() {
    let dir = temp_dir("cw-wal-hosted");
    let wal_path = dir.join("node.wal");
    let d = domain();
    let s = test_signer();
    let pk = s.public_key().to_vec();
    let vid = s.validator_id();
    let set = ValidatorSet::new(vec![Validator::new(pk, 10)]).unwrap();

    let vote = Vote {
        engine: EngineId::COMMONWARE,
        kind: VoteKind::Notarize,
        height: Height(7),
        round: Round(0),
        block: Some(BlockId([0xAB; 32])),
        validator: vid,
    };

    // Deterministic sign + identical re-sign through SharedSigner + VoteWal.
    let wal = VoteWal::open(&wal_path, &d).unwrap();
    let shared = SharedSigner::new(d.clone(), wal, Box::new(s));
    let sig1 = shared.sign_vote(&vote, SignMode::Deterministic).unwrap();
    let sig2 = shared.sign_vote(&vote, SignMode::Deterministic).unwrap();
    assert_eq!(sig1, sig2, "identical re-sign must return exact same bytes");

    // Conflicting vote for the same slot is refused.
    let mut bad = vote.clone();
    bad.block = Some(BlockId([0xCD; 32]));
    assert!(matches!(
        shared.sign_vote(&bad, SignMode::Deterministic),
        Err(WalError::DoubleSign { .. })
    ));

    // HostedEngine trait via EngineMode::Hosted launches and halts cleanly.
    let (tx, _rx) = std::sync::mpsc::channel();
    let mut hosted = CommonwareHostedEngine::new(CommonwareHostedConfig::default());
    assert_eq!(hosted.engine_id(), EngineId::COMMONWARE);
    hosted
        .launch(HostedContext {
            start: HeightStart {
                height: Height(1),
                validators: set,
            },
            domain: d,
            signer: shared,
            blocks: Arc::new(TestBlocks),
            outputs: tx,
        })
        .unwrap();
    let mut mode = EngineMode::Hosted(Box::new(hosted));
    assert_eq!(mode.engine_id(), EngineId::COMMONWARE);
    mode.halt();
}
// יְהֹוָה יִרְאֶה
