// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Phase 1 gate tests reachable in this milestone (docs/PHASED_PLAN.md, Phase 1), on the
//! Malachite adapter through the engine-neutral interface. TEST-ONLY keys.

mod common;

use std::time::Duration;

use common::*;
use methalox_bft::certificate::*;
use methalox_bft::evidence::*;
use methalox_bft::switch::SwitchRules;
use methalox_bft::*;
use proptest::prelude::*;

use Behavior::*;

fn rules() -> SwitchRules {
    SwitchRules::standard()
}

fn print_latency(net: &Net, heights: u64) {
    for h in 1..=heights {
        let start = net
            .honest()
            .filter_map(|n| n.height_started.get(&h))
            .min()
            .copied()
            .unwrap();
        let end = net.honest().map(|n| n.final_time[&h]).max().unwrap();
        let fb = &net.honest().next().unwrap().finalized[&h];
        println!(
            "  height {h}: round {} | first honest start -> all honest finalized {:.3} ms | certificate {} signatures, {} bytes",
            fb.certificate.round.0,
            (end - start).as_secs_f64() * 1e3,
            fb.certificate.signatures.len(),
            fb.certificate.encoded_len()
        );
    }
}

#[test]
fn bft_four_validators_commit_with_one_byzantine() {
    let mut net = Net::new(&[Honest, Honest, Honest, Equivocator], rules(), "byz");
    net.target_height = 6;
    net.start_all();
    net.run_until(Duration::from_secs(300));
    for n in net.honest() {
        assert_eq!(
            n.finalized.len(),
            6,
            "node {} finalized {:?}",
            n.index,
            n.finalized.keys()
        );
    }
    net.assert_no_conflicting_commits();
}

#[test]
fn invalid_block_is_never_committed() {
    // Validator with the bad proposer role proposes invalid payloads; honest nodes vote nil and
    // the chain moves on in a later round with a valid block.
    let mut net = Net::new(&[Honest, Honest, Honest, BadProposer], rules(), "invalid");
    net.target_height = 8;
    net.start_all();
    net.run_until(Duration::from_secs(300));
    for n in net.honest() {
        assert_eq!(n.finalized.len(), 8);
        for fb in n.finalized.values() {
            assert!(
                !fb.payload.starts_with(b"INVALID"),
                "an invalid block was finalized"
            );
        }
    }
    let later_rounds = net
        .honest()
        .next()
        .unwrap()
        .finalized
        .values()
        .filter(|f| f.certificate.round.0 > 0)
        .count();
    assert!(
        later_rounds > 0,
        "the bad proposer's heights should need a later round"
    );
    net.assert_no_conflicting_commits();
}

#[test]
fn bft_halts_safely_below_two_thirds_online() {
    let mut net = Net::new(&[Honest; 4], rules(), "halt");
    net.nodes[2].online = false;
    net.nodes[3].online = false;
    net.target_height = 3;
    net.start_all();
    net.run_until(Duration::from_secs(60));
    for n in &net.nodes {
        assert!(n.finalized.is_empty(), "committed with 2 of 4 online");
    }
    println!("[measured] 2 of 4 online for 60 s of clock: 0 commits (halted, no fork)");
}

#[test]
fn bft_resumes_after_partition_heals() {
    let mut net = Net::new(&[Honest; 4], rules(), "partition");
    net.target_height = 5;
    // Split 2 / 2 from the start: neither side has more than 2/3 of stake.
    net.partition = Some(vec![0, 0, 1, 1]);
    net.start_all();
    net.run_until(Duration::from_secs(30));
    for n in &net.nodes {
        assert!(n.finalized.is_empty(), "progress during a 2/2 partition");
    }
    net.partition = None;
    let t1 = net.now();
    net.run_until(t1 + Duration::from_secs(300));
    for n in &net.nodes {
        assert_eq!(
            n.finalized.len(),
            5,
            "node {} did not resume: {:?}",
            n.index,
            n.finalized.keys()
        );
    }
    let resumed_after = net.nodes.iter().map(|n| n.final_time[&1]).max().unwrap() - t1;
    println!("[measured] partition healed: height 1 finalized {:.3} s after the heal (clock incl. skipped timeouts)", resumed_after.as_secs_f64());
    net.assert_no_conflicting_commits();
}

#[test]
fn equivocation_evidence_is_detected_and_slashable() {
    let mut net = Net::new(&[Honest, Honest, Honest, Equivocator], rules(), "evidence");
    net.target_height = 4;
    net.start_all();
    net.run_until(Duration::from_secs(300));
    let byz = net.nodes[3].host.signer_id();
    let mut registry = SlashRegistry::default();
    let mut slashed_once = 0;
    for n in net.honest() {
        assert!(!n.evidence.is_empty(), "node {} saw no evidence", n.index);
        for e in &n.evidence {
            assert_eq!(e.verify(&net.domain, &net.set), Ok(byz));
            match registry.process(&net.domain, &net.set, e, 1_000_000, 100_000) {
                Ok((who, out)) => {
                    assert_eq!(who, byz);
                    assert_eq!(out.split.treasury, 85_000);
                    assert_eq!(out.split.reporter, 15_000);
                    assert_eq!(
                        out.stake_after + out.split.treasury + out.split.reporter,
                        1_000_000
                    );
                    slashed_once += 1;
                }
                Err(EvidenceError::AlreadySlashed) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
    }
    assert!(slashed_once > 0);
    // Tampered evidence is rejected.
    let Misbehavior::Equivocation(orig) = net.nodes[0].evidence[0].clone() else {
        panic!("expected equivocation")
    };
    let mut bad = orig.clone();
    bad.second.signature[10] ^= 1;
    assert_eq!(
        bad.verify(&net.domain, &net.set),
        Err(EvidenceError::BadSignature)
    );
    let mut same = orig.clone();
    same.second = same.first.clone();
    assert_eq!(
        same.verify(&net.domain, &net.set),
        Err(EvidenceError::SameBlock)
    );
    println!(
        "[measured] {} distinct offences slashed once each; duplicates refused",
        slashed_once
    );
}

#[test]
fn commit_certificate_size_within_budget() {
    let mut net = Net::new(&[Honest; 4], rules(), "certsize");
    net.target_height = 1;
    net.start_all();
    net.run_until(Duration::from_secs(60));
    let fb = net.nodes[0].finalized[&1].clone();
    let mut three = fb.certificate.clone();
    three.signatures.truncate(3);
    assert!(three.verify(&net.domain, &net.set).is_ok());
    assert_eq!(
        three.encoded_len(),
        CERTIFICATE_HEADER_BYTES + 3 * CERTIFICATE_ENTRY_BYTES
    );
    assert_eq!(three.encoded_len(), 7_369);
    assert_eq!(CommitCertificate::decode(&three.encode()).unwrap(), three);
    let mut two = three.clone();
    two.signatures.truncate(2);
    assert!(matches!(
        two.verify(&net.domain, &net.set),
        Err(CertificateError::NotEnoughPower { .. })
    ));
    let mut flipped = three.clone();
    flipped.signatures[0].signature[5] ^= 1;
    assert!(matches!(
        flipped.verify(&net.domain, &net.set),
        Err(CertificateError::BadSignature(_))
    ));
    let mut wrong_engine = three.clone();
    wrong_engine.engine = EngineId::COMMONWARE;
    assert!(
        wrong_engine.verify(&net.domain, &net.set).is_err(),
        "a Malachite certificate must not verify as another engine's"
    );
    let mut enc = three.encode();
    enc.push(0);
    assert!(CommitCertificate::decode(&enc).is_err());
    let largest = CERTIFICATE_HEADER_BYTES + MAX_VALIDATORS * CERTIFICATE_ENTRY_BYTES;
    assert!(largest <= CERTIFICATE_BUDGET_BYTES);
    println!("[measured] certificate with 3 ML-DSA-44 signatures: {} bytes; largest with {} validators: {} bytes; budget {} bytes", three.encoded_len(), MAX_VALIDATORS, largest, CERTIFICATE_BUDGET_BYTES);
}

#[test]
fn finality_latency_measured() {
    // Records, does not promise. In process; clock = compute time plus skipped waits.
    for (label, delay) in [
        ("no modeled delay", 0u64),
        ("modeled 50 ms one-way delay", 50),
    ] {
        let mut net = Net::new(&[Honest; 4], rules(), "latency");
        net.delay = Duration::from_millis(delay);
        net.target_height = 10;
        net.start_all();
        net.run_until(Duration::from_secs(300));
        println!("[measured] 4 honest validators, Malachite adapter, {label}:");
        print_latency(&net, 10);
        net.assert_no_conflicting_commits();
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, .. ProptestConfig::default() })]
    #[test]
    fn bft_no_conflicting_commits_property(seed in any::<u64>(), byz in 0usize..4, jitter in 0u64..200, drop in 0u64..15) {
        let mut behaviors = [Honest; 4];
        behaviors[byz] = Equivocator;
        let mut net = Net::new(&behaviors, rules(), "prop");
        net.seed(seed);
        net.jitter_ms = jitter;
        net.drop_percent = drop;
        net.target_height = 3;
        net.start_all();
        net.run_until(Duration::from_secs(120));
        net.assert_no_conflicting_commits();
    }
}
// יְהֹוָה יִרְאֶה
