// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Engine switch: certificate accept/reject, stall auto-proposal, cooldown (and its stall
//! exception), uneven-stake switch quorums, and the real end-to-end path
//! Malachite <-> Commonware, including a node crash and restart during the switch.

mod common;

use std::time::Duration;

use common::*;
use methalox_bft::signer::Signer;
use methalox_bft::switch::*;
use methalox_bft::*;

fn std_rules() -> SwitchRules {
    SwitchRules::standard()
}

struct Fixture {
    d: Domain,
    set: ValidatorSet,
    signers: Vec<methalox_bft::signer::MlDsaValidatorSigner>,
}

fn fixture() -> Fixture {
    let signers: Vec<_> = (0..4).map(|_| test_signer()).collect();
    let set = ValidatorSet::new(
        signers
            .iter()
            .map(|s| Validator::new(s.public_key().to_vec(), 1))
            .collect(),
    )
    .unwrap();
    Fixture {
        d: domain(),
        set,
        signers,
    }
}

fn stall_proposal(state: &SwitchState, chain: &ChainView) -> SwitchProposal {
    StallMonitor { rules: std_rules() }
        .poll(
            state,
            chain,
            chain.last_finalized_time_secs + STALL_TIMEOUT_SECS,
        )
        .unwrap()
}

fn certify(f: &Fixture, p: &SwitchProposal, n: usize) -> SwitchCertificate {
    SwitchCertificate {
        proposal: p.clone(),
        signatures: f.signers[..n]
            .iter()
            .map(|s| SwitchSignature {
                validator: s.validator_id(),
                signature: s.sign(&p.signing_bytes(&f.d)),
            })
            .collect(),
    }
}

#[test]
fn stall_monitor_proposes_only_after_600_seconds() {
    let state = SwitchState::genesis(&std_rules());
    let chain = ChainView {
        last_finalized_height: Height(20),
        last_finalized_time_secs: 1_000,
    };
    let mon = StallMonitor { rules: std_rules() };
    assert!(mon.poll(&state, &chain, 1_599).is_none());
    let p = mon.poll(&state, &chain, 1_600).unwrap();
    assert_eq!(p.activation_height, Height(21));
    assert_eq!(p.to, EngineId::COMMONWARE);
    // Canonical: every node builds the same proposal whenever it polls.
    assert_eq!(mon.poll(&state, &chain, 1_900).unwrap(), p);
    assert!(state.should_sign(&p, &std_rules(), &chain, 1_599).is_err());
    assert!(state.should_sign(&p, &std_rules(), &chain, 1_600).is_ok());
    // A node that polls late, or returns after an outage, can still sign the canonical proposal.
    assert!(state
        .should_sign(&p, &std_rules(), &chain, 1_600 + 3 * 3_600)
        .is_ok());
}

#[test]
fn switch_certificate_accept_and_reject() {
    let f = fixture();
    let rules = std_rules();
    let state = SwitchState::genesis(&rules);
    let chain = ChainView {
        last_finalized_height: Height(20),
        last_finalized_time_secs: 1_000,
    };
    let p = stall_proposal(&state, &chain);
    // More than 2/3 of stake: 3 of 4.
    assert_eq!(
        state.verify_certificate(&certify(&f, &p, 3), &f.d, &f.set, &rules, &chain),
        Ok(())
    );
    // Exactly 2 of 4 is not more than 2/3.
    assert!(matches!(
        state.verify_certificate(&certify(&f, &p, 2), &f.d, &f.set, &rules, &chain),
        Err(SwitchError::NotEnoughPower { .. })
    ));
    // Wrong height: not the stalled height.
    let mut wrong = p.clone();
    wrong.activation_height = Height(25);
    assert_eq!(
        state.verify_certificate(&certify(&f, &wrong, 4), &f.d, &f.set, &rules, &chain),
        Err(SwitchError::WrongHeight)
    );
    // A height that is already finalized.
    let later = ChainView {
        last_finalized_height: Height(21),
        last_finalized_time_secs: 1_500,
    };
    assert!(state
        .verify_certificate(&certify(&f, &p, 4), &f.d, &f.set, &rules, &later)
        .is_err());
    // Not stalled long enough.
    let mut early = p.clone();
    early.proposed_at_secs = 1_599;
    assert_eq!(
        state.verify_certificate(&certify(&f, &early, 4), &f.d, &f.set, &rules, &chain),
        Err(SwitchError::NotStalled)
    );
    // Replay of an old sequence, a tampered signature, an unknown target.
    let mut seq = p.clone();
    seq.sequence = 1;
    assert!(matches!(
        state.verify_certificate(&certify(&f, &seq, 4), &f.d, &f.set, &rules, &chain),
        Err(SwitchError::WrongSequence { .. })
    ));
    let mut bad = certify(&f, &p, 3);
    bad.signatures[0].signature[3] ^= 1;
    assert!(matches!(
        state.verify_certificate(&bad, &f.d, &f.set, &rules, &chain),
        Err(SwitchError::BadSignature(_))
    ));
    let mut target = p.clone();
    target.to = EngineId(77);
    assert_eq!(
        state.verify_certificate(&certify(&f, &target, 4), &f.d, &f.set, &rules, &chain),
        Err(SwitchError::BadTarget)
    );
    // A certificate signed for another chain does not verify here.
    let other = Domain::new("some-other-chain");
    let foreign = SwitchCertificate {
        proposal: p.clone(),
        signatures: f
            .signers
            .iter()
            .map(|s| SwitchSignature {
                validator: s.validator_id(),
                signature: s.sign(&p.signing_bytes(&other)),
            })
            .collect(),
    };
    assert!(state
        .verify_certificate(&foreign, &f.d, &f.set, &rules, &chain)
        .is_err());
}

#[test]
fn switch_back_respects_cooldown_unless_stalled() {
    let f = fixture();
    let rules = std_rules();
    let mut state = SwitchState::genesis(&rules);
    let chain = ChainView {
        last_finalized_height: Height(20),
        last_finalized_time_secs: 1_000,
    };
    let p = stall_proposal(&state, &chain);
    state
        .accept(certify(&f, &p, 3), &f.d, &f.set, &rules, &chain)
        .unwrap();
    assert_eq!(state.engine_for(Height(20)), EngineId::MALACHITE);
    assert_eq!(state.engine_for(Height(21)), EngineId::COMMONWARE);
    assert_eq!(
        state.activate_if_due(Height(21)),
        Some(EngineId::COMMONWARE)
    );
    let switched_at = p.proposed_at_secs; // 1_600
    let live = ChainView {
        last_finalized_height: Height(40),
        last_finalized_time_secs: switched_at + 100,
    };
    let back = |at: u64| SwitchProposal {
        sequence: 1,
        from: EngineId::COMMONWARE,
        to: EngineId::MALACHITE,
        reason: SwitchReason::ReturnToPrimary,
        activation_height: Height(51),
        last_finalized_height: Height(40),
        last_finalized_time_secs: switched_at + 100,
        proposed_at_secs: at,
    };
    // Before the cooldown: refused.
    let early = back(switched_at + SWITCH_COOLDOWN_SECS - 1);
    assert!(matches!(
        state.verify_certificate(&certify(&f, &early, 4), &f.d, &f.set, &rules, &live),
        Err(SwitchError::Cooldown { remaining_secs: 1 })
    ));
    // After it: accepted.
    let ok = back(switched_at + SWITCH_COOLDOWN_SECS);
    assert_eq!(
        state.verify_certificate(&certify(&f, &ok, 4), &f.d, &f.set, &rules, &live),
        Ok(())
    );
    // Too little notice for a planned return.
    let mut short = ok.clone();
    short.activation_height = Height(45);
    assert_eq!(
        state.verify_certificate(&certify(&f, &short, 4), &f.d, &f.set, &rules, &live),
        Err(SwitchError::WrongHeight)
    );
    // Within the cooldown, a stall of the new engine still allows a switch.
    let stalled = ChainView {
        last_finalized_height: Height(40),
        last_finalized_time_secs: switched_at + 100,
    };
    let sp = StallMonitor {
        rules: rules.clone(),
    }
    .poll(&state, &stalled, switched_at + 700)
    .unwrap();
    assert!(sp.proposed_at_secs < switched_at + SWITCH_COOLDOWN_SECS);
    assert_eq!(sp.to, EngineId::MALACHITE);
    assert_eq!(
        state.verify_certificate(&certify(&f, &sp, 3), &f.d, &f.set, &rules, &stalled),
        Ok(())
    );
    // Persisted state round-trips.
    assert_eq!(SwitchState::decode(&state.encode()).unwrap(), state);
}

/// End to end on 4 validators: Malachite commits, then stops making progress (its messages are
/// dropped, simulating an engine fault). After 600 s every node proposes the same stall switch,
/// signatures from more than 2/3 form a certificate, all nodes flip to the Commonware engine at the
/// stalled height, one node crashes right after signing and restarts from disk, the Commonware engine
/// commits, then after the 1-hour cooldown a planned return brings all nodes back to Malachite at
/// one height, and Malachite commits again. No height ever gets two different blocks.
#[test]
fn switch_malachite_to_commonware_and_back_end_to_end_with_a_crash() {
    let mut net = Net::new(&[Behavior::Honest; 4], std_rules(), "e2e");
    net.switching = true;
    net.virtual_only = true;
    net.target_height = 3;
    net.start_all();
    net.run_until(Duration::from_secs(60));
    assert!(net.nodes.iter().all(|n| n.finalized.len() == 3));

    // Malachite stops making progress at height 4.
    net.frozen_engine = Some(EngineId::MALACHITE);
    net.target_height = 8;
    for i in 0..4 {
        net.restart_height(i);
    }
    // Crash node 3 shortly after the stall switch becomes possible (it may already have signed).
    let stall_at = net.nodes[0].final_time[&3] + Duration::from_secs(STALL_TIMEOUT_SECS);
    net.run_until(stall_at + Duration::from_secs(5));
    net.crash(3);
    net.run_until(stall_at + Duration::from_secs(60));
    net.restart(3);
    net.run_until(stall_at + Duration::from_secs(600));
    for n in &net.nodes {
        assert!(
            n.finalized.len() >= 6,
            "node {} after switch: {:?}",
            n.index,
            n.finalized.keys()
        );
        assert_eq!(n.switch.current, EngineId::COMMONWARE, "node {}", n.index);
        assert_eq!(
            n.finalized[&4].certificate.engine,
            EngineId::COMMONWARE,
            "the stalled height is decided by the new engine"
        );
        assert_eq!(n.finalized[&3].certificate.engine, EngineId::MALACHITE);
    }
    let stall_switch_heights: Vec<_> = net.nodes.iter().map(|n| n.switch.sequence).collect();
    assert!(stall_switch_heights.iter().all(|s| *s == 1));
    println!("[measured] stall switch: all 4 nodes on the Commonware engine from height 4; node 3 crashed and restarted during the switch");

    // A planned return proposed before the 1-hour cooldown gets no signatures.
    // The chain is held at its target; keep processing switch messages anyway.
    net.stop_when_done = false;
    net.stall_checks = false;
    let early = net.propose_return(0, RETURN_NOTICE_BLOCKS);
    let t0 = net.now();
    net.run_until(t0 + Duration::from_secs(5));
    assert!(
        net.nodes
            .iter()
            .all(|n| n.switch.pending.is_none() && n.switch.current == EngineId::COMMONWARE),
        "early return refused: {:?}",
        early.proposed_at_secs
    );

    // Planned return after the cooldown.
    net.frozen_engine = None;
    net.target_height = 30;
    let switched_at = net.nodes[0].switch.last_switch_time_secs.unwrap();
    let until = Duration::from_secs(switched_at + SWITCH_COOLDOWN_SECS + 1);
    net.target_height = net.nodes[0].finalized.len() as u64; // hold here, idle until the cooldown passes
    net.stall_checks = false;
    net.run_until(until);
    net.idle_until(until);
    // Propose the return while the chain is idle so every node signs and accepts the
    // certificate before the notice period runs out, then let blocks flow again.
    let p = net.propose_return(0, RETURN_NOTICE_BLOCKS);
    let now = net.now();
    net.run_until(now + Duration::from_secs(5));
    assert!(
        net.nodes.iter().all(|n| n.switch.pending.is_some()),
        "all nodes hold the return certificate"
    );
    net.stop_when_done = true;
    net.stall_checks = true;
    net.target_height = 30;
    for i in 0..4 {
        net.restart_height(i);
    }
    net.run_until(now + Duration::from_secs(600));
    for n in &net.nodes {
        assert_eq!(
            n.finalized.len(),
            30,
            "node {}: {:?}",
            n.index,
            n.finalized.keys()
        );
        assert_eq!(n.switch.current, EngineId::MALACHITE, "node {}", n.index);
        let h = p.activation_height.0;
        assert_eq!(
            n.finalized[&(h - 1)].certificate.engine,
            EngineId::COMMONWARE
        );
        assert_eq!(
            n.finalized[&h].certificate.engine,
            EngineId::MALACHITE,
            "every node flips at the same height"
        );
    }
    net.assert_no_conflicting_commits();
    println!(
        "[measured] planned return: all 4 nodes back on Malachite at height {}",
        p.activation_height.0
    );
}
#[test]
fn switch_certificate_respects_uneven_stakes() {
    let signers: Vec<_> = (0..4).map(|_| test_signer()).collect();
    let powers = [60u64, 20, 10, 10];
    let set = ValidatorSet::new(
        signers
            .iter()
            .zip(powers)
            .map(|(s, p)| Validator::new(s.public_key().to_vec(), p))
            .collect(),
    )
    .unwrap();
    let d = domain();
    let state = SwitchState::genesis(&std_rules());
    let chain = ChainView {
        last_finalized_height: Height(10),
        last_finalized_time_secs: 500,
    };
    let p = stall_proposal(&state, &chain);

    // 3 low-stake nodes [20, 10, 10] = 40/100 <= 2/3: MUST be rejected even though 3/4 signed.
    let low_cert = SwitchCertificate {
        proposal: p.clone(),
        signatures: signers[1..4]
            .iter()
            .map(|s| SwitchSignature {
                validator: s.validator_id(),
                signature: s.sign(&p.signing_bytes(&d)),
            })
            .collect(),
    };
    let rules = std_rules();
    assert!(matches!(
        state.verify_certificate(&low_cert, &d, &set, &rules, &chain),
        Err(SwitchError::NotEnoughPower {
            signed: 40,
            total: 100
        })
    ));

    // 2 high-stake nodes [60, 20] = 80/100 > 2/3: MUST be accepted even though only 2/4 signed.
    let high_cert = SwitchCertificate {
        proposal: p.clone(),
        signatures: signers[0..2]
            .iter()
            .map(|s| SwitchSignature {
                validator: s.validator_id(),
                signature: s.sign(&p.signing_bytes(&d)),
            })
            .collect(),
    };
    state
        .verify_certificate(&high_cert, &d, &set, &rules, &chain)
        .unwrap();
}

#[test]
fn end_to_end_backup_stall_bypasses_3600s_cooldown() {
    let mut net = Net::new(&[Behavior::Honest; 4], std_rules(), "switch-cw-stall-back");
    net.switching = true;
    net.virtual_only = true;
    net.delay = Duration::from_millis(20);
    net.target_height = 5;
    net.start_all();
    net.run_until(Duration::from_secs(60));
    for n in &net.nodes {
        assert_eq!(n.finalized.len(), 5);
        assert_eq!(n.switch.current, EngineId::MALACHITE);
    }

    // Freeze Malachite -> 600s stall -> switch to Commonware at height 6.
    net.frozen_engine = Some(EngineId::MALACHITE);
    net.target_height = 10;
    for i in 0..4 {
        net.restart_height(i);
    }
    let now = net.now();
    net.run_until(now + Duration::from_secs(STALL_TIMEOUT_SECS + 120));
    for n in &net.nodes {
        assert_eq!(n.finalized.len(), 10, "node {} on Commonware", n.index);
        assert_eq!(n.switch.current, EngineId::COMMONWARE);
        assert_eq!(n.finalized[&5].certificate.engine, EngineId::MALACHITE);
        assert_eq!(n.finalized[&6].certificate.engine, EngineId::COMMONWARE);
    }

    // Immediately freeze Commonware (well inside the 3600s cooldown!) -> 600s stall MUST
    // bypass the cooldown and switch back to Malachite at height 11.
    let switched_to_cw_at = net.nodes[0].switch.last_switch_time_secs.unwrap();
    net.frozen_engine = Some(EngineId::COMMONWARE);
    net.target_height = 15;
    for i in 0..4 {
        net.restart_height(i);
    }
    let now2 = net.now();
    net.run_until(now2 + Duration::from_secs(STALL_TIMEOUT_SECS + 120));
    let switched_back_at = net.nodes[0].switch.last_switch_time_secs.unwrap();
    assert!(
        switched_back_at - switched_to_cw_at < SWITCH_COOLDOWN_SECS,
        "stall switch back happened inside the 3600s cooldown ({} s)",
        switched_back_at - switched_to_cw_at
    );
    for n in &net.nodes {
        assert_eq!(n.finalized.len(), 15, "node {} back on Malachite", n.index);
        assert_eq!(n.switch.current, EngineId::MALACHITE);
        assert_eq!(n.finalized[&10].certificate.engine, EngineId::COMMONWARE);
        assert_eq!(n.finalized[&11].certificate.engine, EngineId::MALACHITE);
    }
    net.assert_no_conflicting_commits();
    println!(
        "[measured] backup stall bypassed 3600s cooldown after {} s: all 4 nodes back on Malachite at height 11",
        switched_back_at - switched_to_cw_at
    );
}
// יְהֹוָה יִרְאֶה
