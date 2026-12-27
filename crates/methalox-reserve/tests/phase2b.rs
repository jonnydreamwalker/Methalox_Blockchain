// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.
// Licensed under BUSL-1.1. See LICENSE and NOTICE in the repository root.

use methalox_reserve::{
    compute_legacy_transfer_fee, compute_transfer_fee, compute_transfer_fee_at_height,
    integer_median, is_small_transfer, mul_bps_floor, split_fee, ChangeEvent,
    CowitnessPayoutReceipt, FeeFloorConfig, FeeParityConfig, FeeSplit, GovernedReserveConfig,
    NoticeConfig, OverflowTarget, PaidCowitnessConfig, ParityTracker, ReserveConfig, ReserveError,
    ReservePolicy, ReserveState, COWITNESS_RECEIPT_VERSION, LEGACY_TX_FEE_BPS,
    RESERVE_CONFIG_VERSION, SPEC_NOTICE_BLOCKS,
};
use proptest::prelude::*;

/// Example parameterized test configuration. All economic values are `[OPEN]` parameters
/// supplied explicitly by the caller; `paid_cowitness` defaults to OFF.
fn sample_config() -> ReserveConfig {
    ReserveConfig {
        version: RESERVE_CONFIG_VERSION,
        activation_height: 1_000,
        legacy_tx_fee_bps: LEGACY_TX_FEE_BPS,
        fee_floor: FeeFloorConfig {
            tx_fee_bps: 10, // 0.1%
            min_fee: 50,
            small_transfer_threshold: Some(50_000),
        },
        fee_split: FeeSplit {
            validator_bps: 4_500,
            founder_bps: 4_400,
            burn_bps: 500,
            reserve_bps: 500,
            paid_cowitness_bps: 100,
        },
        reserve_policy: ReservePolicy {
            reserve_cap: 1_000,
            overflow_target: OverflowTarget::Burn,
            remainder_target: OverflowTarget::Validators,
        },
        paid_cowitness: PaidCowitnessConfig::default(), // OFF by default
        parity: FeeParityConfig {
            window_len: 5,
            floor: 100,
            ceiling: 1_000,
            max_step_per_epoch: 50,
            max_step_bps_per_epoch: None,
        },
        notice: NoticeConfig::spec_default(),
    }
}

#[test]
fn fee_floor_applies_to_small_transfers() {
    let cfg = sample_config();
    // Zero and exempt transfers pay 0.
    assert_eq!(compute_transfer_fee(0, &cfg.fee_floor, false).unwrap(), 0);
    assert_eq!(compute_transfer_fee(250, &cfg.fee_floor, true).unwrap(), 0);
    assert!(!is_small_transfer(0, &cfg.fee_floor).unwrap());

    // Under legacy rule (0.1%, no floor), transfers below 1,000 pay 0.
    assert_eq!(
        compute_legacy_transfer_fee(999, LEGACY_TX_FEE_BPS, false).unwrap(),
        0
    );

    // Under Phase 2b floor rule, small transfers pay min_fee = 50.
    assert!(is_small_transfer(1, &cfg.fee_floor).unwrap());
    assert!(is_small_transfer(999, &cfg.fee_floor).unwrap());
    assert!(is_small_transfer(49_999, &cfg.fee_floor).unwrap());
    assert_eq!(compute_transfer_fee(1, &cfg.fee_floor, false).unwrap(), 50);
    assert_eq!(
        compute_transfer_fee(999, &cfg.fee_floor, false).unwrap(),
        50
    );
    assert_eq!(
        compute_transfer_fee(49_999, &cfg.fee_floor, false).unwrap(),
        50
    );
    // Exact crossover: 50_000 * 10 / 10_000 = 50.
    assert_eq!(
        compute_transfer_fee(50_000, &cfg.fee_floor, false).unwrap(),
        50
    );
    // Above threshold: proportional fee applies (1_000_000 * 10 / 10_000 = 1_000).
    assert!(!is_small_transfer(1_000_000, &cfg.fee_floor).unwrap());
    assert_eq!(
        compute_transfer_fee(1_000_000, &cfg.fee_floor, false).unwrap(),
        1_000
    );
    // Overflow-safe even at u128::MAX.
    let max_fee = compute_transfer_fee(u128::MAX, &cfg.fee_floor, false).unwrap();
    assert!(max_fee > 0);
    assert_eq!(max_fee, mul_bps_floor(u128::MAX, 10).unwrap());
}

#[test]
fn old_blocks_replay_under_old_fee_rule() {
    let cfg = sample_config();
    // Before activation_height (1_000), legacy rule (no floor) applies.
    assert_eq!(
        compute_transfer_fee_at_height(0, 500, &cfg, false).unwrap(),
        0
    );
    assert_eq!(
        compute_transfer_fee_at_height(999, 500, &cfg, false).unwrap(),
        0
    );
    assert_eq!(
        compute_transfer_fee_at_height(999, 10_000, &cfg, false).unwrap(),
        10
    );
    // At and after activation_height, new fee floor rule applies.
    assert_eq!(
        compute_transfer_fee_at_height(1_000, 500, &cfg, false).unwrap(),
        50
    );
    assert_eq!(
        compute_transfer_fee_at_height(1_500, 10_000, &cfg, false).unwrap(),
        50
    );
    assert_eq!(
        compute_transfer_fee_at_height(1_500, 10_000, &cfg, true).unwrap(),
        0
    );
}

#[test]
fn reserve_slice_matches_rule() {
    let cfg = sample_config(); // reserve_bps = 500 (5%), cap = 1_000, cowitness OFF -> Validators
    let alloc = split_fee(10_000, 0, &cfg).unwrap();
    assert_eq!(alloc.total_fee, 10_000);
    assert_eq!(alloc.raw_reserve_slice, 500);
    assert_eq!(alloc.reserve_added, 500);
    assert_eq!(alloc.reserve_overflow, 0);
    assert_eq!(alloc.founder, 4_400);
    assert_eq!(alloc.burn, 500);
    assert_eq!(alloc.paid_cowitness, 0);
    assert_eq!(alloc.cowitness_redirected, 100);
    assert_eq!(alloc.validator, 4_600); // 4_500 + 100 redirected while switch is OFF
    assert_eq!(alloc.remainder, 0);
    assert_eq!(alloc.sum().unwrap(), 10_000);
}

#[test]
fn reserve_cap_overflow_goes_to_rule_target() {
    // Test every OverflowTarget variant.
    let targets = [
        OverflowTarget::Burn,
        OverflowTarget::Validators,
        OverflowTarget::Founder,
        OverflowTarget::Treasury,
        OverflowTarget::StampingFund,
    ];
    for target in targets {
        let mut cfg = sample_config();
        cfg.reserve_policy.reserve_cap = 1_000;
        cfg.reserve_policy.overflow_target = target;

        // Current balance 800 -> headroom 200. Raw reserve slice = 500 -> 200 added, 300 overflow.
        let alloc = split_fee(10_000, 800, &cfg).unwrap();
        assert_eq!(alloc.raw_reserve_slice, 500);
        assert_eq!(alloc.reserve_added, 200);
        assert_eq!(alloc.reserve_overflow, 300);
        assert_eq!(alloc.sum().unwrap(), 10_000);

        match target {
            OverflowTarget::Burn => assert_eq!(alloc.burn, 500 + 300),
            OverflowTarget::Validators => assert_eq!(alloc.validator, 4_600 + 300),
            OverflowTarget::Founder => assert_eq!(alloc.founder, 4_400 + 300),
            OverflowTarget::Treasury => assert_eq!(alloc.treasury, 300),
            OverflowTarget::StampingFund => assert_eq!(alloc.stamping_fund, 300),
        }

        // Balance already above cap (e.g., after a lowered cap): headroom 0, full 500 overflows.
        let full = split_fee(10_000, 1_500, &cfg).unwrap();
        assert_eq!(full.reserve_added, 0);
        assert_eq!(full.reserve_overflow, 500);
        assert_eq!(full.sum().unwrap(), 10_000);
    }

    // Stateful reserve never exceeds cap.
    let cfg = sample_config();
    let mut state = ReserveState::new(0);
    for _ in 0..5 {
        let alloc = state.apply_fee(10_000, &cfg).unwrap();
        assert_eq!(alloc.sum().unwrap(), 10_000);
        assert!(state.balance <= cfg.reserve_policy.reserve_cap);
    }
    assert_eq!(state.balance, 1_000);
    assert_eq!(state.total_deposited, 1_000);
    assert_eq!(state.total_overflow_routed, 1_500);
    assert_eq!(state.total_fees_processed, 50_000);
    assert_eq!(state.total_burned, 2_500 + 1_500);
}

#[test]
fn paid_cowitness_switch_off_by_default_sends_nothing() {
    let default_cw = PaidCowitnessConfig::default();
    assert!(!default_cw.enabled);
    assert_eq!(default_cw.max_payout_per_demiurge, 0);

    let cfg = sample_config();
    assert!(!cfg.paid_cowitness.enabled);

    // Even with paid_cowitness_bps = 100 (1%), nothing goes to paid co-witnessing.
    let alloc = split_fee(1_000_000, 0, &cfg).unwrap();
    assert_eq!(alloc.paid_cowitness, 0);
    assert_eq!(alloc.cowitness_redirected, 10_000);
    assert_eq!(alloc.sum().unwrap(), 1_000_000);

    // Payout disbursement from ReserveState also refuses while OFF.
    let mut state = ReserveState::new(500);
    let err = state.record_cowitness_payout(1, 100, &cfg).unwrap_err();
    assert_eq!(err, ReserveError::PaidCowitnessDisabled);
    assert_eq!(state.balance, 500);
    assert_eq!(state.total_cowitness_paid, 0);
    assert_eq!(state.processed_demiurges, 0);
}

#[test]
fn paid_cowitness_enabled_routes_share_and_emits_receipt() {
    let mut cfg = sample_config();
    cfg.paid_cowitness = PaidCowitnessConfig {
        enabled: true,
        max_payout_per_demiurge: 250,
        disabled_redirect: OverflowTarget::Validators,
    };

    let alloc = split_fee(10_000, 0, &cfg).unwrap();
    assert_eq!(alloc.paid_cowitness, 100);
    assert_eq!(alloc.cowitness_redirected, 0);
    assert_eq!(alloc.validator, 4_500);
    assert_eq!(alloc.sum().unwrap(), 10_000);

    let mut state = ReserveState::new(400);
    let receipt = state.record_cowitness_payout(7, 250, &cfg).unwrap();
    assert_eq!(receipt.version, COWITNESS_RECEIPT_VERSION);
    assert_eq!(receipt.demiurge_id, 7);
    assert_eq!(receipt.amount_paid, 250);
    assert_eq!(receipt.reserve_balance_before, 400);
    assert_eq!(receipt.reserve_balance_after, 150);
    assert_eq!(state.balance, 150);
    assert_eq!(state.total_cowitness_paid, 250);
    assert_eq!(state.last_demiurge_id, Some(7));
    assert_eq!(state.processed_demiurges, 1);

    // Cap enforcement.
    assert_eq!(
        state.record_cowitness_payout(8, 251, &cfg).unwrap_err(),
        ReserveError::CowitnessCapExceeded {
            requested: 251,
            cap: 250
        }
    );
    // Underfunded reserve refuses payout rather than faking it.
    assert_eq!(
        state.record_cowitness_payout(8, 200, &cfg).unwrap_err(),
        ReserveError::InsufficientReserveBalance {
            balance: 150,
            requested: 200
        }
    );
}

#[test]
fn fee_parity_formula_is_bounded_by_floor_ceiling_and_movement_limit() {
    let cfg = FeeParityConfig {
        window_len: 5,
        floor: 100,
        ceiling: 1_000,
        max_step_per_epoch: 50,
        max_step_bps_per_epoch: None,
    };

    // Median computation: odd and even windows.
    assert_eq!(integer_median(&[900, 100, 500]).unwrap(), 500);
    assert_eq!(integer_median(&[100, 200, 300, 400]).unwrap(), 250);
    // Even floor midpoint with u128::MAX never overflows.
    assert_eq!(
        integer_median(&[u128::MAX - 2, u128::MAX]).unwrap(),
        u128::MAX - 1
    );
    assert_eq!(
        integer_median(&[]).unwrap_err(),
        ReserveError::EmptyObservations
    );

    // Huge spike above ceiling: median uses only trailing 5 samples, clamps to 1_000,
    // and movement limit caps step from 200 to +50 -> 250.
    let history = [10, 10, 50_000, 60_000, 70_000, 80_000, 90_000];
    let up = methalox_reserve::compute_next_parity_rate(200, &history, &cfg).unwrap();
    assert_eq!(up.window_samples_used, 5);
    assert_eq!(up.raw_median, 70_000);
    assert_eq!(up.clamped_target, 1_000);
    assert_eq!(up.next_rate, 250);
    assert_eq!(up.applied_delta, 50);
    assert!(up.increased);

    // Crash below floor: clamps target to 100 and movement limit caps step from 200 to -50 -> 150.
    let down = methalox_reserve::compute_next_parity_rate(200, &[0, 0, 5], &cfg).unwrap();
    assert_eq!(down.raw_median, 0);
    assert_eq!(down.clamped_target, 100);
    assert_eq!(down.next_rate, 150);
    assert_eq!(down.applied_delta, 50);
    assert!(!down.increased);

    // Floor clamping when close to floor.
    let at_floor = methalox_reserve::compute_next_parity_rate(120, &[0, 1, 2], &cfg).unwrap();
    assert_eq!(at_floor.next_rate, 100);
    assert_eq!(at_floor.applied_delta, 20);

    // Optional bps movement cap tightens the effective step.
    let bps_cfg = FeeParityConfig {
        max_step_bps_per_epoch: Some(500), // 5% of 400 = 20 (< 50)
        ..cfg
    };
    let bps_up = methalox_reserve::compute_next_parity_rate(400, &[900], &bps_cfg).unwrap();
    assert_eq!(bps_up.max_step_applied, 20);
    assert_eq!(bps_up.next_rate, 420);

    // Rolling tracker respects window_len.
    let mut tracker = ParityTracker::new(500);
    for obs in [10, 20, 30, 900, 900, 900] {
        let u = tracker.record_epoch_and_update(obs, &cfg).unwrap();
        assert!(u.next_rate >= cfg.floor && u.next_rate <= cfg.ceiling);
        assert!(u.applied_delta <= cfg.max_step_per_epoch);
    }
    assert_eq!(tracker.history().len(), 5);
}

#[test]
fn notice_rule_rejects_early_activation_and_activates_at_due_block() {
    let initial = sample_config();
    assert_eq!(initial.notice.notice_blocks, SPEC_NOTICE_BLOCKS);
    let mut gov = GovernedReserveConfig::new(initial).unwrap();

    let mut proposed = initial;
    proposed.paid_cowitness.enabled = true;
    proposed.paid_cowitness.max_payout_per_demiurge = 500;

    let pending = gov.propose(proposed, 1_000, 42).unwrap();
    assert_eq!(pending.id, 1);
    assert_eq!(pending.proposed_at_block, 1_000);
    assert_eq!(pending.activates_at_block, 11_000);
    assert!(!gov.active().paid_cowitness.enabled);

    // Cannot activate one block early.
    assert_eq!(
        gov.activate(10_999).unwrap_err(),
        ReserveError::ProposalNotReady {
            current_block: 10_999,
            activates_at_block: 11_000,
        }
    );
    assert_eq!(gov.maybe_activate(10_999).unwrap(), None);

    // Duplicate propose rejected while pending.
    assert_eq!(
        gov.propose(proposed, 2_000, 43).unwrap_err(),
        ReserveError::ProposalAlreadyPending {
            activates_at_block: 11_000
        }
    );

    // Activates cleanly at exact due block.
    let activated = gov.activate(11_000).unwrap();
    assert!(activated.paid_cowitness.enabled);
    assert_eq!(activated.paid_cowitness.max_payout_per_demiurge, 500);
    assert!(gov.pending().is_none());
    assert_eq!(gov.history().len(), 2);
    assert_eq!(gov.history()[0].event, ChangeEvent::Proposed);
    assert_eq!(gov.history()[1].event, ChangeEvent::Activated);
}

#[test]
fn notice_rule_cancel_and_supersede_restart_full_delay() {
    let initial = sample_config();
    let mut gov = GovernedReserveConfig::new(initial).unwrap();

    let mut p1 = initial;
    p1.fee_floor.min_fee = 75;
    gov.propose(p1, 500, 1).unwrap();

    // Supersede restarts the full active delay from block 3_000 -> 13_000.
    let mut p2 = initial;
    p2.fee_floor.min_fee = 100;
    let pending = gov.supersede(p2, 3_000, 2).unwrap();
    assert_eq!(pending.id, 2);
    assert_eq!(pending.activates_at_block, 13_000);

    // Cancel clears the pending proposal.
    let cancelled = gov.cancel(4_000).unwrap();
    assert_eq!(cancelled.id, 2);
    assert!(gov.pending().is_none());
    assert_eq!(
        gov.activate(20_000).unwrap_err(),
        ReserveError::NoPendingProposal
    );

    assert_eq!(gov.history()[0].event, ChangeEvent::Proposed);
    assert_eq!(gov.history()[1].event, ChangeEvent::Superseded);
    assert_eq!(gov.history()[2].event, ChangeEvent::Proposed);
    assert_eq!(gov.history()[3].event, ChangeEvent::Cancelled);
}

#[test]
fn notice_rule_rejects_invalid_config_at_proposal_time() {
    let initial = sample_config();
    let mut gov = GovernedReserveConfig::new(initial).unwrap();

    let mut bad = initial;
    bad.fee_split.validator_bps = 9_999;
    let err = gov.propose(bad, 100, 7).unwrap_err();
    assert!(matches!(err, ReserveError::SplitSumMismatch { .. }));
    assert!(gov.pending().is_none());
    assert!(gov.history().is_empty());
}

#[test]
fn notice_rule_cannot_bypass_active_delay_by_shortening_notice() {
    let initial = sample_config(); // notice_blocks = 10_000
    let mut gov = GovernedReserveConfig::new(initial).unwrap();

    let mut shorter = initial;
    shorter.notice.notice_blocks = 1;
    let p = gov.propose(shorter, 500, 99).unwrap();
    // Must still wait the currently active 10_000 blocks!
    assert_eq!(p.activates_at_block, 10_500);
    assert!(gov.activate(501).is_err());
    assert_eq!(gov.activate(10_500).unwrap().notice.notice_blocks, 1);
}

#[test]
fn config_validation_rejects_invalid_inputs() {
    let mut cfg = sample_config();
    cfg.version = 99;
    assert!(matches!(
        cfg.validate(),
        Err(ReserveError::VersionMismatch {
            got: 99,
            expected: 1
        })
    ));

    cfg = sample_config();
    cfg.legacy_tx_fee_bps = 10_001;
    assert!(matches!(
        cfg.validate(),
        Err(ReserveError::InvalidBps { .. })
    ));

    cfg = sample_config();
    cfg.fee_floor.tx_fee_bps = 10_001;
    assert!(matches!(
        cfg.validate(),
        Err(ReserveError::InvalidBps { .. })
    ));

    cfg = sample_config();
    cfg.fee_split.burn_bps = 10_001;
    assert!(matches!(
        cfg.validate(),
        Err(ReserveError::InvalidBps { .. })
    ));

    cfg = sample_config();
    cfg.fee_split.burn_bps = 499;
    assert!(matches!(
        cfg.validate(),
        Err(ReserveError::SplitSumMismatch {
            sum: 9_999,
            expected: 10_000
        })
    ));

    cfg = sample_config();
    cfg.parity.window_len = 0;
    assert!(matches!(
        cfg.validate(),
        Err(ReserveError::InvalidWindow { window: 0 })
    ));

    cfg = sample_config();
    cfg.parity.floor = 500;
    cfg.parity.ceiling = 499;
    assert!(matches!(
        cfg.validate(),
        Err(ReserveError::InvalidParityBounds { .. })
    ));

    cfg = sample_config();
    cfg.parity.max_step_bps_per_epoch = Some(10_001);
    assert!(matches!(
        cfg.validate(),
        Err(ReserveError::InvalidBps { .. })
    ));

    cfg = sample_config();
    cfg.notice.notice_blocks = 0;
    assert!(matches!(
        cfg.validate(),
        Err(ReserveError::InvalidNoticeBlocks { notice_blocks: 0 })
    ));
}

#[test]
fn canonical_codec_round_trips_and_rejects_malformed_and_trailing_bytes() {
    let cfg = sample_config();
    let encoded = cfg.encode_canonical().unwrap();
    let decoded = ReserveConfig::decode_canonical(&encoded).unwrap();
    assert_eq!(decoded, cfg);
    assert_eq!(decoded.fingerprint().unwrap(), cfg.fingerprint().unwrap());

    // Trailing byte rejected.
    let mut with_extra = encoded.clone();
    with_extra.push(0x00);
    assert_eq!(
        ReserveConfig::decode_canonical(&with_extra).unwrap_err(),
        ReserveError::TrailingBytes { remaining: 1 }
    );

    // Truncated bytes rejected.
    assert_eq!(
        ReserveConfig::decode_canonical(&encoded[..encoded.len() - 1]).unwrap_err(),
        ReserveError::UnexpectedEof
    );

    // Receipt round-trip and balance-equation tamper rejection.
    let receipt = CowitnessPayoutReceipt {
        version: COWITNESS_RECEIPT_VERSION,
        demiurge_id: 42,
        amount_paid: 250,
        reserve_balance_before: 1_000,
        reserve_balance_after: 750,
    };
    let renc = receipt.encode_canonical().unwrap();
    assert_eq!(
        CowitnessPayoutReceipt::decode_canonical(&renc).unwrap(),
        receipt
    );
    let mut tampered = renc.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(CowitnessPayoutReceipt::decode_canonical(&tampered).is_err());
    let mut r_extra = renc;
    r_extra.push(0xff);
    assert_eq!(
        CowitnessPayoutReceipt::decode_canonical(&r_extra).unwrap_err(),
        ReserveError::TrailingBytes { remaining: 1 }
    );
}

#[test]
fn xsx_supply_conserved_with_burn() {
    let cfg = sample_config();
    let initial_supply: u128 = 10_000_000;
    let mut circulating = initial_supply;
    let mut state = ReserveState::new(0);
    let mut total_fees_collected: u128 = 0;

    for fee in [1u128, 7, 50, 999, 10_000, 12_345, 50_001] {
        let alloc = state.apply_fee(fee, &cfg).unwrap();
        assert_eq!(alloc.sum().unwrap(), fee);
        let non_burn = fee - alloc.burn;
        assert_eq!(
            alloc.validator
                + alloc.founder
                + alloc.reserve_added
                + alloc.stamping_fund
                + alloc.treasury
                + alloc.paid_cowitness,
            non_burn
        );
        circulating -= alloc.burn;
        total_fees_collected += fee;
    }

    assert_eq!(state.total_fees_processed, total_fees_collected);
    assert_eq!(circulating + state.total_burned, initial_supply);
}

#[test]
fn deterministic_golden_vectors() {
    let cfg = sample_config();
    let cfg_bytes = cfg.encode_canonical().unwrap();
    let cfg_fp = cfg.fingerprint().unwrap();

    // Golden fee split for odd amount 12_345 with balance 900 (headroom 100, cap 1_000).
    let alloc = split_fee(12_345, 900, &cfg).unwrap();
    assert_eq!(alloc.raw_reserve_slice, 617);
    assert_eq!(alloc.reserve_added, 100);
    assert_eq!(alloc.reserve_overflow, 517);
    assert_eq!(alloc.cowitness_redirected, 123);
    assert_eq!(alloc.paid_cowitness, 0);
    assert_eq!(alloc.founder, 5_431);
    assert_eq!(alloc.burn, 617 + 517); // 1_134
    assert_eq!(alloc.remainder, 2); // 12345 - (5555 + 5431 + 617 + 617 + 123) = 2
    assert_eq!(alloc.validator, 5_555 + 123 + 2); // 5_680
    assert_eq!(alloc.sum().unwrap(), 12_345);

    // Golden receipt.
    let receipt = CowitnessPayoutReceipt {
        version: COWITNESS_RECEIPT_VERSION,
        demiurge_id: 1,
        amount_paid: 250,
        reserve_balance_before: 1_000,
        reserve_balance_after: 750,
    };
    let receipt_bytes = receipt.encode_canonical().unwrap();
    let receipt_fp = receipt.fingerprint().unwrap();

    // Pinned canonical bytes and domain-separated SHA-256 fingerprints.
    assert_eq!(
        hex::encode(&cfg_bytes),
        "000100000000000003e8000a000a00000000000000000000000000000032010000000000000000000000000000c3501194113001f401f40064000000000000000000000000000003e800010000000000000000000000000000000000010000000500000000000000000000000000000064000000000000000000000000000003e800000000000000000000000000000032000000000000002710"
    );
    assert_eq!(
        hex::encode(cfg_fp),
        "388d4d2b2788eb8617c706fd4602a58ae8f695009cdd8f834a8476d1445243eb"
    );
    assert_eq!(
        hex::encode(&receipt_bytes),
        "00010000000000000001000000000000000000000000000000fa000000000000000000000000000003e8000000000000000000000000000002ee"
    );
    assert_eq!(
        hex::encode(receipt_fp),
        "773ae520d05a6a77e53c1fbf917c58fb73baad3d2c79715b89db0280ca7125fb"
    );
}

fn arb_overflow_target() -> impl Strategy<Value = OverflowTarget> {
    prop_oneof![
        Just(OverflowTarget::Burn),
        Just(OverflowTarget::Validators),
        Just(OverflowTarget::Founder),
        Just(OverflowTarget::Treasury),
        Just(OverflowTarget::StampingFund),
    ]
}

fn arb_fee_split() -> impl Strategy<Value = FeeSplit> {
    (
        0u16..=10_000u16,
        0u16..=10_000u16,
        0u16..=10_000u16,
        0u16..=10_000u16,
    )
        .prop_map(|(a, b, c, d)| {
            let mut cuts = [a, b, c, d];
            cuts.sort_unstable();
            FeeSplit {
                validator_bps: cuts[0],
                founder_bps: cuts[1] - cuts[0],
                burn_bps: cuts[2] - cuts[1],
                reserve_bps: cuts[3] - cuts[2],
                paid_cowitness_bps: 10_000 - cuts[3],
            }
        })
}

fn arb_fee_floor() -> impl Strategy<Value = FeeFloorConfig> {
    (
        0u16..=10_000u16,
        any::<u128>(),
        prop::option::of(any::<u128>()),
    )
        .prop_map(
            |(tx_fee_bps, min_fee, small_transfer_threshold)| FeeFloorConfig {
                tx_fee_bps,
                min_fee,
                small_transfer_threshold,
            },
        )
}

fn arb_reserve_policy() -> impl Strategy<Value = ReservePolicy> {
    (any::<u128>(), arb_overflow_target(), arb_overflow_target()).prop_map(
        |(reserve_cap, overflow_target, remainder_target)| ReservePolicy {
            reserve_cap,
            overflow_target,
            remainder_target,
        },
    )
}

fn arb_paid_cowitness() -> impl Strategy<Value = PaidCowitnessConfig> {
    (any::<bool>(), any::<u128>(), arb_overflow_target()).prop_map(
        |(enabled, max_payout_per_demiurge, disabled_redirect)| PaidCowitnessConfig {
            enabled,
            max_payout_per_demiurge,
            disabled_redirect,
        },
    )
}

fn arb_parity() -> impl Strategy<Value = FeeParityConfig> {
    (
        1usize..=32usize,
        any::<u128>(),
        any::<u128>(),
        any::<u128>(),
        prop::option::of(0u16..=10_000u16),
    )
        .prop_map(
            |(window_len, p1, p2, max_step_per_epoch, max_step_bps_per_epoch)| {
                let (floor, ceiling) = if p1 <= p2 { (p1, p2) } else { (p2, p1) };
                FeeParityConfig {
                    window_len,
                    floor,
                    ceiling,
                    max_step_per_epoch,
                    max_step_bps_per_epoch,
                }
            },
        )
}

fn arb_config() -> impl Strategy<Value = ReserveConfig> {
    (
        any::<u64>(),
        0u16..=10_000u16,
        arb_fee_floor(),
        arb_fee_split(),
        arb_reserve_policy(),
        arb_paid_cowitness(),
        arb_parity(),
        1u64..=100_000u64,
    )
        .prop_map(
            |(
                activation_height,
                legacy_tx_fee_bps,
                fee_floor,
                fee_split,
                reserve_policy,
                paid_cowitness,
                parity,
                notice_blocks,
            )| ReserveConfig {
                version: RESERVE_CONFIG_VERSION,
                activation_height,
                legacy_tx_fee_bps,
                fee_floor,
                fee_split,
                reserve_policy,
                paid_cowitness,
                parity,
                notice: NoticeConfig { notice_blocks },
            },
        )
}

proptest! {
    #[test]
    fn prop_fee_split_exact_conservation_arbitrary_u128(
        fee in any::<u128>(),
        balance in any::<u128>(),
        cfg in arb_config(),
    ) {
        let alloc = split_fee(fee, balance, &cfg).unwrap();
        // Exact conservation: zero rounding loss, zero dust creation.
        prop_assert_eq!(alloc.sum().unwrap(), fee);
        // When paid co-witnessing is OFF, payout is strictly 0.
        if !cfg.paid_cowitness.enabled {
            prop_assert_eq!(alloc.paid_cowitness, 0);
        }
        // When balance <= cap, reserve never exceeds cap.
        if balance <= cfg.reserve_policy.reserve_cap {
            prop_assert!(balance + alloc.reserve_added <= cfg.reserve_policy.reserve_cap);
        } else {
            prop_assert_eq!(alloc.reserve_added, 0);
        }
    }

    #[test]
    fn prop_reserve_balance_never_exceeds_cap(
        fees in proptest::collection::vec(0u128..=1_000_000_000u128, 1..40),
        cap in 0u128..=50_000u128,
        target in arb_overflow_target(),
        cw_enabled in any::<bool>(),
    ) {
        let mut cfg = sample_config();
        cfg.reserve_policy.reserve_cap = cap;
        cfg.reserve_policy.overflow_target = target;
        cfg.paid_cowitness.enabled = cw_enabled;

        let mut state = ReserveState::new(0);
        let mut expected_total = 0u128;
        for fee in fees {
            let alloc = state.apply_fee(fee, &cfg).unwrap();
            prop_assert_eq!(alloc.sum().unwrap(), fee);
            prop_assert!(state.balance <= cap);
            expected_total += fee;
        }
        prop_assert_eq!(state.total_fees_processed, expected_total);
        prop_assert_eq!(state.balance, state.total_deposited);
    }

    #[test]
    fn prop_fee_parity_bounded_by_floor_ceiling_and_movement_limit(
        a in any::<u128>(),
        b in any::<u128>(),
        prev_frac in 0u128..=10_000u128,
        max_step in any::<u128>(),
        bps_step in prop::option::of(0u16..=10_000u16),
        window_len in 1usize..=16usize,
        history in proptest::collection::vec(any::<u128>(), 1..32),
    ) {
        let (floor, ceiling) = if a <= b { (a, b) } else { (b, a) };
        let span = ceiling - floor;
        let previous_rate = floor + mul_bps_floor(span, prev_frac as u16).unwrap();
        let cfg = FeeParityConfig {
            window_len,
            floor,
            ceiling,
            max_step_per_epoch: max_step,
            max_step_bps_per_epoch: bps_step,
        };
        let u = methalox_reserve::compute_next_parity_rate(previous_rate, &history, &cfg).unwrap();
        prop_assert!(u.next_rate >= floor);
        prop_assert!(u.next_rate <= ceiling);
        prop_assert!(u.applied_delta <= u.max_step_applied);
        prop_assert!(u.applied_delta <= max_step);
        prop_assert_eq!(u.next_rate.abs_diff(previous_rate), u.applied_delta);
    }

    #[test]
    fn prop_codec_round_trips(cfg in arb_config()) {
        let bytes = cfg.encode_canonical().unwrap();
        let decoded = ReserveConfig::decode_canonical(&bytes).unwrap();
        prop_assert_eq!(decoded, cfg);
        prop_assert_eq!(decoded.fingerprint().unwrap(), cfg.fingerprint().unwrap());
    }

    #[test]
    fn prop_notice_never_activates_early(
        proposed_at in 0u64..=u64::MAX / 2,
        notice_blocks in 1u64..=100_000u64,
        delta in 1u64..=100_000u64,
    ) {
        let mut cfg = sample_config();
        cfg.notice.notice_blocks = notice_blocks;
        let mut gov = GovernedReserveConfig::new(cfg).unwrap();
        let mut next = cfg;
        next.paid_cowitness.enabled = true;
        gov.propose(next, proposed_at, 1).unwrap();
        let due = proposed_at + notice_blocks;
        let early = due.saturating_sub(delta.min(due));
        if early < due {
            let not_ready = matches!(
                gov.activate(early),
                Err(ReserveError::ProposalNotReady { .. })
            );
            prop_assert!(not_ready);
        }
        prop_assert!(gov.activate(due).unwrap().paid_cowitness.enabled);
    }
}
// יְהֹוָה יִרְאֶה
