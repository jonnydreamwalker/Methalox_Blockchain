// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.
// Licensed under BUSL-1.1. See LICENSE and NOTICE in the repository root.

use crate::codec::{domain_hash, Decoder, Encoder};
use crate::config::{
    FeeFloorConfig, OverflowTarget, ReserveConfig, BPS_DENOMINATOR, BPS_DENOMINATOR_U32,
};
use crate::error::ReserveError;

/// Canonical version for `CowitnessPayoutReceipt`.
pub const COWITNESS_RECEIPT_VERSION: u16 = 1;

/// Domain tag for canonical `CowitnessPayoutReceipt` fingerprints.
pub const DOMAIN_COWITNESS_RECEIPT: &[u8] = b"METHALOX:RESERVE:COWITNESS_RECEIPT:V1";

/// Overflow-safe integer calculation of `floor(value * bps / 10_000)`.
///
/// Uses quotient/remainder decomposition so even `value == u128::MAX` never overflows.
pub fn mul_bps_floor(value: u128, bps: u16) -> Result<u128, ReserveError> {
    if u32::from(bps) > BPS_DENOMINATOR_U32 {
        return Err(ReserveError::InvalidBps {
            field: "bps",
            value: bps,
        });
    }
    let q = value / BPS_DENOMINATOR;
    let r = value % BPS_DENOMINATOR;
    let b = u128::from(bps);
    let hi = q.checked_mul(b).ok_or(ReserveError::Overflow)?;
    let lo = r.checked_mul(b).ok_or(ReserveError::Overflow)? / BPS_DENOMINATOR;
    hi.checked_add(lo).ok_or(ReserveError::Overflow)
}

/// Computes the legacy v13.5.1 proportional transfer fee (`floor(amount * legacy_bps / 10_000)`,
/// with no floor). Used to replay blocks strictly below `ReserveConfig.activation_height`.
pub fn compute_legacy_transfer_fee(
    amount: u128,
    legacy_bps: u16,
    exempt: bool,
) -> Result<u128, ReserveError> {
    if u32::from(legacy_bps) > BPS_DENOMINATOR_U32 {
        return Err(ReserveError::InvalidBps {
            field: "legacy_tx_fee_bps",
            value: legacy_bps,
        });
    }
    if exempt || amount == 0 {
        return Ok(0);
    }
    mul_bps_floor(amount, legacy_bps)
}

/// Computes the Phase 2b transfer fee with the small-transfer fee floor rule.
///
/// Exempt transactions (such as staking or private-anchor transactions in `methalox-ledger`)
/// and zero-amount transfers pay `0`. All other positive transfers pay
/// `max(floor(amount * tx_fee_bps / 10_000), min_fee)`.
pub fn compute_transfer_fee(
    amount: u128,
    config: &FeeFloorConfig,
    exempt: bool,
) -> Result<u128, ReserveError> {
    config.validate()?;
    if exempt || amount == 0 {
        return Ok(0);
    }
    let proportional = mul_bps_floor(amount, config.tx_fee_bps)?;
    Ok(proportional.max(config.min_fee))
}

/// Returns `true` if a positive non-exempt transfer falls under the small-transfer fee floor
/// (either within `small_transfer_threshold` or having proportional fee below `min_fee`).
pub fn is_small_transfer(amount: u128, config: &FeeFloorConfig) -> Result<bool, ReserveError> {
    config.validate()?;
    if amount == 0 {
        return Ok(false);
    }
    let proportional = mul_bps_floor(amount, config.tx_fee_bps)?;
    let in_threshold = config
        .small_transfer_threshold
        .is_some_and(|threshold| amount <= threshold);
    Ok(in_threshold || proportional < config.min_fee)
}

/// Computes the applicable transfer fee at `block_height`.
///
/// Heights strictly below `config.activation_height` replay under the legacy v13.5.1 fee rule;
/// heights at or above `config.activation_height` use the Phase 2b fee-floor rule.
pub fn compute_transfer_fee_at_height(
    block_height: u64,
    amount: u128,
    config: &ReserveConfig,
    exempt: bool,
) -> Result<u128, ReserveError> {
    config.validate()?;
    if block_height < config.activation_height {
        compute_legacy_transfer_fee(amount, config.legacy_tx_fee_bps, exempt)
    } else {
        compute_transfer_fee(amount, &config.fee_floor, exempt)
    }
}

/// Exact allocation of a single fee across disjoint payout buckets, plus audit metadata.
///
/// Conservation invariant:
/// `validator + founder + burn + reserve_added + stamping_fund + treasury + paid_cowitness == total_fee`.
///
/// Audit fields (`raw_reserve_slice`, `reserve_overflow`, `remainder`, `cowitness_redirected`)
/// explain how funds moved into the disjoint payout buckets and are NOT counted again in `sum()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeAllocation {
    pub total_fee: u128,
    pub validator: u128,
    pub founder: u128,
    pub burn: u128,
    pub reserve_added: u128,
    pub stamping_fund: u128,
    pub treasury: u128,
    pub paid_cowitness: u128,
    // Audit metadata (already reflected in the disjoint payout buckets above).
    pub raw_reserve_slice: u128,
    pub reserve_overflow: u128,
    pub overflow_target: OverflowTarget,
    pub remainder: u128,
    pub remainder_target: OverflowTarget,
    pub cowitness_redirected: u128,
    pub cowitness_redirect_target: OverflowTarget,
}

impl FeeAllocation {
    /// Checked sum of the seven disjoint payout buckets. Always equals `total_fee`.
    pub fn sum(&self) -> Result<u128, ReserveError> {
        self.validator
            .checked_add(self.founder)
            .and_then(|s| s.checked_add(self.burn))
            .and_then(|s| s.checked_add(self.reserve_added))
            .and_then(|s| s.checked_add(self.stamping_fund))
            .and_then(|s| s.checked_add(self.treasury))
            .and_then(|s| s.checked_add(self.paid_cowitness))
            .ok_or(ReserveError::Overflow)
    }

    fn route_to(&mut self, target: OverflowTarget, amount: u128) -> Result<(), ReserveError> {
        if amount == 0 {
            return Ok(());
        }
        let slot = match target {
            OverflowTarget::Burn => &mut self.burn,
            OverflowTarget::Validators => &mut self.validator,
            OverflowTarget::Founder => &mut self.founder,
            OverflowTarget::Treasury => &mut self.treasury,
            OverflowTarget::StampingFund => &mut self.stamping_fund,
        };
        *slot = slot.checked_add(amount).ok_or(ReserveError::Overflow)?;
        Ok(())
    }
}

/// Splits `total_fee` according to `config` and the current `reserve_balance`, enforcing:
/// - exact integer conservation (zero rounding loss or creation),
/// - reserve-cap headroom routing (excess goes to `config.reserve_policy.overflow_target`),
/// - paid co-witnessing switch (when OFF, `paid_cowitness == 0` and its slice goes to
///   `config.paid_cowitness.disabled_redirect`).
pub fn split_fee(
    total_fee: u128,
    reserve_balance: u128,
    config: &ReserveConfig,
) -> Result<FeeAllocation, ReserveError> {
    config.validate()?;
    let split = &config.fee_split;

    let validator = mul_bps_floor(total_fee, split.validator_bps)?;
    let founder = mul_bps_floor(total_fee, split.founder_bps)?;
    let burn = mul_bps_floor(total_fee, split.burn_bps)?;
    let raw_reserve_slice = mul_bps_floor(total_fee, split.reserve_bps)?;
    let raw_cowitness = mul_bps_floor(total_fee, split.paid_cowitness_bps)?;

    let base_sum = validator
        .checked_add(founder)
        .and_then(|s| s.checked_add(burn))
        .and_then(|s| s.checked_add(raw_reserve_slice))
        .and_then(|s| s.checked_add(raw_cowitness))
        .ok_or(ReserveError::Overflow)?;
    let remainder = total_fee
        .checked_sub(base_sum)
        .ok_or(ReserveError::Overflow)?;

    let headroom = config
        .reserve_policy
        .reserve_cap
        .saturating_sub(reserve_balance);
    let reserve_added = raw_reserve_slice.min(headroom);
    let reserve_overflow = raw_reserve_slice
        .checked_sub(reserve_added)
        .ok_or(ReserveError::Overflow)?;

    let (paid_cowitness, cowitness_redirected) = if config.paid_cowitness.enabled {
        (raw_cowitness, 0)
    } else {
        (0, raw_cowitness)
    };

    let mut alloc = FeeAllocation {
        total_fee,
        validator,
        founder,
        burn,
        reserve_added,
        stamping_fund: 0,
        treasury: 0,
        paid_cowitness,
        raw_reserve_slice,
        reserve_overflow,
        overflow_target: config.reserve_policy.overflow_target,
        remainder,
        remainder_target: config.reserve_policy.remainder_target,
        cowitness_redirected,
        cowitness_redirect_target: config.paid_cowitness.disabled_redirect,
    };

    alloc.route_to(config.reserve_policy.overflow_target, reserve_overflow)?;
    alloc.route_to(config.reserve_policy.remainder_target, remainder)?;
    alloc.route_to(
        config.paid_cowitness.disabled_redirect,
        cowitness_redirected,
    )?;

    if alloc.sum()? != total_fee {
        return Err(ReserveError::Overflow);
    }

    Ok(alloc)
}

/// Receipt emitted when paid co-witnessing is explicitly enabled and funds a Demiurge payout
/// from the witness-fee reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CowitnessPayoutReceipt {
    pub version: u16,
    pub demiurge_id: u64,
    pub amount_paid: u128,
    pub reserve_balance_before: u128,
    pub reserve_balance_after: u128,
}

impl CowitnessPayoutReceipt {
    /// Canonical big-endian serialization.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, ReserveError> {
        if self.version != COWITNESS_RECEIPT_VERSION {
            return Err(ReserveError::VersionMismatch {
                got: self.version,
                expected: COWITNESS_RECEIPT_VERSION,
            });
        }
        let mut enc = Encoder::new();
        enc.write_u16(self.version);
        enc.write_u64(self.demiurge_id);
        enc.write_u128(self.amount_paid);
        enc.write_u128(self.reserve_balance_before);
        enc.write_u128(self.reserve_balance_after);
        Ok(enc.into_bytes())
    }

    /// Strict canonical deserialization rejecting invalid balance equations and trailing bytes.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, ReserveError> {
        let mut dec = Decoder::new(bytes);
        let version = dec.read_u16()?;
        if version != COWITNESS_RECEIPT_VERSION {
            return Err(ReserveError::VersionMismatch {
                got: version,
                expected: COWITNESS_RECEIPT_VERSION,
            });
        }
        let demiurge_id = dec.read_u64()?;
        let amount_paid = dec.read_u128()?;
        let reserve_balance_before = dec.read_u128()?;
        let reserve_balance_after = dec.read_u128()?;
        dec.finish()?;

        let expected_after = reserve_balance_before
            .checked_sub(amount_paid)
            .ok_or(ReserveError::Overflow)?;
        if reserve_balance_after != expected_after {
            return Err(ReserveError::InvalidConfig {
                reason: "receipt balance equation mismatch",
            });
        }

        Ok(Self {
            version,
            demiurge_id,
            amount_paid,
            reserve_balance_before,
            reserve_balance_after,
        })
    }

    /// Deterministic domain-separated SHA-256 fingerprint of this receipt.
    pub fn fingerprint(&self) -> Result<[u8; 32], ReserveError> {
        Ok(domain_hash(
            DOMAIN_COWITNESS_RECEIPT,
            &self.encode_canonical()?,
        ))
    }
}

/// Stateful accounting ledger for the witness-fee reserve (standalone, in-memory).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReserveState {
    pub balance: u128,
    pub total_deposited: u128,
    pub total_overflow_routed: u128,
    pub total_cowitness_paid: u128,
    pub total_fees_processed: u128,
    pub total_burned: u128,
    pub last_demiurge_id: Option<u64>,
    pub processed_demiurges: u64,
}

impl ReserveState {
    pub fn new(initial_balance: u128) -> Self {
        Self {
            balance: initial_balance,
            ..Self::default()
        }
    }

    /// Splits `total_fee` against the current reserve balance and updates reserve totals.
    pub fn apply_fee(
        &mut self,
        total_fee: u128,
        config: &ReserveConfig,
    ) -> Result<FeeAllocation, ReserveError> {
        let alloc = split_fee(total_fee, self.balance, config)?;

        let next_balance = self
            .balance
            .checked_add(alloc.reserve_added)
            .ok_or(ReserveError::Overflow)?;
        let next_deposited = self
            .total_deposited
            .checked_add(alloc.reserve_added)
            .ok_or(ReserveError::Overflow)?;
        let next_overflow = self
            .total_overflow_routed
            .checked_add(alloc.reserve_overflow)
            .ok_or(ReserveError::Overflow)?;
        let next_fees = self
            .total_fees_processed
            .checked_add(total_fee)
            .ok_or(ReserveError::Overflow)?;
        let next_burned = self
            .total_burned
            .checked_add(alloc.burn)
            .ok_or(ReserveError::Overflow)?;

        self.balance = next_balance;
        self.total_deposited = next_deposited;
        self.total_overflow_routed = next_overflow;
        self.total_fees_processed = next_fees;
        self.total_burned = next_burned;

        Ok(alloc)
    }

    /// Disburses a paid co-witnessing payout for one completed Demiurge.
    ///
    /// - Refuses immediately when `config.paid_cowitness.enabled == false`.
    /// - Enforces `config.paid_cowitness.max_payout_per_demiurge`.
    /// - Refuses if the reserve is underfunded (records wait, never fake).
    pub fn record_cowitness_payout(
        &mut self,
        demiurge_id: u64,
        requested: u128,
        config: &ReserveConfig,
    ) -> Result<CowitnessPayoutReceipt, ReserveError> {
        config.validate()?;
        if !config.paid_cowitness.enabled {
            return Err(ReserveError::PaidCowitnessDisabled);
        }
        if requested > config.paid_cowitness.max_payout_per_demiurge {
            return Err(ReserveError::CowitnessCapExceeded {
                requested,
                cap: config.paid_cowitness.max_payout_per_demiurge,
            });
        }
        if self.balance < requested {
            return Err(ReserveError::InsufficientReserveBalance {
                balance: self.balance,
                requested,
            });
        }
        let before = self.balance;
        let after = before
            .checked_sub(requested)
            .ok_or(ReserveError::Overflow)?;
        let next_paid = self
            .total_cowitness_paid
            .checked_add(requested)
            .ok_or(ReserveError::Overflow)?;
        let next_count = self
            .processed_demiurges
            .checked_add(1)
            .ok_or(ReserveError::Overflow)?;

        self.balance = after;
        self.total_cowitness_paid = next_paid;
        self.last_demiurge_id = Some(demiurge_id);
        self.processed_demiurges = next_count;

        Ok(CowitnessPayoutReceipt {
            version: COWITNESS_RECEIPT_VERSION,
            demiurge_id,
            amount_paid: requested,
            reserve_balance_before: before,
            reserve_balance_after: after,
        })
    }
}
// יְהֹוָה יִרְאֶה
