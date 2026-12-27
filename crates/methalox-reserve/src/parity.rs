// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.
// Licensed under BUSL-1.1. See LICENSE and NOTICE in the repository root.

use crate::config::FeeParityConfig;
use crate::error::ReserveError;
use crate::fee_split::mul_bps_floor;
use std::collections::VecDeque;

/// Exact, overflow-safe integer median of a non-empty slice of epoch fee observations.
///
/// For odd length `2k + 1`, returns `sorted[k]`.
/// For even length `2k`, returns `lo + (hi - lo) / 2` where `lo = sorted[k - 1]` and
/// `hi = sorted[k]` (exact floor midpoint without addition overflow).
pub fn integer_median(samples: &[u128]) -> Result<u128, ReserveError> {
    if samples.is_empty() {
        return Err(ReserveError::EmptyObservations);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Ok(sorted[mid])
    } else {
        let lo = sorted[mid - 1];
        let hi = sorted[mid];
        Ok(lo + (hi - lo) / 2)
    }
}

/// Output of one epoch's integer-only fee-parity calculation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParityUpdate {
    pub previous_rate: u128,
    pub window_samples_used: usize,
    pub raw_median: u128,
    pub clamped_target: u128,
    pub next_rate: u128,
    pub max_step_applied: u128,
    pub applied_delta: u128,
    pub increased: bool,
}

/// Computes the effective per-epoch movement limit from `config` and `previous_rate`.
pub fn effective_max_step(
    previous_rate: u128,
    config: &FeeParityConfig,
) -> Result<u128, ReserveError> {
    config.validate()?;
    match config.max_step_bps_per_epoch {
        None => Ok(config.max_step_per_epoch),
        Some(bps) => {
            let bps_cap = mul_bps_floor(previous_rate, bps)?;
            Ok(config.max_step_per_epoch.min(bps_cap))
        }
    }
}

/// Computes the next epoch's fee-parity rate using integer-only arithmetic.
///
/// Formula:
/// 1. Take up to the most recent `config.window_len` observations from `epoch_history`.
/// 2. Compute `raw_median = integer_median(window)`.
/// 3. Clamp `raw_median` to `[config.floor, config.ceiling]` to obtain `clamped_target`.
/// 4. Move `previous_rate` toward `clamped_target` by at most `effective_max_step`.
/// 5. Clamp the resulting rate to `[config.floor, config.ceiling]`.
///
/// Whenever `previous_rate` is within `[floor, ceiling]`, `next_rate` is guaranteed to satisfy
/// BOTH `floor <= next_rate <= ceiling` AND `abs_diff(next_rate, previous_rate) <= max_step`.
/// If `previous_rate` starts outside `[floor, ceiling]` (for example after a tightened bound),
/// step 5 enforces `[floor, ceiling]`.
pub fn compute_next_parity_rate(
    previous_rate: u128,
    epoch_history: &[u128],
    config: &FeeParityConfig,
) -> Result<ParityUpdate, ReserveError> {
    config.validate()?;
    if epoch_history.is_empty() {
        return Err(ReserveError::EmptyObservations);
    }
    let start = epoch_history.len().saturating_sub(config.window_len);
    let window = &epoch_history[start..];
    let raw_median = integer_median(window)?;
    let clamped_target = raw_median.clamp(config.floor, config.ceiling);
    let max_step = effective_max_step(previous_rate, config)?;

    let candidate = if clamped_target > previous_rate {
        let diff = clamped_target - previous_rate;
        let step = diff.min(max_step);
        previous_rate
            .checked_add(step)
            .ok_or(ReserveError::Overflow)?
    } else {
        let diff = previous_rate - clamped_target;
        let step = diff.min(max_step);
        previous_rate
            .checked_sub(step)
            .ok_or(ReserveError::Overflow)?
    };

    let next_rate = candidate.clamp(config.floor, config.ceiling);
    let applied_delta = next_rate.abs_diff(previous_rate);
    let increased = next_rate > previous_rate;

    Ok(ParityUpdate {
        previous_rate,
        window_samples_used: window.len(),
        raw_median,
        clamped_target,
        next_rate,
        max_step_applied: max_step,
        applied_delta,
        increased,
    })
}

/// Bounded rolling tracker for epoch fee-parity updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParityTracker {
    current_rate: u128,
    history: VecDeque<u128>,
}

impl ParityTracker {
    pub fn new(initial_rate: u128) -> Self {
        Self {
            current_rate: initial_rate,
            history: VecDeque::new(),
        }
    }

    pub fn current_rate(&self) -> u128 {
        self.current_rate
    }

    pub fn history(&self) -> &VecDeque<u128> {
        &self.history
    }

    /// Appends an epoch observation, trims history to `config.window_len`, and computes/stores
    /// the next parity rate.
    pub fn record_epoch_and_update(
        &mut self,
        observed_fee: u128,
        config: &FeeParityConfig,
    ) -> Result<ParityUpdate, ReserveError> {
        config.validate()?;
        self.history.push_back(observed_fee);
        while self.history.len() > config.window_len {
            self.history.pop_front();
        }
        let samples: Vec<u128> = self.history.iter().copied().collect();
        let update = compute_next_parity_rate(self.current_rate, &samples, config)?;
        self.current_rate = update.next_rate;
        Ok(update)
    }
}
// יְהֹוָה יִרְאֶה
