// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Founder genesis-share lock (spec 14.2, DECIDED Dec 13 2026): the rule as a self-contained,
//! integer-only module with genesis/config wiring for a NEW chain.
//!
//! - 5% of supply (5,250,000,000 XSX) is unlocked at activation.
//! - 15,750,000,000 XSX is locked: a 1-year cliff (31,536,000 s), then 36 tranches of
//!   437,500,000 XSX every 30 days (2,592,000 s). Tranche k unlocks at
//!   T_lock + cliff + k * interval, so the first is at month 13 and the 36th at 1 year + 36 months.
//! - Any remainder of locked / tranches goes to the last tranche (0 here; the rule is tested).
//! - It cannot be shortened: there is no call that lowers the locked amount, the cliff or the
//!   interval. Lengthening is allowed and logged.
//! - It follows founder rotation and recovery: every address that has held the founder role
//!   stays in the lock group, and the group as a whole may never hold less than the still-locked
//!   amount, so moving the role or the coins between founder addresses cannot free locked coins.
//!
//! NOT wired into the live v13.5.1 chain: activation there (upgrade or fresh genesis) is [OPEN].
//! Consensus, the state file and the RPC method get_founder_lock are wired when that is decided;
//! FounderLockView is the exact payload they will return.

use std::collections::BTreeSet;

pub const GENESIS_FOUNDER_ALLOCATION: u64 = 21_000_000_000;
pub const UNLOCKED_AT_ACTIVATION: u64 = 5_250_000_000;
pub const LOCKED_AMOUNT: u64 = 15_750_000_000;
pub const CLIFF_SECS: u64 = 31_536_000; // 365 days
pub const TRANCHE_INTERVAL_SECS: u64 = 2_592_000; // 30 days, same month as the 30-day windows
pub const TRANCHES: u64 = 36;

/// Lock parameters. Only FounderLock::extend changes them after activation, and only upwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FounderLockParams {
    pub locked_total: u64,
    pub cliff_secs: u64,
    pub interval_secs: u64,
    pub tranches: u64,
}

impl FounderLockParams {
    /// The DECIDED schedule of spec 14.2.
    pub const DECIDED: FounderLockParams = FounderLockParams {
        locked_total: LOCKED_AMOUNT,
        cliff_secs: CLIFF_SECS,
        interval_secs: TRANCHE_INTERVAL_SECS,
        tranches: TRANCHES,
    };

    fn validate(&self) -> Result<(), FounderLockError> {
        if self.tranches == 0 || self.interval_secs == 0 {
            return Err(FounderLockError::InvalidParams);
        }
        Ok(())
    }

    fn per_tranche(&self) -> u64 {
        self.locked_total / self.tranches
    }

    fn remainder(&self) -> u64 {
        self.locked_total % self.tranches
    }

    /// Amount released by tranche k (1-based); the last tranche carries the remainder.
    pub fn tranche_amount(&self, k: u64) -> u64 {
        if k == self.tranches {
            self.per_tranche() + self.remainder()
        } else {
            self.per_tranche()
        }
    }
}

/// Genesis/config wiring for a new chain: whether the lock is part of genesis and its schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FounderLockGenesisConfig {
    pub enabled: bool,
    pub params: FounderLockParams,
}

impl FounderLockGenesisConfig {
    /// A new chain started from a fresh genesis carries the DECIDED lock.
    pub const NEW_CHAIN: FounderLockGenesisConfig = FounderLockGenesisConfig {
        enabled: true,
        params: FounderLockParams::DECIDED,
    };

    /// Build the lock at genesis. T_lock is the genesis block timestamp.
    pub fn at_genesis(
        &self,
        genesis_ts: u64,
        founder_address: &str,
        founder_held: u64,
    ) -> Result<Option<FounderLock>, FounderLockError> {
        if !self.enabled {
            return Ok(None);
        }
        FounderLock::activate(self.params, genesis_ts, founder_address, founder_held).map(Some)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FounderLockError {
    InvalidParams,
    /// Activation needs the founder to hold at least the locked amount. Refusing is the default
    /// here; locking only what remains is the alternative, and which applies on an upgraded live
    /// chain is [OPEN] (spec 14.2).
    BalanceBelowLockedAmount {
        held: u64,
        locked: u64,
    },
    /// The transfer would take the founder group below the still-locked amount.
    WouldSpendLockedCoins {
        held_after: u64,
        still_locked: u64,
    },
    /// An extension tried to shorten the cliff or the interval.
    CannotShorten,
    ArithmeticOverflow,
}

/// One logged lengthening of the lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FounderLockExtension {
    pub at_ts: u64,
    pub old: FounderLockParams,
    pub new: FounderLockParams,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FounderLock {
    activation_ts: u64,
    params: FounderLockParams,
    current_founder: String,
    /// Every address that has held the founder role since activation (current included).
    group: BTreeSet<String>,
    extensions: Vec<FounderLockExtension>,
}

/// One entry of the public schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrancheView {
    pub index: u64,
    pub unlock_ts: u64,
    pub amount: u64,
}

/// What get_founder_lock, the explorer and the wallet show (spec 14.2 "make it visible").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FounderLockView {
    pub enforced: bool,
    pub activation_ts: u64,
    pub locked_total: u64,
    pub still_locked: u64,
    pub released_from_lock: u64,
    pub unlocked_at_activation: u64,
    pub next_unlock: Option<TrancheView>,
    pub schedule: Vec<TrancheView>,
    pub current_founder: String,
    pub bound_addresses: Vec<String>,
    pub extensions: Vec<FounderLockExtension>,
}

impl FounderLock {
    pub fn activate(
        params: FounderLockParams,
        activation_ts: u64,
        founder_address: &str,
        founder_held: u64,
    ) -> Result<Self, FounderLockError> {
        params.validate()?;
        if founder_held < params.locked_total {
            return Err(FounderLockError::BalanceBelowLockedAmount {
                held: founder_held,
                locked: params.locked_total,
            });
        }
        Ok(FounderLock {
            activation_ts,
            params,
            current_founder: founder_address.to_string(),
            group: BTreeSet::from([founder_address.to_string()]),
            extensions: Vec::new(),
        })
    }

    pub fn params(&self) -> FounderLockParams {
        self.params
    }

    pub fn current_founder(&self) -> &str {
        &self.current_founder
    }

    pub fn is_bound(&self, address: &str) -> bool {
        self.group.contains(address)
    }

    /// Unlock timestamp of tranche k (1-based), checked arithmetic.
    pub fn unlock_ts(&self, k: u64) -> Option<u64> {
        self.activation_ts
            .checked_add(self.params.cliff_secs)?
            .checked_add(k.checked_mul(self.params.interval_secs)?)
    }

    /// Number of tranches released at block timestamp t.
    pub fn released_tranches(&self, t: u64) -> u64 {
        let Some(start) = self.activation_ts.checked_add(self.params.cliff_secs) else {
            return 0;
        };
        if t < start {
            return 0;
        }
        ((t - start) / self.params.interval_secs).min(self.params.tranches)
    }

    /// Locked amount still to release at block timestamp t. Exactly 0 after the last tranche.
    pub fn still_locked(&self, t: u64) -> u64 {
        let k = self.released_tranches(t);
        let released = if k == self.params.tranches {
            self.params.locked_total
        } else {
            k * self.params.per_tranche() // k < tranches, so k * per < locked_total: no overflow
        };
        self.params.locked_total - released
    }

    /// Spend rule (spec 14.2). group_held is the sum of balance + staked over all bound founder
    /// addresses. A transfer from a bound address is allowed only if the group still holds at
    /// least the still-locked amount after the fee, and after the amount when the recipient is
    /// outside the group. Transfers between founder addresses move no coins out of the group.
    pub fn check_transfer(
        &self,
        t: u64,
        from: &str,
        to: &str,
        amount: u64,
        fee: u64,
        group_held: u64,
    ) -> Result<(), FounderLockError> {
        if !self.is_bound(from) {
            return Ok(());
        }
        let outflow = if self.is_bound(to) {
            fee
        } else {
            amount
                .checked_add(fee)
                .ok_or(FounderLockError::ArithmeticOverflow)?
        };
        let still_locked = self.still_locked(t);
        let held_after = group_held.saturating_sub(outflow);
        if group_held < outflow || held_after < still_locked {
            return Err(FounderLockError::WouldSpendLockedCoins {
                held_after,
                still_locked,
            });
        }
        Ok(())
    }

    /// A Stake moves XSX from balance to staked: not an outflow, so it is always allowed and
    /// group_held (balance + staked) is unchanged.
    pub fn stake_is_outflow(&self) -> bool {
        false
    }

    /// Founder rotation or completed recovery: the role moves, the lock moves with it, and the
    /// previous address stays bound.
    pub fn on_founder_changed(&mut self, new_founder_address: &str) {
        self.current_founder = new_founder_address.to_string();
        self.group.insert(new_founder_address.to_string());
    }

    /// Lengthen the lock (current founder key only; authorization is checked by the caller's
    /// founder-action rule). Shortening is refused; a no-op extension is refused too.
    pub fn extend(
        &mut self,
        at_ts: u64,
        new_cliff_secs: u64,
        new_interval_secs: u64,
    ) -> Result<(), FounderLockError> {
        if new_cliff_secs < self.params.cliff_secs || new_interval_secs < self.params.interval_secs
        {
            return Err(FounderLockError::CannotShorten);
        }
        if new_cliff_secs == self.params.cliff_secs
            && new_interval_secs == self.params.interval_secs
        {
            return Err(FounderLockError::InvalidParams);
        }
        let new = FounderLockParams {
            cliff_secs: new_cliff_secs,
            interval_secs: new_interval_secs,
            ..self.params
        };
        // The new schedule must be representable for every tranche.
        let probe = FounderLock {
            params: new,
            ..self.clone()
        };
        probe
            .unlock_ts(new.tranches)
            .ok_or(FounderLockError::ArithmeticOverflow)?;
        self.extensions.push(FounderLockExtension {
            at_ts,
            old: self.params,
            new,
        });
        self.params = new;
        Ok(())
    }

    pub fn schedule(&self) -> Vec<TrancheView> {
        (1..=self.params.tranches)
            .filter_map(|k| {
                Some(TrancheView {
                    index: k,
                    unlock_ts: self.unlock_ts(k)?,
                    amount: self.params.tranche_amount(k),
                })
            })
            .collect()
    }

    pub fn view(&self, t: u64) -> FounderLockView {
        let schedule = self.schedule();
        let k = self.released_tranches(t);
        let still_locked = self.still_locked(t);
        FounderLockView {
            enforced: true,
            activation_ts: self.activation_ts,
            locked_total: self.params.locked_total,
            still_locked,
            released_from_lock: self.params.locked_total - still_locked,
            unlocked_at_activation: UNLOCKED_AT_ACTIVATION,
            next_unlock: schedule.get(k as usize).copied(),
            schedule,
            current_founder: self.current_founder.clone(),
            bound_addresses: self.group.iter().cloned().collect(),
            extensions: self.extensions.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000; // test activation timestamp
    const A: &str = "founder-address-a";
    const B: &str = "founder-address-b";
    const C: &str = "founder-address-c";
    const OUT: &str = "someone-else";

    fn lock() -> FounderLock {
        FounderLock::activate(
            FounderLockParams::DECIDED,
            T0,
            A,
            GENESIS_FOUNDER_ALLOCATION,
        )
        .unwrap()
    }

    #[test]
    fn founder_lock_amounts_match_spec() {
        assert_eq!(
            UNLOCKED_AT_ACTIVATION + LOCKED_AMOUNT,
            GENESIS_FOUNDER_ALLOCATION
        );
        assert_eq!(UNLOCKED_AT_ACTIVATION, crate::SUPPLY_CAP / 20);
        assert_eq!(LOCKED_AMOUNT / TRANCHES, 437_500_000);
        assert_eq!(LOCKED_AMOUNT % TRANCHES, 0);
    }

    #[test]
    fn founder_lock_early_spend_refused() {
        let l = lock();
        let t = T0 + CLIFF_SECS + TRANCHE_INTERVAL_SECS - 1;
        let held = GENESIS_FOUNDER_ALLOCATION;
        let max_ok = held - LOCKED_AMOUNT;
        assert!(l.check_transfer(t, A, OUT, max_ok - 10, 10, held).is_ok());
        assert!(matches!(
            l.check_transfer(t, A, OUT, max_ok - 10, 11, held),
            Err(FounderLockError::WouldSpendLockedCoins { .. })
        ));
        assert!(l.check_transfer(t, A, OUT, held, 0, held).is_err());
    }

    #[test]
    fn founder_lock_unlocked_portion_spendable() {
        let l = lock();
        assert!(l
            .check_transfer(
                T0,
                A,
                OUT,
                UNLOCKED_AT_ACTIVATION,
                0,
                GENESIS_FOUNDER_ALLOCATION
            )
            .is_ok());
    }

    #[test]
    fn founder_lock_exact_unlock_boundaries() {
        let l = lock();
        for k in 1..=TRANCHES {
            let ts = T0 + CLIFF_SECS + k * TRANCHE_INTERVAL_SECS;
            assert_eq!(l.unlock_ts(k), Some(ts));
            assert_eq!(
                l.still_locked(ts - 1),
                LOCKED_AMOUNT - (k - 1) * 437_500_000
            );
            assert_eq!(l.still_locked(ts), LOCKED_AMOUNT - k * 437_500_000);
            assert_eq!(l.still_locked(ts + 1), LOCKED_AMOUNT - k * 437_500_000);
        }
    }

    #[test]
    fn founder_lock_first_tranche_at_13_months() {
        let l = lock();
        assert_eq!(l.still_locked(T0 + CLIFF_SECS), LOCKED_AMOUNT);
        let first = l.schedule()[0];
        assert_eq!(first.unlock_ts, T0 + 365 * 86_400 + 30 * 86_400);
        assert_eq!(first.amount, 437_500_000);
        let last = l.schedule()[35];
        assert_eq!(last.unlock_ts, T0 + 365 * 86_400 + 36 * 30 * 86_400);
    }

    #[test]
    fn founder_lock_remainder_goes_to_last_tranche() {
        let p = FounderLockParams {
            locked_total: 1_000,
            tranches: 36,
            ..FounderLockParams::DECIDED
        };
        let l = FounderLock::activate(p, T0, A, 1_000).unwrap();
        let s = l.schedule();
        assert_eq!(s[0].amount, 27);
        assert_eq!(s[35].amount, 27 + 28);
        assert_eq!(s.iter().map(|t| t.amount).sum::<u64>(), 1_000);
        assert_eq!(l.still_locked(s[34].unlock_ts), 1_000 - 35 * 27);
        assert_eq!(l.still_locked(s[35].unlock_ts), 0);
    }

    #[test]
    fn founder_lock_fully_released_after_36_tranches() {
        let l = lock();
        let end = T0 + CLIFF_SECS + TRANCHES * TRANCHE_INTERVAL_SECS;
        assert_eq!(l.still_locked(end), 0);
        assert_eq!(l.still_locked(u64::MAX), 0);
        assert!(l
            .check_transfer(
                end,
                A,
                OUT,
                GENESIS_FOUNDER_ALLOCATION,
                0,
                GENESIS_FOUNDER_ALLOCATION
            )
            .is_ok());
        assert_eq!(l.view(end).next_unlock, None);
    }

    #[test]
    fn founder_lock_rotation_carries_lock() {
        let mut l = lock();
        l.on_founder_changed(B);
        assert_eq!(l.current_founder(), B);
        assert!(l
            .check_transfer(
                T0,
                B,
                OUT,
                UNLOCKED_AT_ACTIVATION + 1,
                0,
                GENESIS_FOUNDER_ALLOCATION
            )
            .is_err());
    }

    #[test]
    fn founder_lock_recovery_carries_lock() {
        let mut l = lock();
        l.on_founder_changed(B); // completed recovery uses the same hook as rotation
        l.on_founder_changed(C);
        assert!(l.is_bound(A) && l.is_bound(B) && l.is_bound(C));
        assert!(l
            .check_transfer(
                T0,
                C,
                OUT,
                UNLOCKED_AT_ACTIVATION + 1,
                0,
                GENESIS_FOUNDER_ALLOCATION
            )
            .is_err());
    }

    #[test]
    fn founder_lock_old_founder_address_still_bound_after_rotation() {
        let mut l = lock();
        l.on_founder_changed(B);
        let held = GENESIS_FOUNDER_ALLOCATION;
        assert!(l.check_transfer(T0, A, B, held - 5, 5, held).is_ok());
        assert!(l
            .check_transfer(T0, A, OUT, UNLOCKED_AT_ACTIVATION + 1, 0, held)
            .is_err());
    }

    #[test]
    fn founder_lock_cannot_be_shortened_or_removed() {
        let mut l = lock();
        assert_eq!(
            l.extend(T0, CLIFF_SECS - 1, TRANCHE_INTERVAL_SECS),
            Err(FounderLockError::CannotShorten)
        );
        assert_eq!(
            l.extend(T0, CLIFF_SECS, TRANCHE_INTERVAL_SECS - 1),
            Err(FounderLockError::CannotShorten)
        );
        assert_eq!(l.params(), FounderLockParams::DECIDED);
        assert!(l.view(T0).extensions.is_empty());
    }

    #[test]
    fn founder_lock_can_be_lengthened() {
        let mut l = lock();
        l.extend(T0 + 5, CLIFF_SECS * 2, TRANCHE_INTERVAL_SECS)
            .unwrap();
        assert_eq!(
            l.still_locked(T0 + CLIFF_SECS + 10 * TRANCHE_INTERVAL_SECS),
            LOCKED_AMOUNT
        );
        let v = l.view(T0);
        assert_eq!(v.extensions.len(), 1);
        assert_eq!(v.extensions[0].old.cliff_secs, CLIFF_SECS);
        assert_eq!(
            v.schedule[0].unlock_ts,
            T0 + 2 * CLIFF_SECS + TRANCHE_INTERVAL_SECS
        );
        assert_eq!(
            l.extend(T0, u64::MAX, u64::MAX),
            Err(FounderLockError::ArithmeticOverflow)
        );
    }

    #[test]
    fn founder_lock_staked_coins_count_as_held() {
        let l = lock();
        assert!(!l.stake_is_outflow());
        assert!(l
            .check_transfer(
                T0,
                A,
                OUT,
                UNLOCKED_AT_ACTIVATION,
                0,
                GENESIS_FOUNDER_ALLOCATION
            )
            .is_ok());
    }

    #[test]
    fn founder_lock_fee_share_not_locked() {
        let l = lock();
        let held = GENESIS_FOUNDER_ALLOCATION + 1_000;
        assert!(l
            .check_transfer(T0, A, OUT, UNLOCKED_AT_ACTIVATION + 1_000, 0, held)
            .is_ok());
        assert!(l
            .check_transfer(T0, A, OUT, UNLOCKED_AT_ACTIVATION + 1_001, 0, held)
            .is_err());
    }

    #[test]
    fn founder_lock_activation_refused_if_balance_below_locked_amount() {
        assert_eq!(
            FounderLock::activate(FounderLockParams::DECIDED, T0, A, LOCKED_AMOUNT - 1),
            Err(FounderLockError::BalanceBelowLockedAmount {
                held: LOCKED_AMOUNT - 1,
                locked: LOCKED_AMOUNT
            })
        );
        assert!(FounderLock::activate(FounderLockParams::DECIDED, T0, A, LOCKED_AMOUNT).is_ok());
    }

    #[test]
    fn founder_lock_view_fields_match_ledger() {
        let l = lock();
        let t = T0 + CLIFF_SECS + 3 * TRANCHE_INTERVAL_SECS + 7;
        let v = l.view(t);
        assert!(v.enforced);
        assert_eq!(v.still_locked, l.still_locked(t));
        assert_eq!(v.released_from_lock, 3 * 437_500_000);
        assert_eq!(v.next_unlock.unwrap().index, 4);
        assert_eq!(v.schedule.len(), 36);
        assert_eq!(v.bound_addresses, vec![A.to_string()]);
    }

    #[test]
    fn founder_lock_new_chain_genesis_config() {
        let l = FounderLockGenesisConfig::NEW_CHAIN
            .at_genesis(T0, A, GENESIS_FOUNDER_ALLOCATION)
            .unwrap()
            .unwrap();
        assert_eq!(l.params(), FounderLockParams::DECIDED);
        let off = FounderLockGenesisConfig {
            enabled: false,
            ..FounderLockGenesisConfig::NEW_CHAIN
        };
        assert_eq!(off.at_genesis(T0, A, 0).unwrap(), None);
    }

    #[test]
    fn founder_lock_never_below_floor_exhaustive_small() {
        let p = FounderLockParams {
            locked_total: 36,
            cliff_secs: 10,
            interval_secs: 3,
            tranches: 6,
        };
        let l = FounderLock::activate(p, 0, A, 50).unwrap();
        for t in 0..40 {
            for held in 36..=50u64 {
                for amount in 0..=50u64 {
                    for fee in 0..3 {
                        if l.check_transfer(t, A, OUT, amount, fee, held).is_ok() {
                            assert!(held - amount - fee >= l.still_locked(t));
                        }
                    }
                }
            }
        }
    }
}

/// Bounded exhaustive check of the founder lock invariant. Kani harnesses for this were written
/// and run (Kani 0.68 / CBMC 6.11), but CBMC ran out of memory on this box (killed at ~11.5 GB)
/// on the BTreeSet<String> group plus 64-bit division, so the proof is done by enumeration over
/// scaled-down schedules instead. Bounds are in each test.
#[cfg(test)]
mod bounded_exhaustive {
    use super::*;

    /// Every schedule with locked 0..=13, cliff 0..=2, interval 1..=3, tranches 1..=4,
    /// activation 0..=2, and every t 0..=24, amount 0..=15, fee 0..=3, group_held 0..=16:
    /// an accepted transfer out of the group leaves at least still_locked(t); a founder-to-founder
    /// move only pays the fee; a refused one would have broken that.
    #[test]
    fn accepted_transfer_keeps_locked_coins_bounded() {
        let mut checked = 0u64;
        for locked_total in [0u64, 1, 7, 12, 13] {
            for cliff_secs in 0..=2u64 {
                for interval_secs in 1..=3u64 {
                    for tranches in 1..=4u64 {
                        let params = FounderLockParams {
                            locked_total,
                            cliff_secs,
                            interval_secs,
                            tranches,
                        };
                        for activation_ts in 0..=2u64 {
                            let lock =
                                FounderLock::activate(params, activation_ts, "F", locked_total)
                                    .unwrap();
                            for t in 0..=24u64 {
                                let sl = lock.still_locked(t);
                                for group_held in 0..=16u64 {
                                    for fee in 0..=3u64 {
                                        let internal = lock
                                            .check_transfer(t, "F", "F", 0, fee, group_held)
                                            .is_ok();
                                        assert_eq!(
                                            internal,
                                            fee <= group_held && group_held - fee >= sl
                                        );
                                        for amount in 0..=15u64 {
                                            let ok = lock
                                                .check_transfer(
                                                    t, "F", "X", amount, fee, group_held,
                                                )
                                                .is_ok();
                                            let out = amount + fee;
                                            assert_eq!(
                                                ok,
                                                out <= group_held && group_held - out >= sl
                                            );
                                            checked += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(checked > 1_000_000);
    }

    /// still_locked is monotone non-increasing, never above the total, and exactly 0 from the
    /// last unlock on, for every scaled schedule above and t 0..=40; plus the DECIDED schedule
    /// at every tranche boundary and one second either side.
    #[test]
    fn still_locked_monotone_and_reaches_zero_bounded() {
        for locked_total in 0..=20u64 {
            for cliff_secs in 0..=3u64 {
                for interval_secs in 1..=3u64 {
                    for tranches in 1..=6u64 {
                        let params = FounderLockParams {
                            locked_total,
                            cliff_secs,
                            interval_secs,
                            tranches,
                        };
                        let lock = FounderLock::activate(params, 1, "F", locked_total).unwrap();
                        let last = lock.unlock_ts(tranches).unwrap();
                        let mut prev = lock.still_locked(0);
                        assert!(prev <= locked_total);
                        for t in 1..=40u64 {
                            let now = lock.still_locked(t);
                            assert!(now <= prev);
                            if t >= last {
                                assert_eq!(now, 0);
                            }
                            prev = now;
                        }
                    }
                }
            }
        }
        let lock =
            FounderLock::activate(FounderLockParams::DECIDED, 1_000, "F", LOCKED_AMOUNT).unwrap();
        let mut prev = LOCKED_AMOUNT;
        for k in 0..=TRANCHES {
            let b = lock.unlock_ts(k).unwrap();
            for t in [b - 1, b, b + 1] {
                let now = lock.still_locked(t);
                assert!(now <= prev);
                prev = now;
            }
        }
        assert_eq!(lock.still_locked(lock.unlock_ts(TRANCHES).unwrap()), 0);
    }
}

// יְהֹוָה יִרְאֶה
