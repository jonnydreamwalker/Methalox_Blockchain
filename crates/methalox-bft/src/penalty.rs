// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Jail, stake freeze and the unbonding lock (engine-neutral; BUILT here, NOT wired).
//!
//! Founder decision Dec 13, 2026:
//! - A validator with verified cryptographic evidence against it (see [`crate::evidence`]) is
//!   **jailed at once** (it may not vote or propose) and its **stake is frozen** until the slash is
//!   applied. Only cryptographic evidence slashes; Guardian or AI output is advice and never moves
//!   funds.
//! - Leaving stake goes through an **unbonding lock of 21 days [DECIDED] (founder, Dec 13, 2026)**
//!   ([`UNBONDING_LOCK_SECS`]). Stake in the lock is still slashable: evidence found during the
//!   lock reaches it. Only withdrawn stake is out of reach.
//! - The slash is split 85% treasury vault / 15% reporter by [`crate::evidence::slash_split`];
//!   supply is conserved exactly.
//!
//! [OPEN]: how a jailed validator is released (unjail) and how much one offence slashes. This module
//! keeps the validator jailed after the slash and takes the slash amount as input.

use crate::evidence::{slash_split, SlashSplit};

/// Unbonding lock, 21 days. **[DECIDED]** by the founder on Dec 13, 2026 (named constant).
pub const UNBONDING_LOCK_SECS: u64 = 21 * 24 * 60 * 60;

/// One pending withdrawal inside the unbonding lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unbonding {
    pub amount: u64,
    pub started_at_secs: u64,
}

impl Unbonding {
    pub fn matures_at_secs(&self) -> u64 {
        self.started_at_secs.saturating_add(UNBONDING_LOCK_SECS)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PenaltyError {
    Jailed,
    Frozen,
    NotEnoughBonded,
    NotFrozen,
}

/// Result of applying a slash to an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSlash {
    pub split: SlashSplit,
    pub from_bonded: u64,
    pub from_unbonding: u64,
}

/// A validator's stake: bonded, in the unbonding lock, plus jail and freeze flags.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StakeAccount {
    pub bonded: u64,
    pub unbonding: Vec<Unbonding>,
    pub jailed: bool,
    pub frozen: bool,
}

impl StakeAccount {
    pub fn new(bonded: u64) -> StakeAccount {
        StakeAccount {
            bonded,
            ..StakeAccount::default()
        }
    }

    /// Bonded plus everything still in the unbonding lock: what evidence can reach.
    pub fn slashable(&self) -> u64 {
        self.unbonding
            .iter()
            .fold(self.bonded, |a, u| a.saturating_add(u.amount))
    }

    /// Voting power counted by the validator set: zero while jailed.
    pub fn voting_power(&self) -> u64 {
        if self.jailed {
            0
        } else {
            self.bonded
        }
    }

    /// Verified evidence arrived: jail now and freeze all stake until the slash is applied.
    pub fn jail_and_freeze(&mut self) {
        self.jailed = true;
        self.frozen = true;
    }

    /// Move stake into the unbonding lock. Refused while jailed or frozen.
    pub fn begin_unbond(&mut self, amount: u64, now_secs: u64) -> Result<(), PenaltyError> {
        if self.frozen {
            return Err(PenaltyError::Frozen);
        }
        if self.jailed {
            return Err(PenaltyError::Jailed);
        }
        if amount > self.bonded {
            return Err(PenaltyError::NotEnoughBonded);
        }
        self.bonded -= amount;
        self.unbonding.push(Unbonding {
            amount,
            started_at_secs: now_secs,
        });
        Ok(())
    }

    /// Pay out every entry whose 21-day lock has passed. Refused while frozen.
    pub fn withdraw_matured(&mut self, now_secs: u64) -> Result<u64, PenaltyError> {
        if self.frozen {
            return Err(PenaltyError::Frozen);
        }
        let mut paid = 0u64;
        self.unbonding.retain(|u| {
            if now_secs >= u.matures_at_secs() {
                paid = paid.saturating_add(u.amount);
                false
            } else {
                true
            }
        });
        Ok(paid)
    }

    /// Apply the slash to a frozen account: bonded stake first, then the unbonding lock (newest
    /// entry first), capped at what is slashable. Unfreezes afterwards; the validator stays jailed.
    pub fn apply_slash(&mut self, amount: u64) -> Result<AccountSlash, PenaltyError> {
        if !self.frozen {
            return Err(PenaltyError::NotFrozen);
        }
        let take = amount.min(self.slashable());
        let from_bonded = take.min(self.bonded);
        self.bonded -= from_bonded;
        let mut rest = take - from_bonded;
        for u in self.unbonding.iter_mut().rev() {
            if rest == 0 {
                break;
            }
            let t = rest.min(u.amount);
            u.amount -= t;
            rest -= t;
        }
        self.unbonding.retain(|u| u.amount > 0);
        self.frozen = false;
        Ok(AccountSlash {
            split: slash_split(take),
            from_bonded,
            from_unbonding: take - from_bonded,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 24 * 60 * 60;

    #[test]
    fn unbonding_lock_is_21_days() {
        assert_eq!(UNBONDING_LOCK_SECS, 21 * DAY);
        let mut a = StakeAccount::new(1_000);
        a.begin_unbond(400, 100).unwrap();
        assert_eq!(a.bonded, 600);
        assert_eq!(a.voting_power(), 600);
        assert_eq!(a.withdraw_matured(100 + 21 * DAY - 1), Ok(0));
        assert_eq!(a.withdraw_matured(100 + 21 * DAY), Ok(400));
        assert!(a.unbonding.is_empty());
        assert_eq!(a.begin_unbond(601, 0), Err(PenaltyError::NotEnoughBonded));
    }

    #[test]
    fn evidence_jails_freezes_and_reaches_stake_in_the_lock() {
        let mut a = StakeAccount::new(1_000);
        a.begin_unbond(700, 0).unwrap();
        // Evidence found on day 20, inside the lock.
        a.jail_and_freeze();
        assert_eq!(a.voting_power(), 0);
        assert_eq!(a.begin_unbond(1, 20 * DAY), Err(PenaltyError::Frozen));
        assert_eq!(
            a.withdraw_matured(30 * DAY),
            Err(PenaltyError::Frozen),
            "frozen even after maturity"
        );
        let s = a.apply_slash(500).unwrap();
        assert_eq!((s.from_bonded, s.from_unbonding), (300, 200));
        assert_eq!((s.split.treasury, s.split.reporter), (425, 75));
        assert_eq!(a.slashable(), 500);
        assert!(a.jailed && !a.frozen);
        assert_eq!(a.withdraw_matured(30 * DAY), Ok(500));
        assert_eq!(a.begin_unbond(0, 30 * DAY), Err(PenaltyError::Jailed));
    }

    #[test]
    fn slash_needs_freeze_and_is_capped_and_conserves() {
        let mut a = StakeAccount::new(10);
        assert_eq!(a.apply_slash(5), Err(PenaltyError::NotFrozen));
        a.begin_unbond(3, 0).unwrap();
        a.begin_unbond(4, 1).unwrap();
        a.jail_and_freeze();
        let before = a.slashable();
        let s = a.apply_slash(u64::MAX).unwrap();
        assert_eq!(s.split.slashed, before);
        assert_eq!(a.slashable() + s.split.treasury + s.split.reporter, before);
        assert!(a.unbonding.is_empty() && a.bonded == 0);
    }

    #[test]
    fn withdrawn_stake_is_out_of_reach() {
        let mut a = StakeAccount::new(100);
        a.begin_unbond(100, 0).unwrap();
        assert_eq!(a.withdraw_matured(21 * DAY), Ok(100));
        a.jail_and_freeze();
        assert_eq!(a.apply_slash(50).unwrap().split.slashed, 0);
    }
}
// יְהֹוָה יִרְאֶה
