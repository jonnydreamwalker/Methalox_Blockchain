// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Wallet watch and suspected-link flags. Advice and human review only.
//!
//! The hound keeps a read-only record of each offender's known wallets (stake, reward and
//! withdrawal addresses), fed by the caller from public chain data. When a fund movement touches
//! one of those wallets while the offender is jailed, frozen, or has stake inside the 21-day
//! unbonding lock ([`methalox_bft::penalty::UNBONDING_LOCK_SECS`], DECIDED), it raises an alert.
//!
//! Suspected links: the other side of such a movement, if it is not one of the offender's known
//! wallets, is flagged for **human review only**, with a reason and a confidence label. A flag
//! never moves funds and never counts as evidence.

use std::collections::{BTreeMap, BTreeSet};

use methalox_bft::penalty::UNBONDING_LOCK_SECS;
use methalox_bft::ValidatorId;

/// Public account address, as the ledger uses it.
pub type Address = String;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WalletRole {
    Stake,
    Reward,
    Withdrawal,
}

/// An offender's known wallets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownWallets {
    pub stake: Address,
    pub reward: Address,
    pub withdrawal: Address,
}

impl KnownWallets {
    pub fn roles_of(&self, a: &str) -> Vec<WalletRole> {
        let mut r = Vec::new();
        if self.stake == a {
            r.push(WalletRole::Stake);
        }
        if self.reward == a {
            r.push(WalletRole::Reward);
        }
        if self.withdrawal == a {
            r.push(WalletRole::Withdrawal);
        }
        r
    }
    fn all(&self) -> BTreeSet<&str> {
        [
            self.stake.as_str(),
            self.reward.as_str(),
            self.withdrawal.as_str(),
        ]
        .into_iter()
        .collect()
    }
}

/// Read-only snapshot of an offender's penalty state, as seen on chain at a given time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PenaltyStatus {
    pub jailed: bool,
    pub frozen: bool,
    /// Start times (seconds) of stake entries still inside the unbonding lock.
    pub unbonding_started_secs: Vec<u64>,
}

impl PenaltyStatus {
    /// Reasons the offender is under watch at `now_secs`.
    pub fn watch_reasons(&self, now_secs: u64) -> Vec<WatchReason> {
        let mut r = Vec::new();
        if self.jailed {
            r.push(WatchReason::Jailed);
        }
        if self.frozen {
            r.push(WatchReason::Frozen);
        }
        if self
            .unbonding_started_secs
            .iter()
            .any(|&s| now_secs < s.saturating_add(UNBONDING_LOCK_SECS))
        {
            r.push(WatchReason::InUnbondingLock);
        }
        r
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchReason {
    Jailed,
    Frozen,
    InUnbondingLock,
}

/// A public fund movement observed on chain (read-only copy).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundMovement {
    pub tx_id: String,
    pub from: Address,
    pub to: Address,
    pub amount: u64,
    pub at_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Outgoing,
    Incoming,
    /// Between two known wallets of the same offender.
    Internal,
}

/// Alert: funds moved on a known wallet of an offender under watch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovementAlert {
    pub validator: ValidatorId,
    pub wallet: Address,
    pub roles: Vec<WalletRole>,
    pub direction: Direction,
    pub reasons: Vec<WatchReason>,
    pub movement: FundMovement,
}

/// Confidence label for a heuristic link. Heuristics are never proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkReason {
    /// Received funds from a known wallet of the offender while the offender was under watch.
    ReceivedFromKnownWallet { from: Address, transfers: u32 },
    /// Sent funds to a known wallet of the offender while the offender was under watch.
    SentToKnownWallet { to: Address, transfers: u32 },
}

/// A wallet that may be linked to an offender. **For human review only.**
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewFlag {
    pub validator: ValidatorId,
    pub wallet: Address,
    pub reasons: Vec<LinkReason>,
    pub confidence: Confidence,
    /// Always true.
    pub human_review_only: bool,
}

#[derive(Clone, Debug)]
struct Offender {
    wallets: KnownWallets,
    status: PenaltyStatus,
}

#[derive(Clone, Debug, Default)]
struct LinkTally {
    received: BTreeMap<Address, u32>,
    sent: BTreeMap<Address, u32>,
}

/// Tracks offenders' wallets. Read-only data; no ledger access.
#[derive(Clone, Debug, Default)]
pub struct WalletWatch {
    offenders: BTreeMap<ValidatorId, Offender>,
    links: BTreeMap<(ValidatorId, Address), LinkTally>,
    seen_tx: BTreeSet<(String, ValidatorId)>,
}

/// Result of observing one movement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchOutcome {
    pub alerts: Vec<MovementAlert>,
    pub review_flags: Vec<ReviewFlag>,
}

impl WalletWatch {
    pub fn new() -> Self {
        WalletWatch::default()
    }

    /// Start watching an offender's known wallets.
    pub fn watch(&mut self, validator: ValidatorId, wallets: KnownWallets, status: PenaltyStatus) {
        self.offenders
            .insert(validator, Offender { wallets, status });
    }

    /// Update the read-only penalty snapshot for a watched offender.
    pub fn update_status(&mut self, validator: &ValidatorId, status: PenaltyStatus) {
        if let Some(o) = self.offenders.get_mut(validator) {
            o.status = status;
        }
    }

    pub fn is_watched(&self, validator: &ValidatorId) -> bool {
        self.offenders.contains_key(validator)
    }

    /// Observe one public fund movement.
    pub fn observe(&mut self, m: &FundMovement) -> WatchOutcome {
        let mut out = WatchOutcome::default();
        let ids: Vec<ValidatorId> = self.offenders.keys().copied().collect();
        for id in ids {
            let o = &self.offenders[&id];
            let from_roles = o.wallets.roles_of(&m.from);
            let to_roles = o.wallets.roles_of(&m.to);
            if from_roles.is_empty() && to_roles.is_empty() {
                continue;
            }
            let reasons = o.status.watch_reasons(m.at_secs);
            if reasons.is_empty() {
                continue;
            }
            if !self.seen_tx.insert((m.tx_id.clone(), id)) {
                continue;
            }
            let known = o.wallets.all();
            let internal = !from_roles.is_empty() && !to_roles.is_empty();
            if !from_roles.is_empty() {
                out.alerts.push(MovementAlert {
                    validator: id,
                    wallet: m.from.clone(),
                    roles: from_roles.clone(),
                    direction: if internal {
                        Direction::Internal
                    } else {
                        Direction::Outgoing
                    },
                    reasons: reasons.clone(),
                    movement: m.clone(),
                });
            }
            if !to_roles.is_empty() && !internal {
                out.alerts.push(MovementAlert {
                    validator: id,
                    wallet: m.to.clone(),
                    roles: to_roles.clone(),
                    direction: Direction::Incoming,
                    reasons: reasons.clone(),
                    movement: m.clone(),
                });
            }
            if internal {
                if !to_roles.is_empty() && m.from != m.to {
                    out.alerts.push(MovementAlert {
                        validator: id,
                        wallet: m.to.clone(),
                        roles: to_roles.clone(),
                        direction: Direction::Internal,
                        reasons: reasons.clone(),
                        movement: m.clone(),
                    });
                }
                continue;
            }
            // Suspected link: the side that is not a known wallet.
            let tally = self
                .links
                .entry((
                    id,
                    if from_roles.is_empty() {
                        m.from.clone()
                    } else {
                        m.to.clone()
                    },
                ))
                .or_default();
            if !from_roles.is_empty() && !known.contains(m.to.as_str()) {
                *tally.received.entry(m.from.clone()).or_default() += 1;
            } else if !to_roles.is_empty() && !known.contains(m.from.as_str()) {
                *tally.sent.entry(m.to.clone()).or_default() += 1;
            }
            let other = if from_roles.is_empty() {
                m.from.clone()
            } else {
                m.to.clone()
            };
            out.review_flags.push(self.flag(id, &other));
        }
        out
    }

    fn flag(&self, id: ValidatorId, wallet: &str) -> ReviewFlag {
        let t = self
            .links
            .get(&(id, wallet.to_string()))
            .cloned()
            .unwrap_or_default();
        let mut reasons = Vec::new();
        for (from, n) in &t.received {
            reasons.push(LinkReason::ReceivedFromKnownWallet {
                from: from.clone(),
                transfers: *n,
            });
        }
        for (to, n) in &t.sent {
            reasons.push(LinkReason::SentToKnownWallet {
                to: to.clone(),
                transfers: *n,
            });
        }
        let total: u32 = t.received.values().sum::<u32>() + t.sent.values().sum::<u32>();
        let distinct_known = t.received.len() + t.sent.len();
        let both_ways = !t.received.is_empty() && !t.sent.is_empty();
        // PROPOSED heuristic thresholds (not decided by the founder):
        // High: funds both ways, or touching two or more different known wallets.
        // Medium: two or more transfers one way. Low: a single transfer.
        let confidence = if both_ways || distinct_known >= 2 {
            Confidence::High
        } else if total >= 2 {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        ReviewFlag {
            validator: id,
            wallet: wallet.to_string(),
            reasons,
            confidence,
            human_review_only: true,
        }
    }

    /// All current review flags.
    pub fn review_flags(&self) -> Vec<ReviewFlag> {
        self.links.keys().map(|(id, w)| self.flag(*id, w)).collect()
    }
}
// יְהֹוָה יִרְאֶה
