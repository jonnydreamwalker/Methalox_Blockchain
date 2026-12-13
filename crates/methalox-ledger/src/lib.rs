// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Methalox ledger: account balances and nonces, XSX supply, staking and validator set, fee
//! rules, fee split (validator / founder / 1% burn) and the tail reward.
//!
//! Moved verbatim from the v13.5.1 node (items made pub). Property tests for supply
//! conservation and nonces live in methalox-node (ledger_props).

/// Quantum canary escrow and safety mode (spec 18.1): module only, not wired into the chain.
pub mod canary;

/// Founder genesis-share lock (spec 14.2): rule, schedule, view and new-chain genesis config.
pub mod founder_lock;

use methalox_crypto::{stake_registration, validator_id_from_pubkey_hex};
use methalox_types::{Transaction, TransactionKind};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const TX_FEE_BPS: u64 = 10;

pub const SUPPLY_CAP: u64 = 105_000_000_000;

pub const BASE_TAIL_REWARD: u64 = 50;

pub const CAP_TO_MINT_RATIO: u64 = 10_000_000;

pub fn tx_fee(tx: &Transaction) -> Option<u64> {
    if matches!(
        tx.kind,
        TransactionKind::Stake { .. } | TransactionKind::AnchorPrivate { .. }
    ) {
        return Some(0);
    }
    tx.amount.checked_mul(TX_FEE_BPS).map(|v| v / 10_000)
}

pub fn expected_fees(txs: &[Transaction]) -> Option<BTreeMap<String, u64>> {
    let mut m = BTreeMap::new();
    for tx in txs {
        let f = tx_fee(tx)?;
        if f > 0 {
            let e = m.entry(tx.asset.clone()).or_insert(0u64);
            *e = e.checked_add(f)?;
        }
    }
    Some(m)
}

/// Account and staking state: balances, supply, validator set, founder key and the
/// private-anchor index. Changed only by applying blocks.
pub struct LedgerState {
    pub balances: HashMap<String, HashMap<String, (u64, u64)>>,
    pub treasury: HashMap<String, u64>,
    pub xsx_circulating: u64,
    pub validators: HashSet<String>,
    pub staked: HashMap<String, u64>,
    pub validator_keys: HashMap<String, String>,
    pub founder_pubkey: String,
    pub anchored_private_txs: HashSet<(String, String)>,
}

impl LedgerState {
    /// Account address that receives the founder fee rake.
    pub fn founder_account(&self) -> String {
        validator_id_from_pubkey_hex(&self.founder_pubkey)
    }

    pub fn checked_total_stake(&self) -> Option<u64> {
        self.staked
            .values()
            .try_fold(0u64, |sum, value| sum.checked_add(*value))
    }

    pub fn get_balance_mut<'a>(
        balances: &'a mut HashMap<String, HashMap<String, (u64, u64)>>,
        address: &str,
        asset: &str,
    ) -> &'a mut (u64, u64) {
        balances
            .entry(address.to_string())
            .or_default()
            .entry(asset.to_string())
            .or_insert((0, 0))
    }

    pub fn balance_of(&self, address: &str, asset: &str) -> (u64, u64) {
        self.balances
            .get(address)
            .and_then(|m| m.get(asset))
            .copied()
            .unwrap_or((0, 0))
    }

    /// Stake is keyed by validator ID, which is the validator's ML-DSA-44 account address.
    pub fn stake_of_address(&self, address: &str) -> u64 {
        self.staked.get(address).copied().unwrap_or(0)
    }

    pub fn distribute_tail_reward(&mut self) {
        let Some(total_stake) = self.checked_total_stake() else {
            return;
        };
        if total_stake == 0 {
            return;
        }

        let shortfall = SUPPLY_CAP.saturating_sub(self.xsx_circulating);
        let dynamic = shortfall / CAP_TO_MINT_RATIO;
        let mut tail_reward_total = BASE_TAIL_REWARD + dynamic;
        if tail_reward_total > shortfall {
            tail_reward_total = shortfall;
        }
        if tail_reward_total == 0 {
            return;
        }

        // `staked` is keyed by validator ID = the validator's spendable ML-DSA-44 account address.
        let payouts: Vec<(String, u64)> = self
            .staked
            .iter()
            .map(|(vid, stake)| {
                (
                    vid.clone(),
                    (tail_reward_total as u128 * *stake as u128 / total_stake as u128) as u64,
                )
            })
            .collect();
        for (acct, share) in payouts {
            if share > 0 {
                let (balance, _) = Self::get_balance_mut(&mut self.balances, &acct, "XSX");
                *balance = balance
                    .checked_add(share)
                    .expect("validated tail-reward credit cannot overflow");
            }
        }

        self.xsx_circulating = self
            .xsx_circulating
            .checked_add(tail_reward_total)
            .expect("tail reward is capped by circulating-supply shortfall");
    }

    pub fn apply_fees(&mut self, fees_this_block: &BTreeMap<String, u64>, validator: &str) {
        // Validator IDs are ML-DSA-44 account addresses; the founder rake goes to the founder account.
        let validator_account = validator.to_string();
        let founder_account = self.founder_account();
        for (asset, total_fee) in fees_this_block {
            let total_fee = *total_fee;
            let validator_share = total_fee / 2;
            let founder_rake = total_fee - validator_share;

            let (val_balance, _) =
                Self::get_balance_mut(&mut self.balances, &validator_account, asset);
            *val_balance = val_balance
                .checked_add(validator_share)
                .expect("validated validator fee credit cannot overflow");

            if asset == "XSX" {
                let burn_amount = founder_rake / 100; // 1% integer burn
                let founder_keep = founder_rake - burn_amount;
                self.xsx_circulating = self
                    .xsx_circulating
                    .checked_sub(burn_amount)
                    .expect("fee burn cannot exceed circulating supply");
                let (founder_balance, _) =
                    Self::get_balance_mut(&mut self.balances, &founder_account, asset);
                *founder_balance = founder_balance
                    .checked_add(founder_keep)
                    .expect("validated founder fee credit cannot overflow");
            } else {
                let (founder_balance, _) =
                    Self::get_balance_mut(&mut self.balances, &founder_account, asset);
                *founder_balance = founder_balance
                    .checked_add(founder_rake)
                    .expect("validated founder fee credit cannot overflow");
            }
        }
    }

    pub fn apply_tx_effects(&mut self, tx: &Transaction) {
        let fee = tx_fee(tx).expect("validated transaction fee cannot overflow");
        let total = tx
            .amount
            .checked_add(fee)
            .expect("validated transaction total cannot overflow");
        let (balance, _) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
        *balance = balance
            .checked_sub(total)
            .expect("validated block debit cannot underflow");

        match &tx.kind {
            TransactionKind::Stake { amount, .. } => {
                let (vid, key_hex) = stake_registration(tx)
                    .expect("validated stake tx is from an ML-DSA-44 account");
                self.validator_keys.insert(vid.clone(), key_hex);
                let stake = self.staked.entry(vid.clone()).or_insert(0);
                *stake = stake
                    .checked_add(*amount)
                    .expect("validated stake increase cannot overflow");
                self.validators.insert(vid);
            }
            TransactionKind::Transfer => {
                let (to_balance, _) = Self::get_balance_mut(&mut self.balances, &tx.to, &tx.asset);
                *to_balance = to_balance
                    .checked_add(tx.amount)
                    .expect("validated recipient credit cannot overflow");
            }
            TransactionKind::AnchorPrivate { anchor } => {
                self.anchored_private_txs
                    .insert((anchor.domain_id.clone(), anchor.transaction_id.clone()));
            }
        }

        let (_, nonce) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
        *nonce = nonce
            .checked_add(1)
            .expect("validated account nonce cannot overflow");
    }
}

// יְהֹוָה יִרְאֶה
