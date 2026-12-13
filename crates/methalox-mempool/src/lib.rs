// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Pending transactions waiting for a block. The pool owns its own bookkeeping (capacity,
//! duplicate detection, pending nonce chain, pending debit reservation, pruning); the caller
//! supplies confirmed nonces and balances from the ledger. Moved from the v13.5.1 node; error
//! strings unchanged.

use methalox_ledger::tx_fee;
use methalox_types::Transaction;

/// Maximum number of pending transactions.
pub const MAX_MEMPOOL: usize = 5_000;

/// Pending transactions in arrival order. Block building takes and restores tx_pool directly.
#[derive(Clone, Debug, Default)]
pub struct Mempool {
    pub tx_pool: Vec<Transaction>,
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.tx_pool.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tx_pool.is_empty()
    }

    /// True when the pool holds MAX_MEMPOOL or more transactions.
    pub fn is_full(&self) -> bool {
        self.tx_pool.len() >= MAX_MEMPOOL
    }

    /// True when a transaction with the same (from, nonce, asset) is already pending.
    pub fn has_pending(&self, from: &str, nonce: u64, asset: &str) -> bool {
        self.tx_pool.iter().any(|existing| {
            existing.from == from && existing.nonce == nonce && existing.asset == asset
        })
    }

    /// Next nonce the pool accepts for (from, asset): confirmed nonce + 1, then the continuous
    /// run of pending nonces. u64::MAX on overflow.
    pub fn next_nonce(&self, confirmed: u64, from: &str, asset: &str) -> u64 {
        let Some(mut expect) = confirmed.checked_add(1) else {
            return u64::MAX;
        };
        let mut pending: Vec<u64> = self
            .tx_pool
            .iter()
            .filter(|t| t.from == from && t.asset == asset)
            .map(|t| t.nonce)
            .collect();
        pending.sort_unstable();
        for n in pending {
            if n == expect {
                let Some(next) = expect.checked_add(1) else {
                    return u64::MAX;
                };
                expect = next;
            } else if n > expect {
                break;
            }
        }
        expect
    }

    /// Sum of amount + fee over all pending transactions of (from, asset).
    pub fn reserved_debits(&self, from: &str, asset: &str) -> Result<u64, String> {
        let mut reserved = 0u64;
        for pending in self
            .tx_pool
            .iter()
            .filter(|p| p.from == from && p.asset == asset)
        {
            let pending_fee = tx_fee(pending).ok_or_else(|| "pending fee overflow".to_string())?;
            let pending_total = pending
                .amount
                .checked_add(pending_fee)
                .ok_or_else(|| "pending amount overflow".to_string())?;
            reserved = reserved
                .checked_add(pending_total)
                .ok_or_else(|| "pending reservation overflow".to_string())?;
        }
        Ok(reserved)
    }

    /// Keep only next-or-future nonces; drop entries whose nonce is already consumed.
    pub fn prune(&mut self, confirmed_nonce: impl Fn(&str, &str) -> u64) {
        self.tx_pool
            .retain(|tx| tx.nonce > confirmed_nonce(&tx.from, &tx.asset));
    }

    pub fn push(&mut self, tx: Transaction) {
        self.tx_pool.push(tx);
    }
}

// יְהֹוָה יִרְאֶה
