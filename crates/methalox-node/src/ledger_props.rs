// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Property tests for LedgerState invariants:
//! - supply conservation: sum of all XSX balances == xsx_circulating after every block
//!   (transfers, fee split with 1% burn, tail reward);
//! - nonces: each applied transaction raises its sender's nonce by exactly one and no other nonce moves.

use super::*;
use proptest::prelude::*;

fn xsx_total(ledger: &LedgerState) -> u128 {
    ledger
        .balances
        .values()
        .filter_map(|a| a.get("XSX"))
        .map(|(b, _)| *b as u128)
        .sum()
}

fn nonces(ledger: &LedgerState) -> BTreeMap<String, u64> {
    ledger
        .balances
        .iter()
        .filter_map(|(addr, a)| a.get("XSX").map(|(_, n)| (addr.clone(), *n)))
        .collect()
}

fn transfer(from: &str, to: &str, amount: u64, nonce: u64) -> Transaction {
    Transaction {
        from: from.to_string(),
        public_key: vec![],
        to: to.to_string(),
        amount,
        kind: TransactionKind::Transfer,
        signature: vec![],
        timestamp: GENESIS_TIMESTAMP + 1,
        nonce,
        commitment: String::new(),
        blinding_factor: 0,
        asset: "XSX".to_string(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn supply_is_conserved_and_nonces_advance_by_one(
        blocks in prop::collection::vec(
            prop::collection::vec((0usize..5, 0usize..5, 1u16..=u16::MAX), 0..6),
            1..12,
        )
    ) {
        let chain = MethaloxChain::new_with_founder(String::new(), FOUNDER_ADDRESS.to_string());
        let mut ledger = chain.ledger;
        let founder = validator_id_from_pubkey_hex(FOUNDER_ADDRESS);
        let accounts: Vec<String> = std::iter::once(founder.clone())
            .chain(["a1", "b2", "c3", "d4"].iter().map(|p| p.repeat(32)))
            .collect();
        prop_assert_eq!(xsx_total(&ledger), ledger.xsx_circulating as u128);
        for ops in blocks {
            let mut txs = Vec::new();
            for (f, t, frac) in ops {
                let (from, to) = (&accounts[f], &accounts[t]);
                let (bal, nonce) = ledger.balance_of(from, "XSX");
                // Spend at most half the balance so amount + fee (0.1%) always fits.
                let amount = ((bal as u128 * frac as u128) / (2 * u16::MAX as u128)) as u64;
                if amount == 0 { continue; }
                let tx = transfer(from, to, amount, nonce);
                let before = nonces(&ledger);
                ledger.apply_tx_effects(&tx);
                let after = nonces(&ledger);
                for (addr, n) in &after {
                    let old = before.get(addr).copied().unwrap_or(0);
                    if addr == from { prop_assert_eq!(*n, old + 1); } else { prop_assert_eq!(*n, old); }
                }
                txs.push(tx);
            }
            let fees = expected_fees(&txs).expect("fees fit in u64");
            ledger.apply_fees(&fees, &founder);
            ledger.distribute_tail_reward();
            prop_assert_eq!(xsx_total(&ledger), ledger.xsx_circulating as u128);
        }
    }

    #[test]
    fn fee_is_ten_bps_rounded_down_and_never_exceeds_amount(amount in any::<u64>()) {
        let tx = transfer("a", "b", amount, 0);
        match tx_fee(&tx) {
            Some(fee) => {
                prop_assert_eq!(fee as u128, amount as u128 * TX_FEE_BPS as u128 / 10_000);
                prop_assert!(fee <= amount);
            }
            None => prop_assert!(amount.checked_mul(TX_FEE_BPS).is_none()),
        }
    }
}

// יְהֹוָה יִרְאֶה
