// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # methalox-lampstand: the Lampstand trait for the seven lamps
//!
//! **Status: Phase 2 library, BUILT and tested; NOT wired into consensus, the node or any RPC.**
//!
//! A lamp is an outside chain together with its operator. A lampstand is the free, local Rust
//! copy of that chain's checking code that every Methalox node runs: "is this stamp really final
//! on that chain?" (spec section 3). The seven lamps are BTC, ETH, XRP, NEAR, Hedera, Algorand
//! and IOTA (spec O2, locked). Methalox is not a lamp.
//!
//! This crate defines:
//! - [`LampId`]: the seven lamps, in lamp order.
//! - [`StampTarget`], [`LampStamp`], [`StampVerdict`]: what a lamp is asked to check and what it
//!   reports. Only a verdict of VALID counts (spec 6.4).
//! - [`Lampstand`]: the trait each per-chain lampstand implements (Phase 4).
//! - [`LampStatus`]: LIT, DARK, LAGGING or DISPUTED (spec 6.2).
//! - [`simulated::SimulatedLamp`]: a TEST-ONLY lamp, compiled only under `cfg(test)` or the
//!   `simulated-lamp` feature, whose label always contains `SIMULATED`.
//!
//! The crate holds no keys, opens no network connection and uses no floating-point arithmetic.

use sha2::{Digest, Sha256};
use std::fmt;

/// Domain of the stamp payload hash (spec 6.4).
pub const STAMP_DOMAIN: &[u8] = b"METHALOX-STAMP-V1";

/// Number of lamps.
pub const LAMP_COUNT: usize = 7;

/// A 32-byte hash.
pub type Hash32 = [u8; 32];

/// The seven lamps, in lamp order (spec O2). The index is the position in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LampId {
    /// Bitcoin.
    Btc,
    /// Ethereum.
    Eth,
    /// XRP Ledger.
    Xrp,
    /// NEAR.
    Near,
    /// Hedera.
    Hedera,
    /// Algorand.
    Algorand,
    /// IOTA.
    Iota,
}

impl LampId {
    /// All seven lamps, in lamp order.
    pub const ALL: [LampId; LAMP_COUNT] = [
        LampId::Btc,
        LampId::Eth,
        LampId::Xrp,
        LampId::Near,
        LampId::Hedera,
        LampId::Algorand,
        LampId::Iota,
    ];

    /// Position in lamp order, 0 to 6.
    pub const fn index(self) -> usize {
        match self {
            LampId::Btc => 0,
            LampId::Eth => 1,
            LampId::Xrp => 2,
            LampId::Near => 3,
            LampId::Hedera => 4,
            LampId::Algorand => 5,
            LampId::Iota => 6,
        }
    }

    /// Lamp at a position in lamp order.
    pub const fn from_index(i: usize) -> Option<LampId> {
        if i < LAMP_COUNT {
            Some(LampId::ALL[i])
        } else {
            None
        }
    }

    /// Short upper-case name.
    pub const fn name(self) -> &'static str {
        match self {
            LampId::Btc => "BTC",
            LampId::Eth => "ETH",
            LampId::Xrp => "XRP",
            LampId::Near => "NEAR",
            LampId::Hedera => "HEDERA",
            LampId::Algorand => "ALGORAND",
            LampId::Iota => "IOTA",
        }
    }
}

impl fmt::Display for LampId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A set of lamps as a 7-bit mask (bit i = lamp i in lamp order).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LampSet(u8);

impl LampSet {
    /// No lamps.
    pub const EMPTY: LampSet = LampSet(0);
    /// All seven lamps.
    pub const ALL: LampSet = LampSet(0x7f);

    /// Build from a raw mask; bits above the seven lamps are rejected.
    pub const fn from_bits(bits: u8) -> Option<LampSet> {
        if bits & !0x7f == 0 {
            Some(LampSet(bits))
        } else {
            None
        }
    }

    /// Raw mask.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Same set with `lamp` added.
    pub const fn with(self, lamp: LampId) -> LampSet {
        LampSet(self.0 | (1 << lamp.index()))
    }

    /// Same set without `lamp`.
    pub const fn without(self, lamp: LampId) -> LampSet {
        LampSet(self.0 & !(1 << lamp.index()))
    }

    /// Whether `lamp` is in the set.
    pub const fn contains(self, lamp: LampId) -> bool {
        self.0 & (1 << lamp.index()) != 0
    }

    /// Number of lamps in the set.
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }

    /// Lamps in the set, in lamp order.
    pub fn iter(self) -> impl Iterator<Item = LampId> {
        LampId::ALL.into_iter().filter(move |l| self.contains(*l))
    }
}

/// A Crown Lock position: Demiurge index i and rolling-checkpoint number k (spec 6.5).
/// The Demiurge record itself is checkpoint 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// Demiurge index.
    pub demiurge_index: u64,
    /// Rolling-checkpoint number; 0 for the Demiurge record itself.
    pub checkpoint: u64,
}

impl Position {
    /// The position of Demiurge record `i`.
    pub const fn record(i: u64) -> Position {
        Position {
            demiurge_index: i,
            checkpoint: 0,
        }
    }
}

/// The canonical record a lamp is asked to check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StampTarget {
    /// Methalox chain id.
    pub chain_id: String,
    /// Demiurge index i.
    pub demiurge_index: u64,
    /// Root R_i that Methalox committed.
    pub root: Hash32,
    /// BFT commit-certificate hash of the record's last block.
    pub commit_cert_hash: Hash32,
}

/// What the anchor states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampVerdict {
    /// The lamp checked the record and found it VALID.
    Valid,
    /// The lamp checked the record and found it invalid.
    Invalid,
    /// The anchor only shows the record was seen, not checked.
    Seen,
}

/// A lamp stamp: evidence that a lamp anchored a verdict for a record.
///
/// The stamp carries public data only. Checking the operator key and the chain's inclusion and
/// finality rules is the lampstand's job (spec 6.4 points 2 and 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LampStamp {
    /// Lamp that posted the stamp.
    pub lamp: LampId,
    /// Methalox chain id named in the anchor.
    pub chain_id: String,
    /// Demiurge index i.
    pub demiurge_index: u64,
    /// Root the stamp names.
    pub root: Hash32,
    /// Commit-certificate hash the stamp names.
    pub commit_cert_hash: Hash32,
    /// Verdict stated by the anchor.
    pub verdict: StampVerdict,
    /// Registered operator key id that posted the anchor (public identifier only).
    pub operator_key_id: Hash32,
    /// The lampstand proved inclusion and finality by its chain's own rules.
    pub finality_proven: bool,
}

/// Why a stamp is not a valid stamp for a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampRejection {
    /// The stamp is from a different lamp than this lampstand.
    WrongLamp,
    /// The stamp names a different chain id.
    WrongChainId,
    /// The stamp names a different Demiurge index.
    WrongIndex,
    /// The stamp names a different root than Methalox committed.
    RootMismatch,
    /// The stamp names a different commit-certificate hash.
    CommitCertMismatch,
    /// The anchor does not state VALID.
    NotValid,
    /// The anchor was not posted by the lamp's registered operator key.
    UnknownOperator,
    /// Inclusion and finality were not proven by the lamp chain's rules.
    FinalityNotProven,
}

/// Result of checking a stamp.
pub type StampCheck = Result<(), StampRejection>;

/// The lampstand interface: one per lamp (spec 6.7 adapter design).
pub trait Lampstand {
    /// The lamp this lampstand checks.
    fn lamp(&self) -> LampId;

    /// True only for a simulated lamp. Simulated lamps are for tests and must be shown as such.
    fn is_simulated(&self) -> bool {
        false
    }

    /// Label for display. A simulated lamp's label always contains `SIMULATED`.
    fn label(&self) -> String {
        self.lamp().name().to_string()
    }

    /// Check a stamp against the canonical target by this lamp's chain rules.
    fn verify_stamp(&self, stamp: &LampStamp, target: &StampTarget) -> StampCheck;
}

/// Stamp payload hash: SHA-256("METHALOX-STAMP-V1" || lp(chain_id) || u64 i || R_i || commit_cert_hash),
/// with lp a u64 little-endian length prefix (spec 6.4 point 1, length-prefixed so the chain id
/// boundary is unambiguous).
pub fn stamp_payload_hash(
    chain_id: &str,
    demiurge_index: u64,
    root: &Hash32,
    commit_cert_hash: &Hash32,
) -> Hash32 {
    let mut h = Sha256::new();
    h.update(STAMP_DOMAIN);
    h.update((chain_id.len() as u64).to_le_bytes());
    h.update(chain_id.as_bytes());
    h.update(demiurge_index.to_le_bytes());
    h.update(root);
    h.update(commit_cert_hash);
    h.finalize().into()
}

/// Checks shared by every lampstand (spec 6.4 points 1, 2 and 4). A per-chain lampstand calls
/// this first and then applies its own inclusion and finality rules.
pub fn check_common(
    lamp: LampId,
    registered_operator: &Hash32,
    stamp: &LampStamp,
    target: &StampTarget,
) -> StampCheck {
    if stamp.lamp != lamp {
        return Err(StampRejection::WrongLamp);
    }
    if stamp.chain_id != target.chain_id {
        return Err(StampRejection::WrongChainId);
    }
    if stamp.demiurge_index != target.demiurge_index {
        return Err(StampRejection::WrongIndex);
    }
    if stamp.root != target.root {
        return Err(StampRejection::RootMismatch);
    }
    if stamp.commit_cert_hash != target.commit_cert_hash {
        return Err(StampRejection::CommitCertMismatch);
    }
    if stamp.verdict != StampVerdict::Valid {
        return Err(StampRejection::NotValid);
    }
    if stamp.operator_key_id != *registered_operator {
        return Err(StampRejection::UnknownOperator);
    }
    if !stamp.finality_proven {
        return Err(StampRejection::FinalityNotProven);
    }
    Ok(())
}

/// Status of a lamp as shown to users, the Looking Glass and the RPC (spec 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LampStatus {
    /// Switched on and its stamps are current.
    Lit,
    /// Switched off, or not producing stamps.
    Dark,
    /// Switched on but behind.
    Lagging,
    /// Conflicting results recorded.
    Disputed,
}

impl fmt::Display for LampStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LampStatus::Lit => "LIT",
            LampStatus::Dark => "DARK",
            LampStatus::Lagging => "LAGGING",
            LampStatus::Disputed => "DISPUTED",
        })
    }
}

/// TEST-ONLY simulated lamp. Compiled only in tests or with the `simulated-lamp` feature.
#[cfg(any(test, feature = "simulated-lamp"))]
pub mod simulated {
    use super::*;

    /// Marker every simulated label carries.
    pub const SIMULATED_MARK: &str = "SIMULATED";

    /// A simulated lamp for tests and the thin-slice harness. It is not a real lampstand: it
    /// checks the common stamp rules against a registered operator id and trusts the
    /// `finality_proven` flag the test sets. Its label always contains `SIMULATED`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SimulatedLamp {
        lamp: LampId,
        registered_operator: Hash32,
    }

    impl SimulatedLamp {
        /// A simulated lamp for `lamp` with the given registered operator key id.
        pub const fn new(lamp: LampId, registered_operator: Hash32) -> Self {
            SimulatedLamp {
                lamp,
                registered_operator,
            }
        }

        /// Build a VALID stamp from this simulated lamp for `target`.
        pub fn stamp_valid(&self, target: &StampTarget) -> LampStamp {
            LampStamp {
                lamp: self.lamp,
                chain_id: target.chain_id.clone(),
                demiurge_index: target.demiurge_index,
                root: target.root,
                commit_cert_hash: target.commit_cert_hash,
                verdict: StampVerdict::Valid,
                operator_key_id: self.registered_operator,
                finality_proven: true,
            }
        }
    }

    impl Lampstand for SimulatedLamp {
        fn lamp(&self) -> LampId {
            self.lamp
        }

        fn is_simulated(&self) -> bool {
            true
        }

        fn label(&self) -> String {
            format!("{} ({SIMULATED_MARK})", self.lamp.name())
        }

        fn verify_stamp(&self, stamp: &LampStamp, target: &StampTarget) -> StampCheck {
            check_common(self.lamp, &self.registered_operator, stamp, target)
        }
    }

    impl fmt::Display for SimulatedLamp {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.label())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::simulated::SimulatedLamp;
    use super::*;
    use proptest::prelude::*;

    fn target() -> StampTarget {
        StampTarget {
            chain_id: "methalox-test".into(),
            demiurge_index: 3,
            root: [0x11; 32],
            commit_cert_hash: [0x22; 32],
        }
    }

    #[test]
    fn seven_lamps_in_locked_order() {
        let names: Vec<&str> = LampId::ALL.iter().map(|l| l.name()).collect();
        assert_eq!(
            names,
            ["BTC", "ETH", "XRP", "NEAR", "HEDERA", "ALGORAND", "IOTA"]
        );
        for (i, l) in LampId::ALL.iter().enumerate() {
            assert_eq!(l.index(), i);
            assert_eq!(LampId::from_index(i), Some(*l));
        }
        assert_eq!(LampId::from_index(7), None);
    }

    #[test]
    fn lamp_set_counts_and_rejects_high_bits() {
        let s = LampSet::EMPTY.with(LampId::Btc).with(LampId::Iota);
        assert_eq!(s.count(), 2);
        assert!(s.contains(LampId::Btc) && !s.contains(LampId::Eth));
        assert_eq!(s.without(LampId::Btc).count(), 1);
        assert_eq!(LampSet::ALL.count(), 7);
        assert_eq!(LampSet::from_bits(0x80), None);
        assert_eq!(LampSet::from_bits(0x7f), Some(LampSet::ALL));
        assert_eq!(
            s.iter().collect::<Vec<_>>(),
            vec![LampId::Btc, LampId::Iota]
        );
    }

    #[test]
    fn simulated_lamp_is_always_labelled_simulated() {
        for l in LampId::ALL {
            let s = SimulatedLamp::new(l, [1; 32]);
            assert!(s.is_simulated());
            assert!(s.label().contains("SIMULATED"));
            assert!(s.to_string().contains("SIMULATED"));
            assert_eq!(s.lamp(), l);
        }
    }

    #[test]
    fn simulated_lamp_accepts_valid_and_rejects_each_defect() {
        let s = SimulatedLamp::new(LampId::Eth, [7; 32]);
        let t = target();
        let good = s.stamp_valid(&t);
        assert_eq!(s.verify_stamp(&good, &t), Ok(()));

        let mut x = good.clone();
        x.lamp = LampId::Btc;
        assert_eq!(s.verify_stamp(&x, &t), Err(StampRejection::WrongLamp));
        let mut x = good.clone();
        x.chain_id = "other".into();
        assert_eq!(s.verify_stamp(&x, &t), Err(StampRejection::WrongChainId));
        let mut x = good.clone();
        x.demiurge_index = 4;
        assert_eq!(s.verify_stamp(&x, &t), Err(StampRejection::WrongIndex));
        let mut x = good.clone();
        x.root = [0x12; 32];
        assert_eq!(s.verify_stamp(&x, &t), Err(StampRejection::RootMismatch));
        let mut x = good.clone();
        x.commit_cert_hash = [0x23; 32];
        assert_eq!(
            s.verify_stamp(&x, &t),
            Err(StampRejection::CommitCertMismatch)
        );
        for v in [StampVerdict::Seen, StampVerdict::Invalid] {
            let mut x = good.clone();
            x.verdict = v;
            assert_eq!(s.verify_stamp(&x, &t), Err(StampRejection::NotValid));
        }
        let mut x = good.clone();
        x.operator_key_id = [8; 32];
        assert_eq!(s.verify_stamp(&x, &t), Err(StampRejection::UnknownOperator));
        let mut x = good;
        x.finality_proven = false;
        assert_eq!(
            s.verify_stamp(&x, &t),
            Err(StampRejection::FinalityNotProven)
        );
    }

    #[test]
    fn stamp_payload_hash_binds_every_field() {
        let a = stamp_payload_hash("ab", 1, &[1; 32], &[2; 32]);
        assert_ne!(a, stamp_payload_hash("a", 1, &[1; 32], &[2; 32]));
        assert_ne!(a, stamp_payload_hash("ab", 2, &[1; 32], &[2; 32]));
        assert_ne!(a, stamp_payload_hash("ab", 1, &[3; 32], &[2; 32]));
        assert_ne!(a, stamp_payload_hash("ab", 1, &[1; 32], &[3; 32]));
        // Length prefix keeps ("ab","c") apart from ("a","bc") style splits.
        assert_ne!(
            stamp_payload_hash("abc", 1, &[1; 32], &[2; 32]),
            stamp_payload_hash("ab", 1, &[1; 32], &[2; 32])
        );
    }

    proptest! {
        #[test]
        fn stamp_payload_hash_is_deterministic_and_index_sensitive(i in any::<u64>(), j in any::<u64>(), r in any::<[u8; 32]>()) {
            let a = stamp_payload_hash("c", i, &r, &[0; 32]);
            prop_assert_eq!(a, stamp_payload_hash("c", i, &r, &[0; 32]));
            if i != j {
                prop_assert_ne!(a, stamp_payload_hash("c", j, &r, &[0; 32]));
            }
        }

        #[test]
        fn any_root_change_is_rejected(delta in 1u8..=255, byte in 0usize..32) {
            let s = SimulatedLamp::new(LampId::Near, [7; 32]);
            let t = target();
            let mut st = s.stamp_valid(&t);
            st.root[byte] ^= delta;
            prop_assert_eq!(s.verify_stamp(&st, &t), Err(StampRejection::RootMismatch));
        }
    }
}
// יְהֹוָה יִרְאֶה
