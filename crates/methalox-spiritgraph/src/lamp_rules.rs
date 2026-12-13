// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Lamp rules (spec 6.7 point 5 and 6.9), as pure state machines with no keys and no network.
//!
//! 1. Retirement: the current founder key's public declaration plus one witness co-signature
//!    (Enoch or Elijah), then a 30-day review window (2,592,000 s by block timestamps) during
//!    which the founder key may withdraw it. The Guardian only advises: its advice is recorded
//!    and has no effect on the outcome. Records sealed before retirement stay valid and are
//!    marked as having a retired lamp. Signature checking (ML-DSA-44 and SLH-DSA) is done by the
//!    caller's major-action rule; this module receives the verified signer roles.
//! 2. DOWN detection: a lamp is DOWN only when the lamp chain itself has stopped producing
//!    blocks, as reported by a quorum of independent node sources (LampChainSource, test doubles
//!    in tests). If the chain is live but our stamps fail, that is censorship: no switch, and
//!    resend / raise-fee / alert actions instead.
//!
//! Not built here: the rolling backup-set switch (spec 6.8 gating is [OPEN]) and the gap
//! re-deal ceremony (5-of-6 on retirement, fresh 6-of-7 on replacement).

/// Lamps are indexed 0..7 in the order BTC, ETH, XRP, NEAR, Hedera, Algorand, IOTA.
pub const LAMP_COUNT: usize = 7;
/// Review window for a retirement declaration (DECIDED: 30 days by block timestamps).
pub const RETIREMENT_WINDOW_SECS: u64 = 2_592_000;
/// Wait before a lamp counts as DOWN. PROPOSED (24 h), not confirmed by the founder.
pub const PROPOSED_DOWN_WAIT_SECS: u64 = 86_400;
/// How many independent sources must agree. PROPOSED; "several" is [OPEN] in spec 6.9.
pub const PROPOSED_DOWN_SOURCE_QUORUM: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Witness {
    Enoch,
    Elijah,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetirementState {
    Pending { declared_ts: u64 },
    Withdrawn { at_ts: u64 },
    Effective { at_ts: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetirementDeclaration {
    pub lamp: usize,
    pub reason: String,
    pub evidence_hash: [u8; 32],
    pub witness: Witness,
    pub guardian_advice: Option<String>,
    pub objections: Vec<String>,
    pub state: RetirementState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LampRuleError {
    NotCurrentFounder,
    MissingWitnessCoSignature,
    UnknownLamp,
    AlreadyRetired,
    DeclarationPending,
    NoPendingDeclaration,
    WindowNotOver { ends_ts: u64 },
}

/// Who verifiably signed a lamp action (checked upstream by the major-action rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedSigners {
    pub current_founder: bool,
    pub witness: Option<Witness>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LampSet {
    retired: [bool; LAMP_COUNT],
    declarations: Vec<RetirementDeclaration>,
}

impl LampSet {
    pub fn is_retired(&self, lamp: usize) -> bool {
        self.retired.get(lamp).copied().unwrap_or(false)
    }

    pub fn active_lamps(&self) -> Vec<usize> {
        (0..LAMP_COUNT).filter(|&i| !self.retired[i]).collect()
    }

    pub fn declarations(&self) -> &[RetirementDeclaration] {
        &self.declarations
    }

    fn pending_index(&self, lamp: usize) -> Option<usize> {
        self.declarations
            .iter()
            .position(|d| d.lamp == lamp && matches!(d.state, RetirementState::Pending { .. }))
    }

    pub fn declare_retirement(
        &mut self,
        signers: VerifiedSigners,
        lamp: usize,
        reason: &str,
        evidence_hash: [u8; 32],
        guardian_advice: Option<&str>,
        now_ts: u64,
    ) -> Result<(), LampRuleError> {
        if !signers.current_founder {
            return Err(LampRuleError::NotCurrentFounder);
        }
        let witness = signers
            .witness
            .ok_or(LampRuleError::MissingWitnessCoSignature)?;
        if lamp >= LAMP_COUNT {
            return Err(LampRuleError::UnknownLamp);
        }
        if self.retired[lamp] {
            return Err(LampRuleError::AlreadyRetired);
        }
        if self.pending_index(lamp).is_some() {
            return Err(LampRuleError::DeclarationPending);
        }
        self.declarations.push(RetirementDeclaration {
            lamp,
            reason: reason.to_string(),
            evidence_hash,
            witness,
            guardian_advice: guardian_advice.map(str::to_string),
            objections: Vec::new(),
            state: RetirementState::Pending {
                declared_ts: now_ts,
            },
        });
        Ok(())
    }

    /// Anyone may object; objections are logged and do not change the outcome by themselves.
    pub fn object(&mut self, lamp: usize, text: &str) -> Result<(), LampRuleError> {
        let i = self
            .pending_index(lamp)
            .ok_or(LampRuleError::NoPendingDeclaration)?;
        self.declarations[i].objections.push(text.to_string());
        Ok(())
    }

    /// The current founder key may withdraw before the declaration takes effect.
    pub fn withdraw(
        &mut self,
        signers: VerifiedSigners,
        lamp: usize,
        now_ts: u64,
    ) -> Result<(), LampRuleError> {
        if !signers.current_founder {
            return Err(LampRuleError::NotCurrentFounder);
        }
        let i = self
            .pending_index(lamp)
            .ok_or(LampRuleError::NoPendingDeclaration)?;
        self.declarations[i].state = RetirementState::Withdrawn { at_ts: now_ts };
        Ok(())
    }

    /// Take effect in the first block whose timestamp is at or past the end of the window.
    pub fn finalize(&mut self, lamp: usize, now_ts: u64) -> Result<(), LampRuleError> {
        let i = self
            .pending_index(lamp)
            .ok_or(LampRuleError::NoPendingDeclaration)?;
        let RetirementState::Pending { declared_ts } = self.declarations[i].state else {
            return Err(LampRuleError::NoPendingDeclaration);
        };
        let ends_ts = declared_ts.saturating_add(RETIREMENT_WINDOW_SECS);
        if now_ts < ends_ts {
            return Err(LampRuleError::WindowNotOver { ends_ts });
        }
        self.declarations[i].state = RetirementState::Effective { at_ts: now_ts };
        self.retired[lamp] = true;
        Ok(())
    }

    /// A record sealed with stamps from these lamps: still valid, but flagged when any of its
    /// lamps has since been retired (records are never rewritten).
    pub fn record_has_retired_lamp(&self, record_lamps: &[usize]) -> bool {
        record_lamps.iter().any(|&l| self.is_retired(l))
    }
}

// ---------------------------------------------------------------- DOWN detection (spec 6.9)

/// What one independent node of a lamp chain reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTip {
    pub height: u64,
    pub block_ts: u64,
}

/// One independent node source for a lamp chain (an RPC endpoint, a light client, ...).
pub trait LampChainSource {
    fn source_id(&self) -> &str;
    /// Latest block seen by this source, or None if the source is unreachable.
    fn tip(&self) -> Option<ChainTip>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LampHealth {
    /// The chain is producing blocks and our stamps land.
    Up,
    /// The chain is live but our stamps have not landed: censorship. No switch.
    Censored { actions: Vec<CensorshipAction> },
    /// A quorum of independent sources agree the chain has made no block for the wait.
    Down { since_ts: u64 },
    /// Not enough sources answered to decide either way: no switch, alert only.
    Undetermined { answered: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CensorshipAction {
    ResendFromFreshAddress,
    ResendThroughDifferentRelay,
    RaiseFee,
    RaiseAlert,
}

/// Classify a lamp at now_ts. last_stamp_landed_ts is the block time of our last stamp that
/// landed on that chain.
pub fn classify_lamp(
    sources: &[&dyn LampChainSource],
    last_stamp_landed_ts: u64,
    now_ts: u64,
) -> LampHealth {
    let tips: Vec<ChainTip> = sources.iter().filter_map(|s| s.tip()).collect();
    if tips.len() < PROPOSED_DOWN_SOURCE_QUORUM {
        return LampHealth::Undetermined {
            answered: tips.len(),
        };
    }
    let stale: Vec<&ChainTip> = tips
        .iter()
        .filter(|t| now_ts.saturating_sub(t.block_ts) >= PROPOSED_DOWN_WAIT_SECS)
        .collect();
    let live = tips.len() - stale.len();
    // DOWN needs a quorum of stale sources AND no source showing a recent block: a single
    // source with a fresh block proves the chain is alive.
    if live == 0 && stale.len() >= PROPOSED_DOWN_SOURCE_QUORUM {
        let since_ts = stale.iter().map(|t| t.block_ts).max().unwrap_or(0);
        return LampHealth::Down { since_ts };
    }
    if live > 0 && now_ts.saturating_sub(last_stamp_landed_ts) >= PROPOSED_DOWN_WAIT_SECS {
        return LampHealth::Censored {
            actions: vec![
                CensorshipAction::ResendFromFreshAddress,
                CensorshipAction::ResendThroughDifferentRelay,
                CensorshipAction::RaiseFee,
                CensorshipAction::RaiseAlert,
            ],
        };
    }
    if live > 0 {
        LampHealth::Up
    } else {
        LampHealth::Undetermined {
            answered: tips.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    const NOW: u64 = 2_000_000_000;
    const FOUNDER_AND_WITNESS: VerifiedSigners = VerifiedSigners {
        current_founder: true,
        witness: Some(Witness::Enoch),
    };

    struct FakeSource(&'static str, Option<ChainTip>);
    impl LampChainSource for FakeSource {
        fn source_id(&self) -> &str {
            self.0
        }
        fn tip(&self) -> Option<ChainTip> {
            self.1
        }
    }
    fn tip(ts: u64) -> Option<ChainTip> {
        Some(ChainTip {
            height: 1,
            block_ts: ts,
        })
    }

    #[test]
    fn retirement_needs_founder_and_witness() {
        let mut s = LampSet::default();
        let founder_only = VerifiedSigners {
            current_founder: true,
            witness: None,
        };
        let witness_only = VerifiedSigners {
            current_founder: false,
            witness: Some(Witness::Elijah),
        };
        assert_eq!(
            s.declare_retirement(founder_only, 2, "r", [0; 32], None, NOW),
            Err(LampRuleError::MissingWitnessCoSignature)
        );
        assert_eq!(
            s.declare_retirement(witness_only, 2, "r", [0; 32], None, NOW),
            Err(LampRuleError::NotCurrentFounder)
        );
        assert!(s
            .declare_retirement(FOUNDER_AND_WITNESS, 2, "r", [0; 32], None, NOW)
            .is_ok());
        assert_eq!(
            s.declare_retirement(FOUNDER_AND_WITNESS, 2, "r", [0; 32], None, NOW),
            Err(LampRuleError::DeclarationPending)
        );
        assert_eq!(
            s.declare_retirement(FOUNDER_AND_WITNESS, 7, "r", [0; 32], None, NOW),
            Err(LampRuleError::UnknownLamp)
        );
    }

    #[test]
    fn retirement_takes_effect_only_after_30_days() {
        let mut s = LampSet::default();
        s.declare_retirement(FOUNDER_AND_WITNESS, 2, "r", [1; 32], None, NOW)
            .unwrap();
        assert_eq!(
            s.finalize(2, NOW + 30 * DAY - 1),
            Err(LampRuleError::WindowNotOver {
                ends_ts: NOW + 30 * DAY
            })
        );
        assert!(!s.is_retired(2));
        s.finalize(2, NOW + 30 * DAY).unwrap();
        assert!(s.is_retired(2));
        assert_eq!(s.active_lamps(), vec![0, 1, 3, 4, 5, 6]);
        assert_eq!(
            s.declare_retirement(FOUNDER_AND_WITNESS, 2, "r", [0; 32], None, NOW),
            Err(LampRuleError::AlreadyRetired)
        );
    }

    #[test]
    fn retirement_can_be_withdrawn_by_founder_only() {
        let mut s = LampSet::default();
        s.declare_retirement(FOUNDER_AND_WITNESS, 4, "r", [0; 32], None, NOW)
            .unwrap();
        let not_founder = VerifiedSigners {
            current_founder: false,
            witness: Some(Witness::Enoch),
        };
        assert_eq!(
            s.withdraw(not_founder, 4, NOW + 1),
            Err(LampRuleError::NotCurrentFounder)
        );
        s.withdraw(FOUNDER_AND_WITNESS, 4, NOW + 1).unwrap();
        assert_eq!(
            s.finalize(4, NOW + 31 * DAY),
            Err(LampRuleError::NoPendingDeclaration)
        );
        assert!(!s.is_retired(4));
    }

    #[test]
    fn guardian_advice_and_objections_are_logged_without_authority() {
        let mut s = LampSet::default();
        s.declare_retirement(
            FOUNDER_AND_WITNESS,
            1,
            "r",
            [0; 32],
            Some("advise against"),
            NOW,
        )
        .unwrap();
        s.object(1, "evidence is weak").unwrap();
        s.finalize(1, NOW + 30 * DAY).unwrap();
        assert!(s.is_retired(1));
        let d = &s.declarations()[0];
        assert_eq!(d.guardian_advice.as_deref(), Some("advise against"));
        assert_eq!(d.objections.len(), 1);
    }

    #[test]
    fn records_sealed_before_retirement_stay_valid_and_are_marked() {
        let mut s = LampSet::default();
        let record = [0, 1, 2, 3, 4, 5, 6];
        assert!(!s.record_has_retired_lamp(&record));
        s.declare_retirement(FOUNDER_AND_WITNESS, 6, "r", [0; 32], None, NOW)
            .unwrap();
        s.finalize(6, NOW + 30 * DAY).unwrap();
        assert!(s.record_has_retired_lamp(&record));
        assert!(!s.record_has_retired_lamp(&[0, 1, 2, 3, 4, 5]));
    }

    #[test]
    fn lamp_down_only_when_quorum_of_sources_see_no_blocks() {
        let a = FakeSource("a", tip(NOW - DAY - 5));
        let b = FakeSource("b", tip(NOW - DAY - 9));
        let c = FakeSource("c", tip(NOW - 2 * DAY));
        assert_eq!(
            classify_lamp(&[&a, &b, &c], NOW - 3 * DAY, NOW),
            LampHealth::Down {
                since_ts: NOW - DAY - 5
            }
        );
    }

    #[test]
    fn one_fresh_source_proves_chain_alive_so_no_down() {
        let a = FakeSource("a", tip(NOW - 2 * DAY));
        let b = FakeSource("b", tip(NOW - 2 * DAY));
        let c = FakeSource("c", tip(NOW - 60));
        let h = classify_lamp(&[&a, &b, &c], NOW - 3 * DAY, NOW);
        assert!(matches!(h, LampHealth::Censored { .. }), "{h:?}");
    }

    #[test]
    fn live_chain_with_failing_stamps_is_censorship_not_down() {
        let a = FakeSource("a", tip(NOW - 10));
        let b = FakeSource("b", tip(NOW - 20));
        let c = FakeSource("c", tip(NOW - 30));
        match classify_lamp(&[&a, &b, &c], NOW - DAY, NOW) {
            LampHealth::Censored { actions } => {
                assert!(actions.contains(&CensorshipAction::ResendFromFreshAddress));
                assert!(actions.contains(&CensorshipAction::ResendThroughDifferentRelay));
                assert!(actions.contains(&CensorshipAction::RaiseFee));
                assert!(actions.contains(&CensorshipAction::RaiseAlert));
            }
            other => panic!("expected censorship, got {other:?}"),
        }
        assert_eq!(classify_lamp(&[&a, &b, &c], NOW - 100, NOW), LampHealth::Up);
    }

    #[test]
    fn too_few_answering_sources_never_switch() {
        let a = FakeSource("a", tip(NOW - 5 * DAY));
        let b = FakeSource("b", tip(NOW - 5 * DAY));
        let c = FakeSource("c", None);
        assert_eq!(
            classify_lamp(&[&a, &b, &c], 0, NOW),
            LampHealth::Undetermined { answered: 2 }
        );
    }

    #[test]
    fn down_wait_is_the_named_proposed_constant() {
        assert_eq!(PROPOSED_DOWN_WAIT_SECS, 24 * 3600);
        let a = FakeSource("a", tip(NOW - PROPOSED_DOWN_WAIT_SECS + 1));
        let b = FakeSource("b", tip(NOW - PROPOSED_DOWN_WAIT_SECS));
        let c = FakeSource("c", tip(NOW - PROPOSED_DOWN_WAIT_SECS));
        assert!(!matches!(
            classify_lamp(&[&a, &b, &c], 0, NOW),
            LampHealth::Down { .. }
        ));
    }
}

// יְהֹוָה יִרְאֶה
