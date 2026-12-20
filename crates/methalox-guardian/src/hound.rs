// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The cheater hound: ties the hunt, evidence filing and wallet watch together.
//!
//! Every output is an [`Advisory`]. The hound takes read-only inputs (signed votes, validator
//! sets, public fund movements, penalty snapshots) and returns advice. It holds no keys and has
//! no handle to the ledger, the store, consensus or the node.

use std::collections::BTreeMap;

use methalox_bft::evidence::Misbehavior;
use methalox_bft::{Domain, SignedVote, ValidatorId, ValidatorSet};

use crate::advisory::Advisory;
use crate::evidence::{FiledEvidence, ReporterAddress};
use crate::hunt::{IgnoredVote, Observation, VoteHunt};
use crate::wallets::{
    FundMovement, KnownWallets, MovementAlert, PenaltyStatus, ReviewFlag, WalletWatch,
};

/// Advice produced by the hound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HoundAdvice {
    /// Evidence found and filed with the reporter address.
    EvidenceFiled(FiledEvidence),
    /// Funds moved on an offender's known wallet while under watch.
    WalletMovement(MovementAlert),
    /// A wallet that may be linked to an offender: human review only.
    SuspectedLink(ReviewFlag),
}

/// Result of feeding one vote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoteReport {
    pub advice: Vec<Advisory<HoundAdvice>>,
    pub ignored: Option<IgnoredVote>,
    pub identical_repeat: bool,
}

/// The cheater hound.
#[derive(Clone, Debug)]
pub struct CheaterHound {
    reporter: ReporterAddress,
    hunt: VoteHunt,
    wallets: WalletWatch,
    /// Offenders found so far and the evidence filed against them.
    offenders: BTreeMap<ValidatorId, Vec<FiledEvidence>>,
}

impl CheaterHound {
    /// A hound that tags every filed evidence with `reporter`.
    pub fn new(reporter: ReporterAddress) -> Self {
        CheaterHound {
            reporter,
            hunt: VoteHunt::new(),
            wallets: WalletWatch::new(),
            offenders: BTreeMap::new(),
        }
    }

    pub fn reporter(&self) -> &ReporterAddress {
        &self.reporter
    }

    pub fn hunt(&self) -> &VoteHunt {
        &self.hunt
    }

    /// Feed one engine-neutral signed vote from any engine.
    pub fn observe_vote(
        &mut self,
        domain: &Domain,
        set: &ValidatorSet,
        vote: &SignedVote,
    ) -> VoteReport {
        let mut r = VoteReport::default();
        match self.hunt.observe(domain, set, vote) {
            Observation::Recorded => {}
            Observation::IdenticalRepeat => r.identical_repeat = true,
            Observation::Ignored(why) => r.ignored = Some(why),
            Observation::Offences(list) => {
                for m in list {
                    let filed = FiledEvidence {
                        evidence: m,
                        reporter: self.reporter.clone(),
                    };
                    // Only file what methalox-bft itself accepts.
                    if let Ok(who) = filed.verify(domain, set) {
                        self.offenders.entry(who).or_default().push(filed.clone());
                        r.advice
                            .push(Advisory::new(HoundAdvice::EvidenceFiled(filed)));
                    }
                }
            }
        }
        r
    }

    /// Evidence filed against a validator.
    pub fn filed_against(&self, v: &ValidatorId) -> &[FiledEvidence] {
        self.offenders.get(v).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn offenders(&self) -> impl Iterator<Item = &ValidatorId> {
        self.offenders.keys()
    }

    /// Register the known wallets and penalty snapshot of a validator the hound found evidence
    /// against. Returns false (and registers nothing) if the hound has no filed evidence for it.
    pub fn watch_offender_wallets(
        &mut self,
        validator: ValidatorId,
        wallets: KnownWallets,
        status: PenaltyStatus,
    ) -> bool {
        if !self.offenders.contains_key(&validator) {
            return false;
        }
        self.wallets.watch(validator, wallets, status);
        true
    }

    pub fn update_penalty_status(&mut self, validator: &ValidatorId, status: PenaltyStatus) {
        self.wallets.update_status(validator, status);
    }

    /// Feed one public fund movement (read-only copy).
    pub fn observe_movement(&mut self, m: &FundMovement) -> Vec<Advisory<HoundAdvice>> {
        let out = self.wallets.observe(m);
        out.alerts
            .into_iter()
            .map(|a| Advisory::new(HoundAdvice::WalletMovement(a)))
            .chain(
                out.review_flags
                    .into_iter()
                    .map(|f| Advisory::new(HoundAdvice::SuspectedLink(f))),
            )
            .collect()
    }

    pub fn review_flags(&self) -> Vec<ReviewFlag> {
        self.wallets.review_flags()
    }

    /// Convenience for callers that hold a list of misbehaviors found elsewhere.
    pub fn file(&self, m: Misbehavior) -> FiledEvidence {
        FiledEvidence {
            evidence: m,
            reporter: self.reporter.clone(),
        }
    }
}
// יְהֹוָה יִרְאֶה
