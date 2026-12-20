// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The hunt: watch engine-neutral vote streams and detect double votes and conflicting votes.
//!
//! Input is [`methalox_bft::SignedVote`], the vote type every engine (Malachite, Commonware,
//! test engines) signs, so the hunt does not depend on any engine.
//!
//! Rules:
//! - Only votes whose ML-DSA-44 signature verifies against the validator set are considered. A
//!   forged or corrupt vote is ignored and counted, never treated as evidence.
//! - **Double vote:** two verified votes by the same validator, same engine, height, round and
//!   vote kind, naming different blocks (nil counts as a block choice).
//! - **Nullify plus finalize:** a verified `Nullify` and a verified `Finalize` by the same
//!   validator in the same engine, height and view (round).
//! - **Identical re-sign is not an offence:** the same vote content seen again is ignored even
//!   when the signature bytes differ (hedged ML-DSA-44 gives different bytes each time; the
//!   write-ahead log re-sends the stored signature). Comparison is on vote content only.

use std::collections::{BTreeMap, BTreeSet};

use methalox_bft::evidence::{EquivocationEvidence, Misbehavior, NullifyFinalizeEvidence};
use methalox_bft::{
    Domain, EngineId, Height, Round, SignedVote, ValidatorId, ValidatorSet, VoteKind,
};

/// Why a vote was not used by the hunt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoredVote {
    /// The validator is not in the set, or the signature does not verify.
    BadSignature,
    /// A `Nullify` vote that names a block (malformed), or a `Finalize` vote with no block.
    Malformed,
}

/// One slot: validator, engine, height, round and vote kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Slot {
    validator: ValidatorId,
    engine: EngineId,
    height: Height,
    round: Round,
    kind: VoteKind,
}

/// One view: validator, engine, height and round (view).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct View {
    validator: ValidatorId,
    engine: EngineId,
    height: Height,
    round: Round,
}

/// What happened when a vote was observed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    /// First verified vote for its slot; remembered.
    Recorded,
    /// Same vote content as one already seen (re-broadcast or re-sign). Not an offence.
    IdenticalRepeat,
    /// New offence(s) found. Each is returned once.
    Offences(Vec<Misbehavior>),
    /// Vote not used.
    Ignored(IgnoredVote),
}

/// Watches votes. Holds only public votes; no keys, no ledger.
#[derive(Clone, Debug, Default)]
pub struct VoteHunt {
    /// First verified vote per slot and per distinct block choice.
    slots: BTreeMap<Slot, BTreeMap<Option<[u8; 32]>, SignedVote>>,
    nullifies: BTreeMap<View, SignedVote>,
    finalizes: BTreeMap<View, SignedVote>,
    /// Offences already reported, by a canonical key, so each is reported once.
    reported: BTreeSet<(Slot, u8)>,
    pub verified_votes: u64,
    pub ignored_votes: u64,
}

impl VoteHunt {
    pub fn new() -> Self {
        VoteHunt::default()
    }

    /// Feed one vote from any engine.
    pub fn observe(&mut self, domain: &Domain, set: &ValidatorSet, sv: &SignedVote) -> Observation {
        if !sv.verify(domain, set) {
            self.ignored_votes += 1;
            return Observation::Ignored(IgnoredVote::BadSignature);
        }
        let v = &sv.vote;
        let malformed = match v.kind {
            VoteKind::Nullify => v.block.is_some(),
            VoteKind::Finalize => v.block.is_none(),
            _ => false,
        };
        if malformed {
            self.ignored_votes += 1;
            return Observation::Ignored(IgnoredVote::Malformed);
        }
        self.verified_votes += 1;

        let slot = Slot {
            validator: v.validator,
            engine: v.engine,
            height: v.height,
            round: v.round,
            kind: v.kind,
        };
        let view = View {
            validator: v.validator,
            engine: v.engine,
            height: v.height,
            round: v.round,
        };
        let choice = v.block.map(|b| b.0);
        let mut offences = Vec::new();
        let mut repeat = false;

        let seen = self.slots.entry(slot).or_default();
        if seen.contains_key(&choice) {
            repeat = true;
        } else {
            if let Some(first) = seen.values().next().cloned() {
                if self.reported.insert((slot, 0)) {
                    offences.push(Misbehavior::Equivocation(EquivocationEvidence {
                        first,
                        second: sv.clone(),
                    }));
                }
            }
            seen.insert(choice, sv.clone());
        }

        // Simplex conflict across kinds: nullify and finalize in one view.
        match v.kind {
            VoteKind::Nullify => {
                self.nullifies.entry(view).or_insert_with(|| sv.clone());
                if let Some(f) = self.finalizes.get(&view).cloned() {
                    let key = Slot {
                        kind: VoteKind::Nullify,
                        ..slot
                    };
                    if self.reported.insert((key, 1)) {
                        offences.push(Misbehavior::NullifyAndFinalize(NullifyFinalizeEvidence {
                            nullify: sv.clone(),
                            finalize: f,
                        }));
                    }
                }
            }
            VoteKind::Finalize => {
                self.finalizes.entry(view).or_insert_with(|| sv.clone());
                if let Some(n) = self.nullifies.get(&view).cloned() {
                    let key = Slot {
                        kind: VoteKind::Nullify,
                        ..slot
                    };
                    if self.reported.insert((key, 1)) {
                        offences.push(Misbehavior::NullifyAndFinalize(NullifyFinalizeEvidence {
                            nullify: n,
                            finalize: sv.clone(),
                        }));
                    }
                }
            }
            _ => {}
        }

        if !offences.is_empty() {
            Observation::Offences(offences)
        } else if repeat {
            Observation::IdenticalRepeat
        } else {
            Observation::Recorded
        }
    }

    /// Forget every remembered vote below `height`. Callers that bound memory may use this;
    /// evidence already reported is not affected.
    pub fn prune_below(&mut self, height: Height) {
        self.slots.retain(|s, _| s.height >= height);
        self.nullifies.retain(|v, _| v.height >= height);
        self.finalizes.retain(|v, _| v.height >= height);
        self.reported.retain(|(s, _)| s.height >= height);
    }
}
// יְהֹוָה יִרְאֶה
