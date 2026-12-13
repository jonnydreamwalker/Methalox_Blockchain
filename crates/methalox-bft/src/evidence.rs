// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Equivocation evidence and the slashing split.
//!
//! **Rule (DECIDED, founder, Dec 13 2026):** two valid ML-DSA-44 votes by the same key for the
//! same engine, height, round and vote kind, naming different blocks, are objective evidence and
//! slashable by this published rule. Never by AI. The slashed amount is split 85% to the
//! treasury vault and 15% to the reporter who submits the evidence, in integer units; the
//! rounding remainder goes to the treasury, so the parts always add up to the slashed amount.
//! How much of a validator's stake one offence slashes is [OPEN]; `apply_slash` takes it as input.

use std::collections::BTreeSet;

use crate::types::*;

pub const SLASH_TREASURY_PERCENT: u64 = 85;
pub const SLASH_REPORTER_PERCENT: u64 = 15;
const _: () = assert!(SLASH_TREASURY_PERCENT + SLASH_REPORTER_PERCENT == 100);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationEvidence {
    pub first: SignedVote,
    pub second: SignedVote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    DifferentValidators,
    DifferentSlot,
    SameBlock,
    UnknownValidator,
    BadSignature,
    AlreadySlashed,
    WrongKinds,
}

/// The slot an offence is about; one offence per slot is slashable once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OffenceKey {
    pub validator: ValidatorId,
    pub engine: EngineId,
    pub height: Height,
    pub round: Round,
    pub kind: VoteKind,
}

impl EquivocationEvidence {
    pub fn offence_key(&self) -> OffenceKey {
        let v = &self.first.vote;
        OffenceKey {
            validator: v.validator,
            engine: v.engine,
            height: v.height,
            round: v.round,
            kind: v.kind,
        }
    }

    /// Objective check, no judgement: same validator, same slot, different blocks, both valid.
    pub fn verify(
        &self,
        domain: &Domain,
        set: &ValidatorSet,
    ) -> Result<ValidatorId, EvidenceError> {
        let (a, b) = (&self.first.vote, &self.second.vote);
        if a.validator != b.validator {
            return Err(EvidenceError::DifferentValidators);
        }
        if a.engine != b.engine || a.height != b.height || a.round != b.round || a.kind != b.kind {
            return Err(EvidenceError::DifferentSlot);
        }
        if a.block == b.block {
            return Err(EvidenceError::SameBlock);
        }
        if set.get(&a.validator).is_none() {
            return Err(EvidenceError::UnknownValidator);
        }
        if !self.first.verify(domain, set) || !self.second.verify(domain, set) {
            return Err(EvidenceError::BadSignature);
        }
        Ok(a.validator)
    }
}

/// Simplex misbehavior: a `Nullify` and a `Finalize` by the same key in the same view (a
/// validator may not both give up on a view and finalize a block in it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NullifyFinalizeEvidence {
    pub nullify: SignedVote,
    pub finalize: SignedVote,
}

impl NullifyFinalizeEvidence {
    pub fn verify(
        &self,
        domain: &Domain,
        set: &ValidatorSet,
    ) -> Result<ValidatorId, EvidenceError> {
        let (n, f) = (&self.nullify.vote, &self.finalize.vote);
        if n.validator != f.validator {
            return Err(EvidenceError::DifferentValidators);
        }
        if n.kind != VoteKind::Nullify
            || f.kind != VoteKind::Finalize
            || n.block.is_some()
            || f.block.is_none()
        {
            return Err(EvidenceError::WrongKinds);
        }
        if n.engine != f.engine || n.height != f.height || n.round != f.round {
            return Err(EvidenceError::DifferentSlot);
        }
        if set.get(&n.validator).is_none() {
            return Err(EvidenceError::UnknownValidator);
        }
        if !self.nullify.verify(domain, set) || !self.finalize.verify(domain, set) {
            return Err(EvidenceError::BadSignature);
        }
        Ok(n.validator)
    }
}

/// Every kind of slashable evidence. Engines emit it through `EngineOutput::Evidence`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Misbehavior {
    Equivocation(EquivocationEvidence),
    NullifyAndFinalize(NullifyFinalizeEvidence),
}

impl Misbehavior {
    pub fn verify(
        &self,
        domain: &Domain,
        set: &ValidatorSet,
    ) -> Result<ValidatorId, EvidenceError> {
        match self {
            Misbehavior::Equivocation(e) => e.verify(domain, set),
            Misbehavior::NullifyAndFinalize(e) => e.verify(domain, set),
        }
    }
    pub fn offence_key(&self) -> OffenceKey {
        match self {
            Misbehavior::Equivocation(e) => e.offence_key(),
            Misbehavior::NullifyAndFinalize(e) => {
                let v = &e.finalize.vote;
                OffenceKey {
                    validator: v.validator,
                    engine: v.engine,
                    height: v.height,
                    round: v.round,
                    kind: VoteKind::Nullify,
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlashSplit {
    pub slashed: u64,
    pub treasury: u64,
    pub reporter: u64,
}

/// 15% (rounded down) to the reporter, the rest to the treasury vault.
pub fn slash_split(slashed: u64) -> SlashSplit {
    let reporter = (u128::from(slashed) * u128::from(SLASH_REPORTER_PERCENT) / 100) as u64;
    SlashSplit {
        slashed,
        treasury: slashed - reporter,
        reporter,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlashOutcome {
    pub stake_after: u64,
    pub split: SlashSplit,
}

/// Slash `amount` (capped at the stake) and split it. Supply is conserved exactly:
/// stake_after + treasury + reporter == stake.
pub fn apply_slash(stake: u64, amount: u64) -> SlashOutcome {
    let slashed = amount.min(stake);
    SlashOutcome {
        stake_after: stake - slashed,
        split: slash_split(slashed),
    }
}

/// Remembers which offences were already slashed, so the same evidence pays out once.
#[derive(Default, Debug, Clone)]
pub struct SlashRegistry {
    done: BTreeSet<OffenceKey>,
}

impl SlashRegistry {
    /// Verify the evidence and, if this offence is new, slash and split it.
    pub fn process(
        &mut self,
        domain: &Domain,
        set: &ValidatorSet,
        evidence: &Misbehavior,
        stake: u64,
        amount: u64,
    ) -> Result<(ValidatorId, SlashOutcome), EvidenceError> {
        let who = evidence.verify(domain, set)?;
        if !self.done.insert(evidence.offence_key()) {
            return Err(EvidenceError::AlreadySlashed);
        }
        Ok((who, apply_slash(stake, amount)))
    }
}
// יְהֹוָה יִרְאֶה
