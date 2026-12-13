// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # Engine switch (fail-safe), independent of every engine
//!
//! **DECIDED, founder, Dec 13 2026.** A switch is never automatic per node:
//! - If no block finalizes for [`STALL_TIMEOUT_SECS`] (600 s), each node automatically
//!   *proposes* a switch ([`StallMonitor`]). Proposing is not switching.
//! - A switch takes effect only with a [`SwitchCertificate`]: ML-DSA-44 signatures from more
//!   than 2/3 of stake over one [`SwitchProposal`] that names the target engine and one
//!   activation height. Every node flips at that height.
//! - Cooldown: a switch back to the primary engine without a stall needs
//!   [`SWITCH_COOLDOWN_SECS`] (3600 s) since the last switch. A stall of the new engine (600 s)
//!   allows a switch at any time.
//!
//! The constants are named and tunable; the values were picked as standard choices.
//!
//! ## Why this cannot fork (the write-ahead log fence)
//! An honest validator signs a switch for activation height H away from engine A only if it has
//! not precommitted a block in A at a height >= H, and after signing it never votes in A at
//! heights >= H again (enforced by [`crate::wal::VoteWal`], which survives crashes). A commit in
//! A at H needs precommits from more than 2/3 of stake and a switch certificate needs more than
//! 2/3; the two sets share more than 1/3, so at least one honest validator would have had to do
//! both, which the fence forbids. The cost, stated honestly: if more than 1/3 of stake already
//! precommitted a block at the stalled height, no switch certificate can form and the chain
//! stays halted. It halts; it does not fork.
//!
//! ## Hand-off
//! After a verified certificate the node keeps running the old engine for heights below H
//! (none, for a stall switch), then halts it and starts the new engine at H with the same
//! validator set. Finalized blocks and their certificates are never touched.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::types::*;

/// No finalized block for this long: nodes propose a switch.
pub const STALL_TIMEOUT_SECS: u64 = 600;
/// Minimum time between a switch and a non-stall switch back to the primary engine.
pub const SWITCH_COOLDOWN_SECS: u64 = 3600;
/// A non-stall return names an activation height at least this many blocks ahead.
pub const RETURN_NOTICE_BLOCKS: u64 = 10;
/// An honest node signs only if the proposal's time is within this of its own clock.
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchReason {
    /// No block finalized for the stall timeout. Activation height = the stalled height.
    Stall,
    /// Planned return to the primary engine after the cooldown, on a live chain.
    ReturnToPrimary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchProposal {
    /// Number of switches already activated on this chain (replay protection).
    pub sequence: u64,
    pub from: EngineId,
    pub to: EngineId,
    pub reason: SwitchReason,
    pub activation_height: Height,
    pub last_finalized_height: Height,
    /// Block timestamp of the last finalized block, seconds.
    pub last_finalized_time_secs: u64,
    pub proposed_at_secs: u64,
}

impl SwitchProposal {
    pub fn signing_bytes(&self, domain: &Domain) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        domain.header(SWITCH_DOMAIN, EngineId(0), &mut out);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.from.0.to_be_bytes());
        out.extend_from_slice(&self.to.0.to_be_bytes());
        out.push(match self.reason {
            SwitchReason::Stall => 1,
            SwitchReason::ReturnToPrimary => 2,
        });
        out.extend_from_slice(&self.activation_height.0.to_be_bytes());
        out.extend_from_slice(&self.last_finalized_height.0.to_be_bytes());
        out.extend_from_slice(&self.last_finalized_time_secs.to_be_bytes());
        out.extend_from_slice(&self.proposed_at_secs.to_be_bytes());
        out
    }

    pub fn hash(&self, domain: &Domain) -> [u8; 32] {
        Sha256::digest(self.signing_bytes(domain)).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchSignature {
    pub validator: ValidatorId,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchCertificate {
    pub proposal: SwitchProposal,
    pub signatures: Vec<SwitchSignature>,
}

/// Chain parameters for switching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchRules {
    pub primary: EngineId,
    pub backup: EngineId,
    pub stall_timeout_secs: u64,
    pub cooldown_secs: u64,
    pub return_notice_blocks: u64,
}

impl SwitchRules {
    /// Malachite primary, Commonware backup, the standard timings.
    pub fn standard() -> Self {
        SwitchRules {
            primary: EngineId::MALACHITE,
            backup: EngineId::COMMONWARE,
            stall_timeout_secs: STALL_TIMEOUT_SECS,
            cooldown_secs: SWITCH_COOLDOWN_SECS,
            return_notice_blocks: RETURN_NOTICE_BLOCKS,
        }
    }

    fn other(&self, e: EngineId) -> EngineId {
        if e == self.primary {
            self.backup
        } else {
            self.primary
        }
    }
}

/// What the node knows about finality right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainView {
    pub last_finalized_height: Height,
    pub last_finalized_time_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchError {
    WrongSequence { expected: u64, got: u64 },
    WrongFromEngine,
    BadTarget,
    WrongHeight,
    NotStalled,
    Cooldown { remaining_secs: u64 },
    NoPreviousSwitch,
    ClockSkew,
    UnknownValidator(ValidatorId),
    DuplicateValidator(ValidatorId),
    BadSignature(ValidatorId),
    NotEnoughPower { signed: u64, total: u64 },
    Malformed,
}

/// Switch state agreed by the chain (persisted by the node; see `encode`/`decode`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchState {
    pub current: EngineId,
    pub sequence: u64,
    pub last_switch_time_secs: Option<u64>,
    /// A verified certificate waiting for its activation height.
    pub pending: Option<SwitchCertificate>,
}

impl SwitchState {
    pub fn genesis(rules: &SwitchRules) -> Self {
        SwitchState {
            current: rules.primary,
            sequence: 0,
            last_switch_time_secs: None,
            pending: None,
        }
    }

    /// Rules on the proposal alone (no signatures).
    pub fn check_proposal(
        &self,
        p: &SwitchProposal,
        rules: &SwitchRules,
        chain: &ChainView,
    ) -> Result<(), SwitchError> {
        if p.sequence != self.sequence {
            return Err(SwitchError::WrongSequence {
                expected: self.sequence,
                got: p.sequence,
            });
        }
        if p.from != self.current {
            return Err(SwitchError::WrongFromEngine);
        }
        if p.to == p.from || (p.to != rules.primary && p.to != rules.backup) {
            return Err(SwitchError::BadTarget);
        }
        if p.activation_height <= chain.last_finalized_height
            || p.last_finalized_height > chain.last_finalized_height
        {
            return Err(SwitchError::WrongHeight);
        }
        match p.reason {
            SwitchReason::Stall => {
                // The stalled height itself, and nothing finalized since the proposal's view.
                if p.activation_height.0 != p.last_finalized_height.0 + 1
                    || p.last_finalized_height != chain.last_finalized_height
                    || p.last_finalized_time_secs != chain.last_finalized_time_secs
                {
                    return Err(SwitchError::WrongHeight);
                }
                if p.proposed_at_secs
                    < p.last_finalized_time_secs
                        .saturating_add(rules.stall_timeout_secs)
                {
                    return Err(SwitchError::NotStalled);
                }
            }
            SwitchReason::ReturnToPrimary => {
                if p.to != rules.primary {
                    return Err(SwitchError::BadTarget);
                }
                if p.activation_height.0
                    < p.last_finalized_height.0 + 1 + rules.return_notice_blocks
                {
                    return Err(SwitchError::WrongHeight);
                }
                let last = self
                    .last_switch_time_secs
                    .ok_or(SwitchError::NoPreviousSwitch)?;
                let ready = last.saturating_add(rules.cooldown_secs);
                if p.proposed_at_secs < ready {
                    return Err(SwitchError::Cooldown {
                        remaining_secs: ready - p.proposed_at_secs,
                    });
                }
            }
        }
        Ok(())
    }

    /// Full certificate check: proposal rules plus more than 2/3 of stake of valid, unique
    /// ML-DSA-44 signatures over the proposal.
    pub fn verify_certificate(
        &self,
        cert: &SwitchCertificate,
        domain: &Domain,
        set: &ValidatorSet,
        rules: &SwitchRules,
        chain: &ChainView,
    ) -> Result<(), SwitchError> {
        self.check_proposal(&cert.proposal, rules, chain)?;
        let msg = cert.proposal.signing_bytes(domain);
        let mut seen = std::collections::BTreeSet::new();
        let mut signed = 0u64;
        for s in &cert.signatures {
            let v = set
                .get(&s.validator)
                .ok_or(SwitchError::UnknownValidator(s.validator))?;
            if !seen.insert(s.validator) {
                return Err(SwitchError::DuplicateValidator(s.validator));
            }
            if !verify_signature(&v.public_key, &msg, &s.signature) {
                return Err(SwitchError::BadSignature(s.validator));
            }
            signed += v.power;
        }
        if !set.is_quorum(signed) {
            return Err(SwitchError::NotEnoughPower {
                signed,
                total: set.total_power(),
            });
        }
        Ok(())
    }

    /// Local signing policy of an honest node: the proposal follows the rules, its time agrees
    /// with the local clock, and for a stall the node itself has seen no finality for the
    /// stall timeout. (The write-ahead log then applies the fence.)
    pub fn should_sign(
        &self,
        p: &SwitchProposal,
        rules: &SwitchRules,
        chain: &ChainView,
        now_secs: u64,
    ) -> Result<(), SwitchError> {
        self.check_proposal(p, rules, chain)?;
        // A planned return carries the proposer's wall-clock time, so it must be close to ours. A
        // stall proposal's time is canonical (last finalized time + stall timeout), so a node that
        // polls late, or comes back after an outage, must still be able to sign it; the stall itself
        // is checked against the chain below and in check_proposal.
        if p.reason == SwitchReason::ReturnToPrimary
            && now_secs.abs_diff(p.proposed_at_secs) > MAX_CLOCK_SKEW_SECS
        {
            return Err(SwitchError::ClockSkew);
        }
        if p.reason == SwitchReason::Stall
            && now_secs
                < chain
                    .last_finalized_time_secs
                    .saturating_add(rules.stall_timeout_secs)
        {
            return Err(SwitchError::NotStalled);
        }
        Ok(())
    }

    /// Accept a verified certificate; it activates at its height.
    pub fn accept(
        &mut self,
        cert: SwitchCertificate,
        domain: &Domain,
        set: &ValidatorSet,
        rules: &SwitchRules,
        chain: &ChainView,
    ) -> Result<(), SwitchError> {
        self.verify_certificate(&cert, domain, set, rules, chain)?;
        self.pending = Some(cert);
        Ok(())
    }

    /// The engine that decides `height`.
    pub fn engine_for(&self, height: Height) -> EngineId {
        match &self.pending {
            Some(c) if height >= c.proposal.activation_height => c.proposal.to,
            _ => self.current,
        }
    }

    /// Call when the node is about to start `next_height`. If a pending switch activates
    /// there, it becomes current and the hand-off target is returned.
    pub fn activate_if_due(&mut self, next_height: Height) -> Option<EngineId> {
        let due = self
            .pending
            .as_ref()
            .is_some_and(|c| next_height >= c.proposal.activation_height);
        if !due {
            return None;
        }
        let cert = self.pending.take()?;
        self.current = cert.proposal.to;
        self.sequence += 1;
        self.last_switch_time_secs = Some(cert.proposal.proposed_at_secs);
        Some(self.current)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.current.0.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        match self.last_switch_time_secs {
            None => out.push(0),
            Some(t) => {
                out.push(1);
                out.extend_from_slice(&t.to_be_bytes());
            }
        }
        match &self.pending {
            None => out.push(0),
            Some(c) => {
                out.push(1);
                encode_proposal(&c.proposal, &mut out);
                out.extend_from_slice(&(c.signatures.len() as u16).to_be_bytes());
                for s in &c.signatures {
                    out.extend_from_slice(&s.validator.0);
                    out.extend_from_slice(&(s.signature.len() as u16).to_be_bytes());
                    out.extend_from_slice(&s.signature);
                }
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SwitchError> {
        let mut r = Reader { b: bytes, at: 0 };
        let current = EngineId(r.u16()?);
        let sequence = r.u64()?;
        let last_switch_time_secs = match r.u8()? {
            0 => None,
            1 => Some(r.u64()?),
            _ => return Err(SwitchError::Malformed),
        };
        let pending = match r.u8()? {
            0 => None,
            1 => {
                let proposal = decode_proposal(&mut r)?;
                let n = r.u16()? as usize;
                let mut signatures = Vec::with_capacity(n.min(MAX_VALIDATORS));
                for _ in 0..n {
                    let mut id = [0u8; 20];
                    id.copy_from_slice(r.take(20)?);
                    let len = r.u16()? as usize;
                    signatures.push(SwitchSignature {
                        validator: ValidatorId(id),
                        signature: r.take(len)?.to_vec(),
                    });
                }
                Some(SwitchCertificate {
                    proposal,
                    signatures,
                })
            }
            _ => return Err(SwitchError::Malformed),
        };
        if r.at != bytes.len() {
            return Err(SwitchError::Malformed);
        }
        Ok(SwitchState {
            current,
            sequence,
            last_switch_time_secs,
            pending,
        })
    }
}

pub(crate) fn encode_proposal(p: &SwitchProposal, out: &mut Vec<u8>) {
    out.extend_from_slice(&p.sequence.to_be_bytes());
    out.extend_from_slice(&p.from.0.to_be_bytes());
    out.extend_from_slice(&p.to.0.to_be_bytes());
    out.push(match p.reason {
        SwitchReason::Stall => 1,
        SwitchReason::ReturnToPrimary => 2,
    });
    out.extend_from_slice(&p.activation_height.0.to_be_bytes());
    out.extend_from_slice(&p.last_finalized_height.0.to_be_bytes());
    out.extend_from_slice(&p.last_finalized_time_secs.to_be_bytes());
    out.extend_from_slice(&p.proposed_at_secs.to_be_bytes());
}

pub(crate) fn decode_proposal(r: &mut Reader<'_>) -> Result<SwitchProposal, SwitchError> {
    Ok(SwitchProposal {
        sequence: r.u64()?,
        from: EngineId(r.u16()?),
        to: EngineId(r.u16()?),
        reason: match r.u8()? {
            1 => SwitchReason::Stall,
            2 => SwitchReason::ReturnToPrimary,
            _ => return Err(SwitchError::Malformed),
        },
        activation_height: Height(r.u64()?),
        last_finalized_height: Height(r.u64()?),
        last_finalized_time_secs: r.u64()?,
        proposed_at_secs: r.u64()?,
    })
}

pub(crate) struct Reader<'a> {
    pub b: &'a [u8],
    pub at: usize,
}

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], SwitchError> {
        let end = self.at.checked_add(n).ok_or(SwitchError::Malformed)?;
        let s = self.b.get(self.at..end).ok_or(SwitchError::Malformed)?;
        self.at = end;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, SwitchError> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, SwitchError> {
        let mut a = [0u8; 2];
        a.copy_from_slice(self.take(2)?);
        Ok(u16::from_be_bytes(a))
    }
    pub fn u64(&mut self) -> Result<u64, SwitchError> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(a))
    }
}

/// Watches finality and proposes a stall switch after the stall timeout (proposing only).
/// The proposal is canonical (time = last finalized time + stall timeout), so all honest nodes
/// sign the same bytes.
#[derive(Clone, Debug)]
pub struct StallMonitor {
    pub rules: SwitchRules,
}

impl StallMonitor {
    pub fn poll(
        &self,
        state: &SwitchState,
        chain: &ChainView,
        now_secs: u64,
    ) -> Option<SwitchProposal> {
        if state.pending.is_some()
            || now_secs
                < chain
                    .last_finalized_time_secs
                    .saturating_add(self.rules.stall_timeout_secs)
        {
            return None;
        }
        Some(SwitchProposal {
            sequence: state.sequence,
            from: state.current,
            to: self.rules.other(state.current),
            reason: SwitchReason::Stall,
            activation_height: Height(chain.last_finalized_height.0 + 1),
            last_finalized_height: chain.last_finalized_height,
            last_finalized_time_secs: chain.last_finalized_time_secs,
            proposed_at_secs: chain
                .last_finalized_time_secs
                .saturating_add(self.rules.stall_timeout_secs),
        })
    }
}

/// Gathers switch signatures for one proposal until they cover more than 2/3 of stake.
#[derive(Clone, Debug)]
pub struct SwitchCollector {
    pub proposal: SwitchProposal,
    sigs: BTreeMap<ValidatorId, Vec<u8>>,
}

impl SwitchCollector {
    pub fn new(proposal: SwitchProposal) -> Self {
        SwitchCollector {
            proposal,
            sigs: BTreeMap::new(),
        }
    }

    /// Add a signature (checked); returns the certificate once it reaches quorum.
    pub fn add(
        &mut self,
        domain: &Domain,
        set: &ValidatorSet,
        sig: SwitchSignature,
    ) -> Option<SwitchCertificate> {
        let v = set.get(&sig.validator)?;
        if !verify_signature(
            &v.public_key,
            &self.proposal.signing_bytes(domain),
            &sig.signature,
        ) {
            return None;
        }
        self.sigs.insert(sig.validator, sig.signature);
        let power: u64 = self
            .sigs
            .keys()
            .filter_map(|id| set.get(id))
            .map(|v| v.power)
            .sum();
        set.is_quorum(power).then(|| SwitchCertificate {
            proposal: self.proposal.clone(),
            signatures: self
                .sigs
                .iter()
                .map(|(k, s)| SwitchSignature {
                    validator: *k,
                    signature: s.clone(),
                })
                .collect(),
        })
    }
}
// יְהֹוָה יִרְאֶה
