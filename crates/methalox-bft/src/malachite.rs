// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Malachite 0.9.0 adapter (arc-malachitebft-core-consensus, pinned). Private module: the only
//! public items are [`MalachiteEngine`] and [`MalachiteConfig`], whose signatures use
//! methalox-bft types only.
//!
//! - Runs in `ValuePayload::ProposalAndParts` mode, so Malachite never treats a proposal as
//!   valid on its own: when a signed proposal arrives, the adapter checks the proposer's ML-DSA-44
//!   signature and the payload's block id, asks [`EngineHost::validate_block`], and feeds the
//!   verdict back as `Input::ProposedValue` with `Validity::Valid` or `Validity::Invalid`.
//!   An invalid block gets nil votes.
//! - Every vote and proposal is signed through the host (write-ahead log) over the engine-neutral
//!   bytes, so certificates and evidence verify without Malachite.
//! - Not done in this milestone: persisting and replaying Malachite's own input log
//!   (`Effect::WalAppend`), which restores lock state after a restart. Double-signing is still
//!   prevented by the vote write-ahead log; a restarted node that lost its lock counts against
//!   the Byzantine bound until this is added.

use std::collections::BTreeMap;
use std::time::Duration;

use malachitebft_core_consensus::{
    process, ConsensusMsg, Effect, Input, LivenessMsg, LocallyProposedValue, Params, ProposedValue,
    Resumable, Resume, SignedConsensusMsg, State,
};
use malachitebft_core_types as mt;
use malachitebft_core_types::{
    CertificateError as MCertError, CommitCertificate as MCommitCertificate, LinearTimeouts,
    NilOrVal, PolkaCertificate, RoundCertificate, RoundCertificateType, SignedMessage,
    ThresholdParams, Timeout, TimeoutKind, Validity, ValueOrigin, ValuePayload,
    VoteExtensionPolicy, VoteType,
};

use crate::certificate::{CommitCertificate, CommitSignature};
use crate::engine::*;
use crate::evidence::{EquivocationEvidence, Misbehavior};
use crate::types::*;

const ENGINE: EngineId = EngineId::MALACHITE;

/// Timeouts for the Malachite engine (Tendermint round timeouts).
#[derive(Clone, Debug)]
pub struct MalachiteConfig {
    pub domain: Domain,
    pub propose: Duration,
    pub prevote: Duration,
    pub precommit: Duration,
    /// Added per round.
    pub delta: Duration,
    pub rebroadcast: Duration,
    pub max_timeout: Duration,
}

impl MalachiteConfig {
    /// Malachite's default timings (3 s propose, 1 s prevote, 1 s precommit, +0.5 s per round).
    pub fn standard(domain: Domain) -> Self {
        MalachiteConfig {
            domain,
            propose: Duration::from_secs(3),
            prevote: Duration::from_secs(1),
            precommit: Duration::from_secs(1),
            delta: Duration::from_millis(500),
            rebroadcast: Duration::from_secs(5),
            max_timeout: Duration::from_secs(60),
        }
    }

    fn timeouts(&self) -> LinearTimeouts {
        LinearTimeouts {
            propose: self.propose,
            propose_delta: self.delta,
            prevote: self.prevote,
            prevote_delta: self.delta,
            precommit: self.precommit,
            precommit_delta: self.delta,
            rebroadcast: self.rebroadcast,
            max_timeout: self.max_timeout,
        }
    }
}

// ---------------------------------------------------------------- Malachite context (private)

#[derive(Clone, Debug, Default)]
struct Ctx;

impl mt::Address for ValidatorId {}

impl mt::Height for Height {
    const ZERO: Self = Height(0);
    const INITIAL: Self = Height(1);
    fn increment_by(&self, n: u64) -> Self {
        Height(self.0.saturating_add(n))
    }
    fn decrement_by(&self, n: u64) -> Option<Self> {
        self.0.checked_sub(n).map(Height)
    }
    fn as_u64(&self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Block {
    height: Height,
    payload: Vec<u8>,
}

impl mt::Value for Block {
    type Id = BlockId;
    fn id(&self) -> BlockId {
        BlockId::of(self.height, &self.payload)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MVote {
    kind: VoteType,
    height: Height,
    round: mt::Round,
    value: NilOrVal<BlockId>,
    validator: ValidatorId,
}

impl MVote {
    fn neutral(&self) -> Option<Vote> {
        Some(Vote {
            engine: ENGINE,
            kind: match self.kind {
                VoteType::Prevote => VoteKind::Prevote,
                VoteType::Precommit => VoteKind::Precommit,
            },
            height: self.height,
            round: Round(self.round.as_u32()?),
            block: match self.value {
                NilOrVal::Nil => None,
                NilOrVal::Val(b) => Some(b),
            },
            validator: self.validator,
        })
    }

    fn from_neutral(v: &Vote) -> Self {
        MVote {
            kind: if v.kind == VoteKind::Prevote {
                VoteType::Prevote
            } else {
                VoteType::Precommit
            },
            height: v.height,
            round: mt::Round::new(v.round.0),
            value: match v.block {
                None => NilOrVal::Nil,
                Some(b) => NilOrVal::Val(b),
            },
            validator: v.validator,
        }
    }
}

impl mt::Vote<Ctx> for MVote {
    fn height(&self) -> Height {
        self.height
    }
    fn round(&self) -> mt::Round {
        self.round
    }
    fn value(&self) -> &NilOrVal<BlockId> {
        &self.value
    }
    fn take_value(self) -> NilOrVal<BlockId> {
        self.value
    }
    fn vote_type(&self) -> VoteType {
        self.kind
    }
    fn validator_address(&self) -> &ValidatorId {
        &self.validator
    }
    fn extension(&self) -> Option<&mt::SignedExtension<Ctx>> {
        None
    }
    fn take_extension(&mut self) -> Option<mt::SignedExtension<Ctx>> {
        None
    }
    // Vote extensions are disabled (VoteExtensionPolicy::Disabled), so this is never called.
    fn extend(self, _extension: mt::SignedExtension<Ctx>) -> Self {
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MProposal {
    height: Height,
    round: mt::Round,
    value: Block,
    pol_round: mt::Round,
    proposer: ValidatorId,
}

impl MProposal {
    fn header(&self) -> Option<ProposalHeader> {
        use mt::Value as _;
        Some(ProposalHeader {
            engine: ENGINE,
            height: self.height,
            round: Round(self.round.as_u32()?),
            block: self.value.id(),
            pol_round: self.pol_round.as_u32().map(Round),
            proposer: self.proposer,
        })
    }
}

impl mt::Proposal<Ctx> for MProposal {
    fn height(&self) -> Height {
        self.height
    }
    fn round(&self) -> mt::Round {
        self.round
    }
    fn value(&self) -> &Block {
        &self.value
    }
    fn take_value(self) -> Block {
        self.value
    }
    fn pol_round(&self) -> mt::Round {
        self.pol_round
    }
    fn validator_address(&self) -> &ValidatorId {
        &self.proposer
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UnusedPart;

impl mt::ProposalPart<Ctx> for UnusedPart {
    fn is_first(&self) -> bool {
        true
    }
    fn is_last(&self) -> bool {
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MValidator {
    id: ValidatorId,
    public_key: Vec<u8>,
    power: u64,
}

impl mt::Validator<Ctx> for MValidator {
    fn address(&self) -> &ValidatorId {
        &self.id
    }
    fn public_key(&self) -> &Vec<u8> {
        &self.public_key
    }
    fn voting_power(&self) -> u64 {
        self.power
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MSet {
    validators: Vec<MValidator>,
    total: u64,
}

impl MSet {
    fn from_set(set: &ValidatorSet) -> Self {
        MSet {
            validators: set
                .validators()
                .iter()
                .map(|v| MValidator {
                    id: v.id,
                    public_key: v.public_key.clone(),
                    power: v.power,
                })
                .collect(),
            total: set.total_power(),
        }
    }
}

impl mt::ValidatorSet<Ctx> for MSet {
    fn count(&self) -> usize {
        self.validators.len()
    }
    fn total_voting_power(&self) -> u64 {
        self.total
    }
    fn get_by_address(&self, address: &ValidatorId) -> Option<&MValidator> {
        self.validators
            .binary_search_by_key(address, |v| v.id)
            .ok()
            .map(|i| &self.validators[i])
    }
    fn get_by_index(&self, index: usize) -> Option<&MValidator> {
        self.validators.get(index)
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MSig(Vec<u8>);

impl std::fmt::Debug for MSig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MSig({} bytes)", self.0.len())
    }
}

#[derive(Debug)]
struct BadLength;

impl std::fmt::Display for BadLength {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("bad ML-DSA-44 length")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Scheme;

impl mt::SigningScheme for Scheme {
    type DecodingError = BadLength;
    type Signature = MSig;
    type PublicKey = Vec<u8>;
    /// Keys never enter the engine; signing goes through the host.
    type PrivateKey = ();
    fn decode_signature(bytes: &[u8]) -> Result<MSig, BadLength> {
        (bytes.len() == SIGNATURE_BYTES)
            .then(|| MSig(bytes.to_vec()))
            .ok_or(BadLength)
    }
    fn encode_signature(signature: &MSig) -> Vec<u8> {
        signature.0.clone()
    }
    fn decode_public_key(bytes: &[u8]) -> Result<Vec<u8>, BadLength> {
        (bytes.len() == PUBLIC_KEY_BYTES)
            .then(|| bytes.to_vec())
            .ok_or(BadLength)
    }
    fn encode_public_key(public_key: &Vec<u8>) -> Vec<u8> {
        public_key.clone()
    }
}

impl mt::Context for Ctx {
    type Address = ValidatorId;
    type Height = Height;
    type ProposalPart = UnusedPart;
    type Proposal = MProposal;
    type Validator = MValidator;
    type ValidatorSet = MSet;
    type Timeouts = LinearTimeouts;
    type Value = Block;
    type Vote = MVote;
    type Extension = ();
    type SigningScheme = Scheme;

    /// Round robin over the id-sorted set. Stake-weighted proposer choice is a later item.
    fn select_proposer<'a>(
        &self,
        set: &'a MSet,
        height: Height,
        round: mt::Round,
    ) -> &'a MValidator {
        let n = set.validators.len() as u64;
        let r = u64::from(round.as_u32().unwrap_or(0));
        &set.validators[(height.0.wrapping_add(r) % n) as usize]
    }
    fn new_proposal(
        &self,
        height: Height,
        round: mt::Round,
        value: Block,
        pol_round: mt::Round,
        address: ValidatorId,
    ) -> MProposal {
        MProposal {
            height,
            round,
            value,
            pol_round,
            proposer: address,
        }
    }
    fn new_prevote(
        &self,
        height: Height,
        round: mt::Round,
        value: NilOrVal<BlockId>,
        address: ValidatorId,
    ) -> MVote {
        MVote {
            kind: VoteType::Prevote,
            height,
            round,
            value,
            validator: address,
        }
    }
    fn new_precommit(
        &self,
        height: Height,
        round: mt::Round,
        value: NilOrVal<BlockId>,
        address: ValidatorId,
    ) -> MVote {
        MVote {
            kind: VoteType::Precommit,
            height,
            round,
            value,
            validator: address,
        }
    }
}

/// Private message payloads that have no neutral form.
#[derive(Clone, Debug)]
enum Extra {
    Polka(PolkaCertificate<Ctx>),
    Round(RoundCertificate<Ctx>),
}

// ---------------------------------------------------------------- the engine

pub struct MalachiteEngine {
    cfg: MalachiteConfig,
    own: ValidatorId,
    state: Option<State<Ctx>>,
    set: Option<ValidatorSet>,
    blocks: BTreeMap<BlockId, Block>,
    halted: bool,
}

struct Env<'a> {
    host: &'a mut dyn EngineHost,
    domain: &'a Domain,
    set: &'a ValidatorSet,
    timeouts: LinearTimeouts,
    blocks: &'a mut BTreeMap<BlockId, Block>,
    out: Vec<EngineOutput>,
    again: Vec<Input<Ctx>>,
}

fn token_of(t: Timeout) -> TimerToken {
    let kind: u64 = match t.kind {
        TimeoutKind::Propose => 1,
        TimeoutKind::Prevote => 2,
        TimeoutKind::Precommit => 3,
        TimeoutKind::Rebroadcast => 4,
        TimeoutKind::FinalizeHeight(_) => 5,
    };
    TimerToken((kind << 32) | u64::from(t.round.as_u32().unwrap_or(u32::MAX)))
}

fn timeout_of(token: TimerToken) -> Option<Timeout> {
    let round = match (token.0 & 0xFFFF_FFFF) as u32 {
        u32::MAX => mt::Round::Nil,
        r => mt::Round::new(r),
    };
    let kind = match token.0 >> 32 {
        1 => TimeoutKind::Propose,
        2 => TimeoutKind::Prevote,
        3 => TimeoutKind::Precommit,
        4 => TimeoutKind::Rebroadcast,
        5 => TimeoutKind::FinalizeHeight(Duration::ZERO),
        _ => return None,
    };
    Some(Timeout::new(round, kind))
}

fn neutral_signed(sv: &SignedMessage<Ctx, MVote>) -> Option<SignedVote> {
    Some(SignedVote {
        vote: sv.message.neutral()?,
        signature: sv.signature.0.clone(),
    })
}

fn tally(
    set: &ValidatorSet,
    domain: &Domain,
    items: Vec<(Vote, &MSig)>,
    need_quorum: bool,
) -> Result<(), MCertError<Ctx>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut signed = 0u64;
    for (vote, sig) in items {
        let v = set
            .get(&vote.validator)
            .ok_or(MCertError::UnknownValidator(vote.validator))?;
        if !seen.insert(vote.validator) {
            return Err(MCertError::DuplicateVote(vote.validator));
        }
        if !verify_signature(&v.public_key, &vote.signing_bytes(domain), &sig.0) {
            return Err(MCertError::VerificationError(None));
        }
        signed += v.power;
    }
    let ok = if need_quorum {
        set.is_quorum(signed)
    } else {
        set.is_one_third_plus(signed)
    };
    if ok {
        Ok(())
    } else {
        let total = set.total_power();
        Err(MCertError::NotEnoughVotingPower {
            signed,
            total,
            expected: total * 2 / 3 + 1,
        })
    }
}

fn vote_at(
    kind: VoteKind,
    height: Height,
    round: mt::Round,
    block: Option<BlockId>,
    validator: ValidatorId,
) -> Vote {
    Vote {
        engine: ENGINE,
        kind,
        height,
        round: Round(round.as_u32().unwrap_or(0)),
        block,
        validator,
    }
}

fn verify_commit(
    c: &MCommitCertificate<Ctx>,
    set: &ValidatorSet,
    domain: &Domain,
) -> Result<(), MCertError<Ctx>> {
    let items = c
        .commit_signatures
        .iter()
        .map(|s| {
            (
                vote_at(
                    VoteKind::Precommit,
                    c.height,
                    c.round,
                    Some(c.value_id),
                    s.address,
                ),
                &s.signature,
            )
        })
        .collect();
    tally(set, domain, items, true)
}

impl Env<'_> {
    fn handle(&mut self, effect: Effect<Ctx>) -> Result<Resume<Ctx>, String> {
        Ok(match effect {
            Effect::CancelAllTimeouts(r) => {
                self.out.push(EngineOutput::CancelAllTimers);
                r.resume_with(())
            }
            Effect::CancelTimeout(t, r) => {
                self.out.push(EngineOutput::CancelTimer(token_of(t)));
                r.resume_with(())
            }
            Effect::ScheduleTimeout(t, r) => {
                let after = self.timeouts.duration_for(t);
                self.out.push(EngineOutput::ScheduleTimer {
                    token: token_of(t),
                    after,
                });
                r.resume_with(())
            }
            Effect::StartRound(_, _, _, _, _, r) => r.resume_with(()),
            Effect::PublishConsensusMsg(msg, r) => {
                match msg {
                    SignedConsensusMsg::Vote(v) => {
                        if let Some(sv) = neutral_signed(&v) {
                            self.out
                                .push(EngineOutput::Broadcast(EngineMessage::new(ENGINE, sv)));
                        }
                    }
                    SignedConsensusMsg::Proposal(p) => {
                        if let Some(header) = p.message.header() {
                            let sp = SignedProposal {
                                header,
                                signature: p.signature.0.clone(),
                                payload: p.message.value.payload.clone(),
                            };
                            self.out
                                .push(EngineOutput::Broadcast(EngineMessage::new(ENGINE, sp)));
                        }
                    }
                }
                r.resume_with(())
            }
            Effect::PublishLivenessMsg(msg, r) => {
                match msg {
                    LivenessMsg::Vote(v) => {
                        if let Some(sv) = neutral_signed(&v) {
                            self.out
                                .push(EngineOutput::Broadcast(EngineMessage::new(ENGINE, sv)));
                        }
                    }
                    LivenessMsg::PolkaCertificate(c) => self.out.push(EngineOutput::Broadcast(
                        EngineMessage::new(ENGINE, Extra::Polka(c)),
                    )),
                    LivenessMsg::SkipRoundCertificate(c) => self.out.push(EngineOutput::Broadcast(
                        EngineMessage::new(ENGINE, Extra::Round(c)),
                    )),
                }
                r.resume_with(())
            }
            Effect::RepublishVote(v, r) => {
                if let Some(sv) = neutral_signed(&v) {
                    self.out
                        .push(EngineOutput::Broadcast(EngineMessage::new(ENGINE, sv)));
                }
                r.resume_with(())
            }
            Effect::RepublishRoundCertificate(c, r) => {
                self.out.push(EngineOutput::Broadcast(EngineMessage::new(
                    ENGINE,
                    Extra::Round(c),
                )));
                r.resume_with(())
            }
            Effect::GetValue(height, round, _, r) => {
                let payload = self
                    .host
                    .build_block(height, Round(round.as_u32().unwrap_or(0)));
                let block = Block { height, payload };
                use mt::Value as _;
                self.blocks.insert(block.id(), block.clone());
                self.again.push(Input::Propose(LocallyProposedValue::new(
                    height, round, block,
                )));
                r.resume_with(())
            }
            Effect::RestreamProposal(_, _, _, _, _, r) => r.resume_with(()),
            Effect::CertVerifiedSyncValue(_, _, r) => r.resume_with(()),
            Effect::CertRejectedSyncValue(_, _, _, r) => r.resume_with(()),
            Effect::Decide(cert, _, r) => {
                if let (Some(block), Some(round)) =
                    (self.blocks.get(&cert.value_id), cert.round.as_u32())
                {
                    let mut signatures: Vec<CommitSignature> = cert
                        .commit_signatures
                        .iter()
                        .map(|s| CommitSignature {
                            validator: s.address,
                            signature: s.signature.0.clone(),
                        })
                        .collect();
                    signatures.sort_by_key(|s| s.validator);
                    let certificate = CommitCertificate {
                        engine: ENGINE,
                        height: cert.height,
                        round: Round(round),
                        block: cert.value_id,
                        signatures,
                    };
                    self.out.push(EngineOutput::Committed(FinalizedBlock {
                        height: cert.height,
                        block: cert.value_id,
                        payload: block.payload.clone(),
                        certificate,
                    }));
                }
                r.resume_with(())
            }
            Effect::SignVote(vote, r) => {
                let signed = vote
                    .neutral()
                    .and_then(|n| self.host.sign_vote(&n))
                    .map(|s| SignedMessage::new(vote, MSig(s)));
                r.resume_with(signed)
            }
            Effect::SignProposal(p, r) => {
                let signed = p
                    .header()
                    .and_then(|h| self.host.sign_proposal(&h))
                    .map(|s| SignedMessage::new(p, MSig(s)));
                r.resume_with(signed)
            }
            Effect::VerifySignature(msg, pk, r) => {
                let bytes = match &msg.message {
                    ConsensusMsg::Vote(v) => v.neutral().map(|n| n.signing_bytes(self.domain)),
                    ConsensusMsg::Proposal(p) => p.header().map(|h| h.signing_bytes(self.domain)),
                };
                r.resume_with(bytes.is_some_and(|b| verify_signature(&pk, &b, &msg.signature.0)))
            }
            Effect::VerifyCommitCertificate(c, _, _, r) => {
                r.resume_with(verify_commit(&c, self.set, self.domain))
            }
            Effect::VerifyExtendedCommitCertificate(c, _, _, _, r) => r.resume_with(verify_commit(
                &c.trim_vote_extensions(),
                self.set,
                self.domain,
            )),
            Effect::VerifyPolkaCertificate(c, _, _, r) => {
                let items = c
                    .polka_signatures
                    .iter()
                    .map(|s| {
                        (
                            vote_at(
                                VoteKind::Prevote,
                                c.height,
                                c.round,
                                Some(c.value_id),
                                s.address,
                            ),
                            &s.signature,
                        )
                    })
                    .collect();
                r.resume_with(tally(self.set, self.domain, items, true))
            }
            Effect::VerifyRoundCertificate(c, _, _, r) => {
                let mut items = Vec::new();
                let mut bad = None;
                for s in &c.round_signatures {
                    if c.cert_type == RoundCertificateType::Precommit
                        && s.vote_type != VoteType::Precommit
                    {
                        bad = Some(MCertError::InvalidVoteType(s.address));
                    }
                    let kind = if s.vote_type == VoteType::Prevote {
                        VoteKind::Prevote
                    } else {
                        VoteKind::Precommit
                    };
                    let block = match s.value_id {
                        NilOrVal::Nil => None,
                        NilOrVal::Val(b) => Some(b),
                    };
                    items.push((
                        vote_at(kind, c.height, c.round, block, s.address),
                        &s.signature,
                    ));
                }
                let res = match bad {
                    Some(e) => Err(e),
                    None => tally(
                        self.set,
                        self.domain,
                        items,
                        c.cert_type == RoundCertificateType::Precommit,
                    ),
                };
                r.resume_with(res)
            }
            Effect::WalAppend(_, _, r) => r.resume_with(()),
            Effect::ExtendVote(_, _, _, _, r) => r.resume_with(None),
            Effect::VerifyVoteExtension(_, _, _, _, _, _, r) => r.resume_with(Ok(())),
            Effect::Finalize(_, _, evidence, r) => {
                for (_, pairs) in evidence.votes.iter() {
                    for (a, b) in pairs {
                        if let (Some(first), Some(second)) = (neutral_signed(a), neutral_signed(b))
                        {
                            self.out
                                .push(EngineOutput::Evidence(Misbehavior::Equivocation(
                                    EquivocationEvidence { first, second },
                                )));
                        }
                    }
                }
                r.resume_with(())
            }
        })
    }
}

impl MalachiteEngine {
    pub fn new(cfg: MalachiteConfig, own: ValidatorId) -> Self {
        MalachiteEngine {
            cfg,
            own,
            state: None,
            set: None,
            blocks: BTreeMap::new(),
            halted: false,
        }
    }

    fn drive(&mut self, host: &mut dyn EngineHost, first: Input<Ctx>) -> Vec<EngineOutput> {
        let (Some(state), Some(set)) = (self.state.as_mut(), self.set.as_ref()) else {
            return Vec::new();
        };
        let mut env = Env {
            host,
            domain: &self.cfg.domain,
            set,
            timeouts: self.cfg.timeouts(),
            blocks: &mut self.blocks,
            out: Vec::new(),
            again: vec![first],
        };
        while !env.again.is_empty() {
            let input = env.again.remove(0);
            let result: Result<(), malachitebft_core_consensus::Error<Ctx>> = process!(input: input, state: state, metrics: &(), with: effect => env.handle(effect));
            // Engine errors (for example a message for a past height) are not fatal; the input
            // is dropped, as Malachite's own host does.
            let _ = result;
        }
        env.out
    }
}

impl ConsensusEngine for MalachiteEngine {
    fn engine_id(&self) -> EngineId {
        ENGINE
    }

    fn start_height(&mut self, host: &mut dyn EngineHost, start: HeightStart) -> Vec<EngineOutput> {
        if self.halted {
            return Vec::new();
        }
        let mset = MSet::from_set(&start.validators);
        if self.state.is_none() {
            let params = Params {
                address: self.own,
                threshold_params: ThresholdParams::default(),
                value_payload: ValuePayload::ProposalAndParts,
                enabled: true,
            };
            self.state = Some(State::new(
                Ctx,
                start.height,
                mset.clone(),
                params,
                4096,
                1024,
            ));
        }
        // Keep only blocks at or above the new height.
        self.blocks.retain(|_, b| b.height >= start.height);
        self.set = Some(start.validators.clone());
        self.drive(
            host,
            Input::StartHeight(start.height, mset, None, VoteExtensionPolicy::Disabled),
        )
    }

    fn on_message(&mut self, host: &mut dyn EngineHost, msg: &EngineMessage) -> Vec<EngineOutput> {
        if self.halted {
            return Vec::new();
        }
        if let Some(sv) = msg.payload::<SignedVote>(ENGINE) {
            if sv.vote.engine != ENGINE
                || !matches!(sv.vote.kind, VoteKind::Prevote | VoteKind::Precommit)
            {
                return Vec::new();
            }
            let v = SignedMessage::new(MVote::from_neutral(&sv.vote), MSig(sv.signature.clone()));
            return self.drive(host, Input::Vote(v));
        }
        if let Some(sp) = msg.payload::<SignedProposal>(ENGINE) {
            let Some(set) = self.set.as_ref() else {
                return Vec::new();
            };
            // Only a correctly signed proposal with a matching payload reaches validation.
            if sp.header.engine != ENGINE || !sp.verify(&self.cfg.domain, set) {
                return Vec::new();
            }
            let block = Block {
                height: sp.header.height,
                payload: sp.payload.clone(),
            };
            let valid = host.validate_block(sp.header.height, &sp.payload);
            self.blocks.insert(sp.header.block, block.clone());
            let round = mt::Round::new(sp.header.round.0);
            let pol_round = sp
                .header
                .pol_round
                .map_or(mt::Round::Nil, |r| mt::Round::new(r.0));
            let proposal = MProposal {
                height: sp.header.height,
                round,
                value: block.clone(),
                pol_round,
                proposer: sp.header.proposer,
            };
            let mut out = self.drive(
                host,
                Input::Proposal(SignedMessage::new(proposal, MSig(sp.signature.clone()))),
            );
            let pv = ProposedValue {
                height: sp.header.height,
                round,
                valid_round: pol_round,
                proposer: sp.header.proposer,
                value: block,
                validity: if valid {
                    Validity::Valid
                } else {
                    Validity::Invalid
                },
            };
            out.extend(self.drive(host, Input::ProposedValue(pv, ValueOrigin::Consensus)));
            return out;
        }
        match msg.payload::<Extra>(ENGINE) {
            Some(Extra::Polka(c)) => self.drive(host, Input::PolkaCertificate(c.clone())),
            Some(Extra::Round(c)) => self.drive(host, Input::RoundCertificate(c.clone())),
            None => Vec::new(),
        }
    }

    fn on_timer(&mut self, host: &mut dyn EngineHost, token: TimerToken) -> Vec<EngineOutput> {
        if self.halted {
            return Vec::new();
        }
        match timeout_of(token) {
            Some(t) => self.drive(host, Input::TimeoutElapsed(t)),
            None => Vec::new(),
        }
    }

    fn current_height(&self) -> Option<Height> {
        if self.halted {
            return None;
        }
        self.state.as_ref().map(|s| s.height())
    }

    fn halt(&mut self) {
        self.halted = true;
        self.state = None;
    }
}

/// Wire form of the private liveness messages (polka and round certificates).
pub(crate) fn encode_extra(msg: &EngineMessage, out: &mut Vec<u8>) -> Option<()> {
    use crate::wire::{KIND_MALACHITE_POLKA, KIND_MALACHITE_ROUND};
    match msg.payload::<Extra>(ENGINE)? {
        Extra::Polka(c) => {
            out.push(KIND_MALACHITE_POLKA);
            out.extend_from_slice(&c.height.0.to_be_bytes());
            put_round(c.round, out);
            out.extend_from_slice(&c.value_id.0);
            out.extend_from_slice(&(c.polka_signatures.len() as u16).to_be_bytes());
            for s in &c.polka_signatures {
                out.extend_from_slice(&s.address.0);
                out.extend_from_slice(&s.signature.0);
            }
        }
        Extra::Round(c) => {
            out.push(KIND_MALACHITE_ROUND);
            out.extend_from_slice(&c.height.0.to_be_bytes());
            put_round(c.round, out);
            out.push(match c.cert_type {
                RoundCertificateType::Skip => 1,
                RoundCertificateType::Precommit => 2,
            });
            out.extend_from_slice(&(c.round_signatures.len() as u16).to_be_bytes());
            for s in &c.round_signatures {
                out.push(match s.vote_type {
                    VoteType::Prevote => 1,
                    VoteType::Precommit => 2,
                });
                match s.value_id {
                    NilOrVal::Nil => out.push(0),
                    NilOrVal::Val(b) => {
                        out.push(1);
                        out.extend_from_slice(&b.0);
                    }
                }
                out.extend_from_slice(&s.address.0);
                out.extend_from_slice(&s.signature.0);
            }
        }
    }
    Some(())
}

fn put_round(r: mt::Round, out: &mut Vec<u8>) {
    match r.as_u32() {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
}

fn read_round(r: &mut crate::wire::Reader<'_>) -> Result<mt::Round, crate::wire::WireError> {
    use crate::wire::WireError;
    if r.flag().map_err(|_| WireError::Malformed("round flag"))? {
        let v = r.u32()?;
        if v == u32::MAX {
            // u32::MAX is how the adapter maps nil rounds; a real round never reaches it.
            return Err(WireError::Malformed("round value"));
        }
        Ok(mt::Round::new(v))
    } else {
        Ok(mt::Round::Nil)
    }
}

pub(crate) fn decode_extra(
    polka: bool,
    r: &mut crate::wire::Reader<'_>,
) -> Result<EngineMessage, crate::wire::WireError> {
    use crate::wire::WireError;
    let height = Height(r.u64()?);
    let round = read_round(r)?;
    if polka {
        let value_id = BlockId(r.array::<32>()?);
        let n = r.count()?;
        let mut polka_signatures = Vec::with_capacity(n);
        for _ in 0..n {
            let address = ValidatorId(r.array::<20>()?);
            let signature = MSig(r.signature()?);
            polka_signatures.push(mt::PolkaSignature { address, signature });
        }
        Ok(EngineMessage::new(
            ENGINE,
            Extra::Polka(PolkaCertificate {
                height,
                round,
                value_id,
                polka_signatures,
            }),
        ))
    } else {
        let cert_type = match r.u8()? {
            1 => RoundCertificateType::Skip,
            2 => RoundCertificateType::Precommit,
            _ => return Err(WireError::Malformed("round certificate type")),
        };
        let n = r.count()?;
        let mut round_signatures = Vec::with_capacity(n);
        for _ in 0..n {
            let vote_type = match r.u8()? {
                1 => VoteType::Prevote,
                2 => VoteType::Precommit,
                _ => return Err(WireError::Malformed("vote type")),
            };
            let value_id = if r.flag()? {
                NilOrVal::Val(BlockId(r.array::<32>()?))
            } else {
                NilOrVal::Nil
            };
            let address = ValidatorId(r.array::<20>()?);
            let signature = MSig(r.signature()?);
            round_signatures.push(mt::RoundSignature {
                vote_type,
                value_id,
                address,
                signature,
            });
        }
        Ok(EngineMessage::new(
            ENGINE,
            Extra::Round(RoundCertificate {
                height,
                round,
                cert_type,
                round_signatures,
            }),
        ))
    }
}

// יְהֹוָה יִרְאֶה
