// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # The engine-neutral consensus interface
//!
//! Every BFT engine (Malachite today; Commonware is being tested as the backup) is driven
//! through [`ConsensusEngine`]. The node side is [`EngineHost`]. Nothing in this module names
//! an engine, and adapters must not expose engine types through it.
//!
//! ## Two modes
//! - **Step-driven** ([`ConsensusEngine`]): the node drives a synchronous state machine with
//!   messages and timers (Malachite's core works this way).
//! - **Engine-hosted** ([`HostedEngine`]): an async engine that owns its runtime, clock, storage
//!   and journal (Commonware Simplex works this way). The node hands it a [`HostedContext`] with
//!   a [`SharedSigner`] (callable at any time, write-ahead logged, hedged or deterministic) and
//!   the block builder and validator, and reads finalized blocks and evidence from a channel.
//!
//! [`EngineMode`] holds either; the switch logic in [`crate::switch`] works the same for both.
//!
//! ## Contract for adapter authors
//! 1. **Signing.** An engine never signs anything itself. It builds an engine-neutral
//!    [`Vote`] or [`ProposalHeader`] (with its own [`EngineId`]) and calls
//!    [`EngineHost::sign_vote`] / [`EngineHost::sign_proposal`]. The host routes votes through the
//!    write-ahead log, which may refuse (returns `None`): the engine must then abstain, not
//!    retry with different content. All signatures are ML-DSA-44 over
//!    [`Vote::signing_bytes`] / [`ProposalHeader::signing_bytes`].
//! 2. **Verification.** Incoming votes and proposals are verified against the
//!    [`ValidatorSet`] given in [`HeightStart`], with [`crate::types::verify_signature`].
//! 3. **Block validity.** The payload is opaque to the engine. Before voting for a block the
//!    engine must call [`EngineHost::validate_block`] and treat `false` as invalid (vote nil).
//!    Accepting every proposal is not allowed.
//! 4. **Messages.** Engines exchange [`EngineMessage`]s tagged with the engine id. Votes travel as
//!    the neutral [`SignedVote`] and proposals as the neutral [`SignedProposal`], so evidence,
//!    the write-ahead log and tests never need engine types; engine-specific extras (for example
//!    Malachite's polka and round certificates) are private payloads. In this milestone payloads
//!    are in-process values; a byte codec for the real network is a later item. A message tagged
//!    with another engine's id must be ignored.
//! 5. **Timers.** The engine asks for timers with [`EngineOutput::ScheduleTimer`] using its own
//!    opaque [`TimerToken`]; the host calls [`ConsensusEngine::on_timer`] when one fires.
//! 6. **Finality.** On commit the engine emits [`EngineOutput::Committed`] with the payload and
//!    a [`CommitCertificate`] whose signatures verify with [`CommitCertificate::verify`]
//!    (precommits over the engine-neutral bytes, more than 2/3 of stake).
//! 7. **Evidence.** Two valid conflicting votes by one validator are emitted as
//!    [`EngineOutput::Evidence`] with an engine-neutral [`Misbehavior`] (equivocation, or
//!    nullify plus finalize in one Simplex view).
//! 8. **Height flow.** The host calls [`ConsensusEngine::start_height`] for the first height,
//!    after each commit, and at an engine switch hand-off (see [`crate::switch`]). The engine
//!    never starts a height by itself. After [`ConsensusEngine::halt`] it emits nothing.

use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

use crate::certificate::CommitCertificate;
use crate::evidence::Misbehavior;
use crate::signer::SharedSigner;
use crate::types::*;

/// What the engine needs from the node.
pub trait EngineHost {
    /// This validator's id.
    fn own_id(&self) -> ValidatorId;
    /// Build the payload to propose at (height, round). Opaque to the engine.
    fn build_block(&mut self, height: Height, round: Round) -> Vec<u8>;
    /// Full validation of a proposed payload (transactions, state, parent). `false` = invalid.
    fn validate_block(&mut self, height: Height, payload: &[u8]) -> bool;
    /// Sign a vote through the write-ahead log. `None` = refused (would double-sign, or is
    /// fenced by a signed engine switch); the engine abstains.
    fn sign_vote(&mut self, vote: &Vote) -> Option<Vec<u8>>;
    /// Sign a vote deterministically (FIPS 204 deterministic ML-DSA-44) through the write-ahead
    /// log, for engines that re-sign and expect identical bytes (such as Commonware Simplex).
    /// Default delegates to `sign_vote` (whose WAL still returns the stored bytes on re-sign).
    fn sign_vote_deterministic(&mut self, vote: &Vote) -> Option<Vec<u8>> {
        self.sign_vote(vote)
    }
    /// Sign a proposal header. `None` = refused.
    fn sign_proposal(&mut self, header: &ProposalHeader) -> Option<Vec<u8>>;
}

/// Parameters for one height.
#[derive(Clone, Debug)]
pub struct HeightStart {
    pub height: Height,
    pub validators: ValidatorSet,
}

/// An opaque engine message (in-process in this milestone; see contract point 4).
#[derive(Clone)]
pub struct EngineMessage {
    pub engine: EngineId,
    payload: Arc<dyn Any + Send + Sync>,
}

impl EngineMessage {
    pub fn new<T: Any + Send + Sync>(engine: EngineId, payload: T) -> Self {
        EngineMessage {
            engine,
            payload: Arc::new(payload),
        }
    }
    /// The payload, if this message is from `engine` and has type `T`.
    pub fn payload<T: Any>(&self, engine: EngineId) -> Option<&T> {
        if self.engine != engine {
            return None;
        }
        self.payload.downcast_ref::<T>()
    }
}

impl std::fmt::Debug for EngineMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EngineMessage({})", self.engine)
    }
}

/// Opaque timer handle chosen by the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TimerToken(pub u64);

/// A finalized block: payload plus its commit certificate (kept beside the block).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedBlock {
    pub height: Height,
    pub block: BlockId,
    pub payload: Vec<u8>,
    pub certificate: CommitCertificate,
}

#[derive(Clone, Debug)]
pub enum EngineOutput {
    Broadcast(EngineMessage),
    ScheduleTimer { token: TimerToken, after: Duration },
    CancelTimer(TimerToken),
    CancelAllTimers,
    Committed(FinalizedBlock),
    Evidence(Misbehavior),
}

/// One BFT engine instance for one validator.
pub trait ConsensusEngine: Send {
    fn engine_id(&self) -> EngineId;
    /// Begin deciding `start.height`.
    fn start_height(&mut self, host: &mut dyn EngineHost, start: HeightStart) -> Vec<EngineOutput>;
    /// Handle a message from a peer.
    fn on_message(&mut self, host: &mut dyn EngineHost, msg: &EngineMessage) -> Vec<EngineOutput>;
    /// Handle a timer this engine scheduled.
    fn on_timer(&mut self, host: &mut dyn EngineHost, token: TimerToken) -> Vec<EngineOutput>;
    /// Height currently being decided, if any.
    fn current_height(&self) -> Option<Height>;
    /// Stop for good (engine switch or shutdown). Afterwards every call returns no outputs.
    fn halt(&mut self);
}

/// Builds and validates blocks for engine-hosted engines (thread-safe, callable at any time).
pub trait BlockService: Send + Sync {
    fn build_block(&self, height: Height, round: Round) -> Vec<u8>;
    fn validate_block(&self, height: Height, payload: &[u8]) -> bool;
}

/// Everything an engine-hosted engine gets when it starts.
pub struct HostedContext {
    pub start: HeightStart,
    pub domain: Domain,
    /// Write-ahead-logged signing. Use `SignMode::Deterministic` where the engine re-signs.
    pub signer: SharedSigner,
    pub blocks: std::sync::Arc<dyn BlockService>,
    /// Finalized blocks (`EngineOutput::Committed`) and evidence (`EngineOutput::Evidence`).
    pub outputs: std::sync::mpsc::Sender<EngineOutput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    Start(String),
}

/// An async engine that runs on its own runtime (engine-hosted mode).
pub trait HostedEngine: Send {
    fn engine_id(&self) -> EngineId;
    /// Start running from `ctx.start.height`. Returns once the engine's tasks are running.
    fn launch(&mut self, ctx: HostedContext) -> Result<(), EngineError>;
    /// Stop for good (engine switch or shutdown): no signing or outputs afterwards.
    fn halt(&mut self);
}

/// Either kind of engine. The node and the switch logic hold this, not a concrete engine.
pub enum EngineMode {
    Stepped(Box<dyn ConsensusEngine>),
    Hosted(Box<dyn HostedEngine>),
}

impl EngineMode {
    pub fn engine_id(&self) -> EngineId {
        match self {
            EngineMode::Stepped(e) => e.engine_id(),
            EngineMode::Hosted(e) => e.engine_id(),
        }
    }
    pub fn halt(&mut self) {
        match self {
            EngineMode::Stepped(e) => e.halt(),
            EngineMode::Hosted(e) => e.halt(),
        }
    }
}
// יְהֹוָה יִרְאֶה
