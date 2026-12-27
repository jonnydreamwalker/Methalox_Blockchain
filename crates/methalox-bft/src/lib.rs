// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # methalox-bft: BFT finality for Methalox (Phase 1)
//!
//! **Status: module BUILT and tested; NOT wired into methalox-consensus or the node.** The new
//! chain id and the activation height are OPEN, so nothing here touches the v13 chain, its wire
//! types, golden vectors, replay or the frozen transaction field order.
//!
//! ## Layout
//! - [`types`]: engine-neutral heights, rounds, validators, votes, proposals, block ids and the
//!   domain-separated signing bytes. Every engine signs exactly these bytes (ML-DSA-44).
//! - [`engine`]: the engine-neutral interface, [`engine::ConsensusEngine`],
//!   [`engine::HostedEngine`] and [`engine::EngineHost`]. **Read this module first if you are
//!   writing an adapter.**
//! - [`certificate`]: the commit certificate kept beside each finalized block.
//! - [`evidence`]: equivocation evidence and the slashing split (85% treasury, 15% reporter).
//! - [`wal`]: crash-safe vote write-ahead log; a restarted validator cannot double-sign.
//! - [`switch`]: engine switch proposals and certificates, the stall and cooldown rules and the
//!   hand-off. Independent of every engine.
//! - [`signer`]: the signing handle trait; the production implementation wraps
//!   methalox-crypto's `MlDsaSigner` (secret keys never leave methalox-crypto).
//! - `malachite` (private): the Malachite 0.9.0 primary adapter, exposed only as
//!   [`MalachiteEngine`]. No Malachite type appears in any public signature.
//! - `commonware` (private): the stake-weighted Commonware Simplex 2026.11.0 backup adapter,
//!   exposed as [`CommonwareEngine`] (step-driven) and [`CommonwareHostedEngine`]
//!   (engine-hosted async mode). No Commonware type appears in any public signature.
//!
//! ## Safety model (stated plainly)
//! Safety needs Byzantine stake below 1/3. Liveness needs more than 2/3 of stake online and a
//! partially synchronous network. Below 2/3 online the chain halts; it does not fork. ML-DSA-44
//! signatures do not aggregate, so certificates grow by 2,440 bytes per signer (2,420-byte
//! signature plus a 20-byte validator id).

pub mod certificate;
mod commonware;
pub mod engine;
pub mod evidence;
mod malachite;
pub mod penalty;
pub mod signer;
pub mod switch;
pub mod types;
pub mod wal;
pub mod wire;

pub use certificate::CommitCertificate;
pub use commonware::{
    run_hosted_simulation, CommonwareConfig, CommonwareEngine, CommonwareHostedConfig,
    CommonwareHostedEngine, HostedNodeBehavior, HostedSimConfig, HostedSimResult,
};
pub use engine::{
    BlockService, ConsensusEngine, EngineError, EngineHost, EngineMessage, EngineMode,
    EngineOutput, FinalizedBlock, HeightStart, HostedContext, HostedEngine, TimerToken,
};
pub use malachite::{MalachiteConfig, MalachiteEngine};
pub use types::*;
pub use wire::{decode_engine_message, encode_engine_message, WireError};
// יְהֹוָה יִרְאֶה
