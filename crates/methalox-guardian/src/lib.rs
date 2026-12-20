// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # methalox-guardian: the Guardian, including the "cheater hound"
//!
//! **Status: BUILT and tested as a library; NOT wired into consensus, the node, or any wallet.**
//! Founder instruction (Jonny DreamWalker): "make the hound hunt and flag".
//!
//! What the hound does:
//! 1. **Hunt** ([\`hunt\`]): watch engine-neutral \`SignedVote\` streams from any engine and detect
//!    double votes (two different blocks for one validator, engine, height, round and vote kind)
//!    and Simplex nullify-plus-finalize in one view. An identical vote seen again, even with a
//!    different (hedged) signature, is a re-broadcast or a deterministic WAL re-sign and is
//!    never flagged.
//! 2. **File evidence** ([\`evidence\`]): build \`methalox_bft::evidence::Misbehavior\` objects that
//!    pass methalox-bft verification, tagged with the reporter address that would earn the 15%
//!    share.
//! 3. **Watch wallets** ([\`wallets\`]): track an offender's known wallets (stake, reward,
//!    withdrawal) and raise alerts on fund movement during jail, freeze or the 21-day unbonding
//!    lock.
//! 4. **Flag suspected links** ([\`wallets\`]): heuristically linked wallets are flagged for human
//!    review only, with a reason and a confidence label.
//! 5. **Advice only** ([\`advisory\`]): every output is wrapped in [\`advisory::Advisory\`], and the
//!    crate has no dependency on the ledger, the store, consensus or the node, so it has no way
//!    to move funds, slash or jail. The compiler enforces that boundary.
//!
//! The Guardian holds no signing keys (spec O8) and never receives scroll shards (spec O7).

pub mod advisory;
pub mod evidence;
pub mod hound;
pub mod hunt;
pub mod wallets;

pub use advisory::Advisory;
pub use evidence::{FiledEvidence, ReporterAddress};
pub use hound::CheaterHound;
pub use hunt::{IgnoredVote, VoteHunt};
pub use wallets::{
    Confidence, FundMovement, KnownWallets, LinkReason, MovementAlert, PenaltyStatus, ReviewFlag,
    WalletRole,
};
// יְהֹוָה יִרְאֶה
