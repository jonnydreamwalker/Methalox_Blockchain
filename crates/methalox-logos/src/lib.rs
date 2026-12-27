// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! # methalox-logos: the Logos layer (Phase 2)
//!
//! **Status: Phase 2 library, BUILT and tested; NOT wired into consensus, the node or any RPC.**
//!
//! - [`altar`]: the Altar staging buffer under the chain (spec O11).
//! - [`record`]: the Demiurge record format, exactly 144,000 Avatars (spec 6.1).
//! - [`merkle`]: domain-separated SHA-256 Merkle root R_i of a Demiurge's Avatars.
//! - [`crown_lock`]: the four states, forward only, with the seal and crown rules (spec 6.1, 6.3).
//! - [`event_log`]: the append-only, hash-chained event log.
//! - [`silver_cord`]: the link from each record to the one before it.
//! - [`lamp_switch`]: lamp switches, OFF by default, with the 10,000-block notice rule (spec 6.2).
//! - [`checkpoint`]: rolling checkpoints of a partial Demiurge, chained like the
//!   Methalox_Witness checkpoint draft and bound to a BFT commit-certificate hash.
//! - [`lamp_lock`]: the lamp-side Crown Lock, write-then-post, keyed on position (spec 6.5).
//! - [`validator_b`]: a second Demiurge-record validator, written separately from [`record`].
//!
//! Rules kept here: integer arithmetic only (no `f32`/`f64`), deterministic (block heights, never
//! a wall clock), no keys, no network. Values the spec leaves [OPEN], such as the wait window
//! W_l, are parameters in [`config::LogosParams`].
//!
//! The Demiurge is a block-level record, not a Transaction field, so the frozen `Transaction`
//! field order is untouched.
//!
//! Two limits, repeated as the brief asks: standard threshold methods (Pedersen, FROST) rely on
//! math that a quantum computer breaks, and hash commitments to key pieces do not prove that a
//! dealer's shares fit one polynomial.

#![forbid(unsafe_code)]

pub mod altar;
pub mod checkpoint;
pub mod config;
pub mod crown_lock;
pub mod event_log;
pub mod lamp_lock;
pub mod lamp_switch;
pub mod merkle;
pub mod record;
pub mod silver_cord;
pub mod validator_b;

/// A 32-byte hash.
pub type Hash32 = [u8; 32];

/// The all-zero hash, used as the "no previous" link.
pub const ZERO_HASH: Hash32 = [0u8; 32];

pub(crate) fn sha256(parts: &[&[u8]]) -> Hash32 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub use methalox_lampstand::{LampId, LampSet, LampStatus, Position};
// יְהֹוָה יִרְאֶה
