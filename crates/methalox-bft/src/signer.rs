// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Signing handles. methalox-bft never holds a secret key: it asks a [`Signer`] for a signature
//! over canonical bytes. The production implementation wraps methalox-crypto's `MlDsaSigner`,
//! so the secret-key fence (no raw secret key or signing primitive outside methalox-crypto)
//! holds for this crate.
//!
//! [`SharedSigner`] is the handle engines use: cloneable, `Send + Sync`, callable at any time
//! (also from an engine's own async tasks, not only during a host call). Every signature goes
//! through the vote write-ahead log first.

use std::sync::{Arc, Mutex};

use crate::switch::SwitchProposal;
use crate::types::*;
use crate::wal::{VoteWal, WalError};

/// Hedged (randomized, the default) or deterministic (FIPS 204 deterministic variant: same key and
/// message, same bytes; for engines that re-sign and reject differing copies, such as Simplex).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignMode {
    Hedged,
    Deterministic,
}

pub trait Signer: Send {
    fn public_key(&self) -> &[u8];
    fn validator_id(&self) -> ValidatorId {
        ValidatorId::from_public_key(self.public_key())
    }
    /// Hedged ML-DSA-44 detached signature (2,420 bytes) over `msg`.
    fn sign(&self, msg: &[u8]) -> Vec<u8>;
    /// Deterministic ML-DSA-44 signature over `msg`.
    fn sign_deterministic(&self, msg: &[u8]) -> Vec<u8>;
    fn sign_with(&self, mode: SignMode, msg: &[u8]) -> Vec<u8> {
        match mode {
            SignMode::Hedged => self.sign(msg),
            SignMode::Deterministic => self.sign_deterministic(msg),
        }
    }
}

/// A methalox-crypto ML-DSA-44 signing handle and its public key.
pub struct MlDsaValidatorSigner {
    public_key: Vec<u8>,
    inner: methalox_crypto::MlDsaSigner,
}

impl MlDsaValidatorSigner {
    pub fn new(public_key: Vec<u8>, inner: methalox_crypto::MlDsaSigner) -> Self {
        MlDsaValidatorSigner { public_key, inner }
    }
}

impl Signer for MlDsaValidatorSigner {
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.inner.sign(msg)
    }
    fn sign_deterministic(&self, msg: &[u8]) -> Vec<u8> {
        self.inner.sign_deterministic(msg)
    }
}

/// Write-ahead-logged signing, callable from any thread at any time.
pub trait ConsensusSigner: Send + Sync {
    fn validator_id(&self) -> ValidatorId;
    /// Sign the neutral vote bytes. An identical re-sign returns the stored signature.
    fn sign_vote(&self, vote: &Vote, mode: SignMode) -> Result<Vec<u8>, WalError>;
    /// Per-engine signing variant: sign `engine_bytes` (the engine's own message encoding) for
    /// the slot named by `slot`. The log refuses different bytes for the same slot and returns
    /// the stored signature for identical bytes.
    fn sign_engine_bytes(
        &self,
        slot: &Vote,
        engine_bytes: &[u8],
        mode: SignMode,
    ) -> Result<Vec<u8>, WalError>;
    fn sign_proposal(&self, header: &ProposalHeader, mode: SignMode) -> Vec<u8>;
    fn sign_switch(&self, proposal: &SwitchProposal) -> Result<Vec<u8>, WalError>;
}

/// The standard [`ConsensusSigner`]: a signing handle plus the vote write-ahead log.
#[derive(Clone)]
pub struct SharedSigner {
    inner: Arc<Mutex<(VoteWal, Box<dyn Signer>)>>,
    domain: Domain,
    id: ValidatorId,
}

impl SharedSigner {
    pub fn new(domain: Domain, wal: VoteWal, signer: Box<dyn Signer>) -> Self {
        let id = signer.validator_id();
        SharedSigner {
            inner: Arc::new(Mutex::new((wal, signer))),
            domain,
            id,
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut VoteWal, &dyn Signer) -> T) -> T {
        // A poisoned lock means a panic mid-sign; the log on disk is still the source of truth.
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (wal, signer) = &mut *g;
        f(wal, signer.as_ref())
    }
}

impl ConsensusSigner for SharedSigner {
    fn validator_id(&self) -> ValidatorId {
        self.id
    }
    fn sign_vote(&self, vote: &Vote, mode: SignMode) -> Result<Vec<u8>, WalError> {
        let d = self.domain.clone();
        self.with(|wal, s| wal.sign_vote_mode(&d, s, vote, mode))
    }
    fn sign_engine_bytes(
        &self,
        slot: &Vote,
        engine_bytes: &[u8],
        mode: SignMode,
    ) -> Result<Vec<u8>, WalError> {
        self.with(|wal, s| wal.sign_engine_bytes(s, slot, engine_bytes, mode))
    }
    fn sign_proposal(&self, header: &ProposalHeader, mode: SignMode) -> Vec<u8> {
        let bytes = header.signing_bytes(&self.domain);
        self.with(|_, s| s.sign_with(mode, &bytes))
    }
    fn sign_switch(&self, proposal: &SwitchProposal) -> Result<Vec<u8>, WalError> {
        let d = self.domain.clone();
        self.with(|wal, s| wal.sign_switch(&d, s, proposal))
    }
}
// יְהֹוָה יִרְאֶה
