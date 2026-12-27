// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. Licensed under BUSL-1.1 (see LICENSE).
//! Signed epoch snapshots and safe history pruning (spec section 8).
//!
//! This crate never holds raw signing keys or decapsulation APIs. Snapshot signatures are
//! checked via a caller-supplied `SnapshotVerifier` trait so the verification rule stays decoupled
//! from key storage.

use crate::alg_suite::AlgSuiteId;
use crate::certificate::SevenCertificate;
use crate::codec::{Reader, Writer};
use crate::dual_hash::{DualHash, DUAL_HASH_BYTES};
use crate::error::CertError;

/// 4-byte canonical magic for signed epoch snapshots.
pub const SNAPSHOT_MAGIC: [u8; 4] = *b"MXES";

/// Current epoch snapshot wire format version.
pub const SNAPSHOT_VERSION: u8 = 1;

/// Maximum signature bytes allowed inside an epoch snapshot.
pub const MAX_SNAPSHOT_SIG_BYTES: usize = 8192;

const DOMAIN_SNAPSHOT_SIGNING: &[u8] = b"METHALOX-EPOCH-SNAPSHOT-V1";

/// Read-only verification hook supplied by the host node (backed by `methalox-crypto` outside
/// this crate).
pub trait SnapshotVerifier {
    fn verify(
        &self,
        alg_suite: AlgSuiteId,
        signer_pubkey_hash: &DualHash,
        signing_bytes: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// Signed epoch snapshot anchoring state and the last Seven-Certificate for safe pruning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSnapshot {
    pub version: u8,
    pub alg_suite: AlgSuiteId,
    pub epoch: u64,
    pub height: u64,
    pub cert_index: u64,
    pub last_cert_hash: DualHash,
    pub state_root: DualHash,
    pub total_supply: u128,
    pub signer_pubkey_hash: DualHash,
    pub signature: Vec<u8>,
}

/// State and certificate anchor covered by an `EpochSnapshot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotAnchor {
    pub epoch: u64,
    pub height: u64,
    pub cert_index: u64,
    pub last_cert_hash: DualHash,
    pub state_root: DualHash,
    pub total_supply: u128,
}

impl EpochSnapshot {
    /// Creates an unsigned snapshot skeleton ready to be signed externally.
    pub fn unsigned(
        alg_suite: AlgSuiteId,
        anchor: SnapshotAnchor,
        signer_pubkey_hash: DualHash,
    ) -> Self {
        Self {
            version: SNAPSHOT_VERSION,
            alg_suite,
            epoch: anchor.epoch,
            height: anchor.height,
            cert_index: anchor.cert_index,
            last_cert_hash: anchor.last_cert_hash,
            state_root: anchor.state_root,
            total_supply: anchor.total_supply,
            signer_pubkey_hash,
            signature: Vec::new(),
        }
    }

    /// Domain-separated canonical payload covered by `signature`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(DOMAIN_SNAPSHOT_SIGNING);
        w.u8(self.version);
        w.u16(self.alg_suite.to_u16());
        w.u64(self.epoch);
        w.u64(self.height);
        w.u64(self.cert_index);
        w.raw(&self.last_cert_hash.to_bytes());
        w.raw(&self.state_root.to_bytes());
        w.u128(self.total_supply);
        w.raw(&self.signer_pubkey_hash.to_bytes());
        w.finish()
    }

    /// Dual-family digest of `signing_bytes()`.
    pub fn signing_digest(&self) -> DualHash {
        DualHash::hash_domain(DOMAIN_SNAPSHOT_SIGNING, &self.signing_bytes())
    }

    /// Attaches an externally produced signature envelope.
    pub fn with_signature(mut self, signature: Vec<u8>) -> Result<Self, CertError> {
        if signature.is_empty() || signature.len() > MAX_SNAPSHOT_SIG_BYTES {
            return Err(CertError::InvalidSignatureLength(signature.len()));
        }
        self.signature = signature;
        Ok(self)
    }

    /// Verifies the snapshot signature through the caller-supplied verifier.
    pub fn verify_signature(&self, verifier: &dyn SnapshotVerifier) -> Result<(), CertError> {
        if self.signature.is_empty() || self.signature.len() > MAX_SNAPSHOT_SIG_BYTES {
            return Err(CertError::InvalidSignatureLength(self.signature.len()));
        }
        if !verifier.verify(
            self.alg_suite,
            &self.signer_pubkey_hash,
            &self.signing_bytes(),
            &self.signature,
        ) {
            return Err(CertError::SnapshotSignatureInvalid);
        }
        Ok(())
    }

    /// Strict canonical binary encoding (requires non-empty bounded signature).
    pub fn encode(&self) -> Result<Vec<u8>, CertError> {
        if self.signature.is_empty() || self.signature.len() > MAX_SNAPSHOT_SIG_BYTES {
            return Err(CertError::InvalidSignatureLength(self.signature.len()));
        }
        let mut w = Writer::new();
        w.raw(&SNAPSHOT_MAGIC);
        w.u8(self.version);
        w.u16(self.alg_suite.to_u16());
        w.u64(self.epoch);
        w.u64(self.height);
        w.u64(self.cert_index);
        w.raw(&self.last_cert_hash.to_bytes());
        w.raw(&self.state_root.to_bytes());
        w.u128(self.total_supply);
        w.raw(&self.signer_pubkey_hash.to_bytes());
        w.bytes_u16(&self.signature)?;
        Ok(w.finish())
    }

    /// Strict canonical binary decoder.
    pub fn decode(input: &[u8]) -> Result<Self, CertError> {
        let mut r = Reader::new(input);
        if r.array::<4>()? != SNAPSHOT_MAGIC {
            return Err(CertError::BadMagic);
        }
        let version = r.u8()?;
        if version != SNAPSHOT_VERSION {
            return Err(CertError::UnsupportedVersion(version));
        }
        let alg_suite = AlgSuiteId::from_u16(r.u16()?)?;
        let epoch = r.u64()?;
        let height = r.u64()?;
        let cert_index = r.u64()?;
        let last_cert_hash = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        let state_root = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        let total_supply = r.u128()?;
        let signer_pubkey_hash = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        let signature = r.bytes_u16(MAX_SNAPSHOT_SIG_BYTES)?.to_vec();
        if signature.is_empty() {
            return Err(CertError::InvalidSignatureLength(0));
        }
        r.finish()?;
        Ok(Self {
            version,
            alg_suite,
            epoch,
            height,
            cert_index,
            last_cert_hash,
            state_root,
            total_supply,
            signer_pubkey_hash,
            signature,
        })
    }
}

/// Summary produced by replaying Seven-Certificates either from genesis or from a pruned snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplaySummary {
    pub cert_count: usize,
    pub last_cert_index: u64,
    pub last_cert_hash: DualHash,
    pub state_root: DualHash,
    pub total_supply: u128,
}

/// Advances a state root deterministically when applying one linked Seven-Certificate.
pub fn step_state_root(prev_state_root: &DualHash, cert: &SevenCertificate) -> DualHash {
    DualHash::hash_parts(
        b"METHALOX-CERT-STATE-STEP-V1",
        &[
            &prev_state_root.to_bytes(),
            &cert.cert_index.to_be_bytes(),
            &cert.body_hash().to_bytes(),
        ],
    )
}

/// Replays a contiguous certificate sequence starting from genesis (`cert_index == 0`).
pub fn replay_from_genesis(
    initial_state_root: DualHash,
    total_supply: u128,
    certs: &[SevenCertificate],
) -> Result<ReplaySummary, CertError> {
    if certs.is_empty() {
        return Err(CertError::InvalidField("empty certificate history"));
    }
    let mut prev: Option<&SevenCertificate> = None;
    let mut state_root = initial_state_root;
    for cert in certs {
        cert.verify_link(prev)?;
        state_root = step_state_root(&state_root, cert);
        prev = Some(cert);
    }
    let last = certs.last().expect("non-empty checked");
    Ok(ReplaySummary {
        cert_count: certs.len(),
        last_cert_index: last.cert_index,
        last_cert_hash: last.body_hash(),
        state_root,
        total_supply,
    })
}

/// Prunes all certificates up to and including `snapshot.cert_index` after verifying both the
/// snapshot signature and its anchor against history.
pub fn prune_with_snapshot(
    history: &[SevenCertificate],
    initial_state_root: DualHash,
    total_supply: u128,
    snapshot: &EpochSnapshot,
    verifier: &dyn SnapshotVerifier,
) -> Result<Vec<SevenCertificate>, CertError> {
    snapshot.verify_signature(verifier)?;

    let split_idx = history
        .iter()
        .position(|c| c.cert_index == snapshot.cert_index)
        .ok_or(CertError::SnapshotAnchorMismatch)?;

    let prefix_summary =
        replay_from_genesis(initial_state_root, total_supply, &history[..=split_idx])?;
    if !prefix_summary
        .last_cert_hash
        .ct_eq(&snapshot.last_cert_hash)
        || !prefix_summary.state_root.ct_eq(&snapshot.state_root)
        || prefix_summary.total_supply != snapshot.total_supply
    {
        return Err(CertError::SnapshotAnchorMismatch);
    }

    Ok(history[(split_idx + 1)..].to_vec())
}

/// Replays post-snapshot certificates on top of a verified `EpochSnapshot`.
pub fn replay_from_snapshot(
    snapshot: &EpochSnapshot,
    verifier: &dyn SnapshotVerifier,
    tail: &[SevenCertificate],
) -> Result<ReplaySummary, CertError> {
    snapshot.verify_signature(verifier)?;

    let mut state_root = snapshot.state_root;
    let mut prev_index = snapshot.cert_index;
    let mut prev_hash = snapshot.last_cert_hash;

    for cert in tail {
        let expected_idx = prev_index
            .checked_add(1)
            .ok_or(CertError::SnapshotReplayMismatch)?;
        if cert.cert_index != expected_idx || !cert.prev_cert_hash.ct_eq(&prev_hash) {
            return Err(CertError::SnapshotReplayMismatch);
        }
        state_root = step_state_root(&state_root, cert);
        prev_index = cert.cert_index;
        prev_hash = cert.body_hash();
    }

    Ok(ReplaySummary {
        cert_count: (snapshot.cert_index as usize) + 1 + tail.len(),
        last_cert_index: prev_index,
        last_cert_hash: prev_hash,
        state_root,
        total_supply: snapshot.total_supply,
    })
}

// יְהֹוָה יִרְאֶה
