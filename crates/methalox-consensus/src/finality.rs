// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! BFT finality integration for `MethaloxChain` (Phase 1).
//!
//! Bridges `methalox-bft`'s engine-neutral `CommitCertificate` verification into
//! `methalox-consensus` and enforces the core finality invariant:
//! **`finalized_block_is_never_reorganised`**.
//!
//! All `[OPEN]` parameters (BFT chain id and activation height) are caller-supplied through
//! [`FinalityConfig`] rather than hardcoded, leaving v13.5.1 golden vectors, wire formats, and
//! replay completely unchanged when finality is not enabled.

use std::collections::BTreeMap;
use std::fmt;

use methalox_bft::certificate::{CertificateError, CommitCertificate};
use methalox_bft::{BlockId, Domain, EngineId, Height, Validator, ValidatorSet};
use methalox_types::Block;

/// Caller-supplied BFT finality parameters.
///
/// The BFT chain id and activation height are `[OPEN]` parameters and are intentionally required
/// at construction time instead of hardcoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalityConfig {
    /// BFT signing domain (carries the BFT chain id).
    pub domain: Domain,
    /// First block height at which finality certificates may be applied.
    pub activation_height: u64,
    /// BFT engine ids permitted to finalize blocks on this chain.
    pub allowed_engines: Vec<EngineId>,
}

impl FinalityConfig {
    /// Build a finality configuration for the given BFT chain id and activation height,
    /// permitting the production engines (Malachite primary and Commonware backup).
    pub fn new(chain_id: impl Into<String>, activation_height: u64) -> Self {
        Self {
            domain: Domain::new(chain_id),
            activation_height,
            allowed_engines: vec![EngineId::MALACHITE, EngineId::COMMONWARE],
        }
    }

    /// Override the permitted BFT engine ids (for example in custom tests or engine transitions).
    pub fn with_allowed_engines(mut self, allowed_engines: Vec<EngineId>) -> Self {
        self.allowed_engines = allowed_engines;
        self
    }
}

/// A cryptographically verified finality checkpoint pinned to a canonical block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedCheckpoint {
    /// Finalized canonical block height (`block.index`).
    pub height: u64,
    /// Canonical hex block hash at `height`.
    pub block_hash: String,
    /// BFT block id of the canonical block: `BlockId::of(height, 32-byte block hash)`.
    pub block_id: BlockId,
    /// Verified >2/3-stake ML-DSA-44 commit certificate.
    pub certificate: CommitCertificate,
    /// Validator set (keys and stake) the certificate was verified against. Kept so the
    /// checkpoint can be re-verified after a restart even if stake changed afterwards.
    pub validators: ValidatorSet,
}

/// Errors returned when validating or applying a BFT finality certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FinalityError {
    /// `MethaloxChain::configure_finality` has not been called.
    NotConfigured,
    /// Genesis (height 0) is bootstrapped rather than finalized by a commit certificate.
    CannotFinalizeGenesis,
    /// Requested height is below the configured `activation_height`.
    BelowActivationHeight { height: u64, activation_height: u64 },
    /// Certificate was signed under an engine id not in `allowed_engines`.
    DisallowedEngine(EngineId),
    /// For height-indexed engines (Malachite), the certificate height does not match `height`.
    CertificateHeightMismatch { expected: u64, got: u64 },
    /// Height is already finalized with a different block id.
    ConflictingCertificate {
        height: u64,
        existing: BlockId,
        incoming: BlockId,
    },
    /// Height is already finalized with the same block id.
    AlreadyFinalized { height: u64 },
    /// Height is strictly below the current finalized floor.
    RegressiveHeight { height: u64, finalized_height: u64 },
    /// No canonical block exists at the requested height.
    UnknownBlockAtHeight(u64),
    /// Canonical block hash could not be decoded as a 32-byte SHA-256 hex digest.
    InvalidBlockHash(String),
    /// Certificate's block id is not the engine block id of the canonical block at `height`.
    BlockHashMismatch {
        height: u64,
        canonical: BlockId,
        certified: BlockId,
    },
    /// Active ledger validator set could not be converted into a valid `methalox-bft` `ValidatorSet`.
    InvalidValidatorSet(String),
    /// Underlying `methalox-bft` certificate verification failed (quorum, signature, signer, budget).
    InvalidCertificate(CertificateError),
    /// The finalized checkpoint could not be written durably to the finality sidecar; nothing was finalized.
    PersistenceFailed(String),
}

impl fmt::Display for FinalityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FinalityError::NotConfigured => f.write_str("BFT finality is not configured"),
            FinalityError::CannotFinalizeGenesis => {
                f.write_str("genesis (height 0) cannot be finalized by a commit certificate")
            }
            FinalityError::BelowActivationHeight {
                height,
                activation_height,
            } => write!(
                f,
                "height {height} is below finality activation height {activation_height}"
            ),
            FinalityError::DisallowedEngine(engine) => {
                write!(f, "BFT engine {engine} is not in allowed_engines")
            }
            FinalityError::CertificateHeightMismatch { expected, got } => write!(
                f,
                "certificate height {got} does not match target block height {expected}"
            ),
            FinalityError::ConflictingCertificate {
                height,
                existing,
                incoming,
            } => write!(
                f,
                "conflicting finality certificate at height {height}: existing {existing} vs incoming {incoming}"
            ),
            FinalityError::AlreadyFinalized { height } => {
                write!(f, "height {height} is already finalized")
            }
            FinalityError::RegressiveHeight {
                height,
                finalized_height,
            } => write!(
                f,
                "cannot regress finality to height {height} below finalized height {finalized_height}"
            ),
            FinalityError::UnknownBlockAtHeight(height) => {
                write!(f, "no canonical block at height {height}")
            }
            FinalityError::InvalidBlockHash(hash) => {
                write!(f, "canonical block hash is not valid 32-byte hex: {hash}")
            }
            FinalityError::BlockHashMismatch {
                height,
                canonical,
                certified,
            } => write!(
                f,
                "certificate block id {certified} does not match canonical block {canonical} at height {height}"
            ),
            FinalityError::InvalidValidatorSet(reason) => {
                write!(f, "cannot build BFT validator set from ledger: {reason}")
            }
            FinalityError::InvalidCertificate(err) => {
                write!(f, "commit certificate verification failed: {err:?}")
            }
            FinalityError::PersistenceFailed(reason) => {
                write!(f, "finality sidecar could not be saved: {reason}")
            }
        }
    }
}

impl std::error::Error for FinalityError {}

/// The `methalox-bft` proposal payload that stands for a canonical `MethaloxChain` block: the 32
/// raw bytes of its SHA-256 block hash. The hash commits to the whole header (index, parent,
/// timestamp, transactions, validator), so the payload names exactly one block.
///
/// Both engines identify a proposal by `BlockId::of(height, payload)`, so a node that proposes
/// these bytes produces certificates whose `block` equals [`block_id_for_canonical_block`].
pub fn bft_payload_for_block_hash(hash_hex: &str) -> Result<[u8; 32], FinalityError> {
    let raw =
        hex::decode(hash_hex).map_err(|_| FinalityError::InvalidBlockHash(hash_hex.to_string()))?;
    raw.try_into()
        .map_err(|_| FinalityError::InvalidBlockHash(hash_hex.to_string()))
}

/// The `methalox-bft` [`BlockId`] that the Malachite and Commonware engines assign to the canonical
/// block at `height` with hash `hash_hex`: `BlockId::of(height, 32-byte block hash)`.
pub fn block_id_for_canonical_block(height: u64, hash_hex: &str) -> Result<BlockId, FinalityError> {
    let payload = bft_payload_for_block_hash(hash_hex)?;
    Ok(BlockId::of(Height(height), &payload))
}

/// Tracks verified BFT finality checkpoints for a `MethaloxChain` instance.
#[derive(Clone, Debug, Default)]
pub struct FinalityTracker {
    config: Option<FinalityConfig>,
    latest: Option<FinalizedCheckpoint>,
    checkpoints: BTreeMap<u64, FinalizedCheckpoint>,
}

impl FinalityTracker {
    pub fn configure(&mut self, config: FinalityConfig) {
        self.config = Some(config);
    }

    pub fn config(&self) -> Option<&FinalityConfig> {
        self.config.as_ref()
    }

    pub fn latest(&self) -> Option<&FinalizedCheckpoint> {
        self.latest.as_ref()
    }

    pub fn finalized_height(&self) -> Option<u64> {
        self.latest.as_ref().map(|cp| cp.height)
    }

    pub fn checkpoint_at(&self, height: u64) -> Option<&FinalizedCheckpoint> {
        self.checkpoints.get(&height)
    }

    pub fn checkpoints(&self) -> &BTreeMap<u64, FinalizedCheckpoint> {
        &self.checkpoints
    }

    /// Returns `true` iff `candidate` preserves every finalized checkpoint (cannot truncate below
    /// the finalized floor or replace any finalized block hash).
    pub fn allows_chain(&self, candidate: &[Block]) -> bool {
        let Some(latest) = &self.latest else {
            return true;
        };
        if (candidate.len() as u64) <= latest.height {
            return false;
        }
        for (&height, cp) in &self.checkpoints {
            let Some(block) = candidate.get(height as usize) else {
                return false;
            };
            if block.index != height || block.hash != cp.block_hash {
                return false;
            }
        }
        true
    }

    /// Verify `certificate` against `validators` and `canonical_blocks` and monotonically advance
    /// the finalized floor to `height`.
    pub fn apply_certificate(
        &mut self,
        height: u64,
        certificate: CommitCertificate,
        canonical_blocks: &[Block],
        validators: &ValidatorSet,
    ) -> Result<&FinalizedCheckpoint, FinalityError> {
        let config = self.config.as_ref().ok_or(FinalityError::NotConfigured)?;

        if height == 0 {
            return Err(FinalityError::CannotFinalizeGenesis);
        }
        if height < config.activation_height {
            return Err(FinalityError::BelowActivationHeight {
                height,
                activation_height: config.activation_height,
            });
        }
        if !config.allowed_engines.contains(&certificate.engine) {
            return Err(FinalityError::DisallowedEngine(certificate.engine));
        }
        // Tendermint (Malachite) binds CommitCertificate.height directly to the block height.
        // Simplex (Commonware) carries the global view in CommitCertificate.height while the
        // block height is supplied externally alongside the certificate.
        if certificate.engine == EngineId::MALACHITE && certificate.height != Height(height) {
            return Err(FinalityError::CertificateHeightMismatch {
                expected: height,
                got: certificate.height.0,
            });
        }

        // Check monotonicity and conflict against existing finalized checkpoints.
        if let Some(existing) = self.checkpoints.get(&height) {
            if existing.block_id != certificate.block {
                return Err(FinalityError::ConflictingCertificate {
                    height,
                    existing: existing.block_id,
                    incoming: certificate.block,
                });
            }
            return Err(FinalityError::AlreadyFinalized { height });
        }
        if let Some(latest) = &self.latest {
            if height < latest.height {
                return Err(FinalityError::RegressiveHeight {
                    height,
                    finalized_height: latest.height,
                });
            }
        }

        // Require the certified block id to match the canonical block at `height`.
        let canonical = canonical_blocks
            .get(height as usize)
            .filter(|b| b.index == height)
            .ok_or(FinalityError::UnknownBlockAtHeight(height))?;
        let canonical_id = block_id_for_canonical_block(height, &canonical.hash)?;
        if certificate.block != canonical_id {
            return Err(FinalityError::BlockHashMismatch {
                height,
                canonical: canonical_id,
                certified: certificate.block,
            });
        }

        // Cryptographic & >2/3 stake quorum check via methalox-bft.
        certificate
            .verify(&config.domain, validators)
            .map_err(FinalityError::InvalidCertificate)?;

        let checkpoint = FinalizedCheckpoint {
            height,
            block_hash: canonical.hash.clone(),
            block_id: canonical_id,
            certificate,
            validators: validators.clone(),
        };
        self.latest = Some(checkpoint.clone());
        self.checkpoints.insert(height, checkpoint);
        Ok(self.latest.as_ref().expect("just inserted"))
    }
}

/// Build a `methalox-bft` [`ValidatorSet`] from a `MethaloxChain` ledger's active staked validators.
pub(crate) fn validator_set_from_ledger(
    ledger: &methalox_ledger::LedgerState,
) -> Result<ValidatorSet, FinalityError> {
    let mut vals = Vec::new();
    for vid in &ledger.validators {
        let power = ledger.staked.get(vid).copied().unwrap_or(0);
        if power == 0 {
            continue;
        }
        let pk_hex = ledger.validator_keys.get(vid).ok_or_else(|| {
            FinalityError::InvalidValidatorSet("missing validator public key".into())
        })?;
        let pk_bytes = hex::decode(pk_hex).map_err(|_| {
            FinalityError::InvalidValidatorSet("invalid hex in validator public key".into())
        })?;
        vals.push(Validator::new(pk_bytes, power));
    }
    ValidatorSet::new(vals).map_err(|e| FinalityError::InvalidValidatorSet(format!("{e:?}")))
}

/// Magic header of the finality sidecar file (`<state file>.finality`). The v13 state file format
/// itself is unchanged; finality lives beside it.
pub const FINALITY_SIDECAR_MAGIC: &[u8] = b"METHALOX-FINALITY-V1\0";
const FINALITY_SIDECAR_VERSION: u16 = 1;
/// Upper bound on sidecar size.
const MAX_FINALITY_SIDECAR_BYTES: usize = 64 * 1024 * 1024;

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| "finality sidecar is truncated".to_string())?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }
    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

impl FinalityTracker {
    /// Encode configuration and every verified checkpoint (with the validator set it was verified
    /// against) for the sidecar file.
    pub fn encode_sidecar(&self) -> Option<Vec<u8>> {
        let config = self.config.as_ref()?;
        let mut out = Vec::new();
        out.extend_from_slice(FINALITY_SIDECAR_MAGIC);
        out.extend_from_slice(&FINALITY_SIDECAR_VERSION.to_be_bytes());
        put_bytes(&mut out, config.domain.chain_id.as_bytes());
        out.extend_from_slice(&config.activation_height.to_be_bytes());
        out.extend_from_slice(&(config.allowed_engines.len() as u16).to_be_bytes());
        for e in &config.allowed_engines {
            out.extend_from_slice(&e.0.to_be_bytes());
        }
        out.extend_from_slice(&(self.checkpoints.len() as u32).to_be_bytes());
        for cp in self.checkpoints.values() {
            out.extend_from_slice(&cp.height.to_be_bytes());
            put_bytes(&mut out, cp.block_hash.as_bytes());
            put_bytes(&mut out, &cp.certificate.encode());
            let vals = cp.validators.validators();
            out.extend_from_slice(&(vals.len() as u16).to_be_bytes());
            for v in vals {
                put_bytes(&mut out, &v.public_key);
                out.extend_from_slice(&v.power.to_be_bytes());
            }
        }
        Some(out)
    }

    /// Decode a sidecar and re-verify every checkpoint against `canonical_blocks`: engine block id
    /// binding, certificate signatures and >2/3 stake quorum against the stored validator set,
    /// activation height, allowed engines, and strictly increasing heights. Any failure is an error;
    /// the caller must refuse to start rather than continue without the finalized floor.
    pub fn decode_sidecar_verified(
        bytes: &[u8],
        canonical_blocks: &[Block],
    ) -> Result<FinalityTracker, String> {
        if bytes.len() > MAX_FINALITY_SIDECAR_BYTES {
            return Err("finality sidecar is too large".into());
        }
        let body = bytes
            .strip_prefix(FINALITY_SIDECAR_MAGIC)
            .ok_or_else(|| "finality sidecar has no METHALOX-FINALITY-V1 header".to_string())?;
        let mut r = Reader {
            bytes: body,
            pos: 0,
        };
        if r.u16()? != FINALITY_SIDECAR_VERSION {
            return Err("unsupported finality sidecar version".into());
        }
        let chain_id = String::from_utf8(r.bytes()?.to_vec())
            .map_err(|_| "finality sidecar chain id is not UTF-8".to_string())?;
        let activation_height = r.u64()?;
        let engine_count = r.u16()?;
        let mut allowed_engines = Vec::with_capacity(engine_count as usize);
        for _ in 0..engine_count {
            allowed_engines.push(EngineId(r.u16()?));
        }
        let config = FinalityConfig {
            domain: Domain::new(chain_id),
            activation_height,
            allowed_engines,
        };
        let count = r.u32()? as usize;
        let mut tracker = FinalityTracker::default();
        tracker.configure(config.clone());
        let mut previous: Option<u64> = None;
        for _ in 0..count {
            let height = r.u64()?;
            let block_hash = String::from_utf8(r.bytes()?.to_vec())
                .map_err(|_| "finality sidecar block hash is not UTF-8".to_string())?;
            let certificate = CommitCertificate::decode(r.bytes()?).map_err(|e| {
                format!("finality sidecar certificate at height {height} is malformed: {e:?}")
            })?;
            let vcount = r.u16()?;
            let mut vals = Vec::with_capacity(vcount as usize);
            for _ in 0..vcount {
                let pk = r.bytes()?.to_vec();
                let power = r.u64()?;
                vals.push(Validator::new(pk, power));
            }
            let validators = ValidatorSet::new(vals).map_err(|e| {
                format!("finality sidecar validator set at height {height} is invalid: {e:?}")
            })?;
            if height == 0 {
                return Err("finality sidecar finalizes genesis".into());
            }
            if height < config.activation_height {
                return Err(format!(
                    "finality sidecar height {height} is below activation height {}",
                    config.activation_height
                ));
            }
            if !config.allowed_engines.contains(&certificate.engine) {
                return Err(format!(
                    "finality sidecar certificate at height {height} uses a disallowed engine"
                ));
            }
            if certificate.engine == EngineId::MALACHITE && certificate.height != Height(height) {
                return Err(format!(
                    "finality sidecar certificate height does not match block height {height}"
                ));
            }
            if previous.is_some_and(|p| height <= p) {
                return Err("finality sidecar heights are not strictly increasing".into());
            }
            previous = Some(height);
            let canonical = canonical_blocks
                .get(height as usize)
                .filter(|b| b.index == height)
                .ok_or_else(|| {
                    format!("finality sidecar finalizes height {height}, which is not in the saved canonical chain (rolled back storage?)")
                })?;
            if canonical.hash != block_hash {
                return Err(format!(
                    "finality sidecar block at height {height} does not match the saved canonical chain (rolled back storage?)"
                ));
            }
            let canonical_id =
                block_id_for_canonical_block(height, &canonical.hash).map_err(|e| e.to_string())?;
            if certificate.block != canonical_id {
                return Err(format!(
                    "finality sidecar certificate at height {height} does not certify the canonical block"
                ));
            }
            certificate
                .verify(&config.domain, &validators)
                .map_err(|e| {
                    format!(
                        "finality sidecar certificate at height {height} failed verification: {e:?}"
                    )
                })?;
            let cp = FinalizedCheckpoint {
                height,
                block_hash,
                block_id: canonical_id,
                certificate,
                validators,
            };
            tracker.latest = Some(cp.clone());
            tracker.checkpoints.insert(height, cp);
        }
        if r.pos != body.len() {
            return Err("finality sidecar has trailing bytes".into());
        }
        Ok(tracker)
    }

    /// True when finality is configured (a sidecar should exist once a checkpoint is stored).
    pub fn is_configured(&self) -> bool {
        self.config.is_some()
    }

    /// Number of stored checkpoints.
    pub fn checkpoint_count(&self) -> usize {
        self.checkpoints.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{round_for, MethaloxChain, GENESIS_TIMESTAMP};
    use methalox_bft::certificate::CommitSignature;
    use methalox_bft::{Round, ValidatorId, Vote, VoteKind};
    use methalox_crypto::{mldsa44, validator_id_from_pubkey_hex, MlDsaSigner};
    use std::collections::BTreeMap;

    const TEST_BFT_CHAIN_ID: &str = "methalox-bft-test-only";

    struct TestValidator {
        pk_bytes: Vec<u8>,
        pk_hex: String,
        vid_hex: String,
        bft_id: ValidatorId,
        signer: MlDsaSigner,
        stake: u64,
    }

    impl TestValidator {
        fn generate(stake: u64) -> Self {
            let (pk, sk) = mldsa44::keypair();
            let pk_bytes = pk.as_bytes().to_vec();
            let pk_hex = hex::encode(&pk_bytes);
            let vid_hex = validator_id_from_pubkey_hex(&pk_hex);
            let bft_id = ValidatorId::from_public_key(&pk_bytes);
            let signer = MlDsaSigner::from(sk);
            Self {
                pk_bytes,
                pk_hex,
                vid_hex,
                bft_id,
                signer,
                stake,
            }
        }
    }

    /// Build a chain with 4 real ML-DSA-44 staked validators registered in the ledger.
    /// Validator 0 is the founder (10_000_000 stake); validators 1..=3 are registered with
    /// caller-chosen stakes so `chain.bft_validator_set()` reflects all 4 validators.
    fn chain_with_four_validators(stakes: [u64; 4]) -> (MethaloxChain, Vec<TestValidator>) {
        let vals: Vec<TestValidator> = stakes.into_iter().map(TestValidator::generate).collect();
        let mut chain =
            MethaloxChain::new_with_founder(vals[0].pk_hex.clone(), vals[0].pk_hex.clone());
        chain.validator_sk = Some(vals[0].signer.clone());
        // Set exact stakes and register validators 0..4 in the ledger state.
        chain
            .ledger
            .staked
            .insert(vals[0].vid_hex.clone(), stakes[0]);
        for v in vals.iter().skip(1) {
            chain.ledger.validators.insert(v.vid_hex.clone());
            chain.ledger.staked.insert(v.vid_hex.clone(), v.stake);
            chain
                .ledger
                .validator_keys
                .insert(v.vid_hex.clone(), v.pk_hex.clone());
        }
        chain.configure_finality(FinalityConfig::new(TEST_BFT_CHAIN_ID, 1));
        (chain, vals)
    }

    /// Mint a valid, ML-DSA-44-signed empty block extending `parent` by finding an eligible
    /// validator and timestamp >= `min_ts`.
    fn make_valid_block(
        parent: &Block,
        vals: &[TestValidator],
        min_ts: u64,
        prefer_validator_idx: usize,
    ) -> Block {
        let total_stake: u64 = vals.iter().map(|v| v.stake).sum();
        for ts in (min_ts.max(parent.timestamp + 1)..).take(10_000) {
            let round = round_for(parent.timestamp, ts);
            for offset in 0..vals.len() {
                let v = &vals[(prefer_validator_idx + offset) % vals.len()];
                if MethaloxChain::is_reward_eligible(
                    &parent.hash,
                    &v.vid_hex,
                    v.stake,
                    total_stake,
                    round,
                ) {
                    let mut block = Block {
                        index: parent.index + 1,
                        timestamp: ts,
                        transactions: vec![],
                        prev_hash: parent.hash.clone(),
                        hash: String::new(),
                        validator_signature: Vec::new(),
                        validator: v.vid_hex.clone(),
                        fees_collected: BTreeMap::new(),
                        vrf_proof: vec![],
                        vrf_output: vec![],
                    };
                    block.hash = MethaloxChain::hash_block(&block);
                    block.validator_signature =
                        MethaloxChain::sign_block_hash(&block.hash, &v.signer);
                    return block;
                }
            }
        }
        panic!("could not find eligible validator within 10_000 seconds");
    }

    /// Produce a real ML-DSA-44 `CommitCertificate` signed by the selected validator indices.
    fn sign_commit_certificate(
        domain: &Domain,
        engine: EngineId,
        cert_height: Height,
        round: Round,
        block_id: BlockId,
        vals: &[TestValidator],
        signer_indices: &[usize],
    ) -> CommitCertificate {
        let signatures = signer_indices
            .iter()
            .map(|&idx| {
                let v = &vals[idx];
                let vote = Vote {
                    engine,
                    kind: VoteKind::commit_kind(engine),
                    height: cert_height,
                    round,
                    block: Some(block_id),
                    validator: v.bft_id,
                };
                let msg = vote.signing_bytes(domain);
                CommitSignature {
                    validator: v.bft_id,
                    signature: v.signer.sign(&msg),
                }
            })
            .collect();
        CommitCertificate {
            engine,
            height: cert_height,
            round,
            block: block_id,
            signatures,
        }
    }

    /// Build a chain of `count` blocks starting from `anchor` with distinct timestamps so it forms
    /// a competing fork when `ts_bump > 0`.
    fn build_fork_blocks(
        anchor: &Block,
        vals: &[TestValidator],
        count: usize,
        ts_bump: u64,
        prefer_validator_idx: usize,
    ) -> Vec<Block> {
        let mut out = Vec::with_capacity(count);
        let mut parent = anchor.clone();
        for i in 0..count {
            let min_ts = if i == 0 {
                parent.timestamp + 1 + ts_bump
            } else {
                parent.timestamp + 1
            };
            let b = make_valid_block(&parent, vals, min_ts, prefer_validator_idx);
            parent = b.clone();
            out.push(b);
        }
        out
    }

    #[test]
    fn finalized_block_is_never_reorganised() {
        // 4-validator BFT set with real ML-DSA-44 keys (equal stakes, quorum = 3 of 4 = 75% > 2/3).
        // Validator 0 is the genesis founder (10_000_000 stake) so every block on canonical and
        // competing forks replays cleanly from genesis without any synthetic ledger shortcuts.
        let vals: Vec<TestValidator> = [10_000_000u64, 10_000_000, 10_000_000, 10_000_000]
            .into_iter()
            .map(TestValidator::generate)
            .collect();
        let bft_set = ValidatorSet::new(
            vals.iter()
                .map(|v| Validator::new(v.pk_bytes.clone(), v.stake))
                .collect(),
        )
        .unwrap();
        let domain = Domain::new(TEST_BFT_CHAIN_ID);

        let mut chain =
            MethaloxChain::new_with_founder(vals[0].pk_hex.clone(), vals[0].pk_hex.clone());
        chain.validator_sk = Some(vals[0].signer.clone());
        chain.configure_finality(FinalityConfig::new(TEST_BFT_CHAIN_ID, 1));

        // Build canonical chain: genesis (0) -> 1 -> 2 -> 3 -> 4.
        let mut parent = chain.store.blocks[0].clone();
        for _ in 0..4 {
            let b = make_valid_block(&parent, &vals[0..1], parent.timestamp + 1, 0);
            assert!(chain.apply_incoming_block(b.clone()));
            parent = b;
        }
        assert_eq!(chain.height(), 4);

        // Unfinalized twin chain to prove the competing forks are genuinely valid, longer chains
        // that would reorganize a non-finalized node.
        let unfinalized_twin =
            MethaloxChain::new_with_founder(vals[0].pk_hex.clone(), vals[0].pk_hex.clone());

        // Finalize height H = 2 with a real ML-DSA-44 CommitCertificate from 3 of 4 validators (>2/3).
        let block_h2 = chain.store.blocks[2].clone();
        let block_h2_id = block_id_for_canonical_block(2, &block_h2.hash).unwrap();
        let cert_h2 = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(2),
            Round(0),
            block_h2_id,
            &vals,
            &[0, 1, 2],
        );
        let cp = chain
            .apply_finality_certificate_with_validators(2, cert_h2, &bft_set)
            .unwrap();
        assert_eq!(cp.height, 2);
        assert_eq!(cp.block_hash, block_h2.hash);
        assert_eq!(chain.finalized_height(), Some(2));

        let canonical_tip_before = chain.store.blocks.last().unwrap().hash.clone();

        // --- Case A: Longer competing fork diverging BEFORE H = 2 (0 -> 1' .. 6') ---
        let fork_before = build_fork_blocks(&chain.store.blocks[0], &vals[0..1], 6, 50, 0);
        assert_ne!(fork_before[0].hash, chain.store.blocks[1].hash);
        let mut full_fork_before = vec![chain.store.blocks[0].clone()];
        full_fork_before.extend(fork_before.clone());
        // Control check: fork is cryptographically & consensus-valid on an unfinalized chain.
        assert!(unfinalized_twin
            .replay_from_blocks(full_fork_before.clone())
            .is_some());
        // On the finalized chain, every import/fork-choice/replay path MUST reject it.
        for b in &fork_before {
            assert!(!chain.apply_incoming_block(b.clone()));
            chain.consider_side_block(b.clone());
        }
        assert!(chain.replay_from_blocks(full_fork_before).is_none());
        assert_eq!(chain.height(), 4);
        assert_eq!(chain.store.blocks[2].hash, block_h2.hash);
        assert_eq!(
            chain.store.blocks.last().unwrap().hash,
            canonical_tip_before
        );

        // --- Case B: Longer competing fork diverging AT H = 2 (sharing 0..=1, replacing 2 -> 2' .. 6') ---
        let fork_at = build_fork_blocks(&chain.store.blocks[1], &vals[0..1], 5, 50, 0);
        assert_ne!(fork_at[0].hash, block_h2.hash);
        let mut full_fork_at = chain.store.blocks[..=1].to_vec();
        full_fork_at.extend(fork_at.clone());
        // Control check: valid on an unfinalized chain.
        assert!(unfinalized_twin
            .replay_from_blocks(full_fork_at.clone())
            .is_some());
        // Rejected by every path on the finalized chain.
        for b in &fork_at {
            assert!(!chain.apply_incoming_block(b.clone()));
            chain.consider_side_block(b.clone());
        }
        assert!(chain.replay_from_blocks(full_fork_at).is_none());
        assert_eq!(chain.height(), 4);
        assert_eq!(chain.store.blocks[2].hash, block_h2.hash);
        assert_eq!(
            chain.store.blocks.last().unwrap().hash,
            canonical_tip_before
        );

        // --- Case C: Longer competing fork strictly ABOVE H = 2 (sharing 0..=2, diverging at 3' .. 6') ---
        let fork_above = build_fork_blocks(&block_h2, &vals[0..1], 4, 50, 0);
        assert_ne!(fork_above[0].hash, chain.store.blocks[3].hash);
        for b in &fork_above {
            chain.apply_incoming_block(b.clone());
        }
        // Reorg strictly above H = 2 MUST succeed, advancing tip to height 6 while preserving H = 2!
        assert_eq!(chain.height(), 6);
        assert_eq!(chain.store.blocks[2].hash, block_h2.hash);
        assert_eq!(chain.store.blocks[3].hash, fork_above[0].hash);
        assert_eq!(
            chain.store.blocks.last().unwrap().hash,
            fork_above.last().unwrap().hash
        );
        assert_eq!(chain.finalized_height(), Some(2));
        assert_eq!(
            chain.finalized_checkpoint().unwrap().block_hash,
            block_h2.hash
        );
    }

    #[test]
    fn invalid_forged_or_insufficient_stake_certificate_is_rejected() {
        // Uneven stakes [60, 20, 10, 10]: validators [1, 2, 3] = 40% (< 2/3), [0, 1] = 80% (> 2/3).
        let (mut chain, vals) = chain_with_four_validators([60, 20, 10, 10]);
        let domain = Domain::new(TEST_BFT_CHAIN_ID);

        let b1 = make_valid_block(&chain.store.blocks[0], &vals, GENESIS_TIMESTAMP + 1, 0);
        assert!(chain.apply_incoming_block(b1.clone()));
        let b1_id = block_id_for_canonical_block(1, &b1.hash).unwrap();

        // 1. Insufficient stake (40% even with 3 of 4 validators) -> rejected.
        let low_stake_cert = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            b1_id,
            &vals,
            &[1, 2, 3],
        );
        assert!(matches!(
            chain.apply_finality_certificate(1, low_stake_cert),
            Err(FinalityError::InvalidCertificate(
                CertificateError::NotEnoughPower {
                    signed: 40,
                    total: 100
                }
            ))
        ));

        // 2. Forged/corrupted ML-DSA-44 signature -> rejected.
        let mut forged = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            b1_id,
            &vals,
            &[0, 1],
        );
        forged.signatures[0].signature[0] ^= 0xFF;
        assert!(matches!(
            chain.apply_finality_certificate(1, forged),
            Err(FinalityError::InvalidCertificate(
                CertificateError::BadSignature(_)
            ))
        ));

        // 3. Unknown validator signer -> rejected.
        let outsider = TestValidator::generate(100);
        let outsider_cert = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            b1_id,
            &[outsider],
            &[0],
        );
        assert!(matches!(
            chain.apply_finality_certificate(1, outsider_cert),
            Err(FinalityError::InvalidCertificate(
                CertificateError::UnknownValidator(_)
            ))
        ));

        // 4. Duplicate validator signer -> rejected.
        let dup_cert = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            b1_id,
            &vals,
            &[0, 0],
        );
        assert!(matches!(
            chain.apply_finality_certificate(1, dup_cert),
            Err(FinalityError::InvalidCertificate(
                CertificateError::DuplicateValidator(_)
            ))
        ));

        // 5. Wrong BFT domain (chain id mismatch) -> signature fails verification.
        let wrong_domain_cert = sign_commit_certificate(
            &Domain::new("wrong-chain-id"),
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            b1_id,
            &vals,
            &[0, 1],
        );
        assert!(matches!(
            chain.apply_finality_certificate(1, wrong_domain_cert),
            Err(FinalityError::InvalidCertificate(
                CertificateError::BadSignature(_)
            ))
        ));

        // 6. Disallowed engine (TEST_MOCK) -> rejected.
        let mock_cert = sign_commit_certificate(
            &domain,
            EngineId::TEST_MOCK,
            Height(1),
            Round(0),
            b1_id,
            &vals,
            &[0, 1],
        );
        assert_eq!(
            chain.apply_finality_certificate(1, mock_cert),
            Err(FinalityError::DisallowedEngine(EngineId::TEST_MOCK))
        );

        // 7. Below activation height -> rejected.
        chain.configure_finality(FinalityConfig::new(TEST_BFT_CHAIN_ID, 5));
        let valid_cert = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            b1_id,
            &vals,
            &[0, 1],
        );
        assert_eq!(
            chain.apply_finality_certificate(1, valid_cert),
            Err(FinalityError::BelowActivationHeight {
                height: 1,
                activation_height: 5
            })
        );

        // Still nothing finalized.
        assert_eq!(chain.finalized_height(), None);
    }

    #[test]
    fn certificate_for_mismatched_block_hash_is_rejected() {
        let (mut chain, vals) = chain_with_four_validators([25_000, 25_000, 25_000, 25_000]);
        let domain = Domain::new(TEST_BFT_CHAIN_ID);

        let b1 = make_valid_block(&chain.store.blocks[0], &vals, GENESIS_TIMESTAMP + 1, 0);
        assert!(chain.apply_incoming_block(b1.clone()));
        let b1_id = block_id_for_canonical_block(1, &b1.hash).unwrap();

        // Valid >2/3 certificate, but for a different block hash than canonical block 1.
        let wrong_id = BlockId([0xAB; 32]);
        let wrong_hash_cert = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            wrong_id,
            &vals,
            &[0, 1, 2],
        );
        assert_eq!(
            chain.apply_finality_certificate(1, wrong_hash_cert),
            Err(FinalityError::BlockHashMismatch {
                height: 1,
                canonical: b1_id,
                certified: wrong_id,
            })
        );

        // Valid certificate for a height that does not exist yet -> UnknownBlockAtHeight.
        let future_cert = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(9),
            Round(0),
            b1_id,
            &vals,
            &[0, 1, 2],
        );
        assert_eq!(
            chain.apply_finality_certificate(9, future_cert),
            Err(FinalityError::UnknownBlockAtHeight(9))
        );

        // Malachite height mismatch (cert says height 2 while applying at height 1) -> rejected.
        let mismatched_height_cert = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(2),
            Round(0),
            b1_id,
            &vals,
            &[0, 1, 2],
        );
        assert_eq!(
            chain.apply_finality_certificate(1, mismatched_height_cert),
            Err(FinalityError::CertificateHeightMismatch {
                expected: 1,
                got: 2
            })
        );

        assert_eq!(chain.finalized_height(), None);
    }

    #[test]
    fn conflicting_certificate_at_finalized_height_is_rejected() {
        let (mut chain, vals) = chain_with_four_validators([25_000, 25_000, 25_000, 25_000]);
        let domain = Domain::new(TEST_BFT_CHAIN_ID);

        let mut parent = chain.store.blocks[0].clone();
        for _ in 0..3 {
            let b = make_valid_block(&parent, &vals, parent.timestamp + 1, 0);
            assert!(chain.apply_incoming_block(b.clone()));
            parent = b;
        }

        let b2_id = block_id_for_canonical_block(2, &chain.store.blocks[2].hash).unwrap();
        let cert_b2 = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(2),
            Round(0),
            b2_id,
            &vals,
            &[0, 1, 2],
        );
        chain
            .apply_finality_certificate(2, cert_b2.clone())
            .unwrap();

        // Re-applying identical certificate at H = 2 -> AlreadyFinalized.
        assert_eq!(
            chain.apply_finality_certificate(2, cert_b2),
            Err(FinalityError::AlreadyFinalized { height: 2 })
        );

        // Conflicting certificate at H = 2 for a different block id -> ConflictingCertificate.
        let other_id = BlockId([0x42; 32]);
        let conflicting_cert = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(2),
            Round(1),
            other_id,
            &vals,
            &[0, 1, 3],
        );
        assert_eq!(
            chain.apply_finality_certificate(2, conflicting_cert),
            Err(FinalityError::ConflictingCertificate {
                height: 2,
                existing: b2_id,
                incoming: other_id,
            })
        );

        // Regressing to height 1 (< finalized height 2) -> RegressiveHeight.
        let b1_id = block_id_for_canonical_block(1, &chain.store.blocks[1].hash).unwrap();
        let regressive_cert = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            b1_id,
            &vals,
            &[0, 1, 2],
        );
        assert_eq!(
            chain.apply_finality_certificate(1, regressive_cert),
            Err(FinalityError::RegressiveHeight {
                height: 1,
                finalized_height: 2
            })
        );
    }

    #[test]
    fn monotonic_finality_advancement_across_multiple_heights() {
        let (mut chain, vals) = chain_with_four_validators([60, 20, 10, 10]);
        let domain = Domain::new(TEST_BFT_CHAIN_ID);

        // Build canonical chain 0 -> 1 -> 2 -> 3 -> 4 -> 5.
        let mut parent = chain.store.blocks[0].clone();
        for _ in 0..5 {
            let b = make_valid_block(&parent, &vals, parent.timestamp + 1, 0);
            assert!(chain.apply_incoming_block(b.clone()));
            parent = b;
        }

        // 1. Finalize H1 = 2 using Malachite (80% stake: validators [0, 1]).
        let b2_id = block_id_for_canonical_block(2, &chain.store.blocks[2].hash).unwrap();
        let cert_h2 = sign_commit_certificate(
            &domain,
            EngineId::MALACHITE,
            Height(2),
            Round(0),
            b2_id,
            &vals,
            &[0, 1],
        );
        chain.apply_finality_certificate(2, cert_h2).unwrap();
        assert_eq!(chain.finalized_height(), Some(2));

        // 2. Advance monotonically to H2 = 4 using Commonware Simplex (view 17 != chain height 4).
        let b4_hash = chain.store.blocks[4].hash.clone();
        let b4_id = block_id_for_canonical_block(4, &b4_hash).unwrap();
        let cert_h4 = sign_commit_certificate(
            &domain,
            EngineId::COMMONWARE,
            Height(17),
            Round(0),
            b4_id,
            &vals,
            &[0, 2, 3], // 60 + 10 + 10 = 80% > 2/3
        );
        let cp4 = chain.apply_finality_certificate(4, cert_h4).unwrap();
        assert_eq!(cp4.height, 4);
        assert_eq!(cp4.block_hash, b4_hash);
        assert_eq!(chain.finalized_height(), Some(4));
        assert!(chain.finality.checkpoint_at(2).is_some());
        assert!(chain.finality.checkpoint_at(4).is_some());

        // 3. A longer competing fork diverging at height 2 (replacing heights 3..=5 with 3'..=8')
        //    MUST now be rejected because height 4 is finalized.
        let fork_after_h2 = build_fork_blocks(&chain.store.blocks[2], &vals, 6, 50, 1);
        for b in &fork_after_h2 {
            assert!(!chain.apply_incoming_block(b.clone()));
            chain.consider_side_block(b.clone());
        }
        assert_eq!(chain.height(), 5);
        assert_eq!(chain.store.blocks[4].hash, b4_hash);
    }

    #[test]
    fn unconfigured_finality_rejects_certificate_and_leaves_v13_behavior_unchanged() {
        let (pk, sk) = mldsa44::keypair();
        let pk_hex = hex::encode(pk.as_bytes());
        let mut chain = MethaloxChain::new_with_founder(pk_hex.clone(), pk_hex);
        chain.validator_sk = Some(MlDsaSigner::from(sk));
        let dummy = CommitCertificate {
            engine: EngineId::MALACHITE,
            height: Height(1),
            round: Round(0),
            block: BlockId([0u8; 32]),
            signatures: vec![],
        };
        assert_eq!(
            chain.apply_finality_certificate(1, dummy),
            Err(FinalityError::NotConfigured)
        );
        assert!(chain.finality_allows_chain(&chain.store.blocks));
    }

    /// Finalize height 2 on a fresh 4-validator chain of height 4 (same setup as the gate test).
    fn finalized_chain_for_restart() -> (MethaloxChain, Vec<TestValidator>, String) {
        let vals: Vec<TestValidator> = [10_000_000u64, 10_000_000, 10_000_000, 10_000_000]
            .into_iter()
            .map(TestValidator::generate)
            .collect();
        let bft_set = ValidatorSet::new(
            vals.iter()
                .map(|v| Validator::new(v.pk_bytes.clone(), v.stake))
                .collect(),
        )
        .unwrap();
        let mut chain =
            MethaloxChain::new_with_founder(vals[0].pk_hex.clone(), vals[0].pk_hex.clone());
        chain.validator_sk = Some(vals[0].signer.clone());
        chain.configure_finality(FinalityConfig::new(TEST_BFT_CHAIN_ID, 1));
        let mut parent = chain.store.blocks[0].clone();
        for _ in 0..4 {
            let b = make_valid_block(&parent, &vals[0..1], parent.timestamp + 1, 0);
            assert!(chain.apply_incoming_block(b.clone()));
            parent = b;
        }
        let h2 = chain.store.blocks[2].clone();
        let cert = sign_commit_certificate(
            &Domain::new(TEST_BFT_CHAIN_ID),
            EngineId::MALACHITE,
            Height(2),
            Round(0),
            block_id_for_canonical_block(2, &h2.hash).unwrap(),
            &vals,
            &[0, 1, 2],
        );
        chain
            .apply_finality_certificate_with_validators(2, cert, &bft_set)
            .unwrap();
        (chain, vals, h2.hash)
    }

    #[test]
    fn raw_block_hash_is_not_accepted_as_engine_block_id() {
        let (mut chain, vals) = chain_with_four_validators([25_000, 25_000, 25_000, 25_000]);
        let b1 = make_valid_block(&chain.store.blocks[0], &vals, GENESIS_TIMESTAMP + 1, 0);
        assert!(chain.apply_incoming_block(b1.clone()));
        let raw = bft_payload_for_block_hash(&b1.hash).unwrap();
        let engine_id = block_id_for_canonical_block(1, &b1.hash).unwrap();
        assert_ne!(BlockId(raw), engine_id);
        assert_eq!(engine_id, BlockId::of(Height(1), &raw));
        // A certificate naming the raw hash bytes (not the engine id) is rejected.
        let cert = sign_commit_certificate(
            &Domain::new(TEST_BFT_CHAIN_ID),
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            BlockId(raw),
            &vals,
            &[0, 1, 2],
        );
        assert!(matches!(
            chain.apply_finality_certificate(1, cert),
            Err(FinalityError::BlockHashMismatch { height: 1, .. })
        ));
        assert_eq!(chain.finalized_height(), None);
        // The engine id is accepted through the ledger-derived validator set.
        let cert = sign_commit_certificate(
            &Domain::new(TEST_BFT_CHAIN_ID),
            EngineId::MALACHITE,
            Height(1),
            Round(0),
            engine_id,
            &vals,
            &[0, 1, 2],
        );
        assert_eq!(chain.apply_finality_certificate(1, cert).unwrap().height, 1);
    }

    #[test]
    fn finalized_floor_survives_restart_and_still_blocks_reorgs() {
        let sidecar = MethaloxChain::finality_sidecar_path();
        let _ = std::fs::remove_file(&sidecar);
        let (chain, vals, h2) = finalized_chain_for_restart();
        assert!(
            sidecar.exists(),
            "applying a certificate writes the sidecar"
        );
        chain.save_to_disk().unwrap();

        // Simulate a restart: rebuild from the saved canonical blocks with no in-memory finality.
        let restarted = || {
            let mut c =
                MethaloxChain::new_with_founder(vals[0].pk_hex.clone(), vals[0].pk_hex.clone());
            c.validator_sk = Some(vals[0].signer.clone());
            c.replay_from_blocks(chain.store.blocks.clone()).unwrap()
        };
        let without = restarted();
        assert_eq!(without.finalized_height(), None);
        let mut after = restarted();
        after.restore_finality_sidecar().unwrap();
        assert_eq!(after.finalized_height(), Some(2));
        assert_eq!(after.finalized_checkpoint().unwrap().block_hash, h2);
        assert_eq!(
            after.finality.config().unwrap().domain,
            Domain::new(TEST_BFT_CHAIN_ID)
        );

        // Longer competing fork diverging below the restored finalized height is rejected.
        let fork = build_fork_blocks(&after.store.blocks[0], &vals[0..1], 6, 50, 0);
        let mut full = vec![after.store.blocks[0].clone()];
        full.extend(fork.clone());
        assert!(without.replay_from_blocks(full.clone()).is_some());
        for b in &fork {
            assert!(!after.apply_incoming_block(b.clone()));
        }
        assert!(after.replay_from_blocks(full).is_none());
        assert_eq!(after.store.blocks[2].hash, h2);
        assert_eq!(after.height(), 4);

        // A tampered sidecar (flipped signature byte) refuses restore instead of dropping the floor.
        let good = std::fs::read(&sidecar).unwrap();
        let mut bad = good.clone();
        let n = bad.len();
        bad[n / 2] ^= 0x01;
        std::fs::write(&sidecar, &bad).unwrap();
        let mut tampered = restarted();
        assert!(tampered.restore_finality_sidecar().is_err());
        assert_eq!(tampered.finalized_height(), None);

        // A truncated sidecar is refused too.
        std::fs::write(&sidecar, &good[..good.len() - 3]).unwrap();
        assert!(restarted().restore_finality_sidecar().is_err());

        // A sidecar naming a finalized block that is not on the saved chain (rolled-back storage).
        std::fs::write(&sidecar, &good).unwrap();
        let mut short =
            MethaloxChain::new_with_founder(vals[0].pk_hex.clone(), vals[0].pk_hex.clone());
        short.validator_sk = Some(vals[0].signer.clone());
        let mut short = short
            .replay_from_blocks(chain.store.blocks[..=1].to_vec())
            .unwrap();
        assert!(short.restore_finality_sidecar().is_err());
        let _ = std::fs::remove_file(&sidecar);
    }

    #[test]
    fn fork_blocks_stored_before_finality_cannot_reorg_after_finalization() {
        let vals: Vec<TestValidator> = [10_000_000u64, 10_000_000, 10_000_000, 10_000_000]
            .into_iter()
            .map(TestValidator::generate)
            .collect();
        let mut chain =
            MethaloxChain::new_with_founder(vals[0].pk_hex.clone(), vals[0].pk_hex.clone());
        chain.validator_sk = Some(vals[0].signer.clone());
        chain.configure_finality(FinalityConfig::new(TEST_BFT_CHAIN_ID, 1));
        let mut parent = chain.store.blocks[0].clone();
        for _ in 0..4 {
            let b = make_valid_block(&parent, &vals[0..1], parent.timestamp + 1, 0);
            assert!(chain.apply_incoming_block(b.clone()));
            parent = b;
        }
        // Competing blocks arrive and sit in the side store before anything is finalized. The fork
        // is shorter than the canonical chain, so no reorg happens. (An equal-length fork would be
        // adopted whenever its tip hash is lower, which made this test fail about half the time.)
        let fork = build_fork_blocks(&chain.store.blocks[0], &vals[0..1], 3, 50, 0);
        for b in &fork {
            chain.consider_side_block(b.clone());
        }
        assert_eq!(chain.height(), 4);
        assert!(fork
            .iter()
            .any(|b| chain.store.side_blocks.contains_key(&b.hash)));

        let h2 = chain.store.blocks[2].clone();
        let bft_set = ValidatorSet::new(
            vals.iter()
                .map(|v| Validator::new(v.pk_bytes.clone(), v.stake))
                .collect(),
        )
        .unwrap();
        let cert = sign_commit_certificate(
            &Domain::new(TEST_BFT_CHAIN_ID),
            EngineId::MALACHITE,
            Height(2),
            Round(0),
            block_id_for_canonical_block(2, &h2.hash).unwrap(),
            &vals,
            &[0, 1, 2],
        );
        chain
            .apply_finality_certificate_with_validators(2, cert, &bft_set)
            .unwrap();
        // Finalizing prunes side blocks at or below the floor, so the stored fork loses its link.
        for b in &fork {
            if b.index <= 2 {
                assert!(!chain.store.side_blocks.contains_key(&b.hash));
            }
        }
        // Extending the old fork past the canonical tip still cannot reorg below height 2.
        let ext = build_fork_blocks(fork.last().unwrap(), &vals[0..1], 3, 0, 0);
        for b in &ext {
            chain.apply_incoming_block(b.clone());
        }
        assert_eq!(chain.height(), 4);
        assert_eq!(chain.store.blocks[2].hash, h2.hash);
        assert_eq!(chain.store.blocks[1].hash, chain.store.blocks[1].hash);
    }
}
// יְהֹוָה יִרְאֶה
