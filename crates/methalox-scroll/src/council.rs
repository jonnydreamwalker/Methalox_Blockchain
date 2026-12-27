// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Council role registry and verification checks (spec 7.3a / section 9):
//! - **Two Archangels:** both must sign to approve burning a SEALED Demiurge's fee dust.
//! - **Two Seraphim:** advisory verification of sound and 3D shape numbers before CROWNED;
//!   **never** replaces or overrides the cryptographic check.
//! - **High Sovereign:** commits the final root hash **without** carrying or reading contents.

use crate::auth::{ensure_distinct_keys, PublicKey, Signature, SignatureVerifier};
use crate::codec::{domain_hash, Decoder, Encoder};
use crate::error::ScrollError;

pub const DOMAIN_ARCHANGEL_BURN: &[u8] = b"METHALOX:SCROLL:ARCHANGEL_BURN:V1";
pub const DOMAIN_SERAPHIM_CHECK: &[u8] = b"METHALOX:SCROLL:SERAPHIM_CHECK:V1";
pub const DOMAIN_HIGH_SOVEREIGN_COMMIT: &[u8] = b"METHALOX:SCROLL:HIGH_SOVEREIGN_COMMIT:V1";
pub const DOMAIN_HIGH_SOVEREIGN_SIG: &[u8] = b"METHALOX:SCROLL:HIGH_SOVEREIGN_SIG:V1";
pub const DOMAIN_COUNCIL_REGISTRY_HASH: &[u8] = b"METHALOX:SCROLL:COUNCIL_REGISTRY_HASH:V1";

/// Archangel seat identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArchangelId {
    First,
    Second,
}

impl ArchangelId {
    pub fn index(self) -> usize {
        match self {
            ArchangelId::First => 0,
            ArchangelId::Second => 1,
        }
    }
}

/// Seraphim seat identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeraphimId {
    First,
    Second,
}

impl SeraphimId {
    pub fn index(self) -> usize {
        match self {
            SeraphimId::First => 0,
            SeraphimId::Second => 1,
        }
    }
}

/// Signature entry by one Archangel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchangelSignature {
    pub id: ArchangelId,
    pub signer: PublicKey,
    pub signature: Signature,
}

/// Fee-dust burn approval at SEALED (requires both distinct Archangels).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchangelBurnApproval {
    pub demiurge_index: u64,
    pub demiurge_root: [u8; 32],
    pub dust_amount_atoms: u128,
    pub signatures: Vec<ArchangelSignature>,
}

impl ArchangelBurnApproval {
    pub fn signing_bytes(&self) -> [u8; 32] {
        let mut enc = Encoder::new();
        enc.write_u64(self.demiurge_index);
        enc.write_fixed(&self.demiurge_root);
        enc.write_u128(self.dust_amount_atoms);
        domain_hash(DOMAIN_ARCHANGEL_BURN, enc.as_bytes())
    }
}

/// Signature entry by one Seraphim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeraphimSignature {
    pub id: SeraphimId,
    pub signer: PublicKey,
    pub signature: Signature,
}

/// Advisory sound & 3D shape number verification by the two Seraphim before CROWNED.
///
/// Integer commitments only (no floating point anywhere).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeraphimAttestation {
    pub demiurge_index: u64,
    pub demiurge_root: [u8; 32],
    pub sound_commitment: [u8; 32],
    pub shape_commitment: [u8; 32],
    pub signatures: Vec<SeraphimSignature>,
}

impl SeraphimAttestation {
    pub fn signing_bytes(&self) -> [u8; 32] {
        let mut enc = Encoder::new();
        enc.write_u64(self.demiurge_index);
        enc.write_fixed(&self.demiurge_root);
        enc.write_fixed(&self.sound_commitment);
        enc.write_fixed(&self.shape_commitment);
        domain_hash(DOMAIN_SERAPHIM_CHECK, enc.as_bytes())
    }
}

/// Outcome of verifying Seraphim attestations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeraphimCheckResult {
    pub both_verified: bool,
    pub demiurge_index: u64,
    pub demiurge_root: [u8; 32],
}

/// Compute the High Sovereign root-only commitment hash over `(demiurge_index, final_root)`.
///
/// Contains NO plaintext contents or record payload bytes.
pub fn compute_high_sovereign_commitment(demiurge_index: u64, final_root: &[u8; 32]) -> [u8; 32] {
    let mut enc = Encoder::new();
    enc.write_u64(demiurge_index);
    enc.write_fixed(final_root);
    domain_hash(DOMAIN_HIGH_SOVEREIGN_COMMIT, enc.as_bytes())
}

/// Root-only commitment signed by the High Sovereign.
///
/// By construction, this struct carries NO plaintext contents, payloads, or transactions —
/// only the index, 32-byte final root, 32-byte commitment hash, height, and signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HighSovereignCommitment {
    demiurge_index: u64,
    final_root: [u8; 32],
    commitment_hash: [u8; 32],
    committed_height: u64,
    signer: PublicKey,
    signature: Signature,
}

impl HighSovereignCommitment {
    /// Construct a High Sovereign commitment from root metadata only (no contents).
    pub fn from_root_only(
        demiurge_index: u64,
        final_root: [u8; 32],
        committed_height: u64,
        signer: PublicKey,
        signature: Signature,
    ) -> Self {
        let commitment_hash = compute_high_sovereign_commitment(demiurge_index, &final_root);
        Self {
            demiurge_index,
            final_root,
            commitment_hash,
            committed_height,
            signer,
            signature,
        }
    }

    pub fn demiurge_index(&self) -> u64 {
        self.demiurge_index
    }

    pub fn final_root(&self) -> &[u8; 32] {
        &self.final_root
    }

    pub fn commitment_hash(&self) -> &[u8; 32] {
        &self.commitment_hash
    }

    pub fn committed_height(&self) -> u64 {
        self.committed_height
    }

    pub fn signer(&self) -> &PublicKey {
        &self.signer
    }

    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Canonical signing bytes for a High Sovereign root-only commitment.
    pub fn signing_bytes(
        demiurge_index: u64,
        final_root: &[u8; 32],
        commitment_hash: &[u8; 32],
        committed_height: u64,
    ) -> [u8; 32] {
        let mut enc = Encoder::new();
        enc.write_u64(demiurge_index);
        enc.write_fixed(final_root);
        enc.write_fixed(commitment_hash);
        enc.write_u64(committed_height);
        domain_hash(DOMAIN_HIGH_SOVEREIGN_SIG, enc.as_bytes())
    }

    /// Strict canonical encoding (fixed-size metadata + signature; zero content bytes).
    pub fn encode(&self) -> Result<Vec<u8>, ScrollError> {
        let mut enc = Encoder::new();
        enc.write_u64(self.demiurge_index);
        enc.write_fixed(&self.final_root);
        enc.write_fixed(&self.commitment_hash);
        enc.write_u64(self.committed_height);
        self.signer.encode(&mut enc)?;
        self.signature.encode(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Strict canonical decoding rejecting any extra/content bytes appended to the commitment.
    pub fn decode(bytes: &[u8]) -> Result<Self, ScrollError> {
        let mut dec = Decoder::new(bytes);
        let demiurge_index = dec.read_u64()?;
        let final_root = dec.read_fixed::<32>()?;
        let commitment_hash = dec.read_fixed::<32>()?;
        let committed_height = dec.read_u64()?;
        let signer = PublicKey::decode(&mut dec)?;
        let signature = Signature::decode(&mut dec)?;
        dec.finish()?;
        Ok(Self {
            demiurge_index,
            final_root,
            commitment_hash,
            committed_height,
            signer,
            signature,
        })
    }
}

/// Registry of the five distinct council signing keys (2 Archangels, 2 Seraphim, 1 High Sovereign).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CouncilRegistry {
    archangels: [PublicKey; 2],
    seraphim: [PublicKey; 2],
    high_sovereign: PublicKey,
}

impl CouncilRegistry {
    /// Construct a council registry, enforcing pairwise distinctness across all five keys.
    pub fn new(
        archangels: [PublicKey; 2],
        seraphim: [PublicKey; 2],
        high_sovereign: PublicKey,
    ) -> Result<Self, ScrollError> {
        ensure_distinct_keys(
            &[
                &archangels[0],
                &archangels[1],
                &seraphim[0],
                &seraphim[1],
                &high_sovereign,
            ],
            "council keys",
        )?;
        Ok(Self {
            archangels,
            seraphim,
            high_sovereign,
        })
    }

    pub fn archangels(&self) -> &[PublicKey; 2] {
        &self.archangels
    }

    pub fn seraphim(&self) -> &[PublicKey; 2] {
        &self.seraphim
    }

    pub fn high_sovereign(&self) -> &PublicKey {
        &self.high_sovereign
    }

    /// Verify that BOTH distinct Archangels signed the fee-dust burn approval.
    pub fn verify_archangel_burn(
        &self,
        approval: &ArchangelBurnApproval,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), ScrollError> {
        if approval.signatures.len() < 2 {
            return Err(ScrollError::ArchangelsBurnNeedsBoth);
        }
        if approval.signatures.len() > 2 {
            return Err(ScrollError::ArchangelsBurnDuplicate);
        }
        let msg = approval.signing_bytes();
        let mut seen = [false; 2];
        for sig in &approval.signatures {
            let idx = sig.id.index();
            if sig.signer != self.archangels[idx] {
                return Err(ScrollError::UnauthorizedArchangel);
            }
            if seen[idx] {
                return Err(ScrollError::ArchangelsBurnDuplicate);
            }
            if !verifier.verify_mldsa44(&sig.signer, &msg, &sig.signature) {
                return Err(ScrollError::InvalidSignature {
                    context: "ArchangelBurnApproval",
                });
            }
            seen[idx] = true;
        }
        if !(seen[0] && seen[1]) {
            return Err(ScrollError::ArchangelsBurnNeedsBoth);
        }
        Ok(())
    }

    /// Verify both Seraphim attestations over the sound & 3D shape commitments.
    pub fn verify_seraphim_attestation(
        &self,
        attestation: &SeraphimAttestation,
        verifier: &dyn SignatureVerifier,
    ) -> Result<SeraphimCheckResult, ScrollError> {
        if attestation.signatures.len() < 2 {
            return Err(ScrollError::SeraphimNeedsBoth);
        }
        if attestation.signatures.len() > 2 {
            return Err(ScrollError::SeraphimDuplicate);
        }
        let msg = attestation.signing_bytes();
        let mut seen = [false; 2];
        for sig in &attestation.signatures {
            let idx = sig.id.index();
            if sig.signer != self.seraphim[idx] {
                return Err(ScrollError::UnauthorizedSeraphim);
            }
            if seen[idx] {
                return Err(ScrollError::SeraphimDuplicate);
            }
            if !verifier.verify_mldsa44(&sig.signer, &msg, &sig.signature) {
                return Err(ScrollError::InvalidSignature {
                    context: "SeraphimAttestation",
                });
            }
            seen[idx] = true;
        }
        if !(seen[0] && seen[1]) {
            return Err(ScrollError::SeraphimNeedsBoth);
        }
        Ok(SeraphimCheckResult {
            both_verified: true,
            demiurge_index: attestation.demiurge_index,
            demiurge_root: attestation.demiurge_root,
        })
    }

    /// Enforce the pre-CROWNED gate: cryptographic verification is mandatory and can NEVER
    /// be replaced or overridden by Seraphim attestations.
    pub fn enforce_crown_gate(
        crypto_check_passed: bool,
        expected_demiurge_index: u64,
        expected_demiurge_root: &[u8; 32],
        seraphim_result: &SeraphimCheckResult,
    ) -> Result<(), ScrollError> {
        if !crypto_check_passed {
            return Err(ScrollError::CryptoCheckFailed);
        }
        if seraphim_result.demiurge_index != expected_demiurge_index
            || &seraphim_result.demiurge_root != expected_demiurge_root
        {
            return Err(ScrollError::DemiurgeMismatch);
        }
        if !seraphim_result.both_verified {
            return Err(ScrollError::SeraphimNeedsBoth);
        }
        Ok(())
    }

    /// Verify a High Sovereign root-only commitment and its cryptographic signature.
    pub fn verify_high_sovereign_commitment(
        &self,
        commitment: &HighSovereignCommitment,
        expected_demiurge_index: u64,
        expected_final_root: &[u8; 32],
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), ScrollError> {
        if commitment.signer != self.high_sovereign {
            return Err(ScrollError::UnauthorizedHighSovereign);
        }
        if commitment.demiurge_index != expected_demiurge_index
            || &commitment.final_root != expected_final_root
        {
            return Err(ScrollError::DemiurgeMismatch);
        }
        let expected_hash =
            compute_high_sovereign_commitment(commitment.demiurge_index, &commitment.final_root);
        if commitment.commitment_hash != expected_hash {
            return Err(ScrollError::HighSovereignCommitmentMismatch);
        }
        let msg = HighSovereignCommitment::signing_bytes(
            commitment.demiurge_index,
            &commitment.final_root,
            &commitment.commitment_hash,
            commitment.committed_height,
        );
        if !verifier.verify_mldsa44(&commitment.signer, &msg, &commitment.signature) {
            return Err(ScrollError::InvalidSignature {
                context: "HighSovereignCommitment",
            });
        }
        Ok(())
    }

    /// Canonical encoding of the council registry.
    pub fn encode(&self) -> Result<Vec<u8>, ScrollError> {
        let mut enc = Encoder::new();
        self.archangels[0].encode(&mut enc)?;
        self.archangels[1].encode(&mut enc)?;
        self.seraphim[0].encode(&mut enc)?;
        self.seraphim[1].encode(&mut enc)?;
        self.high_sovereign.encode(&mut enc)?;
        Ok(enc.into_bytes())
    }

    /// Strict canonical decoding of the council registry.
    pub fn decode(bytes: &[u8]) -> Result<Self, ScrollError> {
        let mut dec = Decoder::new(bytes);
        let archangels = [PublicKey::decode(&mut dec)?, PublicKey::decode(&mut dec)?];
        let seraphim = [PublicKey::decode(&mut dec)?, PublicKey::decode(&mut dec)?];
        let high_sovereign = PublicKey::decode(&mut dec)?;
        dec.finish()?;
        Self::new(archangels, seraphim, high_sovereign)
    }

    /// Domain-separated SHA-256 hash of the canonical council registry.
    pub fn state_hash(&self) -> Result<[u8; 32], ScrollError> {
        Ok(domain_hash(DOMAIN_COUNCIL_REGISTRY_HASH, &self.encode()?))
    }
}
// יְהֹוָה יִרְאֶה
