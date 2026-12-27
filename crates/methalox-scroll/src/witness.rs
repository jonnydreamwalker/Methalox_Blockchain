// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Witness registry (Enoch & Elijah), key recovery, witness replacement, capsule resend
//! authorization, half commitments, and opening receipts (spec 7.3a).
//!
//! Public state machine only: secret halves and private keys never live in this crate.

use crate::auth::{ensure_distinct_keys, MlKemPublicKey, PublicKey, Signature, SignatureVerifier};
use crate::codec::{domain_hash, Decoder, Encoder};
use crate::error::ScrollError;
use crate::founder::RECOVERY_ID_EPOCH_STRIDE;

/// Default witness recovery delay (30 days in seconds, matching spec 14.1).
pub const WITNESS_RECOVERY_DELAY_SECS_DEFAULT: u64 = 30 * 86_400;

/// Proposed witness replacement delay (30 days in seconds, spec 7.3a).
pub const WITNESS_REPLACEMENT_DELAY_SECS_DEFAULT: u64 = 30 * 86_400;

/// Domain separation labels for witness commitments and signing bytes.
pub const DOMAIN_WITNESS_HALF_COMMIT: &[u8] = b"METHALOX:SCROLL:WITNESS_HALF_COMMIT:V1";
pub const DOMAIN_WITNESS_REGISTER_RECOVERY: &[u8] = b"METHALOX:SCROLL:WITNESS_REGISTER_RECOVERY:V1";
pub const DOMAIN_WITNESS_ROTATE: &[u8] = b"METHALOX:SCROLL:WITNESS_ROTATE:V1";
pub const DOMAIN_WITNESS_BEGIN_RECOVERY: &[u8] = b"METHALOX:SCROLL:WITNESS_BEGIN_RECOVERY:V1";
pub const DOMAIN_WITNESS_CANCEL_RECOVERY: &[u8] = b"METHALOX:SCROLL:WITNESS_CANCEL_RECOVERY:V1";
pub const DOMAIN_WITNESS_REPLACE_PROPOSE: &[u8] = b"METHALOX:SCROLL:WITNESS_REPLACE_PROPOSE:V1";
pub const DOMAIN_WITNESS_REPLACE_OBJECT: &[u8] = b"METHALOX:SCROLL:WITNESS_REPLACE_OBJECT:V1";
pub const DOMAIN_WITNESS_MISSING_STATEMENT: &[u8] = b"METHALOX:SCROLL:WITNESS_MISSING_STATEMENT:V1";
pub const DOMAIN_OPENING_RECEIPT: &[u8] = b"METHALOX:SCROLL:OPENING_RECEIPT:V1";
pub const DOMAIN_REPLACEMENT_ATTESTATION: &[u8] = b"METHALOX:SCROLL:REPLACEMENT_ATTESTATION:V1";
pub const DOMAIN_WITNESS_REGISTRY_HASH: &[u8] = b"METHALOX:SCROLL:WITNESS_REGISTRY_HASH:V1";

/// The two witness seats (spec 7.3a).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WitnessId {
    Enoch,
    Elijah,
}

impl WitnessId {
    pub fn other(self) -> Self {
        match self {
            WitnessId::Enoch => WitnessId::Elijah,
            WitnessId::Elijah => WitnessId::Enoch,
        }
    }

    pub fn tag(self) -> u8 {
        match self {
            WitnessId::Enoch => 1,
            WitnessId::Elijah => 2,
        }
    }

    pub fn from_tag(tag: u8) -> Result<Self, ScrollError> {
        match tag {
            1 => Ok(WitnessId::Enoch),
            2 => Ok(WitnessId::Elijah),
            _ => Err(ScrollError::InvalidTag {
                context: "WitnessId",
                tag,
            }),
        }
    }
}

/// Parameterized configuration for the witness registry (spec 7.3a).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessConfig {
    pub recovery_delay_secs: u64,
    pub replacement_delay_secs: u64,
    /// `[OPEN]` `W_open`: blocks after CROWNED before a witness may be declared missing.
    pub missing_open_window_blocks: u64,
    /// `[OPEN]` activation height for witness governance actions.
    pub activation_height: Option<u64>,
    /// `[OPEN]` proposed option in spec 7.3a: allow "WITNESSED (replacement)" attestation.
    /// OFF by default.
    pub allow_replacement_attestation: bool,
}

impl Default for WitnessConfig {
    fn default() -> Self {
        Self {
            recovery_delay_secs: WITNESS_RECOVERY_DELAY_SECS_DEFAULT,
            replacement_delay_secs: WITNESS_REPLACEMENT_DELAY_SECS_DEFAULT,
            missing_open_window_blocks: 1_000,
            activation_height: None,
            allow_replacement_attestation: false,
        }
    }
}

impl WitnessConfig {
    pub fn validate(&self) -> Result<(), ScrollError> {
        if self.recovery_delay_secs == 0 {
            return Err(ScrollError::InvalidConfig {
                reason: "witness recovery_delay_secs must be greater than zero",
            });
        }
        if self.replacement_delay_secs == 0 {
            return Err(ScrollError::InvalidConfig {
                reason: "witness replacement_delay_secs must be greater than zero",
            });
        }
        if self.missing_open_window_blocks == 0 {
            return Err(ScrollError::InvalidConfig {
                reason: "missing_open_window_blocks must be greater than zero",
            });
        }
        Ok(())
    }
}

/// Lifecycle state of a Demiurge record for scroll opening and capsule resend rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordLifecycleState {
    Building,
    Filled,
    Sealed,
    Crowned {
        crowned_height: u64,
        witness_half_lost: bool,
    },
    Witnessed,
    WitnessedReplacement,
}

/// Commit to a revealed witness half value (independent of signing or KEM key).
pub fn commit_half(half_bytes: &[u8]) -> [u8; 32] {
    domain_hash(DOMAIN_WITNESS_HALF_COMMIT, half_bytes)
}

/// Verify that a revealed witness half matches its seal-time commitment.
pub fn verify_half_commitment(commitment: &[u8; 32], half_bytes: &[u8]) -> bool {
    &commit_half(half_bytes) == commitment
}

/// Pending 2-of-3 key recovery for one witness seat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWitnessRecovery {
    pub recovery_id: u64,
    pub new_signing_key: PublicKey,
    pub new_kem_key: MlKemPublicKey,
    pub approvals: Vec<u8>,
    pub started_height: Option<u64>,
    pub started_ts: Option<u64>,
}

/// Pending witness replacement proposal (spec 7.3a).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWitnessReplacement {
    pub replacement_id: u64,
    pub new_signing_key: PublicKey,
    pub new_kem_key: MlKemPublicKey,
    pub new_recovery_keys: [PublicKey; 3],
    pub started_height: u64,
    pub started_ts: u64,
}

/// State of a single witness seat (Enoch or Elijah).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessSeat {
    pub id: WitnessId,
    pub signing_key: PublicKey,
    pub kem_key: MlKemPublicKey,
    pub epoch: u64,
    pub recovery_keys: Option<[PublicKey; 3]>,
    pub recovery_count: u64,
    pub pending_recovery: Option<PendingWitnessRecovery>,
    pub replacement_count: u64,
    pub pending_replacement: Option<PendingWitnessReplacement>,
    /// Unopened CROWNED record indices flagged "witness half lost" upon replacement.
    pub lost_half_records: Vec<u64>,
}

/// Missing-declaration justification required to propose replacing a witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissingDeclaration {
    WindowExpired {
        crowned_height: u64,
    },
    SignedStatement {
        demiurge_index: u64,
        signature: Signature,
    },
}

/// Witness signature entry used inside receipts and attestations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessSignature {
    pub witness: WitnessId,
    pub signer: PublicKey,
    pub signature: Signature,
}

/// Opening receipt binding a Demiurge index, root, and both revealed witness halves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningReceipt {
    pub demiurge_index: u64,
    pub demiurge_root: [u8; 32],
    pub enoch_half: Vec<u8>,
    pub elijah_half: Vec<u8>,
    pub signatures: Vec<WitnessSignature>,
}

impl OpeningReceipt {
    /// Domain-separated canonical signing digest over `(i, R_i, r_E, r_L)`.
    pub fn signing_bytes(&self) -> Result<[u8; 32], ScrollError> {
        let mut enc = Encoder::new();
        enc.write_u64(self.demiurge_index);
        enc.write_fixed(&self.demiurge_root);
        enc.write_bytes(&self.enoch_half)?;
        enc.write_bytes(&self.elijah_half)?;
        Ok(domain_hash(DOMAIN_OPENING_RECEIPT, enc.as_bytes()))
    }
}

/// Optional attestation marking an old lost-half record as `WITNESSED (replacement)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacementAttestation {
    pub demiurge_index: u64,
    pub demiurge_root: [u8; 32],
    pub missing_witness: WitnessId,
    pub signatures: Vec<WitnessSignature>,
}

impl ReplacementAttestation {
    pub fn signing_bytes(&self) -> [u8; 32] {
        let mut enc = Encoder::new();
        enc.write_u64(self.demiurge_index);
        enc.write_fixed(&self.demiurge_root);
        enc.write_u8(self.missing_witness.tag());
        domain_hash(DOMAIN_REPLACEMENT_ATTESTATION, enc.as_bytes())
    }
}

/// Signing bytes helpers for witness actions.
pub fn witness_register_recovery_bytes(
    witness: WitnessId,
    epoch: u64,
    recovery_keys: &[PublicKey; 3],
) -> Result<[u8; 32], ScrollError> {
    let mut enc = Encoder::new();
    enc.write_u8(witness.tag());
    enc.write_u64(epoch);
    for k in recovery_keys {
        k.encode(&mut enc)?;
    }
    Ok(domain_hash(
        DOMAIN_WITNESS_REGISTER_RECOVERY,
        enc.as_bytes(),
    ))
}

pub fn witness_rotate_bytes(
    witness: WitnessId,
    epoch: u64,
    new_signing_key: &PublicKey,
    new_kem_key: &MlKemPublicKey,
) -> Result<[u8; 32], ScrollError> {
    let mut enc = Encoder::new();
    enc.write_u8(witness.tag());
    enc.write_u64(epoch);
    new_signing_key.encode(&mut enc)?;
    new_kem_key.encode(&mut enc)?;
    Ok(domain_hash(DOMAIN_WITNESS_ROTATE, enc.as_bytes()))
}

pub fn witness_begin_recovery_bytes(
    witness: WitnessId,
    epoch: u64,
    signer: &PublicKey,
    new_signing_key: &PublicKey,
    new_kem_key: &MlKemPublicKey,
) -> Result<[u8; 32], ScrollError> {
    let mut enc = Encoder::new();
    enc.write_u8(witness.tag());
    enc.write_u64(epoch);
    signer.encode(&mut enc)?;
    new_signing_key.encode(&mut enc)?;
    new_kem_key.encode(&mut enc)?;
    Ok(domain_hash(DOMAIN_WITNESS_BEGIN_RECOVERY, enc.as_bytes()))
}

pub fn witness_cancel_recovery_bytes(witness: WitnessId, epoch: u64, recovery_id: u64) -> [u8; 32] {
    let mut enc = Encoder::new();
    enc.write_u8(witness.tag());
    enc.write_u64(epoch);
    enc.write_u64(recovery_id);
    domain_hash(DOMAIN_WITNESS_CANCEL_RECOVERY, enc.as_bytes())
}

pub fn witness_missing_statement_bytes(
    witness: WitnessId,
    epoch: u64,
    demiurge_index: u64,
) -> [u8; 32] {
    let mut enc = Encoder::new();
    enc.write_u8(witness.tag());
    enc.write_u64(epoch);
    enc.write_u64(demiurge_index);
    domain_hash(DOMAIN_WITNESS_MISSING_STATEMENT, enc.as_bytes())
}

pub fn witness_replace_propose_bytes(
    witness: WitnessId,
    epoch: u64,
    new_signing_key: &PublicKey,
    new_kem_key: &MlKemPublicKey,
    new_recovery_keys: &[PublicKey; 3],
) -> Result<[u8; 32], ScrollError> {
    let mut enc = Encoder::new();
    enc.write_u8(witness.tag());
    enc.write_u64(epoch);
    new_signing_key.encode(&mut enc)?;
    new_kem_key.encode(&mut enc)?;
    for k in new_recovery_keys {
        k.encode(&mut enc)?;
    }
    Ok(domain_hash(DOMAIN_WITNESS_REPLACE_PROPOSE, enc.as_bytes()))
}

pub fn witness_replace_object_bytes(
    witness: WitnessId,
    epoch: u64,
    replacement_id: u64,
) -> [u8; 32] {
    let mut enc = Encoder::new();
    enc.write_u8(witness.tag());
    enc.write_u64(epoch);
    enc.write_u64(replacement_id);
    domain_hash(DOMAIN_WITNESS_REPLACE_OBJECT, enc.as_bytes())
}

/// Registry holding Enoch and Elijah witness seats and governance rules (spec 7.3a).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessRegistry {
    config: WitnessConfig,
    enoch: WitnessSeat,
    elijah: WitnessSeat,
}

impl WitnessRegistry {
    /// Construct a new witness registry with distinct signing and KEM keys.
    pub fn new(
        config: WitnessConfig,
        enoch_signing_key: PublicKey,
        enoch_kem_key: MlKemPublicKey,
        elijah_signing_key: PublicKey,
        elijah_kem_key: MlKemPublicKey,
    ) -> Result<Self, ScrollError> {
        config.validate()?;
        ensure_distinct_keys(
            &[&enoch_signing_key, &elijah_signing_key],
            "witness signing keys",
        )?;
        if enoch_kem_key == elijah_kem_key {
            return Err(ScrollError::DuplicateKey {
                context: "witness KEM keys",
            });
        }
        Ok(Self {
            config,
            enoch: WitnessSeat {
                id: WitnessId::Enoch,
                signing_key: enoch_signing_key,
                kem_key: enoch_kem_key,
                epoch: 0,
                recovery_keys: None,
                recovery_count: 0,
                pending_recovery: None,
                replacement_count: 0,
                pending_replacement: None,
                lost_half_records: Vec::new(),
            },
            elijah: WitnessSeat {
                id: WitnessId::Elijah,
                signing_key: elijah_signing_key,
                kem_key: elijah_kem_key,
                epoch: 0,
                recovery_keys: None,
                recovery_count: 0,
                pending_recovery: None,
                replacement_count: 0,
                pending_replacement: None,
                lost_half_records: Vec::new(),
            },
        })
    }

    pub fn config(&self) -> &WitnessConfig {
        &self.config
    }

    pub fn seat(&self, id: WitnessId) -> &WitnessSeat {
        match id {
            WitnessId::Enoch => &self.enoch,
            WitnessId::Elijah => &self.elijah,
        }
    }

    fn seat_mut(&mut self, id: WitnessId) -> &mut WitnessSeat {
        match id {
            WitnessId::Enoch => &mut self.enoch,
            WitnessId::Elijah => &mut self.elijah,
        }
    }

    fn ensure_active(&self, inclusion_height: u64) -> Result<(), ScrollError> {
        if let Some(activation_height) = self.config.activation_height {
            if inclusion_height < activation_height {
                return Err(ScrollError::WitnessActionBeforeActivation {
                    height: inclusion_height,
                    activation_height,
                });
            }
        }
        Ok(())
    }

    /// Register 3 distinct recovery keys for one witness seat.
    pub fn register_recovery_keys(
        &mut self,
        inclusion_height: u64,
        witness: WitnessId,
        recovery_keys: [PublicKey; 3],
        signer: &PublicKey,
        signature: &Signature,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), ScrollError> {
        self.ensure_active(inclusion_height)?;
        let other_signing_key = self.seat(witness.other()).signing_key.clone();
        let seat = self.seat_mut(witness);
        if signer != &seat.signing_key {
            return Err(ScrollError::UnauthorizedWitness);
        }
        let msg = witness_register_recovery_bytes(witness, seat.epoch, &recovery_keys)?;
        if !verifier.verify_mldsa44(signer, &msg, signature) {
            return Err(ScrollError::InvalidSignature {
                context: "RegisterWitnessRecoveryKeys",
            });
        }
        if seat.pending_recovery.is_some() {
            return Err(ScrollError::CannotReregisterDuringPendingRecovery);
        }
        ensure_distinct_keys(
            &[&recovery_keys[0], &recovery_keys[1], &recovery_keys[2]],
            "witness recovery keys",
        )?;
        if recovery_keys
            .iter()
            .any(|k| k == &seat.signing_key || k == &other_signing_key)
        {
            return Err(ScrollError::WitnessKeyAlreadyInUse);
        }
        seat.recovery_keys = Some(recovery_keys);
        Ok(())
    }

    /// Rotate a witness's signing and ML-KEM-1024 keys; clears any pending recovery.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_key(
        &mut self,
        inclusion_height: u64,
        witness: WitnessId,
        new_signing_key: PublicKey,
        new_kem_key: MlKemPublicKey,
        signer: &PublicKey,
        signature: &Signature,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), ScrollError> {
        self.ensure_active(inclusion_height)?;
        let other_signing_key = self.seat(witness.other()).signing_key.clone();
        let other_kem_key = self.seat(witness.other()).kem_key.clone();
        let seat = self.seat_mut(witness);
        if signer != &seat.signing_key {
            return Err(ScrollError::UnauthorizedWitness);
        }
        let msg = witness_rotate_bytes(witness, seat.epoch, &new_signing_key, &new_kem_key)?;
        if !verifier.verify_mldsa44(signer, &msg, signature) {
            return Err(ScrollError::InvalidSignature {
                context: "RotateWitnessKey",
            });
        }
        if new_signing_key == seat.signing_key {
            return Err(ScrollError::NewWitnessKeyEqualsCurrent);
        }
        if new_signing_key == other_signing_key || new_kem_key == other_kem_key {
            return Err(ScrollError::WitnessKeyAlreadyInUse);
        }
        if let Some(ref rec_keys) = seat.recovery_keys {
            if rec_keys.iter().any(|k| k == &new_signing_key) {
                return Err(ScrollError::NewWitnessKeyIsRecoveryKey);
            }
        }
        seat.epoch = seat
            .epoch
            .checked_add(1)
            .ok_or(ScrollError::EpochOverflow)?;
        seat.signing_key = new_signing_key;
        seat.kem_key = new_kem_key;
        seat.pending_recovery = None;
        Ok(())
    }

    /// Submit one recovery approval for a witness seat (needs 2 of 3 distinct recovery keys).
    #[allow(clippy::too_many_arguments)]
    pub fn begin_recovery(
        &mut self,
        inclusion_height: u64,
        block_ts: u64,
        witness: WitnessId,
        new_signing_key: PublicKey,
        new_kem_key: MlKemPublicKey,
        signer: &PublicKey,
        signature: &Signature,
        verifier: &dyn SignatureVerifier,
    ) -> Result<u64, ScrollError> {
        self.ensure_active(inclusion_height)?;
        let other_signing_key = self.seat(witness.other()).signing_key.clone();
        let other_kem_key = self.seat(witness.other()).kem_key.clone();
        let seat = self.seat_mut(witness);
        let rec_keys = seat
            .recovery_keys
            .as_ref()
            .ok_or(ScrollError::WitnessRecoveryKeysNotRegistered)?;
        let idx_usize = rec_keys
            .iter()
            .position(|k| k == signer)
            .ok_or(ScrollError::UnauthorizedRecoveryKey)?;
        let idx = u8::try_from(idx_usize).map_err(|_| ScrollError::LengthOverflow)?;
        let msg = witness_begin_recovery_bytes(
            witness,
            seat.epoch,
            signer,
            &new_signing_key,
            &new_kem_key,
        )?;
        if !verifier.verify_mldsa44(signer, &msg, signature) {
            return Err(ScrollError::InvalidSignature {
                context: "BeginWitnessRecovery",
            });
        }
        if new_signing_key == seat.signing_key {
            return Err(ScrollError::NewWitnessKeyEqualsCurrent);
        }
        if new_signing_key == other_signing_key || new_kem_key == other_kem_key {
            return Err(ScrollError::WitnessKeyAlreadyInUse);
        }
        if rec_keys.iter().any(|k| k == &new_signing_key) {
            return Err(ScrollError::NewWitnessKeyIsRecoveryKey);
        }

        if let Some(ref mut pending) = seat.pending_recovery {
            if pending.new_signing_key != new_signing_key || pending.new_kem_key != new_kem_key {
                return Err(ScrollError::ConflictingRecoveryKey);
            }
            if pending.approvals.contains(&idx) {
                return Err(ScrollError::DuplicateRecoveryApproval);
            }
            pending.approvals.push(idx);
            if pending.approvals.len() == 2 && pending.started_ts.is_none() {
                pending.started_height = Some(inclusion_height);
                pending.started_ts = Some(block_ts);
            }
            Ok(pending.recovery_id)
        } else {
            let base = seat
                .epoch
                .checked_mul(RECOVERY_ID_EPOCH_STRIDE)
                .ok_or(ScrollError::RecoveryIdOverflow)?;
            let recovery_id = base
                .checked_add(seat.recovery_count)
                .ok_or(ScrollError::RecoveryIdOverflow)?;
            seat.recovery_count = seat
                .recovery_count
                .checked_add(1)
                .ok_or(ScrollError::RecoveryIdOverflow)?;
            seat.pending_recovery = Some(PendingWitnessRecovery {
                recovery_id,
                new_signing_key,
                new_kem_key,
                approvals: vec![idx],
                started_height: None,
                started_ts: None,
            });
            Ok(recovery_id)
        }
    }

    /// Cancel a pending witness recovery using the witness's current signing key.
    pub fn cancel_recovery(
        &mut self,
        inclusion_height: u64,
        witness: WitnessId,
        recovery_id: u64,
        signer: &PublicKey,
        signature: &Signature,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), ScrollError> {
        self.ensure_active(inclusion_height)?;
        let seat = self.seat_mut(witness);
        if signer != &seat.signing_key {
            return Err(ScrollError::UnauthorizedWitness);
        }
        let msg = witness_cancel_recovery_bytes(witness, seat.epoch, recovery_id);
        if !verifier.verify_mldsa44(signer, &msg, signature) {
            return Err(ScrollError::InvalidSignature {
                context: "CancelWitnessRecovery",
            });
        }
        let pending = seat
            .pending_recovery
            .as_ref()
            .ok_or(ScrollError::WitnessNoPendingRecovery)?;
        if pending.recovery_id != recovery_id {
            return Err(ScrollError::WitnessRecoveryIdMismatch {
                expected: pending.recovery_id,
                actual: recovery_id,
            });
        }
        seat.pending_recovery = None;
        Ok(())
    }

    /// Complete a witness recovery once 2 approvals exist and the full recovery delay has elapsed.
    pub fn complete_recovery(
        &mut self,
        inclusion_height: u64,
        block_ts: u64,
        witness: WitnessId,
        recovery_id: u64,
    ) -> Result<(), ScrollError> {
        self.ensure_active(inclusion_height)?;
        let delay = self.config.recovery_delay_secs;
        let seat = self.seat_mut(witness);
        let pending = seat
            .pending_recovery
            .as_ref()
            .ok_or(ScrollError::WitnessNoPendingRecovery)?;
        if pending.recovery_id != recovery_id {
            return Err(ScrollError::WitnessRecoveryIdMismatch {
                expected: pending.recovery_id,
                actual: recovery_id,
            });
        }
        if pending.approvals.len() < 2 {
            return Err(ScrollError::InsufficientRecoveryApprovals {
                have: pending.approvals.len(),
                need: 2,
            });
        }
        let started_ts = pending
            .started_ts
            .ok_or(ScrollError::InsufficientRecoveryApprovals {
                have: pending.approvals.len(),
                need: 2,
            })?;
        let ready_ts = started_ts
            .checked_add(delay)
            .ok_or(ScrollError::TimestampOverflow)?;
        if block_ts < ready_ts {
            return Err(ScrollError::RecoveryDelayNotElapsed {
                current_ts: block_ts,
                ready_ts,
            });
        }
        seat.epoch = seat
            .epoch
            .checked_add(1)
            .ok_or(ScrollError::EpochOverflow)?;
        seat.signing_key = pending.new_signing_key.clone();
        seat.kem_key = pending.new_kem_key.clone();
        seat.pending_recovery = None;
        Ok(())
    }

    /// Authorize resending a piece capsule to a witness (spec 7.3a).
    ///
    /// Allowed ONLY for records not yet WITNESSED and ONLY to that witness's currently
    /// registered ML-KEM-1024 public key.
    pub fn authorize_capsule_resend(
        &self,
        record_status: RecordLifecycleState,
        witness: WitnessId,
        recipient_kem_key: &MlKemPublicKey,
    ) -> Result<(), ScrollError> {
        if matches!(
            record_status,
            RecordLifecycleState::Witnessed | RecordLifecycleState::WitnessedReplacement
        ) {
            return Err(ScrollError::CapsuleResendAlreadyWitnessed);
        }
        if recipient_kem_key != &self.seat(witness).kem_key {
            return Err(ScrollError::CapsuleResendUnregisteredKemKey);
        }
        Ok(())
    }

    /// Propose replacing a witness whose half is lost (spec 7.3a).
    ///
    /// Requires BOTH the current founder key signature AND the other witness's signature,
    /// plus either an expired `W_open` window or a signed missing statement.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_replacement(
        &mut self,
        inclusion_height: u64,
        block_ts: u64,
        witness: WitnessId,
        new_signing_key: PublicKey,
        new_kem_key: MlKemPublicKey,
        new_recovery_keys: [PublicKey; 3],
        current_founder_pubkey: &PublicKey,
        founder_signer: &PublicKey,
        founder_sig: &Signature,
        other_witness_signer: &PublicKey,
        other_witness_sig: &Signature,
        missing_declaration: &MissingDeclaration,
        verifier: &dyn SignatureVerifier,
    ) -> Result<u64, ScrollError> {
        self.ensure_active(inclusion_height)?;
        let other_signing_key = self.seat(witness.other()).signing_key.clone();
        let other_kem_key = self.seat(witness.other()).kem_key.clone();
        let missing_window = self.config.missing_open_window_blocks;
        let seat = self.seat_mut(witness);

        if seat.pending_replacement.is_some() {
            return Err(ScrollError::WitnessReplacementExists);
        }
        if founder_signer != current_founder_pubkey || other_witness_signer != &other_signing_key {
            return Err(ScrollError::ReplacementRequiresFounderAndOtherWitness);
        }
        if founder_signer == other_witness_signer {
            return Err(ScrollError::ReplacementRequiresFounderAndOtherWitness);
        }

        // Verify missing declaration (window expiry or signed missing statement).
        match missing_declaration {
            MissingDeclaration::WindowExpired { crowned_height } => {
                let threshold = crowned_height
                    .checked_add(missing_window)
                    .ok_or(ScrollError::HeightOverflow)?;
                if inclusion_height < threshold {
                    return Err(ScrollError::ReplacementMissingConditionNotMet);
                }
            }
            MissingDeclaration::SignedStatement {
                demiurge_index,
                signature,
            } => {
                let stmt = witness_missing_statement_bytes(witness, seat.epoch, *demiurge_index);
                if !verifier.verify_mldsa44(&seat.signing_key, &stmt, signature) {
                    return Err(ScrollError::InvalidSignature {
                        context: "witness missing statement",
                    });
                }
            }
        }

        // Validate new witness keys.
        ensure_distinct_keys(
            &[
                &new_signing_key,
                &new_recovery_keys[0],
                &new_recovery_keys[1],
                &new_recovery_keys[2],
            ],
            "replacement witness keys",
        )?;
        if new_signing_key == seat.signing_key {
            return Err(ScrollError::NewWitnessKeyEqualsCurrent);
        }
        if new_signing_key == other_signing_key
            || new_signing_key == *current_founder_pubkey
            || new_kem_key == other_kem_key
            || new_recovery_keys
                .iter()
                .any(|k| k == &other_signing_key || k == current_founder_pubkey)
        {
            return Err(ScrollError::WitnessKeyAlreadyInUse);
        }

        let msg = witness_replace_propose_bytes(
            witness,
            seat.epoch,
            &new_signing_key,
            &new_kem_key,
            &new_recovery_keys,
        )?;
        if !verifier.verify_mldsa44(founder_signer, &msg, founder_sig) {
            return Err(ScrollError::InvalidSignature {
                context: "ReplaceWitness (founder)",
            });
        }
        if !verifier.verify_mldsa44(other_witness_signer, &msg, other_witness_sig) {
            return Err(ScrollError::InvalidSignature {
                context: "ReplaceWitness (other witness)",
            });
        }

        let base = seat
            .epoch
            .checked_mul(RECOVERY_ID_EPOCH_STRIDE)
            .ok_or(ScrollError::RecoveryIdOverflow)?;
        let replacement_id = base
            .checked_add(seat.replacement_count)
            .ok_or(ScrollError::RecoveryIdOverflow)?;
        seat.replacement_count = seat
            .replacement_count
            .checked_add(1)
            .ok_or(ScrollError::RecoveryIdOverflow)?;

        seat.pending_replacement = Some(PendingWitnessReplacement {
            replacement_id,
            new_signing_key,
            new_kem_key,
            new_recovery_keys,
            started_height: inclusion_height,
            started_ts: block_ts,
        });
        Ok(replacement_id)
    }

    /// Object to a pending replacement using the missing witness's current key or any of its
    /// registered recovery keys; cancels the pending replacement immediately.
    pub fn object_replacement(
        &mut self,
        inclusion_height: u64,
        witness: WitnessId,
        replacement_id: u64,
        signer: &PublicKey,
        signature: &Signature,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), ScrollError> {
        self.ensure_active(inclusion_height)?;
        let seat = self.seat_mut(witness);
        let pending = seat
            .pending_replacement
            .as_ref()
            .ok_or(ScrollError::WitnessNoPendingReplacement)?;
        if pending.replacement_id != replacement_id {
            return Err(ScrollError::WitnessReplacementIdMismatch {
                expected: pending.replacement_id,
                actual: replacement_id,
            });
        }
        let authorized = signer == &seat.signing_key
            || seat
                .recovery_keys
                .as_ref()
                .is_some_and(|keys| keys.iter().any(|k| k == signer));
        if !authorized {
            return Err(ScrollError::UnauthorizedReplacementObjection);
        }
        let msg = witness_replace_object_bytes(witness, seat.epoch, replacement_id);
        if !verifier.verify_mldsa44(signer, &msg, signature) {
            return Err(ScrollError::InvalidSignature {
                context: "witness replacement objection",
            });
        }
        seat.pending_replacement = None;
        Ok(())
    }

    /// Complete a witness replacement after the full delay window elapses.
    ///
    /// Old unopened CROWNED records are flagged "witness half lost" (staying CROWNED) and do
    /// not block later records from sealing (Silver Cord rule I3).
    pub fn complete_replacement(
        &mut self,
        inclusion_height: u64,
        block_ts: u64,
        witness: WitnessId,
        replacement_id: u64,
        unopened_crowned_records: &[u64],
    ) -> Result<Vec<u64>, ScrollError> {
        self.ensure_active(inclusion_height)?;
        let delay = self.config.replacement_delay_secs;
        let seat = self.seat_mut(witness);
        let pending = seat
            .pending_replacement
            .as_ref()
            .ok_or(ScrollError::WitnessNoPendingReplacement)?;
        if pending.replacement_id != replacement_id {
            return Err(ScrollError::WitnessReplacementIdMismatch {
                expected: pending.replacement_id,
                actual: replacement_id,
            });
        }
        let ready_ts = pending
            .started_ts
            .checked_add(delay)
            .ok_or(ScrollError::TimestampOverflow)?;
        if block_ts < ready_ts {
            return Err(ScrollError::ReplacementDelayNotElapsed {
                current_ts: block_ts,
                ready_ts,
            });
        }
        seat.epoch = seat
            .epoch
            .checked_add(1)
            .ok_or(ScrollError::EpochOverflow)?;
        seat.signing_key = pending.new_signing_key.clone();
        seat.kem_key = pending.new_kem_key.clone();
        seat.recovery_keys = Some(pending.new_recovery_keys.clone());
        seat.pending_recovery = None;
        seat.pending_replacement = None;
        for &rec in unopened_crowned_records {
            if !seat.lost_half_records.contains(&rec) {
                seat.lost_half_records.push(rec);
            }
        }
        Ok(unopened_crowned_records.to_vec())
    }

    /// Silver Cord rule (spec 6.5 I3 / spec 7.3a): a new record may still seal when the previous
    /// record is `SEALED`, `CROWNED` (including `witness_half_lost = true`), or `WITNESSED`.
    pub fn can_seal_next_record(prev_status: RecordLifecycleState) -> bool {
        matches!(
            prev_status,
            RecordLifecycleState::Sealed
                | RecordLifecycleState::Crowned { .. }
                | RecordLifecycleState::Witnessed
                | RecordLifecycleState::WitnessedReplacement
        )
    }

    /// Verify an opening receipt: BOTH distinct witness signatures (Enoch and Elijah) must
    /// verify over canonical `(i, R_i, r_E, r_L)`, and both halves must match their seal-time
    /// commitments.
    pub fn verify_opening_receipt(
        &self,
        receipt: &OpeningReceipt,
        expected_enoch_commitment: &[u8; 32],
        expected_elijah_commitment: &[u8; 32],
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), ScrollError> {
        if !verify_half_commitment(expected_enoch_commitment, &receipt.enoch_half)
            || !verify_half_commitment(expected_elijah_commitment, &receipt.elijah_half)
        {
            return Err(ScrollError::HalfCommitmentMismatch);
        }
        if receipt.signatures.len() != 2 {
            if receipt.signatures.len() > 2 {
                return Err(ScrollError::OpeningReceiptDuplicateWitness);
            }
            return Err(ScrollError::OpeningReceiptMissingWitness);
        }
        let msg = receipt.signing_bytes()?;
        let mut saw_enoch = false;
        let mut saw_elijah = false;
        for entry in &receipt.signatures {
            let expected_key = &self.seat(entry.witness).signing_key;
            if &entry.signer != expected_key {
                return Err(ScrollError::UnauthorizedWitness);
            }
            if !verifier.verify_mldsa44(&entry.signer, &msg, &entry.signature) {
                return Err(ScrollError::InvalidSignature {
                    context: "OpeningReceipt",
                });
            }
            match entry.witness {
                WitnessId::Enoch => {
                    if saw_enoch {
                        return Err(ScrollError::OpeningReceiptDuplicateWitness);
                    }
                    saw_enoch = true;
                }
                WitnessId::Elijah => {
                    if saw_elijah {
                        return Err(ScrollError::OpeningReceiptDuplicateWitness);
                    }
                    saw_elijah = true;
                }
            }
        }
        if !(saw_enoch && saw_elijah) {
            return Err(ScrollError::OpeningReceiptMissingWitness);
        }
        Ok(())
    }

    /// Optional proposed attestation for old lost-half records (OFF by default).
    pub fn verify_replacement_attestation(
        &self,
        attestation: &ReplacementAttestation,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), ScrollError> {
        if !self.config.allow_replacement_attestation {
            return Err(ScrollError::ReplacementAttestationDisabled);
        }
        if attestation.signatures.len() != 2 {
            return Err(ScrollError::OpeningReceiptMissingWitness);
        }
        let msg = attestation.signing_bytes();
        let mut saw_enoch = false;
        let mut saw_elijah = false;
        for entry in &attestation.signatures {
            if entry.signer != self.seat(entry.witness).signing_key {
                return Err(ScrollError::UnauthorizedWitness);
            }
            if !verifier.verify_mldsa44(&entry.signer, &msg, &entry.signature) {
                return Err(ScrollError::InvalidSignature {
                    context: "ReplacementAttestation",
                });
            }
            match entry.witness {
                WitnessId::Enoch => {
                    if saw_enoch {
                        return Err(ScrollError::OpeningReceiptDuplicateWitness);
                    }
                    saw_enoch = true;
                }
                WitnessId::Elijah => {
                    if saw_elijah {
                        return Err(ScrollError::OpeningReceiptDuplicateWitness);
                    }
                    saw_elijah = true;
                }
            }
        }
        if !(saw_enoch && saw_elijah) {
            return Err(ScrollError::OpeningReceiptMissingWitness);
        }
        Ok(())
    }

    /// Canonical big-endian encoding of the witness registry.
    pub fn encode(&self) -> Result<Vec<u8>, ScrollError> {
        let mut enc = Encoder::new();
        enc.write_u64(self.config.recovery_delay_secs);
        enc.write_u64(self.config.replacement_delay_secs);
        enc.write_u64(self.config.missing_open_window_blocks);
        enc.write_option(&self.config.activation_height, |e, h| {
            e.write_u64(*h);
            Ok(())
        })?;
        enc.write_bool(self.config.allow_replacement_attestation);
        encode_seat(&mut enc, &self.enoch)?;
        encode_seat(&mut enc, &self.elijah)?;
        Ok(enc.into_bytes())
    }

    /// Strict canonical decoding of the witness registry.
    pub fn decode(bytes: &[u8]) -> Result<Self, ScrollError> {
        let mut dec = Decoder::new(bytes);
        let config = WitnessConfig {
            recovery_delay_secs: dec.read_u64()?,
            replacement_delay_secs: dec.read_u64()?,
            missing_open_window_blocks: dec.read_u64()?,
            activation_height: dec.read_option(Decoder::read_u64)?,
            allow_replacement_attestation: dec.read_bool()?,
        };
        config.validate()?;
        let enoch = decode_seat(&mut dec, WitnessId::Enoch)?;
        let elijah = decode_seat(&mut dec, WitnessId::Elijah)?;
        dec.finish()?;
        ensure_distinct_keys(
            &[&enoch.signing_key, &elijah.signing_key],
            "witness signing keys",
        )?;
        if enoch.kem_key == elijah.kem_key {
            return Err(ScrollError::DuplicateKey {
                context: "witness KEM keys",
            });
        }
        Ok(Self {
            config,
            enoch,
            elijah,
        })
    }

    /// Domain-separated SHA-256 hash of the canonical witness registry state.
    pub fn state_hash(&self) -> Result<[u8; 32], ScrollError> {
        Ok(domain_hash(DOMAIN_WITNESS_REGISTRY_HASH, &self.encode()?))
    }
}

fn encode_seat(enc: &mut Encoder, seat: &WitnessSeat) -> Result<(), ScrollError> {
    enc.write_u8(seat.id.tag());
    seat.signing_key.encode(enc)?;
    seat.kem_key.encode(enc)?;
    enc.write_u64(seat.epoch);
    enc.write_option(&seat.recovery_keys, |e, keys| {
        for k in keys {
            k.encode(e)?;
        }
        Ok(())
    })?;
    enc.write_u64(seat.recovery_count);
    enc.write_option(&seat.pending_recovery, |e, pr| {
        e.write_u64(pr.recovery_id);
        pr.new_signing_key.encode(e)?;
        pr.new_kem_key.encode(e)?;
        e.write_list(&pr.approvals, |le, idx| {
            le.write_u8(*idx);
            Ok(())
        })?;
        e.write_option(&pr.started_height, |oe, h| {
            oe.write_u64(*h);
            Ok(())
        })?;
        e.write_option(&pr.started_ts, |oe, ts| {
            oe.write_u64(*ts);
            Ok(())
        })?;
        Ok(())
    })?;
    enc.write_u64(seat.replacement_count);
    enc.write_option(&seat.pending_replacement, |e, rep| {
        e.write_u64(rep.replacement_id);
        rep.new_signing_key.encode(e)?;
        rep.new_kem_key.encode(e)?;
        for k in &rep.new_recovery_keys {
            k.encode(e)?;
        }
        e.write_u64(rep.started_height);
        e.write_u64(rep.started_ts);
        Ok(())
    })?;
    enc.write_list(&seat.lost_half_records, |e, idx| {
        e.write_u64(*idx);
        Ok(())
    })?;
    Ok(())
}

fn decode_seat(dec: &mut Decoder<'_>, expected_id: WitnessId) -> Result<WitnessSeat, ScrollError> {
    let raw_id = dec.read_u8()?;
    let id = WitnessId::from_tag(raw_id)?;
    if id != expected_id {
        return Err(ScrollError::InvalidTag {
            context: "WitnessSeat order",
            tag: raw_id,
        });
    }
    let signing_key = PublicKey::decode(dec)?;
    let kem_key = MlKemPublicKey::decode(dec)?;
    let epoch = dec.read_u64()?;
    let recovery_keys = dec.read_option(|d| {
        Ok([
            PublicKey::decode(d)?,
            PublicKey::decode(d)?,
            PublicKey::decode(d)?,
        ])
    })?;
    let recovery_count = dec.read_u64()?;
    let pending_recovery = dec.read_option(|d| {
        let recovery_id = d.read_u64()?;
        let new_signing_key = PublicKey::decode(d)?;
        let new_kem_key = MlKemPublicKey::decode(d)?;
        let approvals = d.read_list(|ld| {
            let idx = ld.read_u8()?;
            if idx > 2 {
                return Err(ScrollError::InvalidTag {
                    context: "witness recovery approval index",
                    tag: idx,
                });
            }
            Ok(idx)
        })?;
        let started_height = d.read_option(Decoder::read_u64)?;
        let started_ts = d.read_option(Decoder::read_u64)?;
        Ok(PendingWitnessRecovery {
            recovery_id,
            new_signing_key,
            new_kem_key,
            approvals,
            started_height,
            started_ts,
        })
    })?;
    let replacement_count = dec.read_u64()?;
    let pending_replacement = dec.read_option(|d| {
        Ok(PendingWitnessReplacement {
            replacement_id: d.read_u64()?,
            new_signing_key: PublicKey::decode(d)?,
            new_kem_key: MlKemPublicKey::decode(d)?,
            new_recovery_keys: [
                PublicKey::decode(d)?,
                PublicKey::decode(d)?,
                PublicKey::decode(d)?,
            ],
            started_height: d.read_u64()?,
            started_ts: d.read_u64()?,
        })
    })?;
    let lost_half_records = dec.read_list(Decoder::read_u64)?;
    Ok(WitnessSeat {
        id,
        signing_key,
        kem_key,
        epoch,
        recovery_keys,
        recovery_count,
        pending_recovery,
        replacement_count,
        pending_replacement,
        lost_half_records,
    })
}
// יְהֹוָה יִרְאֶה
