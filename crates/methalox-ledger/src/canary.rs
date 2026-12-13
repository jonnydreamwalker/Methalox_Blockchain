// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Quantum canary escrow and quantum-only safety mode (spec 18.1, DECIDED Dec 13 2026), as a
//! module with tests. NOT wired into the live chain.
//!
//! - Bounty: 25,000,000 XSX per canary, held in a separate escrow (not at the canary address), so
//!   it can be topped up without touching the canary key. Funding comes from the treasury, fees
//!   or both (Jonny does not mind which); the caller debits the source.
//! - Two canaries are armed (secp256k1 and Ed25519). Two 25,000,000 XSX bounties are held in
//!   reserve to re-arm fresh canaries after one is broken and the fix is in.
//! - Canary keys are nothing-up-my-sleeve keys (methalox_crypto::canary).
//! - Where a canary lives is [OPEN], so it is a parameter (CanaryPlacement). On Methalox a claim
//!   is a canary-key signature over a message naming the claimant address; on another chain it is
//!   a finalized spend proven by an inclusion proof (ExternalSpendVerifier, not built here).
//! - The escrow pays only on a valid proof, pays once, and logs every event.
//! - A paid claim trips quantum-only safety mode. Exit needs the current founder key plus one
//!   witness key (Enoch or Elijah), each signing with ML-DSA-44 AND SLH-DSA-SHA2-192s, then a
//!   public wait of PROPOSED 1,209,600 s (14 days by block timestamps) during which anyone may
//!   object and the founder key may withdraw the exit.
//! - Safety mode refuses secp256k1-only (0x02) transactions. Dual (0x03) transactions stay valid
//!   unless the [OPEN] choice refuse_dual is set. ML-DSA-44 transactions are never stopped.
//!   No balance is moved or frozen by the mode itself.

use methalox_crypto::canary::{derive_canary_public_key, verify_canary_claim, CanaryCurve};
use methalox_crypto::mldsa44;
use methalox_crypto::slhdsa::{verify_major_action_signer, DualSignature, MajorAction};

pub const CANARY_BOUNTY_XSX: u64 = 25_000_000;
/// Four bounties budgeted: 2 armed + 2 in reserve = 100,000,000 XSX.
pub const CANARY_BOUNTY_BUDGET: usize = 4;
pub const ARMED_CANARIES: usize = 2;
/// PROPOSED measurement of "about 14 days": block timestamps, 14 x 86,400 s.
pub const PROPOSED_SAFETY_EXIT_WAIT_SECS: u64 = 1_209_600;

/// Where a canary lives. [OPEN]: Methalox account or an output on another chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanaryPlacement {
    OnMethalox,
    ExternalChain { chain_id: String },
}

/// Verifies a finalized spend of a canary on another chain (inclusion proof under that chain's
/// own finality rule). Real verifiers are lamp-verifier work and not built; tests use doubles.
pub trait ExternalSpendVerifier {
    fn verify_final_spend(
        &self,
        chain_id: &str,
        canary_public_key: &[u8],
        claimant_address: &str,
        proof: &[u8],
    ) -> bool;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanaryStatus {
    Armed,
    Paid {
        claimant: String,
        amount: u64,
        at_ts: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canary {
    pub id: u32,
    pub curve: CanaryCurve,
    pub generation: u32,
    pub public_key: Vec<u8>,
    pub placement: CanaryPlacement,
    pub bounty: u64,
    pub status: CanaryStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Witness {
    Enoch,
    Elijah,
}

/// The registered public keys that can authorize the exit (never private keys).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MajorActionKeys {
    pub founder_mldsa: Vec<u8>,
    pub founder_slh: Vec<u8>,
    pub enoch_mldsa: Vec<u8>,
    pub enoch_slh: Vec<u8>,
    pub elijah_mldsa: Vec<u8>,
    pub elijah_slh: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafetyMode {
    Normal,
    Active {
        since_ts: u64,
        tripped_by: u32,
    },
    ExitPending {
        since_ts: u64,
        tripped_by: u32,
        exit_signed_ts: u64,
        witness: Witness,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanaryEvent {
    Armed {
        id: u32,
        curve: CanaryCurve,
        generation: u32,
    },
    ToppedUp {
        id: u32,
        amount: u64,
    },
    ReserveToppedUp {
        amount: u64,
    },
    Paid {
        id: u32,
        claimant: String,
        amount: u64,
        at_ts: u64,
    },
    SafetyModeEntered {
        tripped_by: u32,
        at_ts: u64,
    },
    FurtherTrip {
        id: u32,
        at_ts: u64,
    },
    ExitSigned {
        witness: Witness,
        at_ts: u64,
    },
    ExitWithdrawn {
        at_ts: u64,
    },
    Objection {
        text: String,
        at_ts: u64,
    },
    SafetyModeEnded {
        at_ts: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanaryError {
    UnknownCanary,
    AlreadyPaid,
    InvalidProof,
    NoVerifierForPlacement,
    Overflow,
    NotInSafetyMode,
    ExitAlreadyPending,
    NoPendingExit,
    BadFounderSignature,
    BadWitnessSignature,
    WaitNotOver { ends_ts: u64 },
    StillInSafetyMode,
    NothingToRearm,
    NoReserveLeft,
}

/// The four signatures of a safety-mode exit: founder and one witness, each ML-DSA-44 + SLH-DSA.
pub struct ExitSignatures<'a> {
    pub founder_mldsa: &'a [u8],
    pub founder_slh: &'a [u8],
    pub witness: Witness,
    pub witness_mldsa: &'a [u8],
    pub witness_slh: &'a [u8],
}

pub struct CanaryEscrow {
    seed: Vec<u8>,
    canaries: Vec<Canary>,
    reserve: Vec<u64>,
    mode: SafetyMode,
    events: Vec<CanaryEvent>,
}

/// Domain-separated signing bytes for the safety-mode exit and its withdrawal.
pub fn exit_signing_bytes(tripped_by: u32, since_ts: u64) -> Vec<u8> {
    let mut v = b"METHALOX-SAFETY-MODE-EXIT-V1".to_vec();
    v.extend_from_slice(&tripped_by.to_be_bytes());
    v.extend_from_slice(&since_ts.to_be_bytes());
    v
}

pub fn exit_withdraw_signing_bytes(tripped_by: u32, since_ts: u64) -> Vec<u8> {
    let mut v = b"METHALOX-SAFETY-MODE-EXIT-WITHDRAW-V1".to_vec();
    v.extend_from_slice(&tripped_by.to_be_bytes());
    v.extend_from_slice(&since_ts.to_be_bytes());
    v
}

impl CanaryEscrow {
    /// Arm the two DECIDED canaries (secp256k1, Ed25519) at generation 0 and hold two bounties in
    /// reserve. The caller funds CanaryEscrow::initial_funding() from treasury and/or fees.
    pub fn arm_initial(seed: &[u8], placement: CanaryPlacement) -> Self {
        let mut e = CanaryEscrow {
            seed: seed.to_vec(),
            canaries: Vec::new(),
            reserve: vec![CANARY_BOUNTY_XSX; CANARY_BOUNTY_BUDGET - ARMED_CANARIES],
            mode: SafetyMode::Normal,
            events: Vec::new(),
        };
        for curve in [CanaryCurve::Secp256k1, CanaryCurve::Ed25519] {
            let pk = derive_canary_public_key(curve, seed, 0);
            e.push_canary(curve, 0, pk, placement.clone(), CANARY_BOUNTY_XSX);
        }
        e
    }

    pub fn initial_funding() -> u64 {
        CANARY_BOUNTY_XSX * CANARY_BOUNTY_BUDGET as u64
    }

    fn push_canary(
        &mut self,
        curve: CanaryCurve,
        generation: u32,
        public_key: Vec<u8>,
        placement: CanaryPlacement,
        bounty: u64,
    ) {
        let id = self.canaries.len() as u32;
        self.canaries.push(Canary {
            id,
            curve,
            generation,
            public_key,
            placement,
            bounty,
            status: CanaryStatus::Armed,
        });
        self.events.push(CanaryEvent::Armed {
            id,
            curve,
            generation,
        });
    }

    pub fn canaries(&self) -> &[Canary] {
        &self.canaries
    }
    pub fn reserve(&self) -> &[u64] {
        &self.reserve
    }
    pub fn mode(&self) -> &SafetyMode {
        &self.mode
    }
    pub fn events(&self) -> &[CanaryEvent] {
        &self.events
    }
    pub fn in_safety_mode(&self) -> bool {
        self.mode != SafetyMode::Normal
    }

    fn canary_mut(&mut self, id: u32) -> Result<&mut Canary, CanaryError> {
        self.canaries
            .get_mut(id as usize)
            .ok_or(CanaryError::UnknownCanary)
    }

    /// Anyone may add to an armed canary's bounty.
    pub fn top_up(&mut self, id: u32, amount: u64) -> Result<(), CanaryError> {
        let c = self.canary_mut(id)?;
        if c.status != CanaryStatus::Armed {
            return Err(CanaryError::AlreadyPaid);
        }
        c.bounty = c.bounty.checked_add(amount).ok_or(CanaryError::Overflow)?;
        self.events.push(CanaryEvent::ToppedUp { id, amount });
        Ok(())
    }

    /// Add to the first reserved bounty (or open a new reserve slot if none is left).
    pub fn top_up_reserve(&mut self, amount: u64) -> Result<(), CanaryError> {
        match self.reserve.first_mut() {
            Some(r) => *r = r.checked_add(amount).ok_or(CanaryError::Overflow)?,
            None => self.reserve.push(amount),
        }
        self.events.push(CanaryEvent::ReserveToppedUp { amount });
        Ok(())
    }

    /// Pay a valid claim once and trip safety mode. Returns (claimant, amount) for the caller to
    /// credit from the escrow account.
    pub fn claim(
        &mut self,
        id: u32,
        claimant: &str,
        proof: &[u8],
        external: Option<&dyn ExternalSpendVerifier>,
        now_ts: u64,
    ) -> Result<(String, u64), CanaryError> {
        let c = self
            .canaries
            .get(id as usize)
            .ok_or(CanaryError::UnknownCanary)?;
        if c.status != CanaryStatus::Armed {
            return Err(CanaryError::AlreadyPaid);
        }
        let valid = match &c.placement {
            CanaryPlacement::OnMethalox => {
                verify_canary_claim(c.curve, &c.public_key, claimant, proof)
            }
            CanaryPlacement::ExternalChain { chain_id } => external
                .ok_or(CanaryError::NoVerifierForPlacement)?
                .verify_final_spend(chain_id, &c.public_key, claimant, proof),
        };
        if !valid {
            return Err(CanaryError::InvalidProof);
        }
        let c = self.canary_mut(id)?;
        let amount = c.bounty;
        c.status = CanaryStatus::Paid {
            claimant: claimant.to_string(),
            amount,
            at_ts: now_ts,
        };
        self.events.push(CanaryEvent::Paid {
            id,
            claimant: claimant.to_string(),
            amount,
            at_ts: now_ts,
        });
        if self.mode == SafetyMode::Normal {
            self.mode = SafetyMode::Active {
                since_ts: now_ts,
                tripped_by: id,
            };
            self.events.push(CanaryEvent::SafetyModeEntered {
                tripped_by: id,
                at_ts: now_ts,
            });
        } else {
            // a further trip while already in safety mode is logged; a pending exit is cancelled
            if let SafetyMode::ExitPending {
                since_ts,
                tripped_by,
                ..
            } = self.mode
            {
                self.mode = SafetyMode::Active {
                    since_ts,
                    tripped_by,
                };
            }
            self.events
                .push(CanaryEvent::FurtherTrip { id, at_ts: now_ts });
        }
        Ok((claimant.to_string(), amount))
    }

    fn active_trip(&self) -> Result<(u64, u32), CanaryError> {
        match self.mode {
            SafetyMode::Active {
                since_ts,
                tripped_by,
            } => Ok((since_ts, tripped_by)),
            SafetyMode::ExitPending { .. } => Err(CanaryError::ExitAlreadyPending),
            SafetyMode::Normal => Err(CanaryError::NotInSafetyMode),
        }
    }

    /// Record the exit: the founder and one witness, each with ML-DSA-44 and SLH-DSA over
    /// exit_signing_bytes. Starts the public wait.
    pub fn sign_exit(
        &mut self,
        keys: &MajorActionKeys,
        sigs: &ExitSignatures<'_>,
        now_ts: u64,
    ) -> Result<(), CanaryError> {
        let (since_ts, tripped_by) = self.active_trip()?;
        let bytes = exit_signing_bytes(tripped_by, since_ts);
        verify_major_action_signer(
            MajorAction::CanarySafetyModeExit,
            &bytes,
            &DualSignature {
                mldsa_public_key: &keys.founder_mldsa,
                mldsa_signature: sigs.founder_mldsa,
                slh_public_key: &keys.founder_slh,
                slh_signature: sigs.founder_slh,
            },
        )
        .map_err(|_| CanaryError::BadFounderSignature)?;
        let witness = sigs.witness;
        let (wm, ws) = match witness {
            Witness::Enoch => (&keys.enoch_mldsa, &keys.enoch_slh),
            Witness::Elijah => (&keys.elijah_mldsa, &keys.elijah_slh),
        };
        verify_major_action_signer(
            MajorAction::CanarySafetyModeExit,
            &bytes,
            &DualSignature {
                mldsa_public_key: wm,
                mldsa_signature: sigs.witness_mldsa,
                slh_public_key: ws,
                slh_signature: sigs.witness_slh,
            },
        )
        .map_err(|_| CanaryError::BadWitnessSignature)?;
        self.mode = SafetyMode::ExitPending {
            since_ts,
            tripped_by,
            exit_signed_ts: now_ts,
            witness,
        };
        self.events.push(CanaryEvent::ExitSigned {
            witness,
            at_ts: now_ts,
        });
        Ok(())
    }

    /// Anyone may object during the wait; objections are logged.
    pub fn object(&mut self, text: &str, now_ts: u64) -> Result<(), CanaryError> {
        if !matches!(self.mode, SafetyMode::ExitPending { .. }) {
            return Err(CanaryError::NoPendingExit);
        }
        self.events.push(CanaryEvent::Objection {
            text: text.to_string(),
            at_ts: now_ts,
        });
        Ok(())
    }

    /// The founder key withdraws a pending exit (ML-DSA-44 signature over the withdraw bytes).
    pub fn withdraw_exit(
        &mut self,
        keys: &MajorActionKeys,
        founder_mldsa_sig: &[u8],
        now_ts: u64,
    ) -> Result<(), CanaryError> {
        let SafetyMode::ExitPending {
            since_ts,
            tripped_by,
            ..
        } = self.mode
        else {
            return Err(CanaryError::NoPendingExit);
        };
        if !mldsa44::verify_raw(
            &keys.founder_mldsa,
            &exit_withdraw_signing_bytes(tripped_by, since_ts),
            founder_mldsa_sig,
        ) {
            return Err(CanaryError::BadFounderSignature);
        }
        self.mode = SafetyMode::Active {
            since_ts,
            tripped_by,
        };
        self.events
            .push(CanaryEvent::ExitWithdrawn { at_ts: now_ts });
        Ok(())
    }

    /// End safety mode in the first block at or past the end of the wait, if not withdrawn.
    pub fn finalize_exit(&mut self, now_ts: u64) -> Result<(), CanaryError> {
        let SafetyMode::ExitPending { exit_signed_ts, .. } = self.mode else {
            return Err(CanaryError::NoPendingExit);
        };
        let ends_ts = exit_signed_ts.saturating_add(PROPOSED_SAFETY_EXIT_WAIT_SECS);
        if now_ts < ends_ts {
            return Err(CanaryError::WaitNotOver { ends_ts });
        }
        self.mode = SafetyMode::Normal;
        self.events
            .push(CanaryEvent::SafetyModeEnded { at_ts: now_ts });
        Ok(())
    }

    /// Re-arm a fresh canary (next generation) for a curve whose canary was paid, from a reserved
    /// bounty, only after safety mode has ended ("after the fix is in"). Who authorizes the re-arm
    /// is [OPEN]; the caller's founder-action rule decides that.
    pub fn rearm(
        &mut self,
        curve: CanaryCurve,
        placement: CanaryPlacement,
    ) -> Result<u32, CanaryError> {
        if self.in_safety_mode() {
            return Err(CanaryError::StillInSafetyMode);
        }
        let of_curve: Vec<&Canary> = self.canaries.iter().filter(|c| c.curve == curve).collect();
        if of_curve.is_empty() || of_curve.iter().any(|c| c.status == CanaryStatus::Armed) {
            return Err(CanaryError::NothingToRearm);
        }
        if self.reserve.is_empty() {
            return Err(CanaryError::NoReserveLeft);
        }
        let generation = of_curve
            .iter()
            .map(|c| c.generation)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(CanaryError::Overflow)?;
        let bounty = self.reserve.remove(0);
        let pk = derive_canary_public_key(curve, &self.seed, generation);
        self.push_canary(curve, generation, pk, placement, bounty);
        Ok(self.canaries.len() as u32 - 1)
    }

    /// Transaction policy in safety mode by account scheme tag (0x01 ML-DSA-44, 0x02 secp256k1
    /// only, 0x03 dual). refuse_dual is the [OPEN] choice; the spec's default keeps dual valid.
    pub fn scheme_allowed(&self, scheme_tag: u8, refuse_dual: bool) -> bool {
        if !self.in_safety_mode() {
            return true;
        }
        match scheme_tag {
            0x01 => true,
            0x03 => !refuse_dual,
            _ => false,
        }
    }

    /// Lamp evidence that rests on a classical signature of a broken curve is not a VALID stamp.
    pub fn lamp_evidence_accepted(&self, curve: CanaryCurve) -> bool {
        !self.in_safety_mode()
            || !self
                .canaries
                .iter()
                .any(|c| c.curve == curve && matches!(c.status, CanaryStatus::Paid { .. }))
    }

    #[cfg(test)]
    fn replace_key_for_test(&mut self, id: u32, public_key: Vec<u8>) {
        self.canaries[id as usize].public_key = public_key;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use methalox_crypto::canary::{claim_message, PROPOSED_CANARY_SEED};
    use methalox_crypto::slhdsa::{slh_message, MAJOR_ACTION_SLH_CONTEXT};
    use slh_dsa::{Sha2_192s, SigningKey};
    use std::sync::OnceLock;

    const T: u64 = 2_000_000_000;

    /// TEST ONLY stand-in canary keys (a real canary has no private key).
    fn test_secp() -> (secp256k1::SecretKey, Vec<u8>) {
        let sk = secp256k1::SecretKey::from_slice(&[0x42; 32]).unwrap();
        let pk = secp256k1::PublicKey::from_secret_key(secp256k1::SECP256K1, &sk)
            .serialize()
            .to_vec();
        (sk, pk)
    }

    fn secp_claim(sk: &secp256k1::SecretKey, pk: &[u8], who: &str) -> Vec<u8> {
        use sha2::Digest;
        let d: [u8; 32] =
            sha2::Sha256::digest(claim_message(CanaryCurve::Secp256k1, pk, who)).into();
        secp256k1::SECP256K1
            .sign_ecdsa(&secp256k1::Message::from_digest(d), sk)
            .serialize_compact()
            .to_vec()
    }

    fn tripped() -> CanaryEscrow {
        let mut e = CanaryEscrow::arm_initial(PROPOSED_CANARY_SEED, CanaryPlacement::OnMethalox);
        let (sk, pk) = test_secp();
        e.replace_key_for_test(0, pk.clone());
        e.claim(0, "alice", &secp_claim(&sk, &pk, "alice"), None, T)
            .unwrap();
        e
    }

    struct Signers {
        keys: MajorActionKeys,
        founder_ml: mldsa44::SecretKey,
        f_ml_sig: Vec<u8>,
        f_slh_sig: Vec<u8>,
        e_ml_sig: Vec<u8>,
        e_slh_sig: Vec<u8>,
    }

    /// TEST ONLY founder and witness keys, signing the exit for canary 0 tripped at T.
    fn signers() -> &'static Signers {
        static S: OnceLock<Signers> = OnceLock::new();
        S.get_or_init(|| {
            let (fpk, fsk) = mldsa44::keypair();
            let (epk, esk) = mldsa44::keypair();
            let (lpk, _lsk) = mldsa44::keypair();
            let fslh = SigningKey::<Sha2_192s>::slh_keygen_internal(
                b"TEST-ONLY-founder-slh-01",
                b"TEST-ONLY-founder-prf-01",
                b"TEST-ONLY-founder-pks-01",
            );
            let eslh = SigningKey::<Sha2_192s>::slh_keygen_internal(
                b"TEST-ONLY-enoch-slh-0001",
                b"TEST-ONLY-enoch-prf-0001",
                b"TEST-ONLY-enoch-pks-0001",
            );
            let bytes = exit_signing_bytes(0, T);
            let m = slh_message(MajorAction::CanarySafetyModeExit, &bytes);
            Signers {
                keys: MajorActionKeys {
                    founder_mldsa: fpk.as_bytes().to_vec(),
                    founder_slh: fslh.as_ref().to_vec(),
                    enoch_mldsa: epk.as_bytes().to_vec(),
                    enoch_slh: eslh.as_ref().to_vec(),
                    elijah_mldsa: lpk.as_bytes().to_vec(),
                    elijah_slh: vec![0u8; 48],
                },
                f_ml_sig: mldsa44::detached_sign(&bytes, &fsk).as_bytes().to_vec(),
                f_slh_sig: fslh
                    .try_sign_with_context(&m, MAJOR_ACTION_SLH_CONTEXT, None)
                    .unwrap()
                    .to_vec(),
                e_ml_sig: mldsa44::detached_sign(&bytes, &esk).as_bytes().to_vec(),
                e_slh_sig: eslh
                    .try_sign_with_context(&m, MAJOR_ACTION_SLH_CONTEXT, None)
                    .unwrap()
                    .to_vec(),
                founder_ml: fsk,
            }
        })
    }

    fn sign_exit(e: &mut CanaryEscrow, now: u64) -> Result<(), CanaryError> {
        let s = signers();
        let sigs = ExitSignatures {
            founder_mldsa: &s.f_ml_sig,
            founder_slh: &s.f_slh_sig,
            witness: Witness::Enoch,
            witness_mldsa: &s.e_ml_sig,
            witness_slh: &s.e_slh_sig,
        };
        e.sign_exit(&s.keys, &sigs, now)
    }

    #[test]
    fn two_armed_two_in_reserve_25m_each() {
        let e = CanaryEscrow::arm_initial(PROPOSED_CANARY_SEED, CanaryPlacement::OnMethalox);
        assert_eq!(e.canaries().len(), 2);
        assert_eq!(e.canaries()[0].curve, CanaryCurve::Secp256k1);
        assert_eq!(e.canaries()[1].curve, CanaryCurve::Ed25519);
        assert!(e
            .canaries()
            .iter()
            .all(|c| c.bounty == 25_000_000 && c.status == CanaryStatus::Armed));
        assert_eq!(e.reserve(), &[25_000_000, 25_000_000]);
        assert_eq!(CanaryEscrow::initial_funding(), 100_000_000);
        assert_eq!(
            e.canaries()[0].public_key,
            derive_canary_public_key(CanaryCurve::Secp256k1, PROPOSED_CANARY_SEED, 0)
        );
        assert!(!e.in_safety_mode());
    }

    #[test]
    fn escrow_can_be_topped_up() {
        let mut e = CanaryEscrow::arm_initial(PROPOSED_CANARY_SEED, CanaryPlacement::OnMethalox);
        e.top_up(1, 5_000_000).unwrap();
        assert_eq!(e.canaries()[1].bounty, 30_000_000);
        e.top_up_reserve(1).unwrap();
        assert_eq!(e.reserve()[0], 25_000_001);
        assert_eq!(e.top_up(9, 1), Err(CanaryError::UnknownCanary));
        assert_eq!(e.top_up(0, u64::MAX), Err(CanaryError::Overflow));
    }

    #[test]
    fn valid_claim_pays_once_and_trips_safety_mode() {
        let mut e = CanaryEscrow::arm_initial(PROPOSED_CANARY_SEED, CanaryPlacement::OnMethalox);
        let (sk, pk) = test_secp();
        e.replace_key_for_test(0, pk.clone());
        assert_eq!(
            e.claim(0, "mallory", &secp_claim(&sk, &pk, "alice"), None, T),
            Err(CanaryError::InvalidProof)
        );
        assert!(!e.in_safety_mode());
        assert_eq!(
            e.claim(0, "alice", &secp_claim(&sk, &pk, "alice"), None, T),
            Ok(("alice".to_string(), 25_000_000))
        );
        assert_eq!(
            e.mode(),
            &SafetyMode::Active {
                since_ts: T,
                tripped_by: 0
            }
        );
        assert_eq!(
            e.claim(0, "alice", &secp_claim(&sk, &pk, "alice"), None, T + 1),
            Err(CanaryError::AlreadyPaid)
        );
        assert_eq!(e.top_up(0, 1), Err(CanaryError::AlreadyPaid));
        assert!(e
            .events()
            .iter()
            .any(|ev| matches!(ev, CanaryEvent::SafetyModeEntered { tripped_by: 0, .. })));
    }

    #[test]
    fn real_canary_has_no_known_key_so_garbage_claims_fail() {
        let mut e = CanaryEscrow::arm_initial(PROPOSED_CANARY_SEED, CanaryPlacement::OnMethalox);
        assert_eq!(
            e.claim(0, "alice", &[1u8; 64], None, T),
            Err(CanaryError::InvalidProof)
        );
        assert_eq!(
            e.claim(1, "alice", &[1u8; 64], None, T),
            Err(CanaryError::InvalidProof)
        );
    }

    struct FakeChain;
    impl ExternalSpendVerifier for FakeChain {
        fn verify_final_spend(&self, chain_id: &str, _pk: &[u8], who: &str, proof: &[u8]) -> bool {
            chain_id == "bitcoin" && who == "bob" && proof == b"final-spend-proof"
        }
    }

    #[test]
    fn external_placement_uses_the_inclusion_proof_verifier() {
        let mut e = CanaryEscrow::arm_initial(
            PROPOSED_CANARY_SEED,
            CanaryPlacement::ExternalChain {
                chain_id: "bitcoin".into(),
            },
        );
        assert_eq!(
            e.claim(0, "bob", b"final-spend-proof", None, T),
            Err(CanaryError::NoVerifierForPlacement)
        );
        assert_eq!(
            e.claim(0, "bob", b"seen-not-final", Some(&FakeChain), T),
            Err(CanaryError::InvalidProof)
        );
        assert!(e
            .claim(0, "bob", b"final-spend-proof", Some(&FakeChain), T)
            .is_ok());
        assert!(e.in_safety_mode());
    }

    #[test]
    fn safety_mode_refuses_secp_only_keeps_mldsa_and_dual_by_default() {
        let e = tripped();
        assert!(e.scheme_allowed(0x01, false));
        assert!(!e.scheme_allowed(0x02, false));
        assert!(e.scheme_allowed(0x03, false));
        assert!(!e.scheme_allowed(0x03, true)); // the [OPEN] alternative
        assert!(!e.lamp_evidence_accepted(CanaryCurve::Secp256k1));
        assert!(e.lamp_evidence_accepted(CanaryCurve::Ed25519));
        let n = CanaryEscrow::arm_initial(PROPOSED_CANARY_SEED, CanaryPlacement::OnMethalox);
        assert!(n.scheme_allowed(0x02, true));
    }

    #[test]
    fn exit_needs_founder_and_witness_each_with_both_signatures() {
        let s = signers();
        let mut e = tripped();
        assert_eq!(
            e.sign_exit(
                &s.keys,
                &ExitSignatures {
                    founder_mldsa: &s.f_ml_sig,
                    founder_slh: &[],
                    witness: Witness::Enoch,
                    witness_mldsa: &s.e_ml_sig,
                    witness_slh: &s.e_slh_sig
                },
                T
            ),
            Err(CanaryError::BadFounderSignature)
        );
        assert_eq!(
            e.sign_exit(
                &s.keys,
                &ExitSignatures {
                    founder_mldsa: &s.f_ml_sig,
                    founder_slh: &s.f_slh_sig,
                    witness: Witness::Enoch,
                    witness_mldsa: &s.e_ml_sig,
                    witness_slh: &[]
                },
                T
            ),
            Err(CanaryError::BadWitnessSignature)
        );
        assert_eq!(
            e.sign_exit(
                &s.keys,
                &ExitSignatures {
                    founder_mldsa: &s.f_ml_sig,
                    founder_slh: &s.f_slh_sig,
                    witness: Witness::Elijah,
                    witness_mldsa: &s.e_ml_sig,
                    witness_slh: &s.e_slh_sig
                },
                T
            ),
            Err(CanaryError::BadWitnessSignature)
        );
        // founder signing twice is not a witness
        assert_eq!(
            e.sign_exit(
                &s.keys,
                &ExitSignatures {
                    founder_mldsa: &s.f_ml_sig,
                    founder_slh: &s.f_slh_sig,
                    witness: Witness::Enoch,
                    witness_mldsa: &s.f_ml_sig,
                    witness_slh: &s.f_slh_sig
                },
                T
            ),
            Err(CanaryError::BadWitnessSignature)
        );
        assert!(e.in_safety_mode() && matches!(e.mode(), SafetyMode::Active { .. }));
        sign_exit(&mut e, T + 10).unwrap();
        assert!(matches!(
            e.mode(),
            SafetyMode::ExitPending {
                witness: Witness::Enoch,
                ..
            }
        ));
    }

    #[test]
    fn exit_waits_14_days_then_ends() {
        let mut e = tripped();
        assert_eq!(e.finalize_exit(T), Err(CanaryError::NoPendingExit));
        sign_exit(&mut e, T + 10).unwrap();
        e.object("trigger looks false", T + 20).unwrap();
        let end = T + 10 + PROPOSED_SAFETY_EXIT_WAIT_SECS;
        assert_eq!(
            e.finalize_exit(end - 1),
            Err(CanaryError::WaitNotOver { ends_ts: end })
        );
        assert!(e.in_safety_mode());
        e.finalize_exit(end).unwrap();
        assert_eq!(e.mode(), &SafetyMode::Normal);
        assert_eq!(PROPOSED_SAFETY_EXIT_WAIT_SECS, 14 * 86_400);
    }

    #[test]
    fn founder_can_withdraw_the_exit() {
        let s = signers();
        let mut e = tripped();
        sign_exit(&mut e, T + 10).unwrap();
        assert_eq!(
            e.withdraw_exit(&s.keys, &[0u8; 2420], T + 11),
            Err(CanaryError::BadFounderSignature)
        );
        let w = mldsa44::detached_sign(&exit_withdraw_signing_bytes(0, T), &s.founder_ml);
        e.withdraw_exit(&s.keys, w.as_bytes(), T + 11).unwrap();
        assert!(matches!(e.mode(), SafetyMode::Active { .. }));
        assert_eq!(
            e.finalize_exit(T + 10 + PROPOSED_SAFETY_EXIT_WAIT_SECS),
            Err(CanaryError::NoPendingExit)
        );
    }

    #[test]
    fn further_trip_cancels_a_pending_exit_and_is_logged() {
        let mut e = tripped();
        sign_exit(&mut e, T + 10).unwrap();
        let ek = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]); // TEST ONLY
        let epk = ek.verifying_key().to_bytes().to_vec();
        e.replace_key_for_test(1, epk.clone());
        use ed25519_dalek::Signer;
        let sig = ek
            .sign(&claim_message(CanaryCurve::Ed25519, &epk, "carol"))
            .to_bytes();
        e.claim(1, "carol", &sig, None, T + 50).unwrap();
        assert_eq!(
            e.mode(),
            &SafetyMode::Active {
                since_ts: T,
                tripped_by: 0
            }
        );
        assert!(e
            .events()
            .iter()
            .any(|ev| matches!(ev, CanaryEvent::FurtherTrip { id: 1, .. })));
    }

    #[test]
    fn rearm_uses_reserve_only_after_safety_mode_ends() {
        let mut e = tripped();
        assert_eq!(
            e.rearm(CanaryCurve::Secp256k1, CanaryPlacement::OnMethalox),
            Err(CanaryError::StillInSafetyMode)
        );
        sign_exit(&mut e, T + 10).unwrap();
        e.finalize_exit(T + 10 + PROPOSED_SAFETY_EXIT_WAIT_SECS)
            .unwrap();
        assert_eq!(
            e.rearm(CanaryCurve::Ed25519, CanaryPlacement::OnMethalox),
            Err(CanaryError::NothingToRearm)
        );
        let id = e
            .rearm(CanaryCurve::Secp256k1, CanaryPlacement::OnMethalox)
            .unwrap();
        let c = &e.canaries()[id as usize];
        assert_eq!((c.generation, c.bounty), (1, 25_000_000));
        assert_eq!(
            c.public_key,
            derive_canary_public_key(CanaryCurve::Secp256k1, PROPOSED_CANARY_SEED, 1)
        );
        assert_eq!(e.reserve(), &[25_000_000]);
        assert_eq!(
            e.rearm(CanaryCurve::Secp256k1, CanaryPlacement::OnMethalox),
            Err(CanaryError::NothingToRearm)
        );
    }
}

// יְהֹוָה יִרְאֶה
