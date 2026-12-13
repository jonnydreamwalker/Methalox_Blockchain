// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! A software reference device (feature "emulator"). It does what a real device must do, in the
//! order a real device must do it: parse the request strictly, re-derive what to show from the
//! bytes it will sign, ask the user, then sign. It exists so the wallet flow and the spec can be
//! tested end to end; it is not a product and offers no protection a device would.
//!
//! Keys are generated in memory when the emulator is created and are never written anywhere.
//! The secret keys live inside methalox-crypto's opaque signing handles.

use crate::consts::*;
use crate::device::{
    Algorithm, Attestation, DeviceCapabilities, DevicePublicKeys, FirmwareVersion, HardwareSigner,
};
use crate::envelope::{
    hash_request_bytes, KeyReference, RefusalReason, SignedResponse, SigningRequest,
    SigningResponse,
};
use crate::error::DeviceError;
use crate::summary::DisplaySummary;
use methalox_crypto::slhdsa::{MajorAction, SlhDsaSigner, SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES};
use methalox_crypto::{mldsa44, MlDsaSigner, SigningScheme};
use sha2::{Digest, Sha256};

/// Attestation format id reserved for this emulator. A real scheme must never use it.
pub const ATTESTATION_FORMAT_TEST_EMULATOR: u16 = 0xFFFF;

/// What the emulated user does when shown a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmPolicy {
    Approve,
    Decline,
}

/// What the emulated screen showed for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmPrompt {
    pub summary: DisplaySummary,
    pub major_action: Option<MajorAction>,
}

#[derive(Debug, Clone)]
pub struct EmulatorConfig {
    /// Hold an SLH-DSA-SHA2-192s key and advertise it.
    pub with_slh_dsa: bool,
    pub confirm: ConfirmPolicy,
    pub max_message_bytes: u32,
    pub firmware_version: FirmwareVersion,
    /// The key reference this device answers to.
    pub key_ref: KeyReference,
    /// Advertise an envelope version other than ours (tests the version check).
    pub envelope_version: u8,
}

impl Default for EmulatorConfig {
    fn default() -> Self {
        EmulatorConfig {
            with_slh_dsa: true,
            confirm: ConfirmPolicy::Approve,
            max_message_bytes: MAX_REQUEST_BYTES as u32,
            firmware_version: FirmwareVersion {
                major: 0,
                minor: 0,
                patch: 1,
            },
            key_ref: KeyReference::default_key(),
            envelope_version: ENVELOPE_VERSION,
        }
    }
}

pub struct EmulatedDevice {
    config: EmulatorConfig,
    mldsa_pk: mldsa44::PublicKey,
    mldsa: MlDsaSigner,
    slh: Option<([u8; SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES], SlhDsaSigner)>,
    displayed: Vec<ConfirmPrompt>,
    attest: bool,
}

impl EmulatedDevice {
    /// A new device with freshly generated in-memory keys.
    pub fn new(config: EmulatorConfig) -> Self {
        let (mldsa_pk, mldsa) = MlDsaSigner::generate();
        let slh = config.with_slh_dsa.then(SlhDsaSigner::generate);
        EmulatedDevice {
            config,
            mldsa_pk,
            mldsa,
            slh,
            displayed: Vec::new(),
            attest: false,
        }
    }

    /// Answer attestation challenges (with the emulator's test-only statement).
    pub fn with_attestation(mut self) -> Self {
        self.attest = true;
        self
    }

    pub fn set_confirm(&mut self, policy: ConfirmPolicy) {
        self.config.confirm = policy;
    }

    /// Everything the emulated screen has shown, oldest first.
    pub fn displayed(&self) -> &[ConfirmPrompt] {
        &self.displayed
    }

    pub fn public_keys_now(&self) -> DevicePublicKeys {
        DevicePublicKeys {
            mldsa44: self.mldsa_pk,
            slh_dsa: self.slh.as_ref().map(|(pk, _)| *pk),
        }
    }

    /// The statement this emulator gives for a challenge: SHA-256 over a label, the challenge
    /// and the ML-DSA-44 public key. A test aid only; it proves nothing about any real device.
    pub fn test_attestation_statement(challenge: &[u8; 32], keys: &DevicePublicKeys) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(b"METHALOX-COLDSIGN-EMULATOR-ATTESTATION\0");
        h.update(challenge);
        h.update(keys.mldsa44.as_bytes());
        h.finalize().to_vec()
    }

    /// The firmware entry point: request bytes in, response bytes out. A request that is not a
    /// well-formed envelope is an error (no signature is ever made for it); a user decline or a
    /// capability gap is an ordinary refusal response bound to the request.
    pub fn handle_request(&mut self, request_bytes: &[u8]) -> Result<Vec<u8>, DeviceError> {
        if request_bytes.len() > self.config.max_message_bytes as usize {
            return Err(DeviceError::RequestTooLarge {
                max: self.config.max_message_bytes as usize,
                got: request_bytes.len(),
            });
        }
        let request = SigningRequest::parse(request_bytes).map_err(DeviceError::InvalidRequest)?;
        let request_hash = hash_request_bytes(request_bytes);
        let refuse = |reason| {
            Ok(SigningResponse::Refused {
                request_hash,
                reason,
            }
            .encode())
        };

        if request.key_ref() != &self.config.key_ref {
            return refuse(RefusalReason::KeyUnavailable);
        }
        let mut own_key = vec![SigningScheme::MlDsa44.tag()];
        own_key.extend_from_slice(self.mldsa_pk.as_bytes());
        if request.transaction().public_key != own_key {
            return refuse(RefusalReason::KeyUnavailable);
        }
        if request.required().needs_slh_dsa() && self.slh.is_none() {
            return refuse(RefusalReason::Unsupported);
        }

        // What is shown is derived from the signing bytes by SigningRequest::parse, never taken
        // on trust from the request's own summary fields.
        self.displayed.push(ConfirmPrompt {
            summary: request.summary().clone(),
            major_action: request.required().major_action(),
        });
        if self.config.confirm == ConfirmPolicy::Decline {
            return refuse(RefusalReason::UserDeclined);
        }

        // Hedged signing (fresh randomness per signature), the FIPS 204 default.
        let mldsa_signature = self.mldsa.sign(request.signing_bytes());
        let slh = match (request.required().major_action(), &self.slh) {
            (Some(action), Some((pk, signer))) => Some((
                pk.to_vec(),
                signer.sign_major_action(action, request.signing_bytes()),
            )),
            _ => None,
        };
        let signed = SignedResponse::new(
            request_hash,
            self.mldsa_pk.as_bytes().to_vec(),
            mldsa_signature,
            slh,
        )
        .map_err(DeviceError::InvalidResponse)?;
        Ok(SigningResponse::Signed(signed).encode())
    }
}

impl HardwareSigner for EmulatedDevice {
    fn capabilities(&mut self) -> Result<DeviceCapabilities, DeviceError> {
        let mut algorithms = vec![Algorithm::MlDsa44];
        if self.slh.is_some() {
            algorithms.push(Algorithm::SlhDsaSha2_192s);
        }
        Ok(DeviceCapabilities {
            firmware_version: self.config.firmware_version,
            envelope_version: self.config.envelope_version,
            algorithms,
            max_message_bytes: self.config.max_message_bytes,
        })
    }

    fn public_keys(&mut self, key_ref: &KeyReference) -> Result<DevicePublicKeys, DeviceError> {
        if key_ref != &self.config.key_ref {
            return Err(DeviceError::Refused(RefusalReason::KeyUnavailable));
        }
        Ok(self.public_keys_now())
    }

    /// Goes through the real wire format both ways, so the strict parsers are always exercised.
    fn sign(&mut self, request: &SigningRequest) -> Result<SigningResponse, DeviceError> {
        let out = self.handle_request(&request.encode())?;
        SigningResponse::parse(&out).map_err(DeviceError::InvalidResponse)
    }

    fn attest(
        &mut self,
        challenge: &[u8; 32],
        key_ref: &KeyReference,
    ) -> Result<Option<Attestation>, DeviceError> {
        if !self.attest {
            return Ok(None);
        }
        let keys = self.public_keys(key_ref)?;
        Ok(Some(Attestation {
            format: ATTESTATION_FORMAT_TEST_EMULATOR,
            statement: Self::test_attestation_statement(challenge, &keys),
        }))
    }
}

// יְהֹוָה יִרְאֶה
