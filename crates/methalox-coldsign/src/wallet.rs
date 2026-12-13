// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The wallet side of cold signing: build a request, hand it to any `HardwareSigner`, verify what
//! comes back, and assemble the final transaction. Nothing the device returns is trusted until it
//! has been checked here: the device's own report of its key, the binding to this request, and
//! every signature over the wallet's own copy of the bytes.
//!
//! Not wired into the node, the mempool or consensus. The result is an ordinary signed
//! `Transaction` that the existing submit path accepts.

use crate::consts::SIG_FLAG_MLDSA44;
use crate::device::{Algorithm, AttestationVerifier, DevicePublicKeys, HardwareSigner};
use crate::envelope::{KeyReference, RequiredSignatures, SigningRequest, SigningResponse};
use crate::error::ColdSignError;
use crate::ENVELOPE_VERSION;
use methalox_crypto::slhdsa::{
    verify_major_action_signer, DualSignature, MajorAction, SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES,
};
use methalox_crypto::{verify_account_signature, verify_tx_stateless, AccountKey, SigningScheme};
use methalox_env::InjectedRng;
use methalox_types::Transaction;
use rand::RngCore;

/// The second signature of a major action. The chain has no transaction kind that carries it
/// yet (spec 14.1 kinds are not built), so it travels beside the transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajorActionSignature {
    pub action: MajorAction,
    pub slh_public_key: [u8; SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES],
    pub slh_signature: Vec<u8>,
}

/// The result of a successful cold signing.
#[derive(Debug, Clone)]
pub struct ColdSigned {
    /// The transaction with its tagged ML-DSA-44 signature (scheme 0x01) filled in. Field order
    /// and the signing bytes are untouched.
    pub transaction: Transaction,
    /// Present exactly when the request was for a major action.
    pub major_action: Option<MajorActionSignature>,
}

/// Optional checks. The default asks for nothing beyond the signatures.
#[derive(Default)]
pub struct ColdSignOptions<'a> {
    /// When set, the device must return an attestation this verifier accepts.
    pub attestation: Option<&'a dyn AttestationVerifier>,
}

/// Build the request for `tx` (which must be unsigned and show everything on the device).
pub fn build_request(
    tx: &Transaction,
    key_ref: &KeyReference,
    required: RequiredSignatures,
) -> Result<SigningRequest, ColdSignError> {
    Ok(SigningRequest::new(tx, key_ref.clone(), required)?)
}

/// Sign `tx` on `device`. Steps, each of which can fail the whole call:
/// 1. capabilities: envelope version, ML-DSA-44, SLH-DSA when required, request size;
/// 2. the device's key must be the transaction's sender key (and so its address);
/// 3. optional attestation;
/// 4. the device signs; a refusal is an error;
/// 5. the response must be bound to this request, carry the same key, and the exact signature set;
/// 6. every signature must verify over the wallet's own signing bytes;
/// 7. the assembled transaction must pass the node's stateless check.
pub fn cold_sign(
    tx: Transaction,
    key_ref: &KeyReference,
    required: RequiredSignatures,
    device: &mut dyn HardwareSigner,
    options: &ColdSignOptions<'_>,
) -> Result<ColdSigned, ColdSignError> {
    let request = build_request(&tx, key_ref, required)?;
    let request_bytes = request.encode();

    let caps = device.capabilities()?;
    if caps.envelope_version != ENVELOPE_VERSION {
        return Err(ColdSignError::VersionMismatch {
            device: caps.envelope_version,
        });
    }
    if !caps.supports(Algorithm::MlDsa44) {
        return Err(ColdSignError::MissingCapability(Algorithm::MlDsa44));
    }
    if required.needs_slh_dsa() && !caps.supports_slh_dsa() {
        return Err(ColdSignError::MissingCapability(Algorithm::SlhDsaSha2_192s));
    }
    if request_bytes.len() > caps.max_message_bytes as usize {
        return Err(ColdSignError::Device(
            crate::error::DeviceError::RequestTooLarge {
                max: caps.max_message_bytes as usize,
                got: request_bytes.len(),
            },
        ));
    }

    let keys = device.public_keys(key_ref)?;
    if keys.account_public_key() != tx.public_key || keys.address() != tx.from {
        return Err(ColdSignError::DeviceKeyMismatch);
    }
    if required.needs_slh_dsa() && keys.slh_dsa.is_none() {
        return Err(ColdSignError::MissingCapability(Algorithm::SlhDsaSha2_192s));
    }

    if let Some(verifier) = options.attestation {
        check_attestation(device, key_ref, &keys, verifier)?;
    }

    let response = device.sign(&request)?;
    let signed = match response {
        SigningResponse::Refused {
            request_hash,
            reason,
        } => {
            if request_hash != request.request_hash() {
                return Err(ColdSignError::RequestHashMismatch);
            }
            return Err(ColdSignError::DeviceRefused(reason));
        }
        SigningResponse::Signed(s) => s,
    };
    if *signed.request_hash() != request.request_hash() {
        return Err(ColdSignError::RequestHashMismatch);
    }
    if signed.mldsa_public_key() != keys.mldsa44.as_bytes() {
        return Err(ColdSignError::ResponseKeyMismatch);
    }
    let signing_bytes = request.signing_bytes();

    // ML-DSA-44: tagged exactly as the chain expects (scheme 0x01 ‖ signature).
    let account_key = AccountKey::mldsa44(keys.mldsa44);
    let mut tagged = vec![SigningScheme::MlDsa44.tag()];
    tagged.extend_from_slice(signed.mldsa_signature());
    verify_account_signature(&account_key, &tagged, signing_bytes)
        .map_err(|_| ColdSignError::InvalidSignature(Algorithm::MlDsa44))?;
    debug_assert_eq!(SIG_FLAG_MLDSA44, 1);

    let major_action = match (required.major_action(), signed.slh_dsa(), keys.slh_dsa) {
        (None, None, _) => None,
        (Some(action), Some((slh_pk, slh_sig)), Some(device_slh_pk)) => {
            if slh_pk != device_slh_pk {
                return Err(ColdSignError::ResponseKeyMismatch);
            }
            verify_major_action_signer(
                action,
                signing_bytes,
                &DualSignature {
                    mldsa_public_key: keys.mldsa44.as_bytes(),
                    mldsa_signature: signed.mldsa_signature(),
                    slh_public_key: slh_pk,
                    slh_signature: slh_sig,
                },
            )
            .map_err(|e| match e {
                methalox_crypto::slhdsa::MajorActionError::InvalidSlhDsaSignature
                | methalox_crypto::slhdsa::MajorActionError::MissingSlhDsaSignature => {
                    ColdSignError::InvalidSignature(Algorithm::SlhDsaSha2_192s)
                }
                _ => ColdSignError::InvalidSignature(Algorithm::MlDsa44),
            })?;
            Some(MajorActionSignature {
                action,
                slh_public_key: device_slh_pk,
                slh_signature: slh_sig.to_vec(),
            })
        }
        _ => return Err(ColdSignError::SignatureSetMismatch),
    };

    let mut transaction = tx;
    transaction.signature = tagged;
    verify_tx_stateless(&transaction).map_err(ColdSignError::Assembly)?;
    Ok(ColdSigned {
        transaction,
        major_action,
    })
}

fn check_attestation(
    device: &mut dyn HardwareSigner,
    key_ref: &KeyReference,
    keys: &DevicePublicKeys,
    verifier: &dyn AttestationVerifier,
) -> Result<(), ColdSignError> {
    let mut challenge = [0u8; 32];
    InjectedRng.fill_bytes(&mut challenge);
    let attestation = device
        .attest(&challenge, key_ref)?
        .ok_or_else(|| ColdSignError::Attestation("device gave no attestation".into()))?;
    verifier
        .verify(&challenge, keys, &attestation)
        .map_err(ColdSignError::Attestation)
}

// יְהֹוָה יִרְאֶה
