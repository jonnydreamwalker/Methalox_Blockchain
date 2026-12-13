// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The signing request and signed response envelopes (version 1): canonical, deterministic,
//! strictly parsed. One valid byte string per message; anything else is an error.
//! Layout and rules: docs/HARDWARE_WALLET_SPEC.md.

use crate::codec::{Reader, Writer};
use crate::consts::*;
use crate::error::EnvelopeError;
use crate::summary::{validate_display_text, DisplayKind, DisplaySummary};
use methalox_crypto::slhdsa::{
    MajorAction, SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES, SLH_DSA_SHA2_192S_SIGNATURE_BYTES,
};
use methalox_crypto::{tx_signing_bytes, MLDSA44_PUBLIC_KEY_BYTES, MLDSA44_SIGNATURE_BYTES};
use methalox_types::{Transaction, CHAIN_ID};
use sha2::{Digest, Sha256};

/// Which device key a request is for. Opaque to the protocol: a device defines whether the bytes
/// are a slot number, a derivation path or something else. Empty means the device's default key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyReference(Vec<u8>);

impl KeyReference {
    pub fn new(bytes: Vec<u8>) -> Result<Self, EnvelopeError> {
        if bytes.len() > MAX_KEY_REF_BYTES {
            return Err(EnvelopeError::Oversize {
                field: "key reference",
                max: MAX_KEY_REF_BYTES,
                got: bytes.len(),
            });
        }
        Ok(KeyReference(bytes))
    }

    /// The device's default key.
    pub fn default_key() -> Self {
        KeyReference(Vec::new())
    }

    /// A key slot number, as 4 big-endian bytes.
    pub fn slot(slot: u32) -> Self {
        KeyReference(slot.to_be_bytes().to_vec())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The signatures a request asks for. ML-DSA-44 is always required; the second signature
/// family is added for a major action (spec 18.2) and names the action it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredSignatures {
    MlDsa44,
    MlDsa44AndSlhDsa(MajorAction),
}

impl RequiredSignatures {
    pub const fn flags(self) -> u8 {
        match self {
            RequiredSignatures::MlDsa44 => SIG_FLAG_MLDSA44,
            RequiredSignatures::MlDsa44AndSlhDsa(_) => SIG_FLAG_MLDSA44 | SIG_FLAG_SLHDSA192S,
        }
    }

    pub const fn major_action(self) -> Option<MajorAction> {
        match self {
            RequiredSignatures::MlDsa44 => None,
            RequiredSignatures::MlDsa44AndSlhDsa(a) => Some(a),
        }
    }

    pub const fn needs_slh_dsa(self) -> bool {
        self.major_action().is_some()
    }

    fn from_wire(flags: u8, action_tag: u8) -> Result<Self, EnvelopeError> {
        if flags & !SIG_FLAGS_KNOWN != 0 || flags & SIG_FLAG_MLDSA44 == 0 {
            return Err(EnvelopeError::InvalidField("signature flags"));
        }
        let wants_slh = flags & SIG_FLAG_SLHDSA192S != 0;
        match (wants_slh, action_tag) {
            (false, 0) => Ok(RequiredSignatures::MlDsa44),
            (true, tag) if tag != 0 => MajorAction::from_tag(tag)
                .map(RequiredSignatures::MlDsa44AndSlhDsa)
                .ok_or(EnvelopeError::UnknownMajorAction(tag)),
            _ => Err(EnvelopeError::InvalidField(
                "major action does not match signature flags",
            )),
        }
    }
}

/// A request to sign one transaction. Only ever holds a consistent set of fields: the summary
/// is derived from the signing bytes, and the signing bytes are the exact ones the chain verifies.
#[derive(Debug, Clone)]
pub struct SigningRequest {
    key_ref: KeyReference,
    required: RequiredSignatures,
    summary: DisplaySummary,
    signing_bytes: Vec<u8>,
    transaction: Transaction,
}

/// Two requests are equal when their canonical wire bytes are (Transaction has no PartialEq).
impl PartialEq for SigningRequest {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode()
    }
}
impl Eq for SigningRequest {}

impl SigningRequest {
    /// Build the request for an unsigned transaction.
    pub fn new(
        transaction: &Transaction,
        key_ref: KeyReference,
        required: RequiredSignatures,
    ) -> Result<Self, EnvelopeError> {
        let signing_bytes = tx_signing_bytes(CHAIN_ID, transaction)
            .map_err(|_| EnvelopeError::SigningBytes("transaction does not serialize"))?;
        if signing_bytes.len() > MAX_SIGNING_BYTES {
            return Err(EnvelopeError::Oversize {
                field: "signing bytes",
                max: MAX_SIGNING_BYTES,
                got: signing_bytes.len(),
            });
        }
        let summary = DisplaySummary::from_transaction(transaction)?;
        Ok(SigningRequest {
            key_ref,
            required,
            summary,
            signing_bytes,
            transaction: transaction.clone(),
        })
    }

    pub fn key_ref(&self) -> &KeyReference {
        &self.key_ref
    }
    pub fn required(&self) -> RequiredSignatures {
        self.required
    }
    pub fn summary(&self) -> &DisplaySummary {
        &self.summary
    }
    /// The bytes ML-DSA-44 signs (and, for a major action, SLH-DSA signs after the action tag).
    pub fn signing_bytes(&self) -> &[u8] {
        &self.signing_bytes
    }
    /// The unsigned transaction the signing bytes encode.
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    /// Canonical wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&ENVELOPE_MAGIC);
        w.u8(MSG_TYPE_REQUEST);
        w.u8(ENVELOPE_VERSION);
        w.bytes_u8(CHAIN_ID.as_bytes());
        w.bytes_u8(self.key_ref.as_bytes());
        w.u8(self.required.flags());
        w.u8(self.required.major_action().map_or(0, |a| a.tag()));
        w.u8(self.summary.kind.code());
        w.u64(self.summary.amount);
        w.u64(self.summary.fee);
        w.bytes_u8(self.summary.from.as_bytes());
        w.bytes_u8(self.summary.to.as_bytes());
        w.bytes_u8(self.summary.asset.as_bytes());
        w.u32(self.signing_bytes.len() as u32);
        w.raw(&self.signing_bytes);
        w.finish()
    }

    /// Strict parse. Rejects: oversize input, wrong magic, type or version, another chain ID,
    /// inconsistent flags, a summary that differs from the one derived from the signing bytes,
    /// and trailing bytes. A parsed request re-encodes to exactly the input.
    pub fn parse(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(EnvelopeError::Oversize {
                field: "request",
                max: MAX_REQUEST_BYTES,
                got: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes);
        read_header(&mut r, MSG_TYPE_REQUEST)?;
        let chain_id = r.bytes_u8()?;
        if chain_id.len() > MAX_CHAIN_ID_BYTES || chain_id != CHAIN_ID.as_bytes() {
            return Err(EnvelopeError::WrongChainId);
        }
        let key_ref = KeyReference::new(r.bytes_u8()?.to_vec())?;
        let flags = r.u8()?;
        let action_tag = r.u8()?;
        let required = RequiredSignatures::from_wire(flags, action_tag)?;
        let kind = DisplayKind::from_code(r.u8()?)?;
        let amount = r.u64()?;
        let fee = r.u64()?;
        let from = read_text(&mut r, "from")?;
        let to = read_text(&mut r, "to")?;
        let asset = read_text(&mut r, "asset")?;
        let declared = r.u32()? as usize;
        if declared > MAX_SIGNING_BYTES {
            return Err(EnvelopeError::Oversize {
                field: "signing bytes",
                max: MAX_SIGNING_BYTES,
                got: declared,
            });
        }
        let signing_bytes = r.take(declared)?.to_vec();
        r.finish()?;

        let claimed = DisplaySummary {
            kind,
            amount,
            fee,
            from,
            to,
            asset,
        };
        let (derived, transaction) = DisplaySummary::from_signing_bytes(&signing_bytes)?;
        if claimed.kind != derived.kind {
            return Err(EnvelopeError::SummaryMismatch("kind"));
        }
        if claimed.amount != derived.amount {
            return Err(EnvelopeError::SummaryMismatch("amount"));
        }
        if claimed.fee != derived.fee {
            return Err(EnvelopeError::SummaryMismatch("fee"));
        }
        if claimed.from != derived.from {
            return Err(EnvelopeError::SummaryMismatch("from"));
        }
        if claimed.to != derived.to {
            return Err(EnvelopeError::SummaryMismatch("to"));
        }
        if claimed.asset != derived.asset {
            return Err(EnvelopeError::SummaryMismatch("asset"));
        }
        Ok(SigningRequest {
            key_ref,
            required,
            summary: derived,
            signing_bytes,
            transaction,
        })
    }

    /// SHA-256(REQUEST_HASH_DOMAIN ‖ encoded request): what a response is bound to.
    pub fn request_hash(&self) -> [u8; REQUEST_HASH_BYTES] {
        hash_request_bytes(&self.encode())
    }
}

/// The request hash of already-encoded request bytes.
pub fn hash_request_bytes(encoded: &[u8]) -> [u8; REQUEST_HASH_BYTES] {
    let mut h = Sha256::new();
    h.update(REQUEST_HASH_DOMAIN);
    h.update(encoded);
    h.finalize().into()
}

fn read_header(r: &mut Reader<'_>, expected_type: u8) -> Result<(), EnvelopeError> {
    if r.take(ENVELOPE_MAGIC.len())? != ENVELOPE_MAGIC {
        return Err(EnvelopeError::BadMagic);
    }
    let msg_type = r.u8()?;
    if msg_type != expected_type {
        return Err(EnvelopeError::WrongMessageType {
            expected: expected_type,
            got: msg_type,
        });
    }
    let version = r.u8()?;
    if version != ENVELOPE_VERSION {
        return Err(EnvelopeError::UnsupportedVersion(version));
    }
    Ok(())
}

fn read_text(r: &mut Reader<'_>, field: &'static str) -> Result<String, EnvelopeError> {
    let raw = r.bytes_u8()?;
    let text = std::str::from_utf8(raw).map_err(|_| EnvelopeError::InvalidDisplayText(field))?;
    validate_display_text(field, text)?;
    Ok(text.to_string())
}

/// Why a device declined to sign. The wire code is the response status byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalReason {
    /// The user rejected the transaction on the device.
    UserDeclined,
    /// The device cannot do something the request needs (for example SLH-DSA).
    Unsupported,
    /// The referenced key is not on this device, or is not the transaction sender's key.
    KeyUnavailable,
    /// The device is locked or busy.
    Busy,
    /// The device's own policy forbids this transaction.
    PolicyRejected,
}

impl RefusalReason {
    pub const fn code(self) -> u8 {
        match self {
            RefusalReason::UserDeclined => 1,
            RefusalReason::Unsupported => 2,
            RefusalReason::KeyUnavailable => 3,
            RefusalReason::Busy => 4,
            RefusalReason::PolicyRejected => 5,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(RefusalReason::UserDeclined),
            2 => Some(RefusalReason::Unsupported),
            3 => Some(RefusalReason::KeyUnavailable),
            4 => Some(RefusalReason::Busy),
            5 => Some(RefusalReason::PolicyRejected),
            _ => None,
        }
    }
}

/// Response status byte for a signed response.
pub const STATUS_SIGNED: u8 = 0;

/// The signatures a device returns, with the key that made them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedResponse {
    request_hash: [u8; REQUEST_HASH_BYTES],
    mldsa_public_key: Vec<u8>,
    mldsa_signature: Vec<u8>,
    slh: Option<(Vec<u8>, Vec<u8>)>,
}

impl SignedResponse {
    /// Lengths are checked here, so a held response always has the exact sizes.
    pub fn new(
        request_hash: [u8; REQUEST_HASH_BYTES],
        mldsa_public_key: Vec<u8>,
        mldsa_signature: Vec<u8>,
        slh: Option<(Vec<u8>, Vec<u8>)>,
    ) -> Result<Self, EnvelopeError> {
        if mldsa_public_key.len() != MLDSA44_PUBLIC_KEY_BYTES {
            return Err(EnvelopeError::InvalidField("ML-DSA-44 public key length"));
        }
        if mldsa_signature.len() != MLDSA44_SIGNATURE_BYTES {
            return Err(EnvelopeError::InvalidField("ML-DSA-44 signature length"));
        }
        if let Some((pk, sig)) = &slh {
            if pk.len() != SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES
                || sig.len() != SLH_DSA_SHA2_192S_SIGNATURE_BYTES
            {
                return Err(EnvelopeError::InvalidField(
                    "SLH-DSA key or signature length",
                ));
            }
        }
        Ok(SignedResponse {
            request_hash,
            mldsa_public_key,
            mldsa_signature,
            slh,
        })
    }

    pub fn request_hash(&self) -> &[u8; REQUEST_HASH_BYTES] {
        &self.request_hash
    }
    pub fn mldsa_public_key(&self) -> &[u8] {
        &self.mldsa_public_key
    }
    pub fn mldsa_signature(&self) -> &[u8] {
        &self.mldsa_signature
    }
    /// SLH-DSA public key and signature, when the response carries them.
    pub fn slh_dsa(&self) -> Option<(&[u8], &[u8])> {
        self.slh.as_ref().map(|(k, s)| (k.as_slice(), s.as_slice()))
    }
}

/// A device's answer to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningResponse {
    Signed(SignedResponse),
    Refused {
        request_hash: [u8; REQUEST_HASH_BYTES],
        reason: RefusalReason,
    },
}

impl SigningResponse {
    pub fn request_hash(&self) -> &[u8; REQUEST_HASH_BYTES] {
        match self {
            SigningResponse::Signed(s) => s.request_hash(),
            SigningResponse::Refused { request_hash, .. } => request_hash,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&ENVELOPE_MAGIC);
        w.u8(MSG_TYPE_RESPONSE);
        w.u8(ENVELOPE_VERSION);
        w.raw(self.request_hash());
        match self {
            SigningResponse::Refused { reason, .. } => w.u8(reason.code()),
            SigningResponse::Signed(s) => {
                w.u8(STATUS_SIGNED);
                let flags = if s.slh.is_some() {
                    SIG_FLAG_MLDSA44 | SIG_FLAG_SLHDSA192S
                } else {
                    SIG_FLAG_MLDSA44
                };
                w.u8(flags);
                w.raw(&s.mldsa_public_key);
                w.raw(&s.mldsa_signature);
                if let Some((pk, sig)) = &s.slh {
                    w.raw(pk);
                    w.raw(sig);
                }
            }
        }
        w.finish()
    }

    /// Strict parse: exact lengths for the declared status and flags, no trailing bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(EnvelopeError::Oversize {
                field: "response",
                max: MAX_RESPONSE_BYTES,
                got: bytes.len(),
            });
        }
        let mut r = Reader::new(bytes);
        read_header(&mut r, MSG_TYPE_RESPONSE)?;
        let mut request_hash = [0u8; REQUEST_HASH_BYTES];
        request_hash.copy_from_slice(r.take(REQUEST_HASH_BYTES)?);
        let status = r.u8()?;
        if status != STATUS_SIGNED {
            let reason =
                RefusalReason::from_code(status).ok_or(EnvelopeError::UnknownStatus(status))?;
            r.finish()?;
            return Ok(SigningResponse::Refused {
                request_hash,
                reason,
            });
        }
        let flags = r.u8()?;
        if flags & !SIG_FLAGS_KNOWN != 0 || flags & SIG_FLAG_MLDSA44 == 0 {
            return Err(EnvelopeError::InvalidField("signature flags"));
        }
        let mldsa_public_key = r.take(MLDSA44_PUBLIC_KEY_BYTES)?.to_vec();
        let mldsa_signature = r.take(MLDSA44_SIGNATURE_BYTES)?.to_vec();
        let slh = if flags & SIG_FLAG_SLHDSA192S != 0 {
            let pk = r.take(SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES)?.to_vec();
            let sig = r.take(SLH_DSA_SHA2_192S_SIGNATURE_BYTES)?.to_vec();
            Some((pk, sig))
        } else {
            None
        };
        r.finish()?;
        Ok(SigningResponse::Signed(SignedResponse::new(
            request_hash,
            mldsa_public_key,
            mldsa_signature,
            slh,
        )?))
    }
}

// יְהֹוָה יִרְאֶה
