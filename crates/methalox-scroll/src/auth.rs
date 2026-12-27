// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Public key types, signature containers, and the verification-only trait boundary.
//!
//! `methalox-scroll` never holds, generates, parses, or touches any private signing key.
//! Production callers pass a verifier backed by `methalox-crypto`'s public-key verification
//! API; unit tests use a labeled TEST-ONLY verifier.

use crate::codec::{domain_hash, Decoder, Encoder};
use crate::error::ScrollError;

/// ML-DSA-44 public key length (FIPS 204), matching `methalox-crypto`.
pub const MLDSA44_PUBLIC_KEY_BYTES: usize = 1_312;

/// ML-DSA-44 detached signature length (FIPS 204), matching `methalox-crypto`.
pub const MLDSA44_SIGNATURE_BYTES: usize = 2_420;

/// ML-KEM-1024 public encapsulation key length (FIPS 203).
pub const MLKEM1024_PUBLIC_KEY_BYTES: usize = 1_568;

/// Domain label for hashing an ML-DSA-44 public key into its 32-byte identifier.
pub const DOMAIN_PUBKEY_ID: &[u8] = b"METHALOX:SCROLL:PUBKEY_ID:V1";

/// Domain label for second-family SLH-DSA major-action verification (spec 18.2).
pub const DOMAIN_SLH_DSA_SECOND_FAMILY: &[u8] = b"METHALOX:SCROLL:SLH_DSA_SECOND_FAMILY:V1";

/// 32-byte deterministic identifier derived from a public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKeyId(pub [u8; 32]);

impl PublicKeyId {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Validated strict 1,312-byte ML-DSA-44 public key (spec 14.1).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Validate and wrap raw ML-DSA-44 public key bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ScrollError> {
        if bytes.len() != MLDSA44_PUBLIC_KEY_BYTES {
            return Err(ScrollError::InvalidPublicKeyLength {
                expected: MLDSA44_PUBLIC_KEY_BYTES,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn id(&self) -> PublicKeyId {
        PublicKeyId(domain_hash(DOMAIN_PUBKEY_ID, &self.0))
    }

    pub fn encode(&self, enc: &mut Encoder) -> Result<(), ScrollError> {
        enc.write_bytes(&self.0)
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, ScrollError> {
        let bytes = dec.read_bytes()?;
        Self::from_bytes(bytes)
    }
}

/// Validated strict 1,568-byte ML-KEM-1024 public encapsulation key (spec 7.3a).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlKemPublicKey(Vec<u8>);

impl MlKemPublicKey {
    /// Validate and wrap raw ML-KEM-1024 public key bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ScrollError> {
        if bytes.len() != MLKEM1024_PUBLIC_KEY_BYTES {
            return Err(ScrollError::InvalidKemPublicKeyLength {
                expected: MLKEM1024_PUBLIC_KEY_BYTES,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn encode(&self, enc: &mut Encoder) -> Result<(), ScrollError> {
        enc.write_bytes(&self.0)
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, ScrollError> {
        let bytes = dec.read_bytes()?;
        Self::from_bytes(bytes)
    }
}

/// Validated strict 2,420-byte ML-DSA-44 detached signature (spec 14.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// Validate and wrap raw ML-DSA-44 detached signature bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ScrollError> {
        if bytes.len() != MLDSA44_SIGNATURE_BYTES {
            return Err(ScrollError::InvalidSignatureLength {
                expected: MLDSA44_SIGNATURE_BYTES,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn encode(&self, enc: &mut Encoder) -> Result<(), ScrollError> {
        enc.write_bytes(&self.0)
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, ScrollError> {
        let bytes = dec.read_bytes()?;
        Self::from_bytes(bytes)
    }
}

/// Optional second-family (SLH-DSA) public key hook for major actions (spec 18.2).
///
/// Kept parameter-agnostic across SLH-DSA parameter sets (non-empty byte vector,
/// bounded by `MAX_CANONICAL_BYTES_LEN`) until the final SLH-DSA parameter set
/// is chosen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhDsaPublicKey(Vec<u8>);

impl SlhDsaPublicKey {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ScrollError> {
        if bytes.is_empty() {
            return Err(ScrollError::InvalidPublicKeyLength {
                expected: 1,
                actual: 0,
            });
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn encode(&self, enc: &mut Encoder) -> Result<(), ScrollError> {
        enc.write_bytes(&self.0)
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, ScrollError> {
        let bytes = dec.read_bytes()?;
        Self::from_bytes(bytes)
    }
}

/// Optional second-family (SLH-DSA) detached signature hook for major actions (spec 18.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhDsaSignature(Vec<u8>);

impl SlhDsaSignature {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ScrollError> {
        if bytes.is_empty() {
            return Err(ScrollError::InvalidSignatureLength {
                expected: 1,
                actual: 0,
            });
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn encode(&self, enc: &mut Encoder) -> Result<(), ScrollError> {
        enc.write_bytes(&self.0)
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, ScrollError> {
        let bytes = dec.read_bytes()?;
        Self::from_bytes(bytes)
    }
}

/// Domain-separated digest passed to the second-family SLH-DSA verifier (spec 18.2).
pub fn slh_dsa_signing_digest(primary_signing_bytes: &[u8]) -> [u8; 32] {
    domain_hash(DOMAIN_SLH_DSA_SECOND_FAMILY, primary_signing_bytes)
}

/// Public-key-only signature verification boundary.
///
/// `methalox-scroll` only verifies signatures; it never holds private keys or signs.
pub trait SignatureVerifier {
    /// Verify a detached ML-DSA-44 signature over `message` under `pubkey`.
    fn verify_mldsa44(&self, pubkey: &PublicKey, message: &[u8], signature: &Signature) -> bool;

    /// Optional second-family SLH-DSA verification hook (spec 18.2).
    ///
    /// Returns `false` by default so callers that do not wire SLH-DSA fail closed
    /// when dual-family verification is enabled.
    fn verify_slh_dsa(
        &self,
        _pubkey: &SlhDsaPublicKey,
        _message_digest: &[u8; 32],
        _signature: &SlhDsaSignature,
    ) -> bool {
        false
    }
}

/// Ensure all public keys in a slice are pairwise distinct.
pub(crate) fn ensure_distinct_keys(
    keys: &[&PublicKey],
    context: &'static str,
) -> Result<(), ScrollError> {
    for i in 0..keys.len() {
        for j in (i + 1)..keys.len() {
            if keys[i] == keys[j] {
                return Err(ScrollError::DuplicateKey { context });
            }
        }
    }
    Ok(())
}
// יְהֹוָה יִרְאֶה
