// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! ML-DSA-44 (FIPS 204) keys, signatures, key generation and signing, on RustCrypto ml-dsa only.
//!
//! This module replaces pqcrypto-mldsa (RUSTSEC-2026-0586, -0657, -0166; pqcrypto-traits
//! RUSTSEC-2026-0162; pqcrypto-internals RUSTSEC-2026-0163). It keeps the shape of the old
//! pqcrypto API (PublicKey, DetachedSignature, SecretKey, keypair, detached_sign) so callers only
//! change their import, and it keeps every byte format:
//! - public keys: 1,312 bytes (FIPS 204 pkEncode);
//! - detached signatures: 2,420 bytes (FIPS 204 sigEncode), empty context string;
//! - secret keys: the 2,560-byte FIPS 204 skEncode form that pqcrypto wrote to mldsa44.sk.
//!
//! Signing is hedged (randomized), as v13.5.1 signing was: 32 fresh bytes per signature from
//! methalox-env (the OS RNG in production, a seeded source in tests). Hedged and deterministic
//! signatures verify identically, so this choice does not affect consensus.

use methalox_env::InjectedRng;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44,
    Signature, SigningKey, VerifyingKey,
};
use rand::RngCore;
use zeroize::Zeroizing;

pub const PUBLIC_KEY_BYTES: usize = 1312;
pub const SECRET_KEY_BYTES: usize = 2560;
pub const SIGNATURE_BYTES: usize = 2420;

/// Parse error. The Debug form matches pqcrypto-traits' Error::BadLength, which v13.5.1 printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    BadLength {
        name: &'static str,
        actual: usize,
        expected: usize,
    },
    /// A secret key whose s1/s2 coefficients are out of range (not produced by skEncode).
    MalformedSecretKey,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::BadLength {
                name,
                actual,
                expected,
            } => write!(f, "{name} has length {actual}, expected {expected}"),
            Error::MalformedSecretKey => f.write_str("malformed ML-DSA-44 secret key"),
        }
    }
}

impl std::error::Error for Error {}

/// Signature verification failure (same variants as pqcrypto-traits' VerificationError).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationError {
    InvalidSignature,
    UnknownVerificationError,
}

/// Raw ML-DSA-44 public key bytes. Only the length is checked on parse, exactly as pqcrypto did;
/// every verification decodes the key again.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; PUBLIC_KEY_BYTES]);

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        <[u8; PUBLIC_KEY_BYTES]>::try_from(bytes)
            .map(PublicKey)
            .map_err(|_| Error::BadLength {
                name: "PublicKey",
                actual: bytes.len(),
                expected: PUBLIC_KEY_BYTES,
            })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({}..)", hex::encode(&self.0[..8]))
    }
}

/// Raw ML-DSA-44 detached signature bytes (length checked on parse).
#[derive(Clone, PartialEq, Eq)]
pub struct DetachedSignature(Box<[u8; SIGNATURE_BYTES]>);

impl DetachedSignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        <[u8; SIGNATURE_BYTES]>::try_from(bytes)
            .map(|a| DetachedSignature(Box::new(a)))
            .map_err(|_| Error::BadLength {
                name: "DetachedSignature",
                actual: bytes.len(),
                expected: SIGNATURE_BYTES,
            })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }
}

impl std::fmt::Debug for DetachedSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DetachedSignature({}..)", hex::encode(&self.0[..8]))
    }
}

/// ML-DSA-44 secret key, opaque. It never prints its bytes and zeroizes on drop.
#[derive(Clone)]
pub struct SecretKey(Box<ExpandedSigningKey<MlDsa44>>);

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

// FIPS 204 skEncode layout for ML-DSA-44: rho 32 | K 32 | tr 64 | s1 4x96 | s2 4x96 | t0 4x416.
const S1_S2_START: usize = 32 + 32 + 64;
const S1_S2_LEN: usize = 2 * 4 * 96;
const ETA: u8 = 2;

/// Every s1/s2 coefficient is packed as eta - c in 3 bits, so a valid key has values 0..=2*eta.
fn s1_s2_in_range(bytes: &[u8]) -> bool {
    let packed = &bytes[S1_S2_START..S1_S2_START + S1_S2_LEN];
    packed.chunks_exact(3).all(|chunk| {
        let word = u32::from(chunk[0]) | (u32::from(chunk[1]) << 8) | (u32::from(chunk[2]) << 16);
        (0..8).all(|i| ((word >> (3 * i)) & 0x7) as u8 <= 2 * ETA)
    })
}

impl SecretKey {
    /// Parse a 2,560-byte FIPS 204 secret key (the mldsa44.sk format written by pqcrypto).
    /// Malformed s1/s2 encodings are refused before the key is expanded.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SECRET_KEY_BYTES {
            return Err(Error::BadLength {
                name: "SecretKey",
                actual: bytes.len(),
                expected: SECRET_KEY_BYTES,
            });
        }
        if !s1_s2_in_range(bytes) {
            return Err(Error::MalformedSecretKey);
        }
        let enc =
            ExpandedSigningKeyBytes::<MlDsa44>::try_from(bytes).map_err(|_| Error::BadLength {
                name: "SecretKey",
                actual: bytes.len(),
                expected: SECRET_KEY_BYTES,
            })?;
        // The 2,560-byte form is the only form existing keys (founder, validators, accounts) are
        // stored in, and it cannot be turned back into a seed (docs/MLDSA_KEY_MIGRATION_PLAN.md).
        // ml-dsa marks it deprecated in favour of seeds; this is the single place it is used.
        #[allow(deprecated)]
        let sk = ExpandedSigningKey::<MlDsa44>::from_expanded(&enc);
        Ok(SecretKey(Box::new(sk)))
    }

    /// The 2,560-byte FIPS 204 encoding, for writing a new key file. Zeroized when dropped.
    pub(crate) fn to_file_bytes(&self) -> Zeroizing<Vec<u8>> {
        #[allow(deprecated)]
        let enc = self.0.to_expanded();
        Zeroizing::new(enc.as_slice().to_vec())
    }

    /// The public key belonging to this secret (FIPS 204: t = A*s1 + s2, then pkEncode).
    pub fn public_key(&self) -> PublicKey {
        let enc = self.0.verifying_key().encode();
        let mut out = [0u8; PUBLIC_KEY_BYTES];
        out.copy_from_slice(enc.as_slice());
        PublicKey(out)
    }
}

/// rand_core 0.10 adapter over the injected methalox-env entropy source.
struct EnvRng;

impl rand_core_010::TryRng for EnvRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(InjectedRng.next_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(InjectedRng.next_u64())
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        InjectedRng.fill_bytes(dst);
        Ok(())
    }
}

impl rand_core_010::TryCryptoRng for EnvRng {}

/// Generate a fresh keypair from a 32-byte seed drawn from methalox-env entropy.
pub fn keypair() -> (PublicKey, SecretKey) {
    let mut seed = Zeroizing::new([0u8; 32]);
    InjectedRng.fill_bytes(&mut seed[..]);
    let signing = SigningKey::<MlDsa44>::from_seed(&(*seed).into());
    let sk = SecretKey(Box::new(signing.expanded_key().clone()));
    (sk.public_key(), sk)
}

/// Hedged ML-DSA-44 signature over msg with the empty context string.
pub fn detached_sign(msg: &[u8], sk: &SecretKey) -> DetachedSignature {
    let sig =
        sk.0.sign_randomized(msg, &[], &mut EnvRng)
            .expect("ML-DSA-44 signing with an empty context and an infallible RNG cannot fail");
    let mut out = [0u8; SIGNATURE_BYTES];
    out.copy_from_slice(sig.encode().as_slice());
    DetachedSignature(Box::new(out))
}

/// Deterministic ML-DSA-44 signature over msg (FIPS 204 deterministic variant, empty context):
/// the same key and message always give the same bytes. For engines that re-sign a message and
/// reject a peer whose two copies differ (Commonware Simplex nullify votes). Hedged signing
/// (detached_sign) stays the default everywhere else. Both verify identically.
pub fn sign_deterministic(msg: &[u8], sk: &SecretKey) -> DetachedSignature {
    let sig =
        sk.0.sign_deterministic(msg, &[])
            .expect("ML-DSA-44 deterministic signing with an empty context cannot fail");
    let mut out = [0u8; SIGNATURE_BYTES];
    out.copy_from_slice(sig.encode().as_slice());
    DetachedSignature(Box::new(out))
}

/// Verify a detached signature over msg (empty context) with RustCrypto ml-dsa.
pub fn verify_detached_signature(
    sig: &DetachedSignature,
    msg: &[u8],
    pk: &PublicKey,
) -> Result<(), VerificationError> {
    if verify_raw(pk.as_bytes(), msg, sig.as_bytes()) {
        Ok(())
    } else {
        Err(VerificationError::InvalidSignature)
    }
}

/// Verify raw bytes; false for wrong lengths or undecodable signatures.
pub fn verify_raw(public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    let Ok(epk) = EncodedVerifyingKey::<MlDsa44>::try_from(public_key) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa44>::decode(&epk);
    let Ok(esig) = EncodedSignature::<MlDsa44>::try_from(signature) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa44>::decode(&esig) else {
        return false;
    };
    vk.verify_with_context(msg, &[], &sig)
}

#[cfg(test)]
mod tests {
    #[test]
    fn deterministic_signing_is_repeatable_and_verifies() {
        let (pk, sk) = super::keypair();
        let a = super::sign_deterministic(b"vote", &sk);
        let b = super::sign_deterministic(b"vote", &sk);
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert!(super::verify_raw(pk.as_bytes(), b"vote", a.as_bytes()));
        assert_ne!(
            super::sign_deterministic(b"other", &sk).as_bytes(),
            a.as_bytes()
        );
        // Hedged signing stays randomized and also verifies.
        let h1 = super::detached_sign(b"vote", &sk);
        let h2 = super::detached_sign(b"vote", &sk);
        assert_ne!(h1.as_bytes(), h2.as_bytes());
        assert!(super::verify_raw(pk.as_bytes(), b"vote", h1.as_bytes()));
    }

    use super::*;
    use methalox_env::{with_entropy, SeededEntropy};

    #[test]
    fn sizes_match_fips_204_ml_dsa_44() {
        let (pk, sk) = keypair();
        assert_eq!(pk.as_bytes().len(), PUBLIC_KEY_BYTES);
        assert_eq!(sk.to_file_bytes().len(), SECRET_KEY_BYTES);
        assert_eq!(detached_sign(b"m", &sk).as_bytes().len(), SIGNATURE_BYTES);
    }

    #[test]
    fn secret_file_bytes_round_trip_to_the_same_key() {
        let (pk, sk) = keypair();
        let again = SecretKey::from_bytes(&sk.to_file_bytes()).unwrap();
        assert_eq!(again.public_key(), pk);
        let sig = detached_sign(b"round trip", &again);
        assert!(verify_detached_signature(&sig, b"round trip", &pk).is_ok());
    }

    #[test]
    fn signatures_are_hedged_and_verify() {
        let (pk, sk) = keypair();
        let a = detached_sign(b"msg", &sk);
        let b = detached_sign(b"msg", &sk);
        assert_ne!(a, b, "hedged signing draws fresh randomness per signature");
        assert!(verify_detached_signature(&a, b"msg", &pk).is_ok());
        assert!(verify_detached_signature(&b, b"msg", &pk).is_ok());
        assert_eq!(
            verify_detached_signature(&a, b"other", &pk),
            Err(VerificationError::InvalidSignature)
        );
    }

    #[test]
    fn injected_entropy_makes_keygen_repeatable() {
        let a = with_entropy(SeededEntropy::new(7), keypair).0;
        let b = with_entropy(SeededEntropy::new(7), keypair).0;
        assert_eq!(a, b);
        assert_ne!(a, keypair().0);
    }

    #[test]
    fn wrong_lengths_report_pqcrypto_style_errors() {
        assert_eq!(
            format!("{:?}", SecretKey::from_bytes(&[0u8; 10]).unwrap_err()),
            "BadLength { name: \"SecretKey\", actual: 10, expected: 2560 }"
        );
        assert!(PublicKey::from_bytes(&[0u8; 1311]).is_err());
        assert!(DetachedSignature::from_bytes(&[0u8; 2421]).is_err());
    }

    #[test]
    fn out_of_range_secret_coefficients_are_refused() {
        let (_pk, sk) = keypair();
        let mut bytes = sk.to_file_bytes().to_vec();
        bytes[S1_S2_START] |= 0x07; // first s1 coefficient packed as 7 > 2*eta
        assert_eq!(
            SecretKey::from_bytes(&bytes).unwrap_err(),
            Error::MalformedSecretKey
        );
    }

    #[test]
    fn debug_output_never_shows_secret_bytes() {
        let (_pk, sk) = keypair();
        assert_eq!(format!("{sk:?}"), "SecretKey(<redacted>)");
    }
}

// יְהֹוָה יִרְאֶה
