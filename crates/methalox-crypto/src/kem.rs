// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Private-domain payload encryption: ML-KEM-768 encapsulation, HKDF-SHA256 key derivation and
//! XChaCha20-Poly1305. Moved from the v13.5.1 node byte for byte; error strings unchanged.
//! Recipient secret keys live in an opaque MlKemSecret, and neither the shared secret nor the
//! derived AEAD key ever leaves this module.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use methalox_env::InjectedRng;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{DecapsulationKey, EncapsulationKey, KeyInit as _, MlKem768, TryKeyInit};
use rand::RngCore;
use sha2::Sha256;

/// Opaque ML-KEM-768 recipient secret (decapsulation seed). The bytes are checked only when
/// used, exactly as in v13.5.1; there is no accessor for them outside this crate.
#[derive(Clone)]
pub struct MlKemSecret {
    seed: zeroize::Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for MlKemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKemSecret(<redacted>)")
    }
}

/// Binding data for one recipient's envelope.
pub struct KemPayloadContext<'a> {
    pub domain_id: &'a str,
    pub transaction_id: &'a str,
    pub recipient_id: &'a str,
    pub key_version: u64,
    pub aad: &'a [u8],
}

/// Output of kem_seal_payload: the parts of a private envelope.
pub struct KemSealed {
    pub kem_ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

fn private_kem_aead_key(
    shared_secret: &[u8],
    ctx: &KemPayloadContext<'_>,
) -> Result<[u8; 32], String> {
    let hkdf = Hkdf::<Sha256>::new(Some(b"METHALOX_MLKEM768_HKDF_SALT_V1"), shared_secret);
    let mut info = Vec::new();
    info.extend_from_slice(b"METHALOX_MLKEM768_XCHACHA_KEY_V1");
    for field in [
        ctx.domain_id.as_bytes(),
        ctx.transaction_id.as_bytes(),
        ctx.recipient_id.as_bytes(),
    ] {
        info.extend_from_slice(&(field.len() as u64).to_be_bytes());
        info.extend_from_slice(field);
    }
    info.extend_from_slice(&ctx.key_version.to_be_bytes());
    let mut output = [0u8; 32];
    hkdf.expand(&info, &mut output)
        .map_err(|_| "HKDF output length is invalid".to_string())?;
    Ok(output)
}

/// Encapsulate to the recipient's ML-KEM-768 public key (hex) and encrypt plaintext under the
/// derived key with a fresh random 24-byte nonce.
pub fn kem_seal_payload(
    recipient_public_key_hex: &str,
    ctx: &KemPayloadContext<'_>,
    plaintext: &[u8],
) -> Result<KemSealed, String> {
    let recipient_id = ctx.recipient_id;
    let pk_bytes = hex::decode(recipient_public_key_hex)
        .map_err(|_| format!("ML-KEM public key for {recipient_id} is not hex"))?;
    let pk = EncapsulationKey::<MlKem768>::new_from_slice(&pk_bytes)
        .map_err(|_| format!("invalid ML-KEM-768 public key for {recipient_id}"))?;
    let (kem_ciphertext, shared) = pk.encapsulate();
    let key = private_kem_aead_key(shared.as_slice(), ctx)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "invalid derived XChaCha20 key".to_string())?;
    let mut nonce = [0u8; 24];
    InjectedRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: ctx.aad,
            },
        )
        .map_err(|_| "private payload encryption failed".to_string())?;
    Ok(KemSealed {
        kem_ciphertext: kem_ciphertext.as_slice().to_vec(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

impl MlKemSecret {
    /// Wrap recipient secret bytes (pqcrypto/ml-kem seed format). Not validated until used.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        MlKemSecret {
            seed: zeroize::Zeroizing::new(bytes),
        }
    }

    /// Decapsulate and decrypt one envelope addressed to this secret.
    pub fn open_payload(
        &self,
        ctx: &KemPayloadContext<'_>,
        kem_ciphertext: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        if nonce.len() != 24 {
            return Err("invalid XChaCha20 nonce length".into());
        }
        let sk = DecapsulationKey::<MlKem768>::new_from_slice(&self.seed)
            .map_err(|_| "invalid ML-KEM-768 decapsulation seed".to_string())?;
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(kem_ciphertext)
            .map_err(|_| "invalid ML-KEM-768 ciphertext length".to_string())?;
        let shared = sk.decapsulate(&ct);
        let key = private_kem_aead_key(shared.as_slice(), ctx)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| "invalid derived XChaCha20 key".to_string())?;
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: ctx.aad,
                },
            )
            .map_err(|_| "private payload authentication failed".to_string())
    }
}

/// TEST VECTORS ONLY: like kem_seal_payload, but with the ML-KEM-768 encapsulation message and
/// the XChaCha20 nonce given by the caller, so the envelope bytes are reproducible. Never use it
/// in production: reusing (message, nonce) repeats key stream and breaks confidentiality.
#[doc(hidden)]
pub fn kem_seal_payload_deterministic_for_test_vectors(
    recipient_public_key_hex: &str,
    ctx: &KemPayloadContext<'_>,
    plaintext: &[u8],
    encapsulation_message: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<KemSealed, String> {
    let recipient_id = ctx.recipient_id;
    let pk_bytes = hex::decode(recipient_public_key_hex)
        .map_err(|_| format!("ML-KEM public key for {recipient_id} is not hex"))?;
    let pk = EncapsulationKey::<MlKem768>::new_from_slice(&pk_bytes)
        .map_err(|_| format!("invalid ML-KEM-768 public key for {recipient_id}"))?;
    let (kem_ciphertext, shared) = pk.encapsulate_deterministic(encapsulation_message.into());
    let key = private_kem_aead_key(shared.as_slice(), ctx)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "invalid derived XChaCha20 key".to_string())?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: ctx.aad,
            },
        )
        .map_err(|_| "private payload encryption failed".to_string())?;
    Ok(KemSealed {
        kem_ciphertext: kem_ciphertext.as_slice().to_vec(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

// יְהֹוָה יִרְאֶה
