// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Quantum canary keys (spec 18.1): nothing-up-my-sleeve public keys and claim verification.
//!
//! A canary public key is derived from a published seed by RFC 9380 hash-to-curve, so no private
//! key is ever computed: secp256k1 with secp256k1_XMD:SHA-256_SSWU_RO_ (RustCrypto k256), Ed25519
//! with edwards25519_XMD:SHA-512_ELL2_RO_ (curve25519-dalek 5.1, cofactor cleared). Anyone can
//! recompute the keys from CANARY_SEED and the generation number.
//!
//! Limit, stated in the spec: this shows nobody built in a shortcut only as far as the hash
//! behaves like a random function; it is not a proof that the discrete logarithm is unknown.
//!
//! A claim is a signature by the canary key over a message that names the claimant's Methalox
//! address, so a claim cannot be stolen and re-pointed to another address. secp256k1 claims are
//! low-S ECDSA over SHA-256 of the message; Ed25519 claims are verified with verify_strict.

use sha2::{Digest, Sha256};

/// The published seed. PROPOSED text: the exact seed string is published once, before arming.
pub const PROPOSED_CANARY_SEED: &[u8] = b"Methalox quantum canary: no one holds this key. v1";
pub const DST_SECP256K1: &[u8] = b"METHALOX-CANARY-V1_secp256k1_XMD:SHA-256_SSWU_RO_";
pub const DST_ED25519: &[u8] = b"METHALOX-CANARY-V1_edwards25519_XMD:SHA-512_ELL2_RO_";
const CLAIM_DOMAIN: &[u8] = b"METHALOX-CANARY-CLAIM-V1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CanaryCurve {
    Secp256k1,
    Ed25519,
}

impl CanaryCurve {
    pub fn tag(self) -> u8 {
        match self {
            CanaryCurve::Secp256k1 => 1,
            CanaryCurve::Ed25519 => 2,
        }
    }
}

fn h2c_input(seed: &[u8], generation: u32) -> Vec<u8> {
    let mut m = seed.to_vec();
    m.extend_from_slice(&generation.to_be_bytes());
    m
}

/// Derive the canary public key for a curve, seed and generation (re-arming uses generation + 1).
/// secp256k1: 33-byte compressed SEC1 point. Ed25519: 32-byte compressed Edwards point.
pub fn derive_canary_public_key(curve: CanaryCurve, seed: &[u8], generation: u32) -> Vec<u8> {
    let msg = h2c_input(seed, generation);
    match curve {
        CanaryCurve::Secp256k1 => {
            use k256::elliptic_curve::sec1::ToSec1Point;
            use k256::hash2curve::GroupDigest;
            let p = k256::Secp256k1::hash_from_bytes(&[&msg], &[DST_SECP256K1])
                .expect("DST is non-empty and shorter than 256 bytes");
            p.to_affine().to_sec1_point(true).as_bytes().to_vec()
        }
        CanaryCurve::Ed25519 => {
            let p = curve25519_dalek::EdwardsPoint::hash_to_curve::<sha2_011::Sha512>(
                &[&msg],
                &[DST_ED25519],
            );
            p.compress().to_bytes().to_vec()
        }
    }
}

/// The message a claimant signs with the canary key.
pub fn claim_message(
    curve: CanaryCurve,
    canary_public_key: &[u8],
    claimant_address: &str,
) -> Vec<u8> {
    let mut m = CLAIM_DOMAIN.to_vec();
    m.push(curve.tag());
    m.extend_from_slice(&(canary_public_key.len() as u64).to_be_bytes());
    m.extend_from_slice(canary_public_key);
    m.extend_from_slice(&(claimant_address.len() as u64).to_be_bytes());
    m.extend_from_slice(claimant_address.as_bytes());
    m
}

/// True only for a valid canary-key signature over the claim message naming claimant_address.
pub fn verify_canary_claim(
    curve: CanaryCurve,
    canary_public_key: &[u8],
    claimant_address: &str,
    signature: &[u8],
) -> bool {
    let msg = claim_message(curve, canary_public_key, claimant_address);
    match curve {
        CanaryCurve::Secp256k1 => {
            let Ok(pk) = secp256k1::PublicKey::from_slice(canary_public_key) else {
                return false;
            };
            let Ok(sig) = secp256k1::ecdsa::Signature::from_compact(signature) else {
                return false;
            };
            let mut normalized = sig;
            normalized.normalize_s();
            if normalized != sig {
                return false;
            }
            let digest: [u8; 32] = Sha256::digest(&msg).into();
            secp256k1::SECP256K1
                .verify_ecdsa(&secp256k1::Message::from_digest(digest), &sig, &pk)
                .is_ok()
        }
        CanaryCurve::Ed25519 => {
            let Ok(pk_bytes) = <[u8; 32]>::try_from(canary_public_key) else {
                return false;
            };
            let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes) else {
                return false;
            };
            let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else {
                return false;
            };
            vk.verify_strict(&msg, &sig).is_ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_keys_are_reproducible_and_distinct() {
        for curve in [CanaryCurve::Secp256k1, CanaryCurve::Ed25519] {
            let a = derive_canary_public_key(curve, PROPOSED_CANARY_SEED, 0);
            assert_eq!(a, derive_canary_public_key(curve, PROPOSED_CANARY_SEED, 0));
            assert_ne!(a, derive_canary_public_key(curve, PROPOSED_CANARY_SEED, 1));
            assert_ne!(a, derive_canary_public_key(curve, b"another seed", 0));
        }
        assert_eq!(
            derive_canary_public_key(CanaryCurve::Secp256k1, PROPOSED_CANARY_SEED, 0).len(),
            33
        );
        assert_eq!(
            derive_canary_public_key(CanaryCurve::Ed25519, PROPOSED_CANARY_SEED, 0).len(),
            32
        );
    }

    #[test]
    fn derived_keys_are_valid_points() {
        let s = derive_canary_public_key(CanaryCurve::Secp256k1, PROPOSED_CANARY_SEED, 0);
        assert!(secp256k1::PublicKey::from_slice(&s).is_ok());
        let e = derive_canary_public_key(CanaryCurve::Ed25519, PROPOSED_CANARY_SEED, 0);
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&e.try_into().unwrap()).unwrap();
        assert!(!vk.is_weak(), "cofactor cleared: not a small-order point");
    }

    #[test]
    fn rfc9380_secp256k1_suite_matches_published_vector() {
        // RFC 9380 appendix J.8.1, secp256k1_XMD:SHA-256_SSWU_RO_, msg = "" (checks the library suite)
        use k256::elliptic_curve::sec1::ToSec1Point;
        use k256::hash2curve::GroupDigest;
        let p = k256::Secp256k1::hash_from_bytes(
            &[b""],
            &[b"QUUX-V01-CS02-with-secp256k1_XMD:SHA-256_SSWU_RO_"],
        )
        .unwrap();
        let enc = p.to_affine().to_sec1_point(false);
        assert_eq!(
            hex::encode(enc.x().unwrap()),
            "c1cae290e291aee617ebaef1be6d73861479c48b841eaba9b7b5852ddfeb1346"
        );
    }

    #[test]
    fn rfc9380_edwards25519_suite_matches_published_vector() {
        // RFC 9380 appendix J.5.1, edwards25519_XMD:SHA-512_ELL2_RO_, msg = ""
        let p = curve25519_dalek::EdwardsPoint::hash_to_curve::<sha2_011::Sha512>(
            &[b""],
            &[b"QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_RO_"],
        );
        // P.y from RFC 9380 J.5.1; compressed form is Py little-endian with the sign of x in the top bit
        let compressed = p.compress().to_bytes();
        let mut y = compressed;
        y[31] &= 0x7f;
        y.reverse();
        assert_eq!(
            hex::encode(y),
            "09a6c8561a0b22bef63124c588ce4c62ea83a3c899763af26d795302e115dc21"
        );
    }

    #[test]
    fn claims_verify_only_for_the_named_address() {
        // TEST ONLY keys standing in for a canary (a real canary has no private key).
        let sk = secp256k1::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let pk = secp256k1::PublicKey::from_secret_key(secp256k1::SECP256K1, &sk)
            .serialize()
            .to_vec();
        let msg = claim_message(CanaryCurve::Secp256k1, &pk, "alice");
        let digest: [u8; 32] = Sha256::digest(&msg).into();
        let sig = secp256k1::SECP256K1
            .sign_ecdsa(&secp256k1::Message::from_digest(digest), &sk)
            .serialize_compact();
        assert!(verify_canary_claim(
            CanaryCurve::Secp256k1,
            &pk,
            "alice",
            &sig
        ));
        assert!(!verify_canary_claim(
            CanaryCurve::Secp256k1,
            &pk,
            "mallory",
            &sig
        ));

        let ek = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let epk = ek.verifying_key().to_bytes().to_vec();
        use ed25519_dalek::Signer;
        let esig = ek
            .sign(&claim_message(CanaryCurve::Ed25519, &epk, "alice"))
            .to_bytes();
        assert!(verify_canary_claim(
            CanaryCurve::Ed25519,
            &epk,
            "alice",
            &esig
        ));
        assert!(!verify_canary_claim(
            CanaryCurve::Ed25519,
            &epk,
            "mallory",
            &esig
        ));
        assert!(!verify_canary_claim(
            CanaryCurve::Secp256k1,
            &epk,
            "alice",
            &esig
        ));
    }
}

// יְהֹוָה יִרְאֶה
