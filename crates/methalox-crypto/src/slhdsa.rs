// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Second post-quantum signature family on major actions (spec 18.2, DECIDED): SLH-DSA-SHA2-192s
//! (FIPS 205, hash-based, NIST category 3), required alongside ML-DSA-44.
//!
//! Library: RustCrypto slh-dsa 0.2.0 (pure Rust, FIPS 205). It is the RustCrypto project's
//! implementation, released Dec 2026 after a long release-candidate series; it has not had an
//! independent audit that we know of. That is listed as a risk in WORKSPACE_STATUS.md.
//!
//! What this module does: verification only (the chain never holds an SLH-DSA private key), the
//! domain label that keeps an SLH-DSA signature from being replayed as another action, and the
//! dual check: an action missing either signature, or with either invalid, is rejected.
//! Not done here: the TransactionKind variants that carry the SLH-DSA signature (the founder
//! kinds of spec 14.1 they attach to are not built yet) and the on-chain registration of the
//! founder's and witnesses' SLH-DSA public keys.

use crate::mldsa44;
use slh_dsa::{Sha2_192s, Signature, VerifyingKey};

pub const SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES: usize = 48;
pub const SLH_DSA_SHA2_192S_SIGNATURE_BYTES: usize = 16_224;
/// FIPS 205 context string for every Methalox major-action SLH-DSA signature.
pub const MAJOR_ACTION_SLH_CONTEXT: &[u8] = b"METHALOX-MAJOR-ACTION-SLH-DSA-SHA2-192s-V1";

/// The major actions of spec 18.2 (and lamp retirement, 6.7 point 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MajorAction {
    FounderRotation,
    FounderRecovery,
    CexSwitch,
    LampRetirement,
    LampReplacement,
    CanarySafetyModeExit,
    FounderLockExtension,
}

impl MajorAction {
    /// Every major action, in tag order.
    pub const ALL: [MajorAction; 7] = [
        MajorAction::FounderRotation,
        MajorAction::FounderRecovery,
        MajorAction::CexSwitch,
        MajorAction::LampRetirement,
        MajorAction::LampReplacement,
        MajorAction::CanarySafetyModeExit,
        MajorAction::FounderLockExtension,
    ];

    /// The action a tag byte names, or None for an unknown tag (0 is not an action).
    pub fn from_tag(tag: u8) -> Option<MajorAction> {
        Self::ALL.into_iter().find(|a| a.tag() == tag)
    }

    pub fn tag(self) -> u8 {
        match self {
            MajorAction::FounderRotation => 1,
            MajorAction::FounderRecovery => 2,
            MajorAction::CexSwitch => 3,
            MajorAction::LampRetirement => 4,
            MajorAction::LampReplacement => 5,
            MajorAction::CanarySafetyModeExit => 6,
            MajorAction::FounderLockExtension => 7,
        }
    }
}

/// The message SLH-DSA signs: action tag followed by the same signing bytes ML-DSA-44 signs.
pub fn slh_message(action: MajorAction, signing_bytes: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(1 + signing_bytes.len());
    m.push(action.tag());
    m.extend_from_slice(signing_bytes);
    m
}

/// Verify one SLH-DSA-SHA2-192s signature over msg with the major-action context.
pub fn verify_slh_dsa_sha2_192s(public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES
        || signature.len() != SLH_DSA_SHA2_192S_SIGNATURE_BYTES
    {
        return false;
    }
    let Ok(vk) = VerifyingKey::<Sha2_192s>::try_from(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::<Sha2_192s>::try_from(signature) else {
        return false;
    };
    vk.try_verify_with_context(msg, MAJOR_ACTION_SLH_CONTEXT, &sig)
        .is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MajorActionError {
    MissingMlDsaSignature,
    InvalidMlDsaSignature,
    MissingSlhDsaSignature,
    InvalidSlhDsaSignature,
}

/// One signer's two signatures over a major action.
pub struct DualSignature<'a> {
    pub mldsa_public_key: &'a [u8],
    pub mldsa_signature: &'a [u8],
    pub slh_public_key: &'a [u8],
    pub slh_signature: &'a [u8],
}

/// Both families must verify. Authorization (is this the current founder or a registered
/// witness, and are these its registered keys) is the caller's rule.
pub fn verify_major_action_signer(
    action: MajorAction,
    signing_bytes: &[u8],
    s: &DualSignature<'_>,
) -> Result<(), MajorActionError> {
    if s.mldsa_signature.is_empty() {
        return Err(MajorActionError::MissingMlDsaSignature);
    }
    if !mldsa44::verify_raw(s.mldsa_public_key, signing_bytes, s.mldsa_signature) {
        return Err(MajorActionError::InvalidMlDsaSignature);
    }
    if s.slh_signature.is_empty() {
        return Err(MajorActionError::MissingSlhDsaSignature);
    }
    if !verify_slh_dsa_sha2_192s(
        s.slh_public_key,
        &slh_message(action, signing_bytes),
        s.slh_signature,
    ) {
        return Err(MajorActionError::InvalidSlhDsaSignature);
    }
    Ok(())
}

/// Opaque SLH-DSA-SHA2-192s signing handle for client-side tools and device emulators (feature
/// "slh-signer"). The chain never holds an SLH-DSA private key; this exists so a wallet tool or
/// a hardware-device emulator can produce the second signature without the secret bytes leaving
/// methalox-crypto. Signing is the hedged FIPS 205 variant (fresh randomness per signature).
#[cfg(feature = "slh-signer")]
pub struct SlhDsaSigner {
    sk: slh_dsa::SigningKey<Sha2_192s>,
}

#[cfg(feature = "slh-signer")]
impl std::fmt::Debug for SlhDsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlhDsaSigner(<redacted>)")
    }
}

#[cfg(feature = "slh-signer")]
impl SlhDsaSigner {
    /// Seed length n of SLH-DSA-SHA2-192s (FIPS 205 Table 2).
    const SEED_BYTES: usize = 24;

    /// Generate a fresh keypair in memory from methalox-env entropy. Returns the 48-byte
    /// public key; the secret stays in the handle.
    pub fn generate() -> ([u8; SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES], Self) {
        use rand::RngCore;
        let mut sk_seed = zeroize::Zeroizing::new([0u8; Self::SEED_BYTES]);
        let mut sk_prf = zeroize::Zeroizing::new([0u8; Self::SEED_BYTES]);
        let mut pk_seed = [0u8; Self::SEED_BYTES];
        let mut rng = methalox_env::InjectedRng;
        rng.fill_bytes(&mut sk_seed[..]);
        rng.fill_bytes(&mut sk_prf[..]);
        rng.fill_bytes(&mut pk_seed);
        let sk = slh_dsa::SigningKey::<Sha2_192s>::slh_keygen_internal(
            &sk_seed[..],
            &sk_prf[..],
            &pk_seed,
        );
        let signer = Self { sk };
        (signer.public_key(), signer)
    }

    pub fn public_key(&self) -> [u8; SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES] {
        let vk: &slh_dsa::VerifyingKey<Sha2_192s> = self.sk.as_ref();
        let mut out = [0u8; SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES];
        out.copy_from_slice(&vk.to_vec());
        out
    }

    /// Sign a major action: the message is slh_message(action, signing_bytes) under the
    /// Methalox major-action context, so the result verifies with verify_major_action_signer.
    pub fn sign_major_action(&self, action: MajorAction, signing_bytes: &[u8]) -> Vec<u8> {
        use rand::RngCore;
        let mut opt_rand = [0u8; Self::SEED_BYTES];
        methalox_env::InjectedRng.fill_bytes(&mut opt_rand);
        self.sk
            .try_sign_with_context(
                &slh_message(action, signing_bytes),
                MAJOR_ACTION_SLH_CONTEXT,
                Some(&opt_rand),
            )
            .expect("the major-action context is shorter than 255 bytes")
            .to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slh_dsa::SigningKey;
    use std::sync::OnceLock;

    /// TEST ONLY: a throwaway SLH-DSA key from fixed, labelled seeds. Not a key of anyone.
    fn test_key() -> &'static SigningKey<Sha2_192s> {
        static K: OnceLock<SigningKey<Sha2_192s>> = OnceLock::new();
        K.get_or_init(|| {
            SigningKey::<Sha2_192s>::slh_keygen_internal(
                b"TEST-ONLY-slh-sk-seed-24",
                b"TEST-ONLY-slh-sk-prf--24",
                b"TEST-ONLY-slh-pk-seed-24",
            )
        })
    }

    struct Fixture {
        mldsa_pk: Vec<u8>,
        mldsa_sig: Vec<u8>,
        slh_pk: Vec<u8>,
        slh_sig: Vec<u8>,
    }

    const BYTES: &[u8] = b"signing bytes of a founder rotation";

    fn fixture() -> &'static Fixture {
        static F: OnceLock<Fixture> = OnceLock::new();
        F.get_or_init(|| {
            let (pk, sk) = mldsa44::keypair();
            let k = test_key();
            let slh_sig = k
                .try_sign_with_context(
                    &slh_message(MajorAction::FounderRotation, BYTES),
                    MAJOR_ACTION_SLH_CONTEXT,
                    None,
                )
                .unwrap();
            Fixture {
                mldsa_pk: pk.as_bytes().to_vec(),
                mldsa_sig: mldsa44::detached_sign(BYTES, &sk).as_bytes().to_vec(),
                slh_pk: k.as_ref().to_vec(),
                slh_sig: slh_sig.to_vec(),
            }
        })
    }

    fn dual(f: &Fixture) -> DualSignature<'_> {
        DualSignature {
            mldsa_public_key: &f.mldsa_pk,
            mldsa_signature: &f.mldsa_sig,
            slh_public_key: &f.slh_pk,
            slh_signature: &f.slh_sig,
        }
    }

    #[test]
    fn slh_dsa_sizes_match_fips_205_sha2_192s() {
        let f = fixture();
        assert_eq!(f.slh_pk.len(), SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES);
        assert_eq!(f.slh_sig.len(), SLH_DSA_SHA2_192S_SIGNATURE_BYTES);
    }

    #[test]
    fn major_action_with_both_signatures_is_accepted() {
        let f = fixture();
        assert_eq!(
            verify_major_action_signer(MajorAction::FounderRotation, BYTES, &dual(f)),
            Ok(())
        );
    }

    #[test]
    fn major_action_missing_or_bad_slh_dsa_is_rejected() {
        let f = fixture();
        let mut d = dual(f);
        d.slh_signature = &[];
        assert_eq!(
            verify_major_action_signer(MajorAction::FounderRotation, BYTES, &d),
            Err(MajorActionError::MissingSlhDsaSignature)
        );
        let mut bad = f.slh_sig.clone();
        bad[100] ^= 1;
        let mut d = dual(f);
        d.slh_signature = &bad;
        assert_eq!(
            verify_major_action_signer(MajorAction::FounderRotation, BYTES, &d),
            Err(MajorActionError::InvalidSlhDsaSignature)
        );
    }

    #[test]
    fn major_action_missing_or_bad_mldsa_is_rejected() {
        let f = fixture();
        let mut d = dual(f);
        d.mldsa_signature = &[];
        assert_eq!(
            verify_major_action_signer(MajorAction::FounderRotation, BYTES, &d),
            Err(MajorActionError::MissingMlDsaSignature)
        );
        let mut bad = f.mldsa_sig.clone();
        bad[5] ^= 1;
        let mut d = dual(f);
        d.mldsa_signature = &bad;
        assert_eq!(
            verify_major_action_signer(MajorAction::FounderRotation, BYTES, &d),
            Err(MajorActionError::InvalidMlDsaSignature)
        );
    }

    #[test]
    fn slh_signature_cannot_be_replayed_as_another_action() {
        let f = fixture();
        assert_eq!(
            verify_major_action_signer(MajorAction::LampRetirement, BYTES, &dual(f)),
            Err(MajorActionError::InvalidSlhDsaSignature)
        );
        // and without the Methalox context it does not verify either
        let vk = VerifyingKey::<Sha2_192s>::try_from(&f.slh_pk[..]).unwrap();
        let sig = Signature::<Sha2_192s>::try_from(&f.slh_sig[..]).unwrap();
        assert!(vk
            .try_verify_with_context(&slh_message(MajorAction::FounderRotation, BYTES), b"", &sig)
            .is_err());
    }

    #[test]
    fn major_action_tags_round_trip_and_zero_is_no_action() {
        for a in MajorAction::ALL {
            assert_eq!(MajorAction::from_tag(a.tag()), Some(a));
        }
        assert_eq!(MajorAction::from_tag(0), None);
        assert_eq!(MajorAction::from_tag(8), None);
        assert_eq!(MajorAction::ALL.len(), 7);
    }

    #[cfg(feature = "slh-signer")]
    #[test]
    fn slh_signer_signature_verifies_as_a_major_action_and_is_hedged() {
        let (pk, signer) = SlhDsaSigner::generate();
        assert_eq!(pk.len(), SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES);
        let sig = signer.sign_major_action(MajorAction::CexSwitch, BYTES);
        assert_eq!(sig.len(), SLH_DSA_SHA2_192S_SIGNATURE_BYTES);
        let msg = slh_message(MajorAction::CexSwitch, BYTES);
        assert!(verify_slh_dsa_sha2_192s(&pk, &msg, &sig));
        let other = slh_message(MajorAction::LampRetirement, BYTES);
        assert!(!verify_slh_dsa_sha2_192s(&pk, &other, &sig));
        let sig2 = signer.sign_major_action(MajorAction::CexSwitch, BYTES);
        assert_ne!(sig, sig2, "hedged signing uses fresh randomness");
        assert_eq!(format!("{signer:?}"), "SlhDsaSigner(<redacted>)");
    }

    #[test]
    fn wrong_length_keys_and_signatures_are_rejected() {
        let f = fixture();
        assert!(!verify_slh_dsa_sha2_192s(&f.slh_pk[..47], b"m", &f.slh_sig));
        assert!(!verify_slh_dsa_sha2_192s(
            &f.slh_pk,
            b"m",
            &f.slh_sig[..100]
        ));
    }
}

// יְהֹוָה יִרְאֶה
