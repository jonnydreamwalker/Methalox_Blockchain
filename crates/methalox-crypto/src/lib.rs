// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Methalox cryptography: account keys and addresses, transaction signing bytes, signature
//! verification and the account signer.
//!
//! Moved verbatim from the v13.5.1 node (items made pub). One deliberate change:
//! ML-DSA-44 VERIFICATION now uses RustCrypto ml-dsa (pure Rust, FIPS 204), see
//! verify_detached_signature. Signing and key loading also use ml-dsa (module mldsa44); pqcrypto
//! is gone.
//! Golden vectors and the recorded-chain replay in methalox-node pin byte compatibility.

use methalox_env::InjectedRng;
use methalox_types::{valid_public_anchor, Transaction, TransactionKind, CHAIN_ID};
pub use mldsa44::VerificationError;
use rand::RngCore;
use sha2::{Digest, Sha256};

/// ML-DSA-44 keys, signing and verification on RustCrypto ml-dsa (pqcrypto removed).
pub mod mldsa44;

/// SLH-DSA-SHA2-192s second signature on major actions (spec 18.2): verification only.
pub mod slhdsa;

/// Quantum canary keys (spec 18.1): nothing-up-my-sleeve keys and claim verification.
pub mod canary;

/// Secret key files (load, generate, write). The only place secret key bytes are handled.
pub mod keystore;
pub use keystore::*;

/// Private-domain payload encryption with opaque ML-KEM-768 secrets.
pub mod kem;
pub use kem::*;

/// The scroll lock's secret side: lamp pieces, witness halves, ML-KEM-1024 capsules.
#[cfg(feature = "scroll")]
pub mod scroll;

/// Verify a raw ML-DSA-44 public key and detached signature over msg (empty FIPS 204 context)
/// with RustCrypto ml-dsa. Returns false for wrong lengths or undecodable signatures.
pub fn verify_mldsa44(public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    mldsa44::verify_raw(public_key, msg, signature)
}

/// Drop-in replacement for pqcrypto's mldsa44::verify_detached_signature (same argument and
/// result types) that verifies with RustCrypto ml-dsa.
pub fn verify_detached_signature(
    sig: &mldsa44::DetachedSignature,
    msg: &[u8],
    pk: &mldsa44::PublicKey,
) -> Result<(), VerificationError> {
    if verify_mldsa44(pk.as_bytes(), msg, sig.as_bytes()) {
        Ok(())
    } else {
        Err(VerificationError::InvalidSignature)
    }
}

/// Prove an ML-DSA-44 secret belongs to pk: the derived public key must equal pk, and a
/// probe signature must verify under it.
pub fn mldsa_secret_matches(pk: &mldsa44::PublicKey, sk: &mldsa44::SecretKey) -> bool {
    if sk.public_key() != *pk {
        return false;
    }
    let probe = mldsa44::detached_sign(b"METHALOX_VALIDATOR_PROBE_V1", sk);
    verify_detached_signature(&probe, b"METHALOX_VALIDATOR_PROBE_V1", pk).is_ok()
}

pub fn generate_secp256k1_secret() -> secp256k1::SecretKey {
    loop {
        let mut bytes = [0u8; 32];
        InjectedRng.fill_bytes(&mut bytes);
        if let Ok(sk) = secp256k1::SecretKey::from_slice(&bytes) {
            return sk;
        }
    }
}

// ───────────────────────── Account signing schemes (v13.5) ─────────────────────────
//
// Every account chooses one signing mode, fixed by a 1-byte scheme tag at the front of both
// `Transaction::public_key` and `Transaction::signature`:
//
//   tag  mode                      public_key (exact length)             signature (exact length)
//   0x01 ML-DSA-44 only (default)  0x01 ‖ ML-DSA-44 pk (1312) = 1313 B   0x01 ‖ ML-DSA-44 sig (2420) = 2421 B
//   0x02 secp256k1 card only       0x02 ‖ compressed secp pk (33) = 34 B 0x02 ‖ compact r‖s low-S (64) = 65 B
//   0x03 dual (both required)      0x03 ‖ ML-DSA pk ‖ secp pk = 1346 B   0x03 ‖ ML-DSA sig ‖ secp sig = 2485 B
//
// Lengths are exact (no trailing bytes), the signature tag must equal the key tag, and the
// address is hex(SHA-256(ADDRESS_DOMAIN ‖ public_key)), so it commits to the mode and to every
// key: the same address can never be claimed under another mode or with a different key part.
// Mode 0x02 is NOT quantum-safe (a quantum attacker who learns the secp256k1 pubkey can forge).

/// Prefix of the transaction signing bytes; the chain ID follows as u64-LE length ‖ bytes.
pub const TX_SIGNING_DOMAIN: &[u8] = b"METHALOX-TX-V13\0";
/// secp256k1 signs SHA-256(SECP256K1_TX_DIGEST_DOMAIN ‖ signing bytes), never the raw bytes.
pub const SECP256K1_TX_DIGEST_DOMAIN: &[u8] = b"METHALOX-TX-SECP256K1-V13\0";
/// Address derivation domain.
pub const ADDRESS_DOMAIN: &[u8] = b"METHALOX-ADDR-V13\0";

pub const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312;
pub const MLDSA44_SIGNATURE_BYTES: usize = 2420;
pub const SECP256K1_PUBLIC_KEY_BYTES: usize = 33;
pub const SECP256K1_SIGNATURE_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningScheme {
    /// ML-DSA-44 only — quantum-resistant primary scheme (default).
    MlDsa44,
    /// secp256k1 hardware card only — NOT quantum-safe.
    Secp256k1,
    /// secp256k1 card AND ML-DSA-44, both required over the same signing bytes.
    Dual,
}

impl SigningScheme {
    pub const fn tag(self) -> u8 {
        match self {
            SigningScheme::MlDsa44 => 0x01,
            SigningScheme::Secp256k1 => 0x02,
            SigningScheme::Dual => 0x03,
        }
    }

    pub fn from_tag(tag: u8) -> Result<Self, String> {
        match tag {
            0x01 => Ok(SigningScheme::MlDsa44),
            0x02 => Ok(SigningScheme::Secp256k1),
            0x03 => Ok(SigningScheme::Dual),
            other => Err(format!("unknown signing scheme tag 0x{other:02x}")),
        }
    }

    pub fn from_name(name: &str) -> Result<Self, String> {
        match name {
            "mldsa44" | "mldsa" => Ok(SigningScheme::MlDsa44),
            "secp256k1" => Ok(SigningScheme::Secp256k1),
            "dual" => Ok(SigningScheme::Dual),
            other => Err(format!(
                "unknown signing mode {other:?} (use mldsa44, secp256k1 or dual)"
            )),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            SigningScheme::MlDsa44 => "mldsa44",
            SigningScheme::Secp256k1 => "secp256k1",
            SigningScheme::Dual => "dual",
        }
    }

    pub const fn has_mldsa(self) -> bool {
        matches!(self, SigningScheme::MlDsa44 | SigningScheme::Dual)
    }

    pub const fn has_secp256k1(self) -> bool {
        matches!(self, SigningScheme::Secp256k1 | SigningScheme::Dual)
    }

    pub const fn is_quantum_safe(self) -> bool {
        self.has_mldsa()
    }

    /// Exact encoded public-key length, tag included.
    pub const fn public_key_len(self) -> usize {
        1 + if self.has_mldsa() {
            MLDSA44_PUBLIC_KEY_BYTES
        } else {
            0
        } + if self.has_secp256k1() {
            SECP256K1_PUBLIC_KEY_BYTES
        } else {
            0
        }
    }

    /// Exact encoded signature length, tag included.
    pub const fn signature_len(self) -> usize {
        1 + if self.has_mldsa() {
            MLDSA44_SIGNATURE_BYTES
        } else {
            0
        } + if self.has_secp256k1() {
            SECP256K1_SIGNATURE_BYTES
        } else {
            0
        }
    }
}

/// A decoded, validated account public key.
#[derive(Clone, Copy)]
pub struct AccountKey {
    pub scheme: SigningScheme,
    pub mldsa: Option<mldsa44::PublicKey>,
    pub secp: Option<secp256k1::PublicKey>,
}

impl AccountKey {
    pub fn mldsa44(pk: mldsa44::PublicKey) -> Self {
        AccountKey {
            scheme: SigningScheme::MlDsa44,
            mldsa: Some(pk),
            secp: None,
        }
    }

    /// Assemble a key from parts; the parts present must be exactly those the scheme requires.
    pub fn from_parts(
        scheme: SigningScheme,
        mldsa: Option<mldsa44::PublicKey>,
        secp: Option<secp256k1::PublicKey>,
    ) -> Result<Self, String> {
        if scheme.has_mldsa() != mldsa.is_some() || scheme.has_secp256k1() != secp.is_some() {
            return Err(format!(
                "key parts do not match the {} scheme",
                scheme.name()
            ));
        }
        Ok(AccountKey {
            scheme,
            mldsa,
            secp,
        })
    }

    /// Strict decoder: known tag, exact total length, canonical key encodings.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let (&tag, body) = bytes
            .split_first()
            .ok_or_else(|| "empty public key".to_string())?;
        let scheme = SigningScheme::from_tag(tag)?;
        if bytes.len() != scheme.public_key_len() {
            return Err(format!(
                "{} public key must be exactly {} bytes including the tag, got {}",
                scheme.name(),
                scheme.public_key_len(),
                bytes.len()
            ));
        }
        let (mldsa_bytes, secp_bytes) = body.split_at(if scheme.has_mldsa() {
            MLDSA44_PUBLIC_KEY_BYTES
        } else {
            0
        });
        let mldsa = if scheme.has_mldsa() {
            Some(
                mldsa44::PublicKey::from_bytes(mldsa_bytes)
                    .map_err(|_| "invalid ML-DSA-44 public key".to_string())?,
            )
        } else {
            None
        };
        let secp = if scheme.has_secp256k1() {
            Some(parse_secp256k1_public_key(secp_bytes)?)
        } else {
            None
        };
        Self::from_parts(scheme, mldsa, secp)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.scheme.public_key_len());
        out.push(self.scheme.tag());
        if let Some(pk) = &self.mldsa {
            out.extend_from_slice(pk.as_bytes());
        }
        if let Some(pk) = &self.secp {
            out.extend_from_slice(&pk.serialize());
        }
        out
    }

    pub fn address(&self) -> String {
        account_address(&self.encode())
    }
}

/// Compressed (33-byte, 0x02/0x03 prefix) secp256k1 public key only.
pub fn parse_secp256k1_public_key(bytes: &[u8]) -> Result<secp256k1::PublicKey, String> {
    if bytes.len() != SECP256K1_PUBLIC_KEY_BYTES || !matches!(bytes[0], 0x02 | 0x03) {
        return Err("secp256k1 public key must be 33-byte compressed".into());
    }
    secp256k1::PublicKey::from_slice(bytes).map_err(|_| "invalid secp256k1 public key".to_string())
}

/// Account address: hex(SHA-256(ADDRESS_DOMAIN ‖ tagged public key)).
pub fn account_address(encoded_public_key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ADDRESS_DOMAIN);
    hasher.update(encoded_public_key);
    hex::encode(hasher.finalize())
}

/// Transaction signing bytes, identical for every mode:
///   TX_SIGNING_DOMAIN ‖ u64le(len(chain_id)) ‖ chain_id ‖ bincode(tx with `signature` = [])
/// The chain ID lives only here (not in the struct), so a tx signed for another chain never verifies.
pub fn tx_signing_bytes(chain_id: &str, tx: &Transaction) -> Result<Vec<u8>, String> {
    let mut unsigned = tx.clone();
    unsigned.signature = Vec::new();
    let body = bincode::serialize(&unsigned)
        .map_err(|e| format!("transaction serialization failed: {e}"))?;
    let mut out = Vec::with_capacity(TX_SIGNING_DOMAIN.len() + 8 + chain_id.len() + body.len());
    out.extend_from_slice(TX_SIGNING_DOMAIN);
    out.extend_from_slice(&(chain_id.len() as u64).to_le_bytes());
    out.extend_from_slice(chain_id.as_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// The 32-byte digest a secp256k1 key (software or hardware card) signs for a transaction.
pub fn secp256k1_tx_digest(signing_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SECP256K1_TX_DIGEST_DOMAIN);
    hasher.update(signing_bytes);
    hasher.finalize().into()
}

/// Strict ECDSA check: 64-byte compact r‖s, low-S only (high-S twins are rejected, not
/// normalised), over the domain-separated digest.
pub fn verify_secp256k1_part(
    pk: &secp256k1::PublicKey,
    sig: &[u8],
    signing_bytes: &[u8],
) -> Result<(), String> {
    if sig.len() != SECP256K1_SIGNATURE_BYTES {
        return Err("secp256k1 signature must be 64-byte compact r||s".into());
    }
    let signature = secp256k1::ecdsa::Signature::from_compact(sig)
        .map_err(|_| "invalid secp256k1 signature encoding".to_string())?;
    let mut normalized = signature;
    normalized.normalize_s();
    if normalized != signature {
        return Err("high-S secp256k1 signature rejected (low-S required)".into());
    }
    let message = secp256k1::Message::from_digest(secp256k1_tx_digest(signing_bytes));
    secp256k1::SECP256K1
        .verify_ecdsa(&message, &signature, pk)
        .map_err(|_| "invalid secp256k1 signature".to_string())
}

pub fn verify_mldsa_part(
    pk: &mldsa44::PublicKey,
    sig: &[u8],
    signing_bytes: &[u8],
) -> Result<(), String> {
    let signature = mldsa44::DetachedSignature::from_bytes(sig)
        .map_err(|_| "invalid ML-DSA-44 signature encoding".to_string())?;
    verify_detached_signature(&signature, signing_bytes, pk)
        .map_err(|_| "invalid ML-DSA-44 signature".to_string())
}

/// Verify a tagged account signature. Every part the mode requires must be present and valid.
pub fn verify_account_signature(
    key: &AccountKey,
    signature: &[u8],
    signing_bytes: &[u8],
) -> Result<(), String> {
    let (&tag, body) = signature
        .split_first()
        .ok_or_else(|| "missing signature".to_string())?;
    if SigningScheme::from_tag(tag)? != key.scheme {
        return Err("signature scheme tag does not match the account key scheme".into());
    }
    if signature.len() != key.scheme.signature_len() {
        return Err(format!(
            "{} signature must be exactly {} bytes including the tag, got {}",
            key.scheme.name(),
            key.scheme.signature_len(),
            signature.len()
        ));
    }
    let (mldsa_sig, secp_sig) = body.split_at(if key.scheme.has_mldsa() {
        MLDSA44_SIGNATURE_BYTES
    } else {
        0
    });
    if let Some(pk) = &key.mldsa {
        verify_mldsa_part(pk, mldsa_sig, signing_bytes)?;
    }
    if let Some(pk) = &key.secp {
        verify_secp256k1_part(pk, secp_sig, signing_bytes)?;
    }
    Ok(())
}

/// Stateless authorization of a transaction: strict key decode, address binding, signature(s)
/// over the chain-bound signing bytes, and the per-kind shape rules. Returns the sender key.
pub fn verify_tx_stateless(tx: &Transaction) -> Result<AccountKey, String> {
    let key = AccountKey::decode(&tx.public_key)?;
    if key.address() != tx.from {
        return Err(
            "from address does not match public_key (address commits to the mode and all keys)"
                .into(),
        );
    }
    let signing_bytes = tx_signing_bytes(CHAIN_ID, tx)?;
    verify_account_signature(&key, &tx.signature, &signing_bytes)?;
    match &tx.kind {
        TransactionKind::Stake { amount, .. } => {
            if key.scheme != SigningScheme::MlDsa44 {
                return Err("only ML-DSA-44 accounts can stake: validator and block signing are ML-DSA-44 only".into());
            }
            if *amount == 0 || *amount != tx.amount {
                return Err("Stake amount must equal the transaction debit".into());
            }
        }
        TransactionKind::AnchorPrivate { anchor } => {
            if !valid_public_anchor(anchor)
                || tx.amount != 0
                || tx.asset != "PRIVATE_ANCHOR"
                || tx.to != anchor.domain_id
            {
                return Err("invalid private settlement anchor transaction shape".into());
            }
        }
        TransactionKind::Transfer => {}
    }
    Ok(key)
}

/// (validator id, ML-DSA-44 public key hex) registered by a verified Stake transaction.
pub fn stake_registration(tx: &Transaction) -> Option<(String, String)> {
    let key = AccountKey::decode(&tx.public_key).ok()?;
    match (key.scheme, key.mldsa) {
        (SigningScheme::MlDsa44, Some(pk)) => Some((tx.from.clone(), hex::encode(pk.as_bytes()))),
        _ => None,
    }
}

/// Client-side signer for one account. A secp256k1 secret is present only for software (test)
/// accounts; with a hardware card the 64-byte signature over `secp256k1_tx_digest` is supplied
/// externally and the card's private key never touches this machine.
pub struct AccountSigner {
    pub key: AccountKey,
    pub mldsa_secret: Option<mldsa44::SecretKey>,
    pub secp_secret: Option<secp256k1::SecretKey>,
}

impl AccountSigner {
    pub fn sign(
        &self,
        signing_bytes: &[u8],
        external_secp_signature: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(self.key.scheme.signature_len());
        out.push(self.key.scheme.tag());
        if self.key.scheme.has_mldsa() {
            let sk = self.mldsa_secret.as_ref().ok_or_else(|| {
                "ML-DSA-44 secret (mldsa44.sk) is required for this account".to_string()
            })?;
            out.extend_from_slice(mldsa44::detached_sign(signing_bytes, sk).as_bytes());
        }
        if self.key.scheme.has_secp256k1() {
            match (external_secp_signature, &self.secp_secret) {
                (Some(sig), _) => out.extend_from_slice(sig),
                (None, Some(sk)) => {
                    let message = secp256k1::Message::from_digest(secp256k1_tx_digest(signing_bytes));
                    out.extend_from_slice(&secp256k1::SECP256K1.sign_ecdsa(&message, sk).serialize_compact());
                }
                (None, None) => {
                    return Err("secp256k1 signature required: this account's secp256k1 key is on a hardware card (use prepare-tx / submit-tx)".into())
                }
            }
        }
        // Never hand out a signature the node would reject.
        verify_account_signature(&self.key, &out, signing_bytes)?;
        Ok(out)
    }
}

/// Fill in `public_key` checks and the tagged signature for `tx`.
pub fn sign_transaction(
    tx: &mut Transaction,
    signer: &AccountSigner,
    external_secp_signature: Option<&[u8]>,
) -> Result<(), String> {
    if tx.public_key != signer.key.encode() || tx.from != signer.key.address() {
        return Err("transaction sender does not match the signing account".into());
    }
    tx.signature.clear();
    let signing_bytes = tx_signing_bytes(CHAIN_ID, tx)?;
    tx.signature = signer.sign(&signing_bytes, external_secp_signature)?;
    Ok(())
}

/// Validator ID = account address of the validator's ML-DSA-44-only account (mode 0x01).
/// Validators are always ML-DSA-44 accounts, so the ID is also where rewards are paid.
pub fn validator_id_from_pubkey_hex(pubkey_hex: &str) -> String {
    let mut encoded = vec![SigningScheme::MlDsa44.tag()];
    encoded.extend(hex::decode(pubkey_hex).unwrap_or_default());
    account_address(&encoded)
}

/// Opaque ML-DSA-44 signing handle. The secret key stays inside methalox-crypto: callers can
/// sign and check the key against a public key, but cannot read the secret bytes back out.
#[derive(Clone)]
pub struct MlDsaSigner {
    sk: mldsa44::SecretKey,
}

impl std::fmt::Debug for MlDsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlDsaSigner(<redacted>)")
    }
}

impl From<mldsa44::SecretKey> for MlDsaSigner {
    /// Wrap a parsed or generated ML-DSA-44 secret key.
    fn from(sk: mldsa44::SecretKey) -> Self {
        Self { sk }
    }
}

impl AccountSigner {
    /// Account signer for an ML-DSA-44 account whose key is held by an MlDsaSigner.
    pub fn from_mldsa_signer(key: AccountKey, signer: &MlDsaSigner) -> Self {
        AccountSigner {
            key,
            mldsa_secret: Some(signer.sk.clone()),
            secp_secret: None,
        }
    }
}

impl MlDsaSigner {
    /// Parse a 2560-byte FIPS 204 ML-DSA-44 secret key (the mldsa44.sk format). The error is in
    /// the same Debug form v13.5.1 reported.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, String> {
        mldsa44::SecretKey::from_bytes(bytes)
            .map(|sk| Self { sk })
            .map_err(|e| format!("{e:?}"))
    }

    /// Generate a fresh keypair (tests and tooling); the secret stays in the handle.
    pub fn generate() -> (mldsa44::PublicKey, Self) {
        let (pk, sk) = mldsa44::keypair();
        (pk, Self { sk })
    }

    /// Detached ML-DSA-44 signature over msg.
    pub fn sign_detached(&self, msg: &[u8]) -> mldsa44::DetachedSignature {
        mldsa44::detached_sign(msg, &self.sk)
    }

    /// Detached ML-DSA-44 signature over msg, as bytes (2420).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_detached(msg).as_bytes().to_vec()
    }

    /// Deterministic ML-DSA-44 signature over msg, as bytes (FIPS 204 deterministic variant).
    /// Only for engines that require identical re-signs; hedged `sign` is the default.
    pub fn sign_deterministic(&self, msg: &[u8]) -> Vec<u8> {
        mldsa44::sign_deterministic(msg, &self.sk)
            .as_bytes()
            .to_vec()
    }
}

#[cfg(test)]
mod env_injection_tests {
    use super::*;
    use methalox_env::{with_entropy, SeededEntropy};

    #[test]
    fn injected_entropy_makes_secp256k1_keygen_repeatable() {
        let a = with_entropy(SeededEntropy::new(42), generate_secp256k1_secret);
        let b = with_entropy(SeededEntropy::new(42), generate_secp256k1_secret);
        assert_eq!(a.secret_bytes(), b.secret_bytes());
        let c = generate_secp256k1_secret();
        assert_ne!(a.secret_bytes(), c.secret_bytes());
    }

    #[test]
    fn injected_entropy_makes_payload_nonce_repeatable() {
        let (_dk, ek) = <ml_kem::MlKem768 as ml_kem::kem::Kem>::generate_keypair();
        let pk_hex = hex::encode(ml_kem::KeyExport::to_bytes(&ek).as_slice());
        let ctx = KemPayloadContext {
            domain_id: "d",
            transaction_id: "t",
            recipient_id: "r",
            key_version: 1,
            aad: b"aad",
        };
        let seal = || kem_seal_payload(&pk_hex, &ctx, b"payload").unwrap().nonce;
        let n1 = with_entropy(SeededEntropy::new(9), seal);
        let n2 = with_entropy(SeededEntropy::new(9), seal);
        assert_eq!(n1, n2);
        assert_ne!(n1, seal());
    }
}

// יְהֹוָה יִרְאֶה
