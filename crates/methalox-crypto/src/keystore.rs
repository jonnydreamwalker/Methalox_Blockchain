// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Keystore: every read, write and generation of secret key files happens here, so raw secret
//! keys never leave methalox-crypto. Moved from the v13.5.1 node; messages are unchanged.

use crate::*;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub const ACCOUNT_PUBLIC_FILE: &str = "account.pub";
pub const ACCOUNT_MLDSA_SECRET_FILE: &str = "mldsa44.sk";
pub const ACCOUNT_SECP256K1_SECRET_FILE: &str = "secp256k1.sk";

pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// Load an account directory and check every secret present matches `account.pub`.
pub fn load_account_dir(dir: &Path) -> Result<AccountSigner, String> {
    let pub_hex = fs::read_to_string(dir.join(ACCOUNT_PUBLIC_FILE))
        .map_err(|e| format!("read {}/{ACCOUNT_PUBLIC_FILE}: {e}", dir.display()))?;
    let key = AccountKey::decode(
        &hex::decode(pub_hex.trim()).map_err(|_| "account.pub is not hex".to_string())?,
    )?;
    let mldsa_path = dir.join(ACCOUNT_MLDSA_SECRET_FILE);
    let mldsa_secret = if key.scheme.has_mldsa() && mldsa_path.exists() {
        let sk = mldsa44::SecretKey::from_bytes(
            &fs::read(&mldsa_path).map_err(|e| format!("read {}: {e}", mldsa_path.display()))?,
        )
        .map_err(|_| "invalid ML-DSA-44 secret file".to_string())?;
        let pk = key
            .mldsa
            .as_ref()
            .ok_or_else(|| "account has no ML-DSA-44 key".to_string())?;
        if !mldsa_secret_matches(pk, &sk) {
            return Err("mldsa44.sk does not match account.pub".into());
        }
        Some(sk)
    } else {
        None
    };
    let secp_path = dir.join(ACCOUNT_SECP256K1_SECRET_FILE);
    let secp_secret = if key.scheme.has_secp256k1() && secp_path.exists() {
        let sk = secp256k1::SecretKey::from_slice(
            &fs::read(&secp_path).map_err(|e| format!("read {}: {e}", secp_path.display()))?,
        )
        .map_err(|_| "invalid secp256k1 secret file".to_string())?;
        if Some(secp256k1::PublicKey::from_secret_key(
            secp256k1::SECP256K1,
            &sk,
        )) != key.secp
        {
            return Err("secp256k1.sk does not match account.pub".into());
        }
        Some(sk)
    } else {
        None
    };
    Ok(AccountSigner {
        key,
        mldsa_secret,
        secp_secret,
    })
}

/// Generate the key parts of a new account in dir (secret files written with mode 0600) and
/// return the account key. With card_pubkey the secp256k1 part comes from a hardware card and
/// no secp256k1 secret is created. Moved from cmd_keygen.
pub fn generate_account_keys(
    scheme: SigningScheme,
    dir: &Path,
    card_pubkey: Option<secp256k1::PublicKey>,
) -> Result<AccountKey, String> {
    let mldsa = if scheme.has_mldsa() {
        let (pk, sk) = mldsa44::keypair();
        write_secret_file(&dir.join(ACCOUNT_MLDSA_SECRET_FILE), &sk.to_file_bytes())?;
        Some(pk)
    } else {
        None
    };
    let secp = if scheme.has_secp256k1() {
        Some(match card_pubkey {
            Some(card) => card,
            None => {
                let sk = generate_secp256k1_secret();
                write_secret_file(&dir.join(ACCOUNT_SECP256K1_SECRET_FILE), &sk.secret_bytes())?;
                secp256k1::PublicKey::from_secret_key(secp256k1::SECP256K1, &sk)
            }
        })
    } else {
        None
    };
    let key = AccountKey::from_parts(scheme, mldsa, secp)?;
    Ok(key)
}

/// Why a secret key file could not be loaded.
#[derive(Debug)]
pub enum SecretFileError {
    Read(std::io::Error),
    Parse(String),
}

impl MlDsaSigner {
    /// Read and parse a 2560-byte FIPS 204 ML-DSA-44 secret key file.
    pub fn from_secret_file(path: &Path) -> Result<Self, SecretFileError> {
        let bytes = fs::read(path).map_err(SecretFileError::Read)?;
        Self::from_secret_bytes(&bytes).map_err(SecretFileError::Parse)
    }
}

/// Software stand-in for a secp256k1 hardware card (TESTS ONLY), used by card-sign-test.
pub struct Secp256k1TestSigner {
    sk: secp256k1::SecretKey,
}

impl Secp256k1TestSigner {
    pub fn from_secret_file(path: &Path) -> Result<Self, SecretFileError> {
        let bytes = fs::read(path).map_err(SecretFileError::Read)?;
        secp256k1::SecretKey::from_slice(&bytes)
            .map(|sk| Self { sk })
            .map_err(|e| SecretFileError::Parse(e.to_string()))
    }

    /// Compact (r ‖ s) ECDSA signature over a 32-byte digest.
    pub fn sign_digest_compact(&self, digest: [u8; 32]) -> [u8; 64] {
        secp256k1::SECP256K1
            .sign_ecdsa(&secp256k1::Message::from_digest(digest), &self.sk)
            .serialize_compact()
    }
}

/// Why an ML-KEM-768 secret file could not be created.
#[derive(Debug)]
pub enum KemSecretFileError {
    Write(std::io::Error),
    Secure(std::io::Error),
}

/// Generate an ML-KEM-768 keypair, write the secret to path (mode 0600 on unix) and return the
/// public (encapsulation) key bytes. Moved from cmd_kem_keygen.
pub fn generate_mlkem768_secret_file(path: &Path) -> Result<Vec<u8>, KemSecretFileError> {
    use ml_kem::{kem::Kem, KeyExport, MlKem768};
    let (secret_key, public_key) = MlKem768::generate_keypair();
    fs::write(path, secret_key.to_bytes().as_slice()).map_err(KemSecretFileError::Write)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(KemSecretFileError::Secure)?;
    }
    Ok(public_key.to_bytes().as_slice().to_vec())
}

// יְהֹוָה יִרְאֶה
