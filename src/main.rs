// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Methalox / XSX hybrid research node — v13.4.1 (maintenance release of v13.4.0: clean 0-warning build,
// ml-kem 0.3.4 KeyExport import, dead-code cleanup, extra transaction/chain-id tests).
// Replay-verified chain recovery and complete private-transfer client lifecycle.
// Experimental only. No real value. See LEGAL_DISCLAIMER.md.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::stream::StreamExt;

use libp2p::{
    core::upgrade,
    gossipsub::{self, IdentTopic, IdentityTransform, MessageAuthenticity},
    identify,
    identity,
    mdns,
    noise,
    ping,
    request_response::{self, ProtocolSupport},
    swarm::{
        dial_opts::{DialOpts, PeerCondition},
        NetworkBehaviour, StreamProtocol, SwarmEvent,
    },
    tcp,
    yamux,
    Multiaddr,
    PeerId,
    Transport,
};

use tokio::signal;
use tokio::sync::{mpsc, oneshot};
use tokio::time;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
use merlin::Transcript;
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem},
    DecapsulationKey, EncapsulationKey, KeyExport, KeyInit as MlKemKeyInit, MlKem768, TryKeyInit,
};
use redb::{Database, TableDefinition};

use pqcrypto_mldsa::mldsa44;
use pqcrypto_traits::sign::{PublicKey as _, SecretKey as _, DetachedSignature as _};

use jsonrpsee::server::{ServerBuilder, RpcModule};
use jsonrpsee::types::{ErrorObjectOwned, ErrorCode};
use tracing::{info, warn, error};
use subtle::ConstantTimeEq;

/// Software release label (reported by the `health` / `get_status` RPCs and the libp2p identify
/// string). Not consensus-critical: changing it does not change genesis, gossip topics or signatures.
pub const NODE_VERSION: &str = "13.4.1";
/// Network / consensus identifier. This is NOT the software version: it is bound into every
/// signed transaction (bincode payload), checked when loading saved state, and shared by the
/// v11-family wire format (gossip topics `methalox-*-v11-<genesis_fp>`, state format 11/12).
/// Changing it is a hard fork that invalidates existing state files and signed transactions,
/// so it intentionally stays `methalox-v11` in the 13.4.x line (see CHANGELOG / decision list).
pub const CHAIN_ID: &str = "methalox-v11";
/// Default ML-DSA-44 validator secret path used by the `keygen` and `loadgen` subcommands.
/// The node itself only loads a validator secret when METHALOX_VALIDATOR_SECRET_FILE is set.
const DEFAULT_VALIDATOR_SECRET_FILE: &str = "validator_mldsa44.sk";

const TX_FEE_BPS: u64 = 10;
const SUPPLY_CAP: u64 = 105_000_000_000;
const FOUNDER_ADDRESS: &str = "cf78099b17aff30d53f4fdcc70d8451764626a0e8efb1b790133fd438e77be88a1d5e213c4bb0b30aa12233ea65713a3aba3e6aa97c26fc691855d9a4e7794ce33b9a30829f0a4614fee2d5e12ece35aa686c6bbb011f1962a9209556c8c8fa4be7c6447cf7040e73a1544fe79dfc1d646fc8317af1fa7299bb3e2cd316903dc86ea734afae1f321f9da197639acb85e5d9845e1c30b41be55d6478ebd53a78fe4a6b6341167aa08544beb3a463e57410ae6644aa2b6d4023ac173050cf00bbbd2ca38da4fb582097864fe8fae2357e5d6601b823c31ee94b4daf3e29b6294d1d05c91fa1b699994112ef05f3ad1c989ecab82321c3471e3634b8ebab0557315721524f18059007988f94ce9a77d866160d5aad46b47859123f4c541eb842f3dd1bf25da3c62e5c0c002823f4cf0689dc59968b7527e4e3e4585dcc6071421821229fbf9cc0df079112646bc4c52f3f7ef75ca24bb2a70097180f4bead42356f1cecc2f44ea9ef5bb6f60ad587d1a32fb7ee87991f5d2b95f0b904e4ac9fc773998d460ceec21acca58fe6e028c05df1559a200ee96d9b674cc4136cc5136da83a943a997b535e5f0ca6c3c37adb8b2841a6b7bae03be176bab02285e2f64db5b7b462664437f785ea831df23eb0b80906a6408c36fde38fc23f7bee1d1e237ae34d9ddcc3a842c0e844d0288951f9b00c2a2fa0647d8fbeba8a2d2fbbd1e711ff062c43be8a8e2591f921018e1acbe031d7d420394deb3572af72b2ee75858e5df4ef34456a342473df275e4747355a3e193d827c9784e0bbfc5599a127c12c6912a3f34fcc0a53dddd090960458ffd0e95a25c805ae96c032b5af51ebe5915422bdef67644db04724722408faf9bba928d0ed02f70439a97b4b14b5f2904e2850efe07245743cae433ae91a2fd253fa1ad7113df9785c84b81f572091f1c5c4f022da33386c31077162c81e86bf2a331d05a672f9f5fc1769556db15caadda0a50c6f2f8c9cfba1e59926252f8da133d89d1e57e983dc047b619f5c9bc7481d8d45f340aa2b491ea9ca05bd9bf3ee4d59bdcb1f381e0543a64d020a07dd289f8b1f89c73cbb87b717391cc7e032876dc714ba0be4ea1e8e34470b6e05f06cc2b0dccbe4791e17a7686a0877a0d39777f0ff384bffecf5bfb4c8576b2083ea1620d772935fe5be4bcc826ccc55ca24a80ae7625af40cf3c71d93ab69b4c15ba9ff6dd5ca9e0b7bfb21febbb324383d426d027451018de7774b8a80567dfb66ec1c1f710ce00174fbed022977f5833cd49c6be93dfd9af412c80f5acbcfd74a41c44a3b07a387b04bfac9be95e44d9ce662feac50ea6f217aa56433b5072f1d57bda3de95e60611727e82c4ee30c93e2ea8107255025c98080979c891aba1dda4db7ed35fdac03413c5c64d22f17c642cb4839eda1b255463d19981137dceadf9bcf7530a113698aeaa1ea41b78490bf205af8151032225f7a447eb408f1521d7d6809a7185bd863519e24e528786092e204dcacb89f5367842135c903d1e6d0ad39ba00d53317e1351cbbe877e559c8a772268f55368b6c09282325daba796604f274c3b3b39593ad9c7035ab2fb577557db4d56fd6a27fef264fe236b35977c6072c75206f4d4939117a16021999a26f1170d92afbeee29b2339f4926abeb66e25f180e8abc0612f5652b7b78b24198dc7c6d22f2ea8babf252915e3c093b8675c889f4007db9191b105b66d73c4277c72ada0c39a7cd6a46f4f82112f77d8daffb9488302568cb0133a663736c629600456be2920866e4c067c5ae1929f1e8f31c3b5123d90add1572589a67172ec3fe527c81913c78f16ea092278bf6338";
const FOUNDER_MLDSA_PUBLIC_HEX: &str = "cf78099b17aff30d53f4fdcc70d8451764626a0e8efb1b790133fd438e77be88a1d5e213c4bb0b30aa12233ea65713a3aba3e6aa97c26fc691855d9a4e7794ce33b9a30829f0a4614fee2d5e12ece35aa686c6bbb011f1962a9209556c8c8fa4be7c6447cf7040e73a1544fe79dfc1d646fc8317af1fa7299bb3e2cd316903dc86ea734afae1f321f9da197639acb85e5d9845e1c30b41be55d6478ebd53a78fe4a6b6341167aa08544beb3a463e57410ae6644aa2b6d4023ac173050cf00bbbd2ca38da4fb582097864fe8fae2357e5d6601b823c31ee94b4daf3e29b6294d1d05c91fa1b699994112ef05f3ad1c989ecab82321c3471e3634b8ebab0557315721524f18059007988f94ce9a77d866160d5aad46b47859123f4c541eb842f3dd1bf25da3c62e5c0c002823f4cf0689dc59968b7527e4e3e4585dcc6071421821229fbf9cc0df079112646bc4c52f3f7ef75ca24bb2a70097180f4bead42356f1cecc2f44ea9ef5bb6f60ad587d1a32fb7ee87991f5d2b95f0b904e4ac9fc773998d460ceec21acca58fe6e028c05df1559a200ee96d9b674cc4136cc5136da83a943a997b535e5f0ca6c3c37adb8b2841a6b7bae03be176bab02285e2f64db5b7b462664437f785ea831df23eb0b80906a6408c36fde38fc23f7bee1d1e237ae34d9ddcc3a842c0e844d0288951f9b00c2a2fa0647d8fbeba8a2d2fbbd1e711ff062c43be8a8e2591f921018e1acbe031d7d420394deb3572af72b2ee75858e5df4ef34456a342473df275e4747355a3e193d827c9784e0bbfc5599a127c12c6912a3f34fcc0a53dddd090960458ffd0e95a25c805ae96c032b5af51ebe5915422bdef67644db04724722408faf9bba928d0ed02f70439a97b4b14b5f2904e2850efe07245743cae433ae91a2fd253fa1ad7113df9785c84b81f572091f1c5c4f022da33386c31077162c81e86bf2a331d05a672f9f5fc1769556db15caadda0a50c6f2f8c9cfba1e59926252f8da133d89d1e57e983dc047b619f5c9bc7481d8d45f340aa2b491ea9ca05bd9bf3ee4d59bdcb1f381e0543a64d020a07dd289f8b1f89c73cbb87b717391cc7e032876dc714ba0be4ea1e8e34470b6e05f06cc2b0dccbe4791e17a7686a0877a0d39777f0ff384bffecf5bfb4c8576b2083ea1620d772935fe5be4bcc826ccc55ca24a80ae7625af40cf3c71d93ab69b4c15ba9ff6dd5ca9e0b7bfb21febbb324383d426d027451018de7774b8a80567dfb66ec1c1f710ce00174fbed022977f5833cd49c6be93dfd9af412c80f5acbcfd74a41c44a3b07a387b04bfac9be95e44d9ce662feac50ea6f217aa56433b5072f1d57bda3de95e60611727e82c4ee30c93e2ea8107255025c98080979c891aba1dda4db7ed35fdac03413c5c64d22f17c642cb4839eda1b255463d19981137dceadf9bcf7530a113698aeaa1ea41b78490bf205af8151032225f7a447eb408f1521d7d6809a7185bd863519e24e528786092e204dcacb89f5367842135c903d1e6d0ad39ba00d53317e1351cbbe877e559c8a772268f55368b6c09282325daba796604f274c3b3b39593ad9c7035ab2fb577557db4d56fd6a27fef264fe236b35977c6072c75206f4d4939117a16021999a26f1170d92afbeee29b2339f4926abeb66e25f180e8abc0612f5652b7b78b24198dc7c6d22f2ea8babf252915e3c093b8675c889f4007db9191b105b66d73c4277c72ada0c39a7cd6a46f4f82112f77d8daffb9488302568cb0133a663736c629600456be2920866e4c067c5ae1929f1e8f31c3b5123d90add1572589a67172ec3fe527c81913c78f16ea092278bf6338";

const BASE_TAIL_REWARD: u64 = 50;
const CAP_TO_MINT_RATIO: u64 = 10_000_000;
const MAX_MEMPOOL: usize = 5_000;
const MAX_TXS_PER_BLOCK: usize = 64;
const MAX_BLOCK_BYTES: usize = 600 * 1024; // keep under gossip 1 MiB
const MAX_FUTURE_SKEW_SECS: u64 = 120;
const GENESIS_TIMESTAMP: u64 = 1_700_000_000;
const EMPTY_BLOCK_INTERVAL_SECS: u64 = 20; // empty-block heartbeat (prod default)
const MAX_REORG_DEPTH: u64 = 64;
const ROUND_SECS: u64 = 10; // eligibility re-rolls every ROUND_SECS after the parent block (liveness)
const MAX_LOCATORS: usize = 40; // honest locator lists have <= 33 entries
const MAX_SIDE_BLOCKS_PER_VALIDATOR: usize = 64;

/// Which eligibility round a block at `ts` falls in, relative to its parent's timestamp.
fn round_for(parent_ts: u64, ts: u64) -> u64 {
    ts.saturating_sub(parent_ts) / ROUND_SECS
}

fn empty_block_interval_secs() -> u64 {
    std::env::var("METHALOX_HEARTBEAT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(EMPTY_BLOCK_INTERVAL_SECS)
}

#[cfg(not(test))]
fn state_file_path() -> PathBuf {
    PathBuf::from(std::env::var("METHALOX_STATE_FILE").unwrap_or_else(|_| "chain_state_v11.bin".into()))
}

/// Unit tests run in parallel threads and every produced/accepted block is persisted, so each
/// test thread gets its own throwaway state file under the system temp dir instead of racing on
/// `./chain_state_v11.bin` in the package directory.
#[cfg(test)]
fn state_file_path() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("methalox-unit-tests-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("create unit-test state dir");
    let thread = format!("{:?}", std::thread::current().id()).replace(|c: char| !c.is_ascii_alphanumeric(), "");
    dir.join(format!("chain_state-{thread}.bin"))
}

fn peer_key_path() -> PathBuf {
    PathBuf::from(std::env::var("METHALOX_PEER_KEY_FILE").unwrap_or_else(|_| "peer_identity.ed25519".into()))
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("time").as_secs()
}

fn founder_address() -> String {
    std::env::var("METHALOX_FOUNDER_ADDRESS").unwrap_or_else(|_| FOUNDER_ADDRESS.to_string())
}

fn load_validator_secret(expected_address: &str) -> Option<mldsa44::SecretKey> {
    let path = match std::env::var("METHALOX_VALIDATOR_SECRET_FILE") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            warn!(
                "METHALOX_VALIDATOR_SECRET_FILE not set — node will not produce blocks (follower mode)"
            );
            return None;
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::metadata(&path) {
            Ok(metadata) if metadata.permissions().mode() & 0o077 == 0 => {}
            Ok(metadata) => {
                error!("Validator secret file permissions are too broad ({:o}); run chmod 600 {}", metadata.permissions().mode() & 0o777, path.display());
                return None;
            }
            Err(error) => {
                error!("Cannot inspect validator secret file {}: {error}", path.display());
                return None;
            }
        }
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            warn!("Cannot read validator secret {}: {e} — follower mode", path.display());
            return None;
        }
    };
    let sk = match mldsa44::SecretKey::from_bytes(&bytes) {
        Ok(sk) => sk,
        Err(e) => {
            error!("Invalid validator secret file {}: {e:?}", path.display());
            return None;
        }
    };
    // Probe: sign fixed message and check address matches node address
    let probe = mldsa44::detached_sign(b"METHALOX_VALIDATOR_PROBE_V1", &sk);
    // Derive public from keypair is not available; verify expected address can verify probe
    // by checking NODE address is a valid ML-DSA pubkey that verifies the probe
    let Ok(pk_bytes) = hex::decode(expected_address) else {
        error!("METHALOX_NODE_ADDRESS is not valid hex public key");
        return None;
    };
    let Ok(pk) = mldsa44::PublicKey::from_bytes(&pk_bytes) else {
        error!("METHALOX_NODE_ADDRESS is not a valid ML-DSA-44 public key");
        return None;
    };
    if mldsa44::verify_detached_signature(&probe, b"METHALOX_VALIDATOR_PROBE_V1", &pk).is_err() {
        error!(
            "Validator secret does not match METHALOX_NODE_ADDRESS {} — refusing to load",
            short(expected_address)
        );
        return None;
    }
    info!("Loaded validator ML-DSA secret for {}", short(expected_address));
    Some(sk)
}


/// Load the per-node private-domain authority signing key from protected local storage.
/// Secret key bytes are never accepted over JSON-RPC.
fn domain_authority_env_prefix(domain_id: &str) -> Result<String, String> {
    let id_bytes = domain_id.as_bytes();
    if id_bytes.is_empty() || id_bytes.len() > 64 {
        return Err("domain id must contain between 1 and 64 UTF-8 bytes".into());
    }
    // Injective encoding: distinct IDs cannot collapse to the same environment prefix.
    let suffix = hex::encode(id_bytes).to_ascii_uppercase();
    Ok(format!("METHALOX_DOMAIN_HEX_{suffix}_AUTHORITY"))
}

/// Load a domain-specific ML-DSA authority. The legacy global variables are retained as
/// a single-domain fallback only; multi-domain nodes should set per-domain variables.
/// Secret key bytes are never accepted over JSON-RPC or P2P.
fn load_private_domain_authority_for(domain_id: &str) -> Result<(String, mldsa44::SecretKey), String> {
    let prefix = domain_authority_env_prefix(domain_id)?;
    let public_var = format!("{prefix}_PUBLIC_KEY_HEX");
    let secret_var = format!("{prefix}_SECRET_FILE");
    let per_domain_public = std::env::var(&public_var);
    let per_domain_secret = std::env::var(&secret_var);
    let (public_key, secret_path) = match (per_domain_public, per_domain_secret) {
        (Ok(public_key), Ok(secret_path)) => (public_key, secret_path),
        (Err(_), Err(_))
            if std::env::var("METHALOX_DEFAULT_PRIVATE_DOMAIN").ok().as_deref() == Some(domain_id) =>
        {
            let public_key = std::env::var("METHALOX_DOMAIN_AUTHORITY_PUBLIC_KEY_HEX")
                .map_err(|_| format!("{public_var} or the explicitly configured single-domain fallback is required"))?;
            let secret_path = std::env::var("METHALOX_DOMAIN_AUTHORITY_SECRET_FILE")
                .map_err(|_| format!("{secret_var} or the explicitly configured single-domain fallback is required"))?;
            (public_key, secret_path)
        }
        _ => return Err(format!("both {public_var} and {secret_var} must be configured; the legacy fallback is permitted only for METHALOX_DEFAULT_PRIVATE_DOMAIN")),
    };
    let path = PathBuf::from(secret_path);
    let metadata = fs::metadata(&path)
        .map_err(|e| format!("cannot stat domain authority secret file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "domain authority secret file permissions are too broad ({mode:o}); set chmod 600"
            ));
        }
    }
    let bytes = fs::read(&path)
        .map_err(|e| format!("cannot read domain authority secret file: {e}"))?;
    let secret = mldsa44::SecretKey::from_bytes(&bytes)
        .map_err(|e| format!("invalid domain authority ML-DSA-44 secret: {e:?}"))?;
    verify_mldsa_secret_matches(&public_key, &secret)?;
    Ok((public_key, secret))
}

fn cmd_keygen(path: &str) {
    let (pk, sk) = mldsa44::keypair();
    let addr = hex::encode(pk.as_bytes());
    if let Err(e) = fs::write(path, sk.as_bytes()) {
        eprintln!("Failed to write secret to {path}: {e}");
        std::process::exit(1);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
            eprintln!("Failed to secure secret file {path}: {e}");
            std::process::exit(1);
        }
    }
    println!("address={addr}");
    println!("secret_file={path}");
    println!("Set METHALOX_NODE_ADDRESS to address and METHALOX_VALIDATOR_SECRET_FILE to secret_file.");
    println!("For a fresh chain as founder also set METHALOX_FOUNDER_ADDRESS to the same address.");
}

fn cmd_kem_keygen(path: &str) {
    let (secret_key, public_key) = MlKem768::generate_keypair();
    if let Err(e) = fs::write(path, secret_key.to_bytes().as_slice()) {
        eprintln!("Failed to write ML-KEM secret to {path}: {e}");
        std::process::exit(1);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
            eprintln!("Failed to secure ML-KEM secret file {path}: {e}");
            std::process::exit(1);
        }
    }
    println!("mlkem768_public_key_hex={}", hex::encode(public_key.to_bytes().as_slice()));
    println!("mlkem768_secret_file={path}");
    println!("Keep the secret file offline and never send it to the domain operator.");
}

fn verify_private_rpc_token(supplied: &str) -> Result<(), String> {
    let expected = std::env::var("METHALOX_PRIVATE_RPC_TOKEN")
        .map_err(|_| "private RPC is disabled until METHALOX_PRIVATE_RPC_TOKEN is configured".to_string())?;
    if expected.len() < 32 {
        return Err("METHALOX_PRIVATE_RPC_TOKEN must contain at least 32 bytes".into());
    }
    let expected_digest = Sha256::digest(expected.as_bytes());
    let supplied_digest = Sha256::digest(supplied.as_bytes());
    if expected_digest.as_slice().ct_eq(supplied_digest.as_slice()).unwrap_u8() != 1 {
        return Err("private RPC authentication failed".into());
    }
    Ok(())
}

fn private_domain_db_path(domain_id: &str) -> PathBuf {
    let root = std::env::var("METHALOX_PRIVATE_DATA_DIR").unwrap_or_else(|_| "private_domains".into());
    let safe_id = hex::encode(Sha256::digest(domain_id.as_bytes()));
    PathBuf::from(root).join(format!("domain-{safe_id}.redb"))
}

fn rpc_http_call(url: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let body_s = body.to_string();
    // Prefer curl so we stay dependency-light (jsonrpsee is server-only here).
    let out = std::process::Command::new("curl")
        .args([
            "-sS",
            "-X",
            "POST",
            url,
            "-H",
            "content-type: application/json",
            "--data-binary",
            &body_s,
        ])
        .output()
        .map_err(|e| format!("curl failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl exit {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("bad json: {e} body={}", String::from_utf8_lossy(&out.stdout)))?;
    if let Some(err) = v.get("error") {
        return Err(format!("rpc error: {err}"));
    }
    Ok(v.get("result").cloned().unwrap_or(serde_json::Value::Null))
}

/// Load an ML-DSA-44 secret for a CLI client command and prove it belongs to `address`
/// (full ML-DSA-44 public key hex) by signing and verifying a fixed probe.
fn load_client_signing_key(sk_path: &str, address: &str) -> Result<mldsa44::SecretKey, String> {
    let bytes = fs::read(sk_path).map_err(|e| format!("read secret: {e}"))?;
    let sk = mldsa44::SecretKey::from_bytes(&bytes).map_err(|e| format!("bad secret: {e:?}"))?;
    let pk_bytes = hex::decode(address).map_err(|_| "address not hex".to_string())?;
    let pk = mldsa44::PublicKey::from_bytes(&pk_bytes).map_err(|_| "address not ML-DSA pubkey".to_string())?;
    let probe = mldsa44::detached_sign(b"METHALOX_VALIDATOR_PROBE_V1", &sk);
    mldsa44::verify_detached_signature(&probe, b"METHALOX_VALIDATOR_PROBE_V1", &pk)
        .map_err(|_| "secret does not match address".to_string())?;
    Ok(sk)
}

/// Sign `tx` with ML-DSA-44 over its bincode encoding with an empty signature field
/// (the exact payload `validate_tx` verifies, which includes `chain_id`).
fn sign_transaction(tx: &mut Transaction, sk: &mldsa44::SecretKey) -> Result<(), String> {
    tx.signature.clear();
    let msg = bincode::serialize(&*tx).map_err(|e| format!("serialize tx: {e}"))?;
    tx.signature = mldsa44::detached_sign(&msg, sk).as_bytes().to_vec();
    Ok(())
}

/// Submit a signed transaction through the node's `submit_tx` JSON-RPC method.
fn submit_signed_tx(rpc: &str, tx: &Transaction) -> Result<serde_json::Value, String> {
    let raw = bincode::serialize(tx).map_err(|e| format!("serialize tx: {e}"))?;
    // JSON-RPC params: one positional Vec<u8> as JSON array of numbers
    rpc_http_call(rpc, "submit_tx", serde_json::json!([raw]))
}

/// Current confirmed XSX account nonce as reported by `get_balance`.
fn fetch_xsx_nonce(rpc: &str, address: &str) -> Result<u64, String> {
    let bal = rpc_http_call(rpc, "get_balance", serde_json::json!([address]))?;
    Ok(bal.get("nonce").and_then(|v| v.as_u64()).unwrap_or(0))
}

fn new_xsx_transaction(from: &str, to: &str, amount: u64, kind: TransactionKind, nonce: u64) -> Transaction {
    Transaction {
        from: from.to_string(),
        to: to.to_string(),
        amount,
        kind,
        signature: Vec::new(),
        timestamp: now_secs(),
        nonce,
        commitment: String::new(),
        blinding_factor: 0,
        asset: "XSX".into(),
        chain_id: CHAIN_ID.into(),
    }
}

fn exit_with(message: String) -> ! {
    eprintln!("{message}");
    std::process::exit(1);
}

/// `transfer` / `stake` client subcommands: sign one XSX transaction with the account's
/// ML-DSA-44 key and submit it. A Stake debits `amount` and registers the sender as validator.
fn cmd_send(rpc: &str, sk_path: &str, from: &str, action: SendAction, amount: u64) {
    let sk = load_client_signing_key(sk_path, from).unwrap_or_else(|e| exit_with(e));
    let nonce = fetch_xsx_nonce(rpc, from)
        .unwrap_or_else(|e| exit_with(format!("get_balance: {e}")))
        .checked_add(1)
        .unwrap_or_else(|| exit_with("nonce overflow".into()));
    let (to, kind) = match action {
        SendAction::Transfer { to } => (to, TransactionKind::Transfer),
        SendAction::Stake => (from.to_string(), TransactionKind::Stake { amount, vrf_pubkey: Vec::new() }),
    };
    let mut tx = new_xsx_transaction(from, &to, amount, kind, nonce);
    sign_transaction(&mut tx, &sk).unwrap_or_else(|e| exit_with(e));
    match submit_signed_tx(rpc, &tx) {
        Ok(_) => println!("submitted nonce={nonce} amount={amount} from={} to={}", short(from), short(&to)),
        Err(e) => exit_with(format!("rejected: {e}")),
    }
}

enum SendAction {
    Transfer { to: String },
    Stake,
}

fn cmd_loadgen(rpc: &str, sk_path: &str, address: &str, count: u64, amount: u64) {
    let sk = load_client_signing_key(sk_path, address).unwrap_or_else(|e| exit_with(e));
    let mut nonce = fetch_xsx_nonce(rpc, address).unwrap_or_else(|e| exit_with(format!("get_balance: {e}")));
    println!("loadgen start address={} nonce={nonce} count={count} amount={amount}", short(address));

    let mut submitted = 0u64;
    let mut rejected = 0u64;
    for i in 0..count {
        nonce = match nonce.checked_add(1) {
            Some(next) => next,
            None => { eprintln!("nonce overflow; stopping loadgen"); break; }
        };
        let mut tx = new_xsx_transaction(address, address, amount, TransactionKind::Transfer, nonce);
        if let Err(e) = sign_transaction(&mut tx, &sk) {
            exit_with(e);
        }
        match submit_signed_tx(rpc, &tx) {
            Ok(_) => {
                submitted += 1;
                if i < 3 || i + 1 == count {
                    println!("submitted #{}/{} nonce={nonce}", i + 1, count);
                }
            }
            Err(e) => {
                rejected += 1;
                eprintln!("reject #{}/{} nonce={nonce}: {e}", i + 1, count);
                // best-effort: refresh nonce from node
                if let Ok(n) = fetch_xsx_nonce(rpc, address) {
                    nonce = n;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    println!("loadgen done submitted={submitted} rejected={rejected}");
}



fn load_or_create_peer_key() -> identity::Keypair {
    let path = peer_key_path();
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::metadata(&path).unwrap_or_else(|e| panic!("cannot inspect peer identity {}: {e}", path.display()));
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                panic!("peer identity file permissions are too broad ({mode:o}); run chmod 600 {}", path.display());
            }
        }
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("cannot read peer identity {}: {e}", path.display()));
        return identity::Keypair::from_protobuf_encoding(&bytes)
            .unwrap_or_else(|e| panic!("peer identity {} is corrupt or invalid: {e}; refusing to silently rotate node identity", path.display()));
    }
    let kp = identity::Keypair::generate_ed25519();
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).unwrap_or_else(|e| panic!("cannot create peer identity directory {}: {e}", parent.display()));
    }
    let enc = kp.to_protobuf_encoding().unwrap_or_else(|e| panic!("cannot encode new peer identity: {e}"));
    fs::write(&path, enc).unwrap_or_else(|e| panic!("cannot persist new peer identity {}: {e}", path.display()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("cannot secure peer identity file {}: {e}", path.display()));
    }
    info!("Created persistent peer identity at {}", path.display());
    kp
}

#[derive(NetworkBehaviour)]
struct MethaloxBehaviour {
    gossipsub: gossipsub::Behaviour,
    mdns: mdns::tokio::Behaviour,
    ping: ping::Behaviour,
    identify: identify::Behaviour,
    /// Point-to-point receipt exchange. The receipt itself is independently ML-DSA signed;
    /// Noise protects the network hop but currently uses classical Ed25519 peer identities.
    private_relay: request_response::cbor::Behaviour<PrivateRelayRequest, PrivateRelayResponse>,
}

struct PrivateRelayCommand {
    peer: PeerId,
    request: PrivateRelayRequest,
    reply: oneshot::Sender<Result<PrivateRelayResponse, String>>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
enum SyncMessage {
    RequestBlocks { from_index: u64 },
    RequestBlocksLocator { locators: Vec<String> },
    BlocksResponse { blocks: Vec<Block> },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
enum TransactionKind {
    Transfer,
    Stake { amount: u64, vrf_pubkey: Vec<u8> },
    /// Public record of a private-domain settlement. It carries no public amount.
    AnchorPrivate { anchor: PublicSettlementAnchor },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Transaction {
    from: String,
    to: String,
    amount: u64,
    kind: TransactionKind,
    signature: Vec<u8>,
    timestamp: u64,
    nonce: u64,
    commitment: String,
    blinding_factor: u64,
    asset: String,
    /// Bound into the signed payload — rejects cross-chain replay
    chain_id: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Block {
    index: u64,
    timestamp: u64,
    transactions: Vec<Transaction>,
    prev_hash: String,
    hash: String,
    /// ML-DSA-44 detached signature over `hash` (hex string as UTF-8 bytes), by validator key
    validator_signature: Vec<u8>,
    validator: String,
    fees_collected: BTreeMap<String, u64>,
    vrf_proof: Vec<u8>,
    vrf_output: Vec<u8>,
}


/// Build a zero-amount public-chain transaction that records a private settlement anchor.
/// The caller supplies the public-chain account nonce for the PRIVATE_ANCHOR asset.
fn sign_private_anchor_transaction(
    anchor: PublicSettlementAnchor,
    signer_pubkey_hex: &str,
    nonce: u64,
    secret_key: &mldsa44::SecretKey,
) -> Result<Transaction, String> {
    if !valid_public_anchor(&anchor) {
        return Err("invalid private settlement anchor".into());
    }
    let mut tx = Transaction {
        from: signer_pubkey_hex.to_string(),
        to: anchor.domain_id.clone(),
        amount: 0,
        kind: TransactionKind::AnchorPrivate { anchor },
        signature: Vec::new(),
        timestamp: now_secs(),
        nonce,
        commitment: String::new(),
        blinding_factor: 0,
        asset: "PRIVATE_ANCHOR".to_string(),
        chain_id: CHAIN_ID.to_string(),
    };
    let message = bincode::serialize(&tx).map_err(|e| format!("anchor transaction serialization failed: {e}"))?;
    tx.signature = mldsa44::detached_sign(&message, secret_key).as_bytes().to_vec();
    Ok(tx)
}

fn validator_id_from_pubkey_hex(pubkey_hex: &str) -> String {
    let bytes = hex::decode(pubkey_hex).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

fn genesis_fp_from_hash(genesis_hash: &str) -> String {
    genesis_hash.chars().take(8).collect()
}

fn short(a: &str) -> String {
    let n = a.chars().count();
    if n <= 20 {
        return a.to_string();
    }
    format!(
        "{}..{}",
        a.chars().take(8).collect::<String>(),
        a.chars().skip(n.saturating_sub(6)).collect::<String>()
    )
}

fn tx_fee(tx: &Transaction) -> Option<u64> {
    if matches!(tx.kind, TransactionKind::Stake { .. } | TransactionKind::AnchorPrivate { .. }) {
        return Some(0);
    }
    tx.amount.checked_mul(TX_FEE_BPS).map(|v| v / 10_000)
}

fn expected_fees(txs: &[Transaction]) -> Option<BTreeMap<String, u64>> {
    let mut m = BTreeMap::new();
    for tx in txs {
        let f = tx_fee(tx)?;
        if f > 0 {
            let e = m.entry(tx.asset.clone()).or_insert(0u64);
            *e = e.checked_add(f)?;
        }
    }
    Some(m)
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct MethaloxChainState {
    /// Schema version for disk format (v11 = 11, signed blocks + short validator IDs)
    format_version: u32,
    chain_id: String,
    blocks: Vec<Block>,
    balances: HashMap<String, HashMap<String, (u64, u64)>>,
    treasury: HashMap<String, u64>,
    xsx_circulating: u64,
    tx_pool: Vec<Transaction>,
    /// Short validator IDs (sha256(pubkey) hex)
    validators: HashSet<String>,
    staked: HashMap<String, u64>,
    /// short_id -> full ML-DSA pubkey hex
    validator_keys: HashMap<String, String>,
    /// Full founder pubkey hex (runtime fee rake target)
    founder_pubkey: String,
    vrf_public_keys: HashMap<String, Vec<u8>>,
    node_vrf_public_bytes: Vec<u8>,
}

/// v12 state is the exact v11 serialized prefix followed by the private-anchor index.
/// Keeping the legacy prefix allows a v12 binary to import an existing v11 state file.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct MethaloxChainStateV12 {
    base: MethaloxChainState,
    format_version: u32,
    anchored_private_txs: HashSet<(String, String)>,
}

struct MethaloxChain {
    blocks: Vec<Block>,
    balances: HashMap<String, HashMap<String, (u64, u64)>>,
    treasury: HashMap<String, u64>,
    xsx_circulating: u64,
    tx_pool: Vec<Transaction>,
    validators: HashSet<String>,
    staked: HashMap<String, u64>,
    validator_keys: HashMap<String, String>,
    founder_pubkey: String,
    anchored_private_txs: HashSet<(String, String)>,
    node_address: String,
    /// sha256(node_address) when node_address is a full pubkey hex
    node_validator_id: String,
    /// Loaded ML-DSA secret for block production (None => never produce)
    validator_sk: Option<mldsa44::SecretKey>,
    /// Non-canonical blocks by hash (memory only)
    side_blocks: HashMap<String, Block>,
}

fn valid_public_anchor(anchor: &PublicSettlementAnchor) -> bool {
    if anchor.domain_id.trim().is_empty()
        || !is_fixed_hex(&anchor.transaction_id, 32)
        || !is_fixed_hex(&anchor.amount_commitment, 32)
        || !is_fixed_hex(&anchor.event_hash, 32)
    {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"METHALOX_PRIVATE_EVENT_V2");
    hasher.update(anchor.domain_id.as_bytes());
    hasher.update(anchor.transaction_id.as_bytes());
    hasher.update(anchor.amount_commitment.as_bytes());
    hex::encode(hasher.finalize()) == anchor.event_hash
}

fn is_fixed_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2 && hex::decode(value).map(|v| v.len() == bytes).unwrap_or(false)
}

impl MethaloxChain {
    fn new(node_address: String) -> Self {
        Self::new_with_founder(node_address, founder_address())
    }

    fn new_with_founder(node_address: String, founder: String) -> Self {
        let founder_vid = validator_id_from_pubkey_hex(&founder);
        let mut validator_keys = HashMap::new();
        validator_keys.insert(founder_vid.clone(), founder.clone());

        let mut genesis = Block {
            index: 0,
            timestamp: GENESIS_TIMESTAMP,
            transactions: vec![],
            prev_hash: "0".to_string(),
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: founder_vid.clone(),
            fees_collected: BTreeMap::new(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        genesis.hash = Self::hash_block(&genesis);
        // Genesis is unsigned by design (bootstrap); only index>0 require signatures

        let mut balances = HashMap::new();
        balances.insert(
            founder.clone(),
            [("XSX".to_string(), (21_000_000_000u64, 0u64))].into_iter().collect(),
        );

        let mut validators = HashSet::new();
        validators.insert(founder_vid.clone());

        let mut staked = HashMap::new();
        staked.insert(founder_vid, 10_000_000u64);

        let node_validator_id = if hex::decode(&node_address).is_ok() && node_address.len() > 64 {
            validator_id_from_pubkey_hex(&node_address)
        } else {
            String::new()
        };

        Self {
            blocks: vec![genesis],
            balances,
            treasury: HashMap::new(),
            xsx_circulating: 21_000_000_000u64,
            tx_pool: vec![],
            validators,
            staked,
            validator_keys,
            founder_pubkey: founder,
            anchored_private_txs: HashSet::new(),
            node_address,
            node_validator_id,
            validator_sk: None,
            side_blocks: HashMap::new(),
        }
    }

    fn from_state(state: MethaloxChainState, node_address: String) -> Result<Self, String> {
        if state.format_version != 11 {
            return Err(format!(
                "Unsupported state format_version {} (want 11 / methalox-v11). Quarantine old state and start fresh.",
                state.format_version
            ));
        }
        if !state.chain_id.is_empty() && state.chain_id != CHAIN_ID {
            return Err(format!("chain_id mismatch: got {}, want {}", state.chain_id, CHAIN_ID));
        }
        if state.blocks.is_empty() {
            return Err("saved canonical chain is empty".into());
        }
        let founder_pubkey = if state.founder_pubkey.is_empty() {
            founder_address()
        } else {
            state.founder_pubkey.clone()
        };
        let node_validator_id = if hex::decode(&node_address).is_ok() && node_address.len() > 64 {
            validator_id_from_pubkey_hex(&node_address)
        } else {
            String::new()
        };

        // Do not trust persisted balances, stakes, validator registries or supply counters.
        // Reconstruct them from genesis and the canonical signed block history, then compare
        // them with the snapshot. This makes the block log the source of truth on restart.
        let mut replay = Self::new_with_founder(node_address.clone(), founder_pubkey.clone());
        if state.blocks[0].hash != replay.blocks[0].hash {
            return Err("saved genesis block does not match the configured founder/genesis".into());
        }
        for block in state.blocks.iter().skip(1) {
            if !replay.validate_block(block) {
                return Err(format!("canonical block {} failed validation during state replay", block.index));
            }
            for tx in &block.transactions {
                replay.apply_tx_effects(tx);
            }
            replay.blocks.push(block.clone());
            replay.apply_fees(&block.fees_collected, &block.validator);
            replay.distribute_tail_reward();
        }

        if replay.balances != state.balances {
            return Err("saved balance snapshot does not match canonical block replay".into());
        }
        if replay.treasury != state.treasury {
            return Err("saved treasury snapshot does not match canonical block replay".into());
        }
        if replay.xsx_circulating != state.xsx_circulating {
            return Err("saved circulating supply does not match canonical block replay".into());
        }
        if replay.validators != state.validators {
            return Err("saved validator set does not match canonical block replay".into());
        }
        if replay.staked != state.staked {
            return Err("saved stake balances do not match canonical block replay".into());
        }
        if replay.validator_keys != state.validator_keys {
            return Err("saved validator key registry does not match canonical block replay".into());
        }

        replay.founder_pubkey = founder_pubkey;
        replay.node_address = node_address;
        replay.node_validator_id = node_validator_id;
        replay.tx_pool.clear(); // mempool is intentionally not restored from disk
        Ok(replay)
    }

    fn to_state(&self) -> MethaloxChainState {
        MethaloxChainState {
            format_version: 11,
            chain_id: CHAIN_ID.to_string(),
            blocks: self.blocks.clone(),
            balances: self.balances.clone(),
            treasury: self.treasury.clone(),
            xsx_circulating: self.xsx_circulating,
            // Do not persist mempool (can be tens of MB rewritten every block)
            tx_pool: Vec::new(),
            validators: self.validators.clone(),
            staked: self.staked.clone(),
            validator_keys: self.validator_keys.clone(),
            founder_pubkey: self.founder_pubkey.clone(),
            vrf_public_keys: HashMap::new(),
            node_vrf_public_bytes: vec![],
        }
    }

    fn genesis_fingerprint(&self) -> String {
        self.blocks
            .first()
            .map(|b| genesis_fp_from_hash(&b.hash))
            .unwrap_or_else(|| "00000000".into())
    }

    fn sync_locators(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.blocks.is_empty() {
            return out;
        }
        let tip = self.blocks.len() - 1;
        out.push(self.blocks[tip].hash.clone());
        let mut step = 1usize;
        while step <= tip {
            out.push(self.blocks[tip - step].hash.clone());
            step = step.saturating_mul(2);
            if out.len() >= 32 {
                break;
            }
        }
        if let Some(g) = self.blocks.first() {
            if out.last().map(|h| h != &g.hash).unwrap_or(true) {
                out.push(g.hash.clone());
            }
        }
        out
    }

    fn index_of_hash(&self, h: &str) -> Option<usize> {
        self.blocks.iter().rposition(|b| b.hash == h) // locators sit near the tip
    }

    fn blocks_after_locators(&self, locators: &[String]) -> Vec<Block> {
        // Each lookup is O(chain); an unbounded peer-supplied list is a cheap DoS.
        let locators = &locators[..locators.len().min(MAX_LOCATORS)];
        let mut start = 0usize;
        for loc in locators {
            if let Some(i) = self.index_of_hash(loc) {
                start = i + 1;
                break;
            }
        }
        let mut blocks = Vec::new();
        let mut bytes_est = 0usize;
        for b in self.blocks.iter().skip(start) {
            let enc = bincode::serialize(b).unwrap_or_default();
            if !blocks.is_empty() && bytes_est + enc.len() > 800 * 1024 {
                break;
            }
            if blocks.len() >= 50 {
                break;
            }
            bytes_est += enc.len();
            blocks.push(b.clone());
        }
        blocks
    }

    fn known_block(&self, hash: &str) -> bool {
        self.blocks.iter().any(|b| b.hash == hash) || self.side_blocks.contains_key(hash)
    }

    fn chain_better(a_len: usize, a_tip: &str, b_len: usize, b_tip: &str) -> bool {
        if a_len != b_len {
            a_len > b_len
        } else {
            a_tip < b_tip
        }
    }

    fn build_chain_to_hash(&self, tip_hash: &str) -> Option<Vec<Block>> {
        let mut path = Vec::new();
        let mut cur = tip_hash.to_string();
        for _ in 0..10_000 {
            if let Some(b) = self.blocks.iter().find(|b| b.hash == cur) {
                path.push(b.clone());
                if b.index == 0 {
                    path.reverse();
                    return Some(path);
                }
                cur = b.prev_hash.clone();
                continue;
            }
            if let Some(b) = self.side_blocks.get(&cur) {
                path.push(b.clone());
                if b.index == 0 {
                    path.reverse();
                    return Some(path);
                }
                cur = b.prev_hash.clone();
                continue;
            }
            return None;
        }
        None
    }

    fn replay_from_blocks(&self, blocks: Vec<Block>) -> Option<MethaloxChain> {
        if blocks.is_empty() || blocks[0].index != 0 {
            return None;
        }
        let mut c = MethaloxChain::new_with_founder(self.node_address.clone(), self.founder_pubkey.clone());
        c.founder_pubkey = self.founder_pubkey.clone();
        c.validator_sk = self.validator_sk;
        c.node_validator_id = self.node_validator_id.clone();
        if blocks[0].hash != c.blocks[0].hash {
            return None;
        }
        for b in blocks.iter().skip(1) {
            if !c.validate_block(b) {
                return None;
            }
            for tx in &b.transactions {
                c.apply_tx_effects(tx);
            }
            c.blocks.push(b.clone());
            c.apply_fees(&b.fees_collected, &b.validator);
            c.distribute_tail_reward();
        }
        let confirmed: HashSet<(String, u64, String)> = blocks
            .iter()
            .flat_map(|b| b.transactions.iter().map(|t| (t.from.clone(), t.nonce, t.asset.clone())))
            .collect();
        let mut pool: Vec<Transaction> = self
            .tx_pool
            .iter()
            .filter(|&t| !confirmed.contains(&(t.from.clone(), t.nonce, t.asset.clone())))
            .cloned()
            .collect();
        // also salvage txs from orphaned canonical suffix not in new chain
        let new_hashes: HashSet<String> = blocks.iter().map(|b| b.hash.clone()).collect();
        for b in &self.blocks {
            if new_hashes.contains(&b.hash) {
                continue;
            }
            for t in &b.transactions {
                if !confirmed.contains(&(t.from.clone(), t.nonce, t.asset.clone())) {
                    pool.push(t.clone());
                }
            }
        }
        let mut seen = HashSet::new();
        pool.retain(|t| seen.insert((t.from.clone(), t.nonce, t.asset.clone())));
        c.tx_pool = pool;
        // Keep side blocks not on the new canonical path (capped)
        let new_hashes: HashSet<String> = c.blocks.iter().map(|b| b.hash.clone()).collect();
        c.side_blocks = self
            .side_blocks
            .iter()
            .filter(|(h, _)| !new_hashes.contains(*h))
            .map(|(h, b)| (h.clone(), b.clone()))
            .take(10_000)
            .collect();
        c.prune_mempool();
        Some(c)
    }

    fn consider_side_block(&mut self, block: Block) {
        if self.known_block(&block.hash) {
            return;
        }
        // Only keep blocks that could still matter: within the reorg window, and a bounded number
        // per validator. Without this, any single staker can fill memory with signed junk and
        // lock out legitimate fork blocks.
        let tip_idx = (self.blocks.len() as u64).saturating_sub(1);
        if block.index + MAX_REORG_DEPTH < tip_idx || block.index > tip_idx + MAX_REORG_DEPTH {
            return;
        }
        if self.side_blocks.values().filter(|b| b.validator == block.validator).count()
            >= MAX_SIDE_BLOCKS_PER_VALIDATOR
        {
            return;
        }
        // structural checks
        if Self::hash_block(&block) != block.hash {
            return;
        }
        if block.index > 0 && !self.verify_block_signature(&block) {
            return;
        }
        // equivocation evidence
        for b in self.blocks.iter().chain(self.side_blocks.values()) {
            if b.index == block.index && b.validator == block.validator && b.hash != block.hash {
                warn!(
                    "EQUIVOCATION evidence: validator {} height {} {} vs {}",
                    short(&block.validator),
                    block.index,
                    short(&b.hash),
                    short(&block.hash)
                );
            }
        }
        if self.side_blocks.len() < 10_000 {
            self.side_blocks.insert(block.hash.clone(), block.clone());
        }
        let tip = self.blocks.last().map(|b| b.hash.clone()).unwrap_or_default();
        let tip_len = self.blocks.len();
        let Some(path) = self.build_chain_to_hash(&block.hash) else {
            return;
        };
        let cand_tip = path.last().map(|b| b.hash.as_str()).unwrap_or("");
        if !Self::chain_better(path.len(), cand_tip, tip_len, &tip) {
            return;
        }
        // Reorg *depth* = how far back common ancestor is from OUR tip.
        // This is NOT a limit on how many blocks a fresh node may download on initial sync
        // (initial sync extends the tip via apply_incoming_block, never reorgs).
        let common = path
            .iter()
            .enumerate()
            .take_while(|(i, b)| self.blocks.get(*i).map(|x| x.hash == b.hash).unwrap_or(false))
            .count();
        let depth = tip_len.saturating_sub(common);
        if depth as u64 > MAX_REORG_DEPTH {
            warn!("refusing reorg deeper than {MAX_REORG_DEPTH} (ancestor depth={depth})");
            return;
        }
        // Atomic: replay builds a scratch chain; live state is untouched until Option::Some returns.
        // On failure (None), balances/stakes/mempool stay as they were.
        let Some(new_c) = self.replay_from_blocks(path) else {
            warn!("reorg replay failed — live state unchanged");
            return;
        };
        info!(
            "REORG to tip {} height {}",
            short(new_c.blocks.last().map(|b| b.hash.as_str()).unwrap_or("")),
            new_c.blocks.len().saturating_sub(1)
        );
        *self = new_c;
        self.save_to_disk().unwrap_or_else(|error| {
            panic!("FATAL: canonical reorganization could not be durably saved: {error}");
        });
    }

    fn prune_side_blocks(&mut self) {
        let tip_idx = (self.blocks.len() as u64).saturating_sub(1);
        self.side_blocks.retain(|_, b| b.index + MAX_REORG_DEPTH >= tip_idx);
    }

    fn height(&self) -> u64 {
        self.blocks.last().map(|b| b.index).unwrap_or(0)
    }

    fn hash_block(block: &Block) -> String {
        let mut temp = block.clone();
        temp.hash = String::new();
        temp.validator_signature = Vec::new();
        let serialized = bincode::serialize(&temp).unwrap();
        hex::encode(Sha256::digest(&serialized))
    }

    fn verify_block_signature(&self, block: &Block) -> bool {
        if block.validator_signature.is_empty() || block.hash.is_empty() {
            return false;
        }
        let Some(pk_hex) = self.validator_keys.get(&block.validator) else {
            return false;
        };
        let Ok(pk_bytes) = hex::decode(pk_hex) else {
            return false;
        };
        let Ok(public_key) = mldsa44::PublicKey::from_bytes(&pk_bytes) else {
            return false;
        };
        let Ok(signature) = mldsa44::DetachedSignature::from_bytes(&block.validator_signature) else {
            return false;
        };
        // Sign the hash hex string bytes (stable, already committed)
        mldsa44::verify_detached_signature(&signature, block.hash.as_bytes(), &public_key).is_ok()
    }

    fn sign_block_hash(hash: &str, sk: &mldsa44::SecretKey) -> Vec<u8> {
        let sig = mldsa44::detached_sign(hash.as_bytes(), sk);
        sig.as_bytes().to_vec()
    }

    fn is_reward_eligible(prev_hash: &str, validator: &str, stake: u64, total_stake: u64, round: u64) -> bool {
        if total_stake == 0 || stake == 0 || stake > total_stake {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update(b"METHALOX_POS_V2");
        hasher.update(prev_hash.as_bytes());
        hasher.update(validator.as_bytes());
        hasher.update(round.to_be_bytes());
        let digest = hasher.finalize();
        let random_value = u128::from_be_bytes(digest[0..16].try_into().unwrap());
        let threshold = ((u128::MAX / total_stake as u128) * stake as u128)
            + ((u128::MAX % total_stake as u128) * stake as u128 / total_stake as u128);
        random_value < threshold
    }

    fn checked_total_stake(&self) -> Option<u64> {
        self.staked.values().try_fold(0u64, |sum, value| sum.checked_add(*value))
    }

    fn validate_block(&self, block: &Block) -> bool {
        let last_block = match self.blocks.last() {
            Some(b) => b,
            None => return false,
        };

        let Some(expected_index) = last_block.index.checked_add(1) else { return false; };
        if block.index != expected_index || block.prev_hash != last_block.hash {
            return false;
        }

        if Self::hash_block(block) != block.hash {
            return false;
        }

        // Index > 0 must carry a valid ML-DSA signature by validator
        if block.index > 0 && !self.verify_block_signature(block) {
            return false;
        }

        if block.transactions.len() > MAX_TXS_PER_BLOCK {
            return false;
        }

        // Soft size gate so blocks stay publishable under gossip max_transmit_size (1 MiB)
        if let Ok(enc) = bincode::serialize(block) {
            if enc.len() > MAX_BLOCK_BYTES {
                return false;
            }
        }

        // Basic timestamp sanity (research-grade, not production clock sync)
        if block.timestamp.saturating_add(MAX_FUTURE_SKEW_SECS) < last_block.timestamp {
            return false;
        }
        if block.timestamp > now_secs().saturating_add(MAX_FUTURE_SKEW_SECS) {
            return false;
        }

        if !self.validators.contains(&block.validator) {
            return false;
        }

        let Some(total_stake) = self.checked_total_stake() else { return false; };
        let stake = self.staked.get(&block.validator).copied().unwrap_or(0);
        let round = round_for(last_block.timestamp, block.timestamp);
        if !Self::is_reward_eligible(&block.prev_hash, &block.validator, stake, total_stake, round) {
            return false;
        }

        match expected_fees(&block.transactions) {
            Some(f) if f == block.fees_collected => {}
            _ => return false,
        }

        // Full tx validation against THIS tip (parent) state — running balances/nonces.
        // Also check reward/fee credits before apply_* uses checked expectations.
        if !self.validate_block_txs_on_tip(&block.transactions) {
            return false;
        }
        if !self.validate_block_post_state_effects(block) {
            return false;
        }

        true
    }

    /// Ensure tx effects, fee distributions and tail rewards cannot overflow or underflow.
    /// This mirrors deterministic state application without mutating the live chain.
    fn validate_block_post_state_effects(&self, block: &Block) -> bool {
        let mut balances = self.balances.clone();
        let mut staked = self.staked.clone();
        let mut validator_keys = self.validator_keys.clone();
        for tx in &block.transactions {
            let Some(fee) = tx_fee(tx) else { return false; };
            let Some(total_debit) = tx.amount.checked_add(fee) else { return false; };
            let sender = balances.entry(tx.from.clone()).or_default().entry(tx.asset.clone()).or_insert((0, 0));
            let Some(next_sender) = sender.0.checked_sub(total_debit) else { return false; };
            let Some(next_nonce) = sender.1.checked_add(1) else { return false; };
            sender.0 = next_sender;
            sender.1 = next_nonce;
            match &tx.kind {
                TransactionKind::Transfer => {
                    let recipient = balances.entry(tx.to.clone()).or_default().entry(tx.asset.clone()).or_insert((0, 0));
                    let Some(next) = recipient.0.checked_add(tx.amount) else { return false; };
                    recipient.0 = next;
                }
                TransactionKind::Stake { amount, .. } => {
                    let vid = validator_id_from_pubkey_hex(&tx.from);
                    let value = staked.entry(vid.clone()).or_insert(0);
                    let Some(next) = value.checked_add(*amount) else { return false; };
                    *value = next;
                    validator_keys.insert(vid, tx.from.clone());
                }
                TransactionKind::AnchorPrivate { .. } => {}
            }
        }
        let validator_account = validator_keys.get(&block.validator).cloned().unwrap_or_else(|| block.validator.clone());
        let mut circulating_supply = self.xsx_circulating;
        for (asset, total_fee) in &block.fees_collected {
            let validator_share = *total_fee / 2;
            let founder_rake = *total_fee - validator_share;
            let validator = balances.entry(validator_account.clone()).or_default().entry(asset.clone()).or_insert((0, 0));
            let Some(next_validator) = validator.0.checked_add(validator_share) else { return false; };
            validator.0 = next_validator;
            if asset == "XSX" {
                let burn = founder_rake / 100;
                let Some(after_burn) = circulating_supply.checked_sub(burn) else { return false; };
                circulating_supply = after_burn;
                let founder_keep = founder_rake - burn;
                let founder = balances.entry(self.founder_pubkey.clone()).or_default().entry(asset.clone()).or_insert((0, 0));
                let Some(next_founder) = founder.0.checked_add(founder_keep) else { return false; };
                founder.0 = next_founder;
            } else {
                let founder = balances.entry(self.founder_pubkey.clone()).or_default().entry(asset.clone()).or_insert((0, 0));
                let Some(next_founder) = founder.0.checked_add(founder_rake) else { return false; };
                founder.0 = next_founder;
            }
        }
        let total_stake = match staked.values().try_fold(0u64, |sum, value| sum.checked_add(*value)) {
            Some(total) if total > 0 => total,
            _ => return false,
        };
        let shortfall = SUPPLY_CAP.saturating_sub(circulating_supply);
        let dynamic = shortfall / CAP_TO_MINT_RATIO;
        let reward = BASE_TAIL_REWARD.saturating_add(dynamic).min(shortfall);
        if circulating_supply.checked_add(reward).is_none() { return false; }
        if reward > 0 {
            for (vid, stake) in &staked {
                let account = validator_keys.get(vid).cloned().unwrap_or_else(|| vid.clone());
                let share = (reward as u128 * *stake as u128 / total_stake as u128) as u64;
                let balance = balances.entry(account).or_default().entry("XSX".to_string()).or_insert((0, 0));
                let Some(next) = balance.0.checked_add(share) else { return false; };
                balance.0 = next;
            }
        }
        true
    }

    /// Validate txs as if applied in order on current tip state (parent of the candidate block).
    /// Does not mutate self. Used by tip extension and by scratch-chain reorg replay.
    fn validate_block_txs_on_tip(&self, txs: &[Transaction]) -> bool {
        let mut seen_sender_asset = HashSet::new();
        let mut seen_private_anchors = HashSet::new();
        let mut running = self.balances.clone();
        let mut running_staked = self.staked.clone();
        for tx in txs {
            if !seen_sender_asset.insert((tx.from.clone(), tx.asset.clone())) {
                return false;
            }
            // Signature / chain_id / stake shape via validate_tx against *current* balances is wrong
            // for sequential nonces inside a block — validate crypto first, then running state.
            if tx.chain_id != CHAIN_ID {
                return false;
            }
            if let TransactionKind::AnchorPrivate { anchor } = &tx.kind {
                let anchor_key = (anchor.domain_id.clone(), anchor.transaction_id.clone());
                if !valid_public_anchor(anchor)
                    || tx.amount != 0
                    || tx.asset != "PRIVATE_ANCHOR"
                    || tx.to != anchor.domain_id
                    || self.anchored_private_txs.contains(&anchor_key)
                    || !seen_private_anchors.insert(anchor_key)
                {
                    return false;
                }
            }
            let mut tx_for_signing = tx.clone();
            tx_for_signing.signature = Vec::new();
            let Ok(message) = bincode::serialize(&tx_for_signing) else {
                return false;
            };
            let Ok(pk_bytes) = hex::decode(&tx.from) else {
                return false;
            };
            let Ok(public_key) = mldsa44::PublicKey::from_bytes(&pk_bytes) else {
                return false;
            };
            let Ok(signature) = mldsa44::DetachedSignature::from_bytes(&tx.signature) else {
                return false;
            };
            if mldsa44::verify_detached_signature(&signature, &message, &public_key).is_err() {
                return false;
            }
            let (bal, nonce) = running
                .get(&tx.from)
                .and_then(|m| m.get(&tx.asset))
                .copied()
                .unwrap_or((0, 0));
            let Some(expected_nonce) = nonce.checked_add(1) else { return false; };
            if tx.nonce != expected_nonce {
                return false;
            }
            let Some(fee) = tx_fee(tx) else {
                return false;
            };
            let Some(total) = tx.amount.checked_add(fee) else {
                return false;
            };
            if bal < total {
                return false;
            }
            if let TransactionKind::Stake { amount, .. } = &tx.kind {
                if *amount == 0 || *amount != tx.amount {
                    return false;
                }
            }
            // apply to running only
            let entry = running
                .entry(tx.from.clone())
                .or_default()
                .entry(tx.asset.clone())
                .or_insert((0, 0));
            let Some(next_balance) = entry.0.checked_sub(total) else { return false; };
            let Some(next_nonce) = entry.1.checked_add(1) else { return false; };
            entry.0 = next_balance;
            entry.1 = next_nonce;
            if let TransactionKind::Stake { amount, .. } = &tx.kind {
                if *amount == 0 || *amount != tx.amount { return false; }
                let validator_id = validator_id_from_pubkey_hex(&tx.from);
                let current_stake = running_staked.get(&validator_id).copied().unwrap_or(0);
                let Some(next_stake) = current_stake.checked_add(*amount) else { return false; };
                running_staked.insert(validator_id, next_stake);
                if running_staked.values().try_fold(0u64, |sum, value| sum.checked_add(*value)).is_none() {
                    return false;
                }
            }
            if matches!(tx.kind, TransactionKind::Transfer) {
                let to_e = running
                    .entry(tx.to.clone())
                    .or_default()
                    .entry(tx.asset.clone())
                    .or_insert((0, 0));
                let Some(next_recipient_balance) = to_e.0.checked_add(tx.amount) else { return false; };
                to_e.0 = next_recipient_balance;
            }
        }
        true
    }

    fn validate_tx(&self, tx: &Transaction) -> Result<(), String> {
        if tx.chain_id != CHAIN_ID {
            return Err(format!("chain_id mismatch: tx has {}, want {}", tx.chain_id, CHAIN_ID));
        }
        if let TransactionKind::AnchorPrivate { anchor } = &tx.kind {
            if !valid_public_anchor(anchor) || tx.amount != 0 || tx.asset != "PRIVATE_ANCHOR" || tx.to != anchor.domain_id {
                return Err("invalid private settlement anchor transaction shape".into());
            }
            if self.anchored_private_txs.contains(&(anchor.domain_id.clone(), anchor.transaction_id.clone()))
                || self.tx_pool.iter().any(|pending| matches!(&pending.kind,
                    TransactionKind::AnchorPrivate { anchor: pending_anchor }
                    if pending_anchor.domain_id == anchor.domain_id
                        && pending_anchor.transaction_id == anchor.transaction_id))
            {
                return Err("private settlement anchor already recorded or pending".into());
            }
        }
        let mut tx_for_signing = tx.clone();
        tx_for_signing.signature = Vec::new();
        let message = bincode::serialize(&tx_for_signing).map_err(|_| "Serialization failed")?;

        let pk_bytes = hex::decode(&tx.from).map_err(|_| "Invalid from address (hex)")?;
        let public_key = mldsa44::PublicKey::from_bytes(&pk_bytes)
            .map_err(|_| "Invalid ML-DSA public key")?;

        let signature = mldsa44::DetachedSignature::from_bytes(&tx.signature)
            .map_err(|_| "Invalid ML-DSA signature")?;

        mldsa44::verify_detached_signature(&signature, &message, &public_key)
            .map_err(|_| "Invalid signature".to_string())?;

        let (balance, expected_nonce) = self
            .balances
            .get(&tx.from)
            .and_then(|m| m.get(&tx.asset))
            .copied()
            .unwrap_or((0, 0));

        let next_nonce = expected_nonce.checked_add(1).ok_or_else(|| "nonce overflow".to_string())?;
        if tx.nonce != next_nonce {
            return Err("Invalid nonce".to_string());
        }

        let fee = tx_fee(tx).ok_or_else(|| "fee overflow".to_string())?;
        let total = tx.amount.checked_add(fee).ok_or_else(|| "amount overflow".to_string())?;
        if balance < total {
            return Err("Insufficient balance".to_string());
        }

        if let TransactionKind::Stake { amount, .. } = &tx.kind {
            if *amount == 0 || *amount != tx.amount {
                return Err("Stake amount must equal the transaction debit".to_string());
            }
        }

        Ok(())
    }

    fn get_balance_mut<'a>(
        balances: &'a mut HashMap<String, HashMap<String, (u64, u64)>>,
        address: &str,
        asset: &str,
    ) -> &'a mut (u64, u64) {
        balances
            .entry(address.to_string())
            .or_default()
            .entry(asset.to_string())
            .or_insert((0, 0))
    }

    fn balance_of(&self, address: &str, asset: &str) -> (u64, u64) {
        self.balances
            .get(address)
            .and_then(|m| m.get(asset))
            .copied()
            .unwrap_or((0, 0))
    }

    /// Stake storage is keyed by SHA-256 validator ID, not by the raw account key.
    fn stake_of_address(&self, address: &str) -> u64 {
        if hex::decode(address).is_err() {
            return 0;
        }
        self.staked
            .get(&validator_id_from_pubkey_hex(address))
            .copied()
            .unwrap_or(0)
    }

    fn distribute_tail_reward(&mut self) {
        let Some(total_stake) = self.checked_total_stake() else { return; };
        if total_stake == 0 {
            return;
        }

        let shortfall = SUPPLY_CAP.saturating_sub(self.xsx_circulating);
        let dynamic = shortfall / CAP_TO_MINT_RATIO;
        let mut tail_reward_total = BASE_TAIL_REWARD + dynamic;
        if tail_reward_total > shortfall {
            tail_reward_total = shortfall;
        }
        if tail_reward_total == 0 {
            return;
        }

        // `staked` is keyed by validator id; pay the spendable account (pubkey hex) from the registry.
        let payouts: Vec<(String, u64)> = self
            .staked
            .iter()
            .map(|(vid, stake)| {
                let acct = self.validator_keys.get(vid).cloned().unwrap_or_else(|| vid.clone());
                (acct, (tail_reward_total as u128 * *stake as u128 / total_stake as u128) as u64)
            })
            .collect();
        for (acct, share) in payouts {
            if share > 0 {
                let (balance, _) = Self::get_balance_mut(&mut self.balances, &acct, "XSX");
                *balance = balance.checked_add(share).expect("validated tail-reward credit cannot overflow");
            }
        }

        self.xsx_circulating = self.xsx_circulating.checked_add(tail_reward_total)
            .expect("tail reward is capped by circulating-supply shortfall");
    }

    fn apply_fees(&mut self, fees_this_block: &BTreeMap<String, u64>, validator: &str) {
        // `validator` may be short id or full pubkey hex — prefer registry lookup
        let validator_account = self
            .validator_keys
            .get(validator)
            .cloned()
            .unwrap_or_else(|| validator.to_string());
        for (asset, total_fee) in fees_this_block {
            let total_fee = *total_fee;
            let validator_share = total_fee / 2;
            let founder_rake = total_fee - validator_share;

            let (val_balance, _) = Self::get_balance_mut(&mut self.balances, &validator_account, asset);
            *val_balance = val_balance.checked_add(validator_share).expect("validated validator fee credit cannot overflow");

            if asset == "XSX" {
                let burn_amount = founder_rake / 100; // 1% integer burn
                let founder_keep = founder_rake - burn_amount;
                self.xsx_circulating = self.xsx_circulating.checked_sub(burn_amount)
                    .expect("fee burn cannot exceed circulating supply");
                let (founder_balance, _) =
                    Self::get_balance_mut(&mut self.balances, &self.founder_pubkey, asset);
                *founder_balance = founder_balance.checked_add(founder_keep).expect("validated founder fee credit cannot overflow");
            } else {
                let (founder_balance, _) =
                    Self::get_balance_mut(&mut self.balances, &self.founder_pubkey, asset);
                *founder_balance = founder_balance.checked_add(founder_rake).expect("validated founder fee credit cannot overflow");
            }
        }
    }

    fn apply_tx_effects(&mut self, tx: &Transaction) {
        let fee = tx_fee(tx).expect("validated transaction fee cannot overflow");
        let total = tx.amount.checked_add(fee).expect("validated transaction total cannot overflow");
        let (balance, _) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
        *balance = balance.checked_sub(total).expect("validated block debit cannot underflow");

        match &tx.kind {
            TransactionKind::Stake { amount, .. } => {
                let vid = validator_id_from_pubkey_hex(&tx.from);
                self.validator_keys.insert(vid.clone(), tx.from.clone());
                let stake = self.staked.entry(vid.clone()).or_insert(0);
                *stake = stake.checked_add(*amount).expect("validated stake increase cannot overflow");
                self.validators.insert(vid);
            }
            TransactionKind::Transfer => {
                let (to_balance, _) = Self::get_balance_mut(&mut self.balances, &tx.to, &tx.asset);
                *to_balance = to_balance.checked_add(tx.amount).expect("validated recipient credit cannot overflow");
            }
            TransactionKind::AnchorPrivate { anchor } => {
                self.anchored_private_txs.insert((anchor.domain_id.clone(), anchor.transaction_id.clone()));
            }
        }

        let (_, nonce) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
        *nonce = nonce.checked_add(1).expect("validated account nonce cannot overflow");
    }

    fn create_block_if_leader(&mut self) -> Option<Vec<u8>> {
        let sk = self.validator_sk.as_ref()?;
        let last_block = self.blocks.last()?.clone();

        // Empty-block throttle: only heartbeat every EMPTY_BLOCK_INTERVAL_SECS when mempool empty
        if self.tx_pool.is_empty()
            && now_secs().saturating_sub(last_block.timestamp) < empty_block_interval_secs()
        {
            return None;
        }

        let total_stake = self.checked_total_stake()?;
        if total_stake == 0 {
            return None;
        }

        let my_vid = if self.node_validator_id.is_empty() {
            validator_id_from_pubkey_hex(&self.node_address)
        } else {
            self.node_validator_id.clone()
        };
        // Ensure our key is registered for verification
        self.validator_keys
            .entry(my_vid.clone())
            .or_insert_with(|| self.node_address.clone());

        let my_stake = self.staked.get(&my_vid).copied().unwrap_or(0);
        let ts = now_secs();
        let round = round_for(last_block.timestamp, ts);
        if !Self::is_reward_eligible(&last_block.hash, &my_vid, my_stake, total_stake, round) {
            return None;
        }

        let mut tx_pool_snapshot = std::mem::take(&mut self.tx_pool);
        if tx_pool_snapshot.len() > MAX_TXS_PER_BLOCK {
            let rest = tx_pool_snapshot.split_off(MAX_TXS_PER_BLOCK);
            self.tx_pool = rest;
        }

        let mut valid_txs = Vec::new();
        let mut running_balances = self.balances.clone();
        let mut seen_in_block: HashSet<(String, String)> = HashSet::new();
        for tx in tx_pool_snapshot {
            if !seen_in_block.insert((tx.from.clone(), tx.asset.clone())) {
                // keep for later blocks
                self.tx_pool.push(tx);
                continue;
            }
            let (bal, n) = running_balances
                .get(&tx.from)
                .and_then(|m| m.get(&tx.asset))
                .copied()
                .unwrap_or((0, 0));
            let fee = tx_fee(&tx).unwrap_or(u64::MAX);
            let Some(total_debit) = tx.amount.checked_add(fee) else { continue; };
            let Some(expected_nonce) = n.checked_add(1) else { continue; };
            if fee == u64::MAX || bal < total_debit || tx.nonce != expected_nonce {
                continue;
            }
            if self.validate_tx(&tx).is_err() {
                continue;
            }
            valid_txs.push(tx.clone());
            let entry = running_balances
                .entry(tx.from.clone())
                .or_default()
                .entry(tx.asset.clone())
                .or_insert((0, 0));
            let Some(next_balance) = entry.0.checked_sub(total_debit) else { continue; };
            let Some(next_nonce) = entry.1.checked_add(1) else { continue; };
            entry.0 = next_balance;
            entry.1 = next_nonce;
        }

        let mut fees_this_block = BTreeMap::new();
        for tx in &valid_txs {
            let fee = tx_fee(tx).unwrap_or(0);
            if fee > 0 {
                let entry = fees_this_block.entry(tx.asset.clone()).or_insert(0u64);
                *entry = entry.checked_add(fee)?;
            }
        }

        let mut new_block = Block {
            index: last_block.index.checked_add(1)?,
            timestamp: ts,
            transactions: valid_txs.clone(),
            prev_hash: last_block.hash.clone(),
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: my_vid.clone(),
            fees_collected: fees_this_block.clone(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        new_block.hash = Self::hash_block(&new_block);
        new_block.validator_signature = Self::sign_block_hash(&new_block.hash, sk);

        // Validate BEFORE mutating balances/stake (Stake txs change total_stake and can flip eligibility)
        if !self.validate_block(&new_block) {
            warn!("Local block failed validation — returning {} txs to mempool", valid_txs.len());
            self.tx_pool.extend(valid_txs);
            return None;
        }

        for tx in &valid_txs {
            self.apply_tx_effects(tx);
        }
        info!("BLOCK PRODUCED #{} by {}", new_block.index, short(&new_block.validator));
        self.blocks.push(new_block.clone());
        self.apply_fees(&fees_this_block, &my_vid);
        self.distribute_tail_reward();
        self.prune_mempool();
        self.prune_side_blocks();
        self.save_to_disk().unwrap_or_else(|error| {
            panic!("FATAL: locally produced block could not be durably saved: {error}");
        });
        bincode::serialize(&new_block).ok()
    }

    fn apply_incoming_block(&mut self, block: Block) -> bool {
        if self.blocks.iter().any(|b| b.hash == block.hash) {
            return true;
        }
        // validate_block already checks every tx on running parent state (validate_block_txs_on_tip).
        // Do NOT add stricter checks here: tip extension and reorg replay must agree on validity,
        // otherwise a block can be accepted by some nodes and rejected by others.
        if self.validate_block(&block) && block.index as usize == self.blocks.len() {
            info!(
                "Accepted incoming block {} (validator: {})",
                block.index,
                short(&block.validator)
            );
            for tx in &block.transactions {
                self.apply_tx_effects(tx);
            }
            self.apply_fees(&block.fees_collected, &block.validator);
            self.blocks.push(block);
            self.distribute_tail_reward();
            self.prune_mempool();
            self.prune_side_blocks();
            self.save_to_disk().unwrap_or_else(|error| {
                panic!("FATAL: accepted incoming block could not be durably saved: {error}");
            });
            return true;
        }
        // Not an extension of tip — keep for fork choice / later link
        warn!(
            "Non-canonical or unlinked block #{} from {} — side store",
            block.index,
            short(&block.validator)
        );
        self.consider_side_block(block);
        false
    }

    fn save_to_disk(&self) -> Result<(), String> {
        let state = MethaloxChainStateV12 {
            base: self.to_state(),
            format_version: 12,
            anchored_private_txs: self.anchored_private_txs.clone(),
        };
        let path = state_file_path();
        let tmp = path.with_extension("tmp");
        let encoded = bincode::serialize(&state)
            .map_err(|error| format!("chain state serialization failed: {error}"))?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create chain-state directory {}: {error}", parent.display()))?;
        }
        let write_result = (|| -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            options.create(true).truncate(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
            }
            fs::rename(&tmp, &path)?;
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                OpenOptions::new().read(true).open(parent)?.sync_all()?;
            }
            Ok(())
        })();
        match write_result {
            Ok(()) => {
                info!("Chain state atomically saved to {}", path.display());
                Ok(())
            }
            Err(error) => {
                let _ = fs::remove_file(&tmp);
                Err(format!("atomic chain-state save failed; prior state file should remain intact: {error}"))
            }
        }
    }

    /// Drop mempool entries that are already included or stale relative to confirmed nonces.
    fn prune_mempool(&mut self) {
        self.tx_pool.retain(|tx| {
            let expected = self
                .balances
                .get(&tx.from)
                .and_then(|m| m.get(&tx.asset))
                .map(|(_, n)| *n)
                .unwrap_or(0);
            // keep only next-or-future nonces; drop exact already-consumed nonces
            tx.nonce > expected
        });
    }

    /// Next nonce the mempool will accept for (from, asset): tip nonce+1, then continuous pending.
    fn next_mempool_nonce(&self, from: &str, asset: &str) -> u64 {
        let confirmed = self
            .balances
            .get(from)
            .and_then(|m| m.get(asset))
            .map(|(_, n)| *n)
            .unwrap_or(0);
        let Some(mut expect) = confirmed.checked_add(1) else { return u64::MAX; };
        let mut pending: Vec<u64> = self
            .tx_pool
            .iter()
            .filter(|t| t.from == from && t.asset == asset)
            .map(|t| t.nonce)
            .collect();
        pending.sort_unstable();
        for n in pending {
            if n == expect {
                let Some(next) = expect.checked_add(1) else { return u64::MAX; };
                expect = next;
            } else if n > expect {
                break;
            }
        }
        expect
    }

    fn push_mempool(&mut self, tx: Transaction) -> Result<(), String> {
        if self.tx_pool.len() >= MAX_MEMPOOL {
            return Err("Mempool full".into());
        }
        // Crypto + chain_id + fee shape without enforcing tip-only nonce
        if tx.chain_id != CHAIN_ID {
            return Err(format!("chain_id mismatch: tx has {}, want {}", tx.chain_id, CHAIN_ID));
        }
        if let TransactionKind::AnchorPrivate { anchor } = &tx.kind {
            if !valid_public_anchor(anchor) || tx.amount != 0 || tx.asset != "PRIVATE_ANCHOR" || tx.to != anchor.domain_id {
                return Err("invalid private settlement anchor transaction shape".into());
            }
            if self.anchored_private_txs.contains(&(anchor.domain_id.clone(), anchor.transaction_id.clone()))
                || self.tx_pool.iter().any(|pending| matches!(&pending.kind,
                    TransactionKind::AnchorPrivate { anchor: pending_anchor }
                    if pending_anchor.domain_id == anchor.domain_id
                        && pending_anchor.transaction_id == anchor.transaction_id))
            {
                return Err("private settlement anchor already recorded or pending".into());
            }
        }
        let mut tx_for_signing = tx.clone();
        tx_for_signing.signature = Vec::new();
        let message = bincode::serialize(&tx_for_signing).map_err(|_| "Serialization failed")?;
        let pk_bytes = hex::decode(&tx.from).map_err(|_| "Invalid from address (hex)")?;
        let public_key =
            mldsa44::PublicKey::from_bytes(&pk_bytes).map_err(|_| "Invalid ML-DSA public key")?;
        let signature = mldsa44::DetachedSignature::from_bytes(&tx.signature)
            .map_err(|_| "Invalid ML-DSA signature")?;
        mldsa44::verify_detached_signature(&signature, &message, &public_key)
            .map_err(|_| "Invalid signature".to_string())?;

        let already = self.tx_pool.iter().any(|existing| {
            existing.from == tx.from && existing.nonce == tx.nonce && existing.asset == tx.asset
        });
        if already {
            return Err("Duplicate mempool tx".into());
        }
        let expect = self.next_mempool_nonce(&tx.from, &tx.asset);
        if tx.nonce != expect {
            return Err(format!("Invalid nonce (mempool expects {expect})"));
        }
        // Reserve the aggregate value of all pending debits for this account/asset.
        // This prevents the mempool accepting many individually affordable transactions
        // whose combined value exceeds the confirmed balance.
        let (balance, _) = self
            .balances
            .get(&tx.from)
            .and_then(|m| m.get(&tx.asset))
            .copied()
            .unwrap_or((0, 0));
        let mut reserved = 0u64;
        for pending in self.tx_pool.iter().filter(|p| p.from == tx.from && p.asset == tx.asset) {
            let pending_fee = tx_fee(pending).ok_or_else(|| "pending fee overflow".to_string())?;
            let pending_total = pending.amount.checked_add(pending_fee)
                .ok_or_else(|| "pending amount overflow".to_string())?;
            reserved = reserved.checked_add(pending_total)
                .ok_or_else(|| "pending reservation overflow".to_string())?;
        }
        let fee = tx_fee(&tx).ok_or_else(|| "fee overflow".to_string())?;
        let total = tx.amount.checked_add(fee).ok_or_else(|| "amount overflow".to_string())?;
        let total_reserved = reserved.checked_add(total)
            .ok_or_else(|| "aggregate pending debit overflow".to_string())?;
        if balance < total_reserved {
            return Err("Insufficient confirmed balance after reserving pending transactions".into());
        }
        if let TransactionKind::Stake { amount, .. } = &tx.kind {
            if *amount == 0 || *amount != tx.amount {
                return Err("Stake amount must equal the transaction debit".into());
            }
        }
        self.tx_pool.push(tx);
        Ok(())
    }
}

fn rebuild_and_verify_saved_chain(snapshot_chain: MethaloxChain) -> Result<MethaloxChain, String> {
    let blocks = snapshot_chain.blocks.clone();
    let replayed = snapshot_chain.replay_from_blocks(blocks)
        .ok_or_else(|| "canonical block history failed deterministic replay".to_string())?;

    // Serialized balances and validator maps are caches, not authority. Reconstruct
    // them from genesis and compare every consensus-relevant derived field.
    if replayed.balances != snapshot_chain.balances {
        return Err("saved account balances/nonces do not match canonical block replay".into());
    }
    if replayed.treasury != snapshot_chain.treasury {
        return Err("saved treasury state does not match canonical block replay".into());
    }
    if replayed.xsx_circulating != snapshot_chain.xsx_circulating {
        return Err("saved circulating supply does not match canonical block replay".into());
    }
    if replayed.validators != snapshot_chain.validators {
        return Err("saved validator set does not match canonical block replay".into());
    }
    if replayed.staked != snapshot_chain.staked {
        return Err("saved stake ledger does not match canonical block replay".into());
    }
    if replayed.validator_keys != snapshot_chain.validator_keys {
        return Err("saved validator-key registry does not match canonical block replay".into());
    }
    if replayed.founder_pubkey != snapshot_chain.founder_pubkey {
        return Err("saved founder key does not match replay context".into());
    }
    if replayed.blocks.len() != snapshot_chain.blocks.len()
        || replayed.blocks.last().map(|b| &b.hash) != snapshot_chain.blocks.last().map(|b| &b.hash)
    {
        return Err("canonical chain tip changed during replay".into());
    }
    Ok(replayed)
}

fn load_chain(node_address: String) -> MethaloxChain {
    let path = state_file_path();
    let data = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            info!("No saved state found — starting fresh genesis ({CHAIN_ID})");
            return MethaloxChain::new(node_address);
        }
        Err(error) => panic!("Cannot read existing chain state {}: {error}; refusing to start a new genesis", path.display()),
    };

    match bincode::deserialize::<MethaloxChainStateV12>(&data) {
        Ok(state_v12) => {
            if state_v12.format_version != 12 {
                panic!("Unsupported v12 chain state format {}", state_v12.format_version);
            }
            let snapshot_chain = MethaloxChain::from_state(state_v12.base, node_address)
                .unwrap_or_else(|error| panic!("Refusing to start with invalid v12 chain state: {error}"));
            let mut chain = rebuild_and_verify_saved_chain(snapshot_chain)
                .unwrap_or_else(|error| panic!("Refusing to start with inconsistent v12 chain state: {error}"));
            let mut derived_anchors = HashSet::new();
            for block in &chain.blocks {
                for tx in &block.transactions {
                    if let TransactionKind::AnchorPrivate { anchor } = &tx.kind {
                        let key = (anchor.domain_id.clone(), anchor.transaction_id.clone());
                        if !valid_public_anchor(anchor) || !derived_anchors.insert(key) {
                            panic!("Refusing to load chain with invalid or duplicate private anchors");
                        }
                    }
                }
            }
            if derived_anchors != state_v12.anchored_private_txs {
                panic!("Private-anchor index does not match canonical block history; refusing startup");
            }
            chain.anchored_private_txs = derived_anchors;
            info!("v12 chain state loaded and replay-verified from {}", path.display());
            chain
        }
        Err(v12_error) => match bincode::deserialize::<MethaloxChainState>(&data) {
            Ok(state) => {
                let snapshot_chain = MethaloxChain::from_state(state, node_address)
                    .unwrap_or_else(|error| panic!("Refusing to start with invalid legacy chain state: {error}"));
                let mut chain = rebuild_and_verify_saved_chain(snapshot_chain)
                    .unwrap_or_else(|error| panic!("Refusing to start with inconsistent legacy chain state: {error}"));
                // Rebuild the private-anchor uniqueness index from canonical history even
                // for legacy v11 snapshots; never trust a missing derived index.
                let mut derived_anchors = HashSet::new();
                for block in &chain.blocks {
                    for tx in &block.transactions {
                        if let TransactionKind::AnchorPrivate { anchor } = &tx.kind {
                            let key = (anchor.domain_id.clone(), anchor.transaction_id.clone());
                            if !valid_public_anchor(anchor) || !derived_anchors.insert(key) {
                                panic!("Refusing to load legacy chain with invalid or duplicate private anchors");
                            }
                        }
                    }
                }
                chain.anchored_private_txs = derived_anchors;
                info!("legacy v11 chain state replay-verified from {}", path.display());
                chain
            }
            Err(v11_error) => {
                let corrupt = path.with_extension("corrupt");
                let quarantine = fs::rename(&path, &corrupt)
                    .map(|_| format!("corrupt file quarantined at {}", corrupt.display()))
                    .unwrap_or_else(|rename_error| format!("could not quarantine corrupt state: {rename_error}"));
                panic!("Existing chain state is unreadable (v12 decode: {v12_error}; v11 decode: {v11_error}); {quarantine}. Refusing to start a fresh genesis because that could hide loss of existing funds.");
            }
        },
    }
}

fn lock_chain(chain: &Arc<Mutex<MethaloxChain>>) -> std::sync::MutexGuard<'_, MethaloxChain> {
    match chain.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            error!("Chain mutex poisoned — recovering guard");
            poisoned.into_inner()
        }
    }
}

fn request_blocks(
    swarm: &mut libp2p::Swarm<MethaloxBehaviour>,
    chain: &Arc<Mutex<MethaloxChain>>,
    topic: &IdentTopic,
) {
    let locators = lock_chain(chain).sync_locators();
    let msg = if locators.is_empty() {
        SyncMessage::RequestBlocks { from_index: 0 }
    } else {
        SyncMessage::RequestBlocksLocator { locators }
    };
    if let Ok(bytes) = bincode::serialize(&msg) {
        if let Err(e) = swarm.behaviour_mut().gossipsub.publish(topic.clone(), bytes) {
            warn!("sync request not sent: {e}");
        } else {
            tracing::debug!("sync locator request");
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.first().map(|s| s.as_str()) == Some("keygen") {
        let path = args.get(1).map(|s| s.as_str()).unwrap_or(DEFAULT_VALIDATOR_SECRET_FILE);
        cmd_keygen(path);
        return Ok(());
    }
    if args.first().map(|s| s.as_str()) == Some("kem-keygen") {
        let path = args.get(1).map(|s| s.as_str()).unwrap_or("participant_mlkem768.sk");
        cmd_kem_keygen(path);
        return Ok(());
    }
    if args.first().map(|s| s.as_str()) == Some("loadgen") {
        // loadgen <rpc_http> <secret_file> <address_hex> <count> [amount]
        let rpc = args.get(1).map(|s| s.as_str()).unwrap_or("http://127.0.0.1:9933");
        let sk_path = args.get(2).map(|s| s.as_str()).unwrap_or(DEFAULT_VALIDATOR_SECRET_FILE);
        let addr = args.get(3).map(|s| s.as_str()).unwrap_or("");
        let count: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(20);
        let amount: u64 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(1);
        if addr.is_empty() {
            eprintln!("usage: loadgen <rpc_http> <secret_file> <address_hex> <count> [amount]");
            std::process::exit(2);
        }
        cmd_loadgen(rpc, sk_path, addr, count, amount);
        return Ok(());
    }
    if let Some(cmd @ ("transfer" | "stake")) = args.first().map(|s| s.as_str()) {
        // transfer <rpc_http> <secret_file> <from_address_hex> <to_address> <amount>
        // stake    <rpc_http> <secret_file> <address_hex> <amount>
        let usage = || -> ! {
            eprintln!("usage: transfer <rpc_http> <secret_file> <from_address_hex> <to_address> <amount>\n       stake <rpc_http> <secret_file> <address_hex> <amount>");
            std::process::exit(2);
        };
        let (Some(rpc), Some(sk_path), Some(from)) = (args.get(1), args.get(2), args.get(3)) else { usage() };
        let (action, amount_arg) = if cmd == "transfer" {
            let Some(to) = args.get(4) else { usage() };
            (SendAction::Transfer { to: to.clone() }, args.get(5))
        } else {
            (SendAction::Stake, args.get(4))
        };
        let Some(amount) = amount_arg.and_then(|a| a.parse::<u64>().ok()).filter(|&a| a > 0) else { usage() };
        cmd_send(rpc, sk_path, from, action, amount);
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let node_address =
        std::env::var("METHALOX_NODE_ADDRESS").unwrap_or_else(|_| "node_001".to_string());
    let mut chain = load_chain(node_address.clone());
    chain.validator_sk = load_validator_secret(&node_address);
    if chain.validator_sk.is_none() {
        let vid = if chain.node_validator_id.is_empty() {
            validator_id_from_pubkey_hex(&node_address)
        } else {
            chain.node_validator_id.clone()
        };
        if chain.staked.get(&vid).copied().unwrap_or(0) > 0 {
            warn!(
                "Node is staked but has no valid validator key — will not produce blocks"
            );
        }
    }
    let chain = Arc::new(Mutex::new(chain));

    info!(
        "Methalox v{NODE_VERSION} | chain_id={CHAIN_ID} | node={}",
        short(&node_address)
    );
    info!("JSON-RPC defaults to loopback only; private participant envelopes use ML-KEM-768 plus XChaCha20-Poly1305; libp2p peer links use Noise transport encryption");
    let enable_experimental_pos = matches!(std::env::var("METHALOX_ENABLE_EXPERIMENTAL_POS").as_deref(), Ok("1"));
    if enable_experimental_pos {
        warn!("EXPERIMENTAL PoS block production enabled: this is not BFT finality and must not secure real value.");
    } else {
        warn!("Follower-only mode: block production is disabled; set METHALOX_ENABLE_EXPERIMENTAL_POS=1 only for isolated testing. Current validator selection is not a verified VRF/BFT protocol.");
    }
    let _ = FOUNDER_MLDSA_PUBLIC_HEX; // kept for tooling / docs parity

    let (tx_gossip_sender, mut tx_gossip_receiver) = mpsc::unbounded_channel::<Vec<u8>>();
    let (private_relay_sender, mut private_relay_receiver) = mpsc::unbounded_channel::<PrivateRelayCommand>();
    let private_domains = Arc::new(Mutex::new(HashMap::<String, PrivateDomain>::new()));

    // JSON-RPC
    let rpc_chain = chain.clone();
    let tx_sender_rpc = tx_gossip_sender.clone();
    let rpc_private_domains = private_domains.clone();
    tokio::spawn(async move {
        let rpc_port = std::env::var("METHALOX_RPC_PORT").unwrap_or_else(|_| "9933".into());
        let rpc_host = std::env::var("METHALOX_RPC_BIND").unwrap_or_else(|_| "127.0.0.1".into());
        let port = match rpc_port.parse::<u16>() {
            Ok(port) => port,
            Err(e) => { error!("Invalid RPC port {rpc_port}: {e}"); return; }
        };
        let ip = match rpc_host.parse::<std::net::IpAddr>() {
            Ok(ip) => ip,
            Err(e) => { error!("Invalid RPC host {rpc_host}: {e}"); return; }
        };
        let bind_addr = SocketAddr::new(ip, port);
        let bind = bind_addr.to_string();
        let bind_addr = match bind.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(e) => { error!("Invalid RPC bind address {bind}: {e}"); return; }
        };
        if !bind_addr.ip().is_loopback() {
            error!("Refusing unauthenticated non-loopback JSON-RPC bind at {bind}; expose RPC only through a separately authenticated TLS gateway");
            return;
        }
        let server = match ServerBuilder::default().build(&bind).await {
            Ok(s) => s,
            Err(e) => {
                error!("RPC bind failed on {bind}: {e}");
                return;
            }
        };
        let mut module = RpcModule::new(());

        let c = rpc_chain.clone();
        let _ = module.register_async_method("health", move |_params, _ctx, _ext| {
            let c = c.clone();
            async move {
                let g = lock_chain(&c);
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true,
                    "version": NODE_VERSION,
                    "chain_id": CHAIN_ID,
                    "genesis_fp": g.genesis_fingerprint(),
                    "height": g.height(),
                }))
            }
        });

        let c = rpc_chain.clone();
        let _ = module.register_async_method("get_status", move |_params, _ctx, _ext| {
            let c = c.clone();
            async move {
                let g = lock_chain(&c);
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "version": NODE_VERSION,
                    "chain_id": CHAIN_ID,
                    "height": g.height(),
                    "xsx_circulating": g.xsx_circulating,
                    "supply_cap": SUPPLY_CAP,
                    "validators": g.validators.len(),
                    "mempool": g.tx_pool.len(),
                    "total_stake": g.checked_total_stake().unwrap_or(u64::MAX),
                }))
            }
        });

        let c = rpc_chain.clone();
        let _ = module.register_async_method("get_height", move |_params, _ctx, _ext| {
            let c = c.clone();
            async move { Ok::<u64, ErrorObjectOwned>(lock_chain(&c).height()) }
        });

        let c = rpc_chain.clone();
        let _ = module.register_async_method("get_balance", move |params, _ctx, _ext| {
            let c = c.clone();
            async move {
                let address: String = params.one()?;
                let g = lock_chain(&c);
                let (bal, nonce) = g.balance_of(&address, "XSX");
                let stake = g.stake_of_address(&address);
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "address": address,
                    "asset": "XSX",
                    "balance": bal,
                    "nonce": nonce,
                    "staked": stake,
                }))
            }
        });

        let c = rpc_chain.clone();
        let _ = module.register_async_method("get_asset_balance", move |params, _ctx, _ext| {
            let c = c.clone();
            async move {
                let (address, asset): (String, String) = params.parse()?;
                let g = lock_chain(&c);
                let (balance, nonce) = g.balance_of(&address, &asset);
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "address": address,
                    "asset": asset,
                    "balance": balance,
                    "nonce": nonce,
                }))
            }
        });

        let c = rpc_chain.clone();
        let _ = module.register_async_method("get_private_anchor_status", move |params, _ctx, _ext| {
            let c = c.clone();
            async move {
                let (token, domain_id, transaction_id): (String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let g = lock_chain(&c);
                let anchored = g.anchored_private_txs.contains(&(domain_id.clone(), transaction_id.clone()));
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "domain_id": domain_id,
                    "transaction_id": transaction_id,
                    "anchored": anchored,
                }))
            }
        });

        let c = rpc_chain.clone();
        let _ = module.register_async_method("get_block", move |params, _ctx, _ext| {
            let c = c.clone();
            async move {
                let index: u64 = params.one()?;
                let g = lock_chain(&c);
                let block = g
                    .blocks
                    .iter()
                    .find(|b| b.index == index)
                    .cloned()
                    .ok_or_else(|| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), "block not found", None::<()>))?;
                Ok::<Block, ErrorObjectOwned>(block)
            }
        });

        let c = rpc_chain.clone();
        let tx_sender = tx_sender_rpc.clone();
        let _ = module.register_async_method("submit_tx", move |params, _ctx, _ext| {
            let c = c.clone();
            let tx_sender = tx_sender.clone();
            async move {
                let tx_bytes: Vec<u8> = params.one()?;
                let tx: Transaction = bincode::deserialize(&tx_bytes)
                    .map_err(|_| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), "Invalid transaction format", None::<()>))?;
                let mut g = lock_chain(&c);
                g.push_mempool(tx)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                let _ = tx_sender.send(tx_bytes);
                Ok::<String, ErrorObjectOwned>("Transaction submitted successfully".to_string())
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_open", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id): (String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let path = private_domain_db_path(&domain_id);
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                if !all.contains_key(&domain_id) {
                    let domain = if path.exists() {
                        PrivateDomain::load_persistent(&path, &domain_id)
                    } else {
                        PrivateDomain::create_persistent(domain_id.clone(), &path)
                    }.map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
                    all.insert(domain_id.clone(), domain);
                }
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "storage": path.display().to_string()
                }))
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_register_participant", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id, signing_key, kem_key, permissions):
                    (String, String, String, String, String, HashSet<PrivatePermission>) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                domain.register_participant_with_kem(participant_id.clone(), signing_key, kem_key, permissions)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "participant_id": participant_id
                }))
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_set_initial_balance", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, administrator_id, participant_id, asset, amount):
                    (String, String, String, String, String, u64) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                domain.set_initial_balance(&administrator_id, &participant_id, &asset, amount)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "participant_id": participant_id, "asset": asset
                }))
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_balance", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id, asset): (String, String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                Ok::<u64, ErrorObjectOwned>(domain.balance_of(&participant_id, &asset))
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_next_nonce", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id): (String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let nonce = domain.next_nonce_for(&participant_id)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<u64, ErrorObjectOwned>(nonce)
            }
        });

        let _ = module.register_async_method("private_domain_transfer_signing_payload", move |params, _ctx, _ext| {
            async move {
                let (token, domain_id, from, to, asset, amount, nonce, timestamp, memo, disclosure_readers):
                    (String, String, String, String, String, u64, u64, u64, String, Vec<String>) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let request = PrivateTransferRequest {
                    domain_id, from, to, asset, amount, nonce, timestamp, memo,
                    disclosure_readers, signature: Vec::new(),
                };
                let payload = request.signing_bytes()
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "algorithm": "ML-DSA-44",
                    "encoding": "hex",
                    "payload_hex": hex::encode(payload),
                    "nonce": request.nonce,
                    "disclosure_readers": request.disclosure_readers,
                }))
            }
        });

        // A private transfer is persisted first, then its public anchor is submitted
        // automatically. Anchor failure never pretends to roll back the private transfer;
        // the response explicitly reports whether it reached the local mempool and gossip.
        let domains = rpc_private_domains.clone();
        let c = rpc_chain.clone();
        let tx_sender = tx_sender_rpc.clone();
        let _ = module.register_async_method("private_domain_submit_transfer", move |params, _ctx, _ext| {
            let domains = domains.clone();
            let c = c.clone();
            let tx_sender = tx_sender.clone();
            async move {
                let (token, domain_id, request, reader_ids): (String, String, PrivateTransferRequest, Vec<String>) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;

                let (txid, anchor, proof_valid, disclosure_recipients) = {
                    let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                    let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                    let txid = domain.transfer(request, &reader_ids)
                        .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                    let anchor = domain.public_anchor(&txid)
                        .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
                    let record = domain.transactions.get(&txid).ok_or_else(|| ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(), "private transaction record missing after commit", None::<()>))?;
                    (
                        txid,
                        anchor,
                        verify_zk_balance_transfer(&record.zk_balance_proof),
                        record.envelopes.keys().cloned().collect::<Vec<_>>(),
                    )
                };

                let (mempool_submitted, gossip_submitted, nonce, anchor_error) = {
                    let mut chain = lock_chain(&c);
                    let signer_address = chain.node_address.clone();
                    if let Some(signer_secret) = chain.validator_sk.as_ref() {
                        let nonce = chain.next_mempool_nonce(&signer_address, "PRIVATE_ANCHOR");
                        match sign_private_anchor_transaction(anchor.clone(), &signer_address, nonce, signer_secret) {
                            Ok(tx) => match bincode::serialize(&tx) {
                                Ok(raw) => match chain.push_mempool(tx) {
                                    Ok(()) => {
                                        drop(chain);
                                        match tx_sender.send(raw) {
                                            Ok(()) => (true, true, Some(nonce), None),
                                            Err(_) => (true, false, Some(nonce), Some("anchor entered local mempool, but tx gossip channel is closed".to_string())),
                                        }
                                    }
                                    Err(e) => (false, false, None, Some(format!("private transfer committed; anchor mempool submission failed: {e}"))),
                                },
                                Err(e) => (false, false, None, Some(format!("private transfer committed; anchor serialization failed: {e}"))),
                            },
                            Err(e) => (false, false, None, Some(format!("private transfer committed; anchor signing failed: {e}"))),
                        }
                    } else {
                        (false, false, None, Some("private transfer committed; node has no loaded ML-DSA signer key, so anchor submission is pending".to_string()))
                    }
                };

                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true,
                    "private_transfer_committed": true,
                    "transaction_id": txid,
                    "public_anchor": anchor,
                    "zk_balance_proof_valid": proof_valid,
                    "disclosure_recipients": disclosure_recipients,
                    "public_anchor_submitted_to_mempool": mempool_submitted,
                    "public_anchor_gossiped": gossip_submitted,
                    "public_anchor_nonce": nonce,
                    "public_anchor_error": anchor_error,
                    "retry_anchor_rpc": "private_domain_submit_anchor"
                }))
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_get_disclosure", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, transaction_id, reader_id): (String, String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let package = domain.disclosure_package_for(&transaction_id, &reader_id)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<PrivateDisclosurePackage, ErrorObjectOwned>(package)
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_anchor", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, transaction_id): (String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let anchor = domain.public_anchor(&transaction_id)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<PublicSettlementAnchor, ErrorObjectOwned>(anchor)
            }
        });


        // Return the exact canonical sender-authorization bytes to sign with the sender's
        // ML-DSA key. This avoids requiring every client to duplicate Rust/bincode encoding.
        let _ = module.register_async_method("private_domain_escrow_authorization_payload", move |params, _ctx, _ext| {
            async move {
                let (token, source_domain, workflow_id, destination_domain, sender_id,
                    recipient_id, asset, amount, expires_at):
                    (String, String, String, String, String, String, String, u64, u64) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let bytes = escrow_authorization_signing_bytes(
                    &source_domain, &workflow_id, &destination_domain, &sender_id,
                    &recipient_id, &asset, amount, expires_at,
                ).map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "encoding": "hex", "algorithm": "ML-DSA-44",
                    "payload_hex": hex::encode(bytes),
                    "workflow_id": workflow_id,
                }))
            }
        });

        // Trust is an explicit operator decision. Receipt-provided signing keys are never auto-pinned.
        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_trust_remote", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, local_domain, remote_domain, remote_authority_key):
                    (String, String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&local_domain).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                domain.trust_domain(&remote_domain, &remote_authority_key)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "local_domain": local_domain, "trusted_remote_domain": remote_domain
                }))
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_rotate_signing_key", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id, new_public_key, authorization_hex):
                    (String, String, String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let authorization = hex::decode(&authorization_hex)
                    .map_err(|_| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), "rotation authorization must be hex", None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                domain.rotate_signing_key(&participant_id, &new_public_key, &authorization)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "participant_id": participant_id,
                    "signing_key_rotated": true,
                }))
            }
        });

        // Participant key lifecycle controls. Rotation affects future envelopes only.
        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_rotate_kem_key", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id, new_public_key):
                    (String, String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let version = domain.rotate_encryption_key(&participant_id, &new_public_key)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "participant_id": participant_id,
                    "encryption_key_version": version
                }))
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_revoke_kem_key", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, participant_id): (String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                domain.revoke_encryption_key(&participant_id)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "domain_id": domain_id, "participant_id": participant_id,
                    "future_encryption_disabled": true
                }))
            }
        });

        // Phase 1: source locks the sender's value. The sender's ML-DSA authorization
        // signature is passed as hex over the exact escrow_authorization_signing_bytes payload.
        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_escrow_prepare_outgoing", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, workflow_id, destination_domain, sender_id,
                    recipient_id, asset, amount, expires_at, sender_signature_hex):
                    (String, String, String, String, String, String, String, u64, u64, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let sender_signature = hex::decode(&sender_signature_hex)
                    .map_err(|_| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), "sender authorization signature must be hex", None::<()>))?;
                let (authority_public, authority_secret) = load_private_domain_authority_for(&domain_id)
                    .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let receipt = domain.prepare_outgoing_escrow(
                    &workflow_id, &destination_domain, &sender_id, &recipient_id,
                    &asset, amount, expires_at, &sender_signature,
                    &authority_public, &authority_secret,
                ).map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        });

        // Phase 2: destination authenticates a source lock receipt and reserves the credit.
        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_escrow_prepare_incoming", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, source_lock): (String, String, EscrowReceipt) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) = load_private_domain_authority_for(&domain_id)
                    .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let receipt = domain.prepare_incoming_escrow(
                    &source_lock, &authority_public, &authority_secret,
                ).map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        });

        // Phase 3: source commits only after a trusted destination reservation receipt.
        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_escrow_commit_outgoing", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, destination_reservation): (String, String, EscrowReceipt) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) = load_private_domain_authority_for(&domain_id)
                    .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let receipt = domain.commit_outgoing_escrow(
                    &destination_reservation, &authority_public, &authority_secret,
                ).map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        });

        // Phase 4: destination credits the recipient only after receiving source commit.
        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_escrow_finalize_incoming", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, source_commit): (String, String, EscrowReceipt) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) = load_private_domain_authority_for(&domain_id)
                    .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let receipt = domain.finalize_incoming_escrow(
                    &source_commit, &authority_public, &authority_secret,
                ).map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        });

        // Recovery path: source chooses abort while still in SourceLocked. Expiry alone
        // never releases funds; the destination must countersign cancellation.
        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_escrow_begin_abort", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, workflow_id): (String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) = load_private_domain_authority_for(&domain_id)
                    .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let receipt = domain.begin_escrow_abort(&workflow_id, &authority_public, &authority_secret)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_escrow_cancel_incoming", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, abort_intent): (String, String, EscrowReceipt) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let (authority_public, authority_secret) = load_private_domain_authority_for(&domain_id)
                    .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                let receipt = domain.cancel_incoming_escrow(
                    &abort_intent, &authority_public, &authority_secret,
                ).map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<EscrowReceipt, ErrorObjectOwned>(receipt)
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_escrow_release_outgoing", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, destination_cancel): (String, String, EscrowReceipt) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get_mut(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                domain.release_outgoing_escrow(&destination_cancel)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "workflow_id": destination_cancel.workflow_id, "phase": "Released"
                }))
            }
        });

        // Relay one signed receipt over the encrypted libp2p Noise connection. The
        // receiving domain independently verifies the ML-DSA domain-authority receipt.
        let relay_sender = private_relay_sender.clone();
        let _ = module.register_async_method("private_domain_relay_escrow_receipt", move |params, _ctx, _ext| {
            let relay_sender = relay_sender.clone();
            async move {
                let (token, peer_id_text, target_domain_id, receipt):
                    (String, String, String, EscrowReceipt) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let peer = peer_id_text.parse::<PeerId>()
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), format!("invalid libp2p peer id: {e}"), None::<()>))?;
                let response = send_private_relay_request(&relay_sender, peer, target_domain_id, receipt).await
                    .map_err(|e| ErrorObjectOwned::owned(-32010, e, None::<()>))?;
                Ok::<PrivateRelayResponse, ErrorObjectOwned>(response)
            }
        });

        // End-to-end happy-path RPC: source lock -> destination reserve -> source commit
        // -> destination finalize. If the final receipt delivery is uncertain, source funds
        // remain committed/locked and the response includes the signed receipt for retry.
        let relay_sender = private_relay_sender.clone();
        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_escrow_execute", move |params, _ctx, _ext| {
            let relay_sender = relay_sender.clone();
            let domains = domains.clone();
            async move {
                let (token, source_domain, workflow_id, destination_domain, peer_id_text,
                    sender_id, recipient_id, asset, amount, expires_at, sender_signature_hex):
                    (String, String, String, String, String, String, String, String, u64, u64, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let peer = peer_id_text.parse::<PeerId>()
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), format!("invalid destination peer id: {e}"), None::<()>))?;
                let sender_signature = hex::decode(&sender_signature_hex)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), format!("sender signature must be hex: {e}"), None::<()>))?;
                let (authority_public, authority_secret) = load_private_domain_authority_for(&source_domain)
                    .map_err(|e| ErrorObjectOwned::owned(-32002, e, None::<()>))?;
                let source_lock = {
                    let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                    let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                    domain.prepare_outgoing_escrow(
                        &workflow_id, &destination_domain, &sender_id, &recipient_id, &asset, amount,
                        expires_at, &sender_signature, &authority_public, &authority_secret,
                    ).map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?
                };

                let reservation_response = send_private_relay_request(
                    &relay_sender, peer, destination_domain.clone(), source_lock.clone(),
                ).await;
                let reservation_result: Result<EscrowReceipt, String> = match reservation_response {
                    Ok(response) => match response.receipt {
                        Some(receipt) if receipt.phase == EscrowPhase::DestinationReserved => Ok(receipt),
                        _ => Err(format!("destination did not return a reservation receipt: {}", response.message)),
                    },
                    Err(error) => Err(error),
                };
                let reservation = match reservation_result {
                    Ok(receipt) => receipt,
                    Err(error) => {
                        let abort = {
                            let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                                ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                            let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                                ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                            domain.begin_escrow_abort(&workflow_id, &authority_public, &authority_secret)
                                .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?
                        };
                        match send_private_relay_request(
                            &relay_sender, peer, destination_domain.clone(), abort.clone(),
                        ).await {
                            Ok(response) => {
                                if let Some(cancel_receipt) = response.receipt {
                                    let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                                        ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                                    let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                                        ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                                    domain.release_outgoing_escrow(&cancel_receipt)
                                        .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
                                    return Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                                        "ok": false, "phase": "Released", "message": error,
                                        "funds_released": true, "cancellation_receipt": cancel_receipt
                                    }));
                                }
                                return Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                                    "ok": false, "phase": "AbortIntent", "message": error,
                                    "recovery_receipt": abort, "manual_relay_required": true,
                                    "funds_remain_locked": true
                                }));
                            }
                            Err(relay_error) => return Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                                "ok": false, "phase": "AbortIntent", "message": error,
                                "recovery_receipt": abort, "relay_error": relay_error,
                                "manual_relay_required": true, "funds_remain_locked": true
                            })),
                        }
                    }
                };

                let source_commit = {
                    let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                    let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                    domain.commit_outgoing_escrow(&reservation, &authority_public, &authority_secret)
                        .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?
                };
                match send_private_relay_request(&relay_sender, peer, destination_domain, source_commit.clone()).await {
                    Ok(response) => {
                        let destination_receipt = match response.receipt {
                            Some(receipt) if receipt.phase == EscrowPhase::DestinationCommitted => receipt,
                            _ => return Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                                "ok": false, "phase": "SourceCommitted", "workflow_id": workflow_id,
                                "message": "destination did not return a signed finality receipt",
                                "funds_are_not_released": true, "retry_receipt": source_commit
                            })),
                        };
                        let mut all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                            ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                        let domain = all.get_mut(&source_domain).ok_or_else(|| ErrorObjectOwned::owned(
                            ErrorCode::InvalidParams.code(), "source private domain is not open", None::<()>))?;
                        domain.acknowledge_destination_commit(&destination_receipt)
                            .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
                        Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                            "ok": true, "phase": "DestinationCommitted", "workflow_id": workflow_id,
                            "destination_receipt": destination_receipt
                        }))
                    }
                    Err(error) => Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                        "ok": false, "phase": "SourceCommitted", "workflow_id": workflow_id,
                        "message": error, "funds_are_not_released": true,
                        "retry_receipt": source_commit
                    })),
                }
            }
        });

        let domains = rpc_private_domains.clone();
        let _ = module.register_async_method("private_domain_escrow_status", move |params, _ctx, _ext| {
            let domains = domains.clone();
            async move {
                let (token, domain_id, workflow_id): (String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                let domain = all.get(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                    ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                if let Some(record) = domain.outgoing_escrows.get(&workflow_id) {
                    Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                        "direction": "outgoing", "workflow_id": workflow_id,
                        "phase": format!("{:?}", record.phase), "last_receipt": record.last_receipt
                    }))
                } else if let Some(record) = domain.incoming_escrows.get(&workflow_id) {
                    Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                        "direction": "incoming", "workflow_id": workflow_id,
                        "phase": format!("{:?}", record.phase), "last_receipt": record.last_receipt
                    }))
                } else {
                    Err(ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), "unknown escrow workflow", None::<()>))
                }
            }
        });

        // End-to-end RPC path for private anchoring: validate the private record,
        // sign AnchorPrivate with this node's ML-DSA account and submit to public mempool.
        let domains = rpc_private_domains.clone();
        let c = rpc_chain.clone();
        let tx_sender = tx_sender_rpc.clone();
        let _ = module.register_async_method("private_domain_submit_anchor", move |params, _ctx, _ext| {
            let domains = domains.clone();
            let c = c.clone();
            let tx_sender = tx_sender.clone();
            async move {
                let (token, domain_id, transaction_id): (String, String, String) = params.parse()?;
                verify_private_rpc_token(&token)
                    .map_err(|e| ErrorObjectOwned::owned(-32001, e, None::<()>))?;
                let anchor = {
                    let all = domains.lock().map_err(|_| ErrorObjectOwned::owned(
                        ErrorCode::InternalError.code(), "private domain registry lock poisoned", None::<()>))?;
                    let domain = all.get(&domain_id).ok_or_else(|| ErrorObjectOwned::owned(
                        ErrorCode::InvalidParams.code(), "private domain is not open", None::<()>))?;
                    domain.public_anchor(&transaction_id)
                        .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?
                };
                let mut chain = lock_chain(&c);
                let signer_address = chain.node_address.clone();
                let signer_secret = chain.validator_sk.as_ref().ok_or_else(|| ErrorObjectOwned::owned(
                    -32002, "node has no loaded ML-DSA signer key; anchor submission unavailable", None::<()>))?;
                let nonce = chain.next_mempool_nonce(&signer_address, "PRIVATE_ANCHOR");
                let tx = sign_private_anchor_transaction(anchor.clone(), &signer_address, nonce, signer_secret)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), e, None::<()>))?;
                let raw = bincode::serialize(&tx)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InternalError.code(), format!("serialize anchor transaction: {e}"), None::<()>))?;
                chain.push_mempool(tx)
                    .map_err(|e| ErrorObjectOwned::owned(ErrorCode::InvalidParams.code(), e, None::<()>))?;
                drop(chain);
                tx_sender.send(raw).map_err(|_| ErrorObjectOwned::owned(
                    ErrorCode::InternalError.code(), "transaction gossip channel is closed", None::<()>))?;
                Ok::<serde_json::Value, ErrorObjectOwned>(serde_json::json!({
                    "ok": true, "submitted_to_mempool": true, "domain_id": domain_id,
                    "transaction_id": transaction_id, "nonce": nonce, "anchor": anchor
                }))
            }
        });

        info!("JSON-RPC listening on {bind}");
        let handle = server.start(module);
        // Keep RPC server alive for process lifetime
        handle.stopped().await;
    });

    // libp2p
    let local_key = load_or_create_peer_key();
    let local_peer_id = PeerId::from(local_key.public());
    info!("Local Peer ID: {local_peer_id} | Node Address: {}", short(&node_address));

    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(&local_key)?)
        .multiplex(yamux::Config::default())
        .boxed();

    let gossipsub_config = gossipsub::ConfigBuilder::default()
        .heartbeat_interval(Duration::from_secs(5))
        .max_transmit_size(1024 * 1024)
        .build()?;

    let mut gossipsub = gossipsub::Behaviour::<IdentityTransform>::new(
        MessageAuthenticity::Signed(local_key.clone()),
        gossipsub_config,
    )?;

    let gfp = lock_chain(&chain).genesis_fingerprint();
    info!("genesis_fp={gfp} (mismatched founders will not share gossip topics)");
    let block_topic = IdentTopic::new(format!("methalox-blocks-v11-{gfp}"));
    let tx_topic = IdentTopic::new(format!("methalox-txs-v11-{gfp}"));
    let sync_topic = IdentTopic::new(format!("methalox-sync-v11-{gfp}"));
    gossipsub.subscribe(&block_topic)?;
    gossipsub.subscribe(&tx_topic)?;
    gossipsub.subscribe(&sync_topic)?;

    let mdns = mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id)?;
    let ping = ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(15)));
    let identify = identify::Behaviour::new(identify::Config::new(
        format!("/methalox/{NODE_VERSION}/{CHAIN_ID}/{gfp}"),
        local_key.public(),
    ));
    let private_relay = request_response::cbor::Behaviour::<PrivateRelayRequest, PrivateRelayResponse>::new(
        [(StreamProtocol::new("/methalox/escrow-relay/1"), ProtocolSupport::Full)],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(30))
            .with_max_concurrent_streams(16),
    );
    let behaviour = MethaloxBehaviour {
        gossipsub,
        mdns,
        ping,
        identify,
        private_relay,
    };

    let mut swarm = libp2p::Swarm::new(
        transport,
        behaviour,
        local_peer_id,
        libp2p::swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );

    let listen_port = std::env::var("METHALOX_PORT").unwrap_or_else(|_| "4001".into());
    swarm.listen_on(format!("/ip4/0.0.0.0/tcp/{listen_port}").parse()?)?;

    if let Ok(boot_addr_str) = std::env::var("METHALOX_BOOTNODE") {
        if let Ok(boot_addr) = boot_addr_str.parse::<Multiaddr>() {
            info!("Dialing bootstrap node: {boot_addr}");
            let _ = swarm.dial(boot_addr);
        }
    }

    let chain_clone = chain.clone();
    let mut interval = time::interval(Duration::from_secs(1));
    let mut sync_tick = time::interval(Duration::from_secs(15));
    let mut last_sync_request = std::time::Instant::now() - Duration::from_secs(60);
    let sync_cooldown = Duration::from_secs(5);
    let boot_addr_owned: Option<Multiaddr> = std::env::var("METHALOX_BOOTNODE")
        .ok()
        .and_then(|s| s.parse().ok());
    let mut pending_private_relays: HashMap<request_response::OutboundRequestId,
        oneshot::Sender<Result<PrivateRelayResponse, String>>> = HashMap::new();

    let save_chain = chain.clone();
    tokio::spawn(async move {
        signal::ctrl_c().await.expect("ctrl_c");
        info!("Shutting down — saving chain state...");
        lock_chain(&save_chain).save_to_disk().unwrap_or_else(|error| {
            panic!("FATAL: shutdown state save failed: {error}");
        });
        std::process::exit(0);
    });

    loop {
        tokio::select! {
            _ = interval.tick() => {
                if enable_experimental_pos {
                    let mut chain = lock_chain(&chain_clone);
                    if let Some(data) = chain.create_block_if_leader() {
                        if let Err(e) = swarm.behaviour_mut().gossipsub.publish(block_topic.clone(), data) {
                            warn!("block publish failed: {e}");
                        }
                    }
                }
            }
            _ = sync_tick.tick() => {
                request_blocks(&mut swarm, &chain_clone, &sync_topic);
            }
            Some(raw_tx) = tx_gossip_receiver.recv() => {
                let _ = swarm.behaviour_mut().gossipsub.publish(tx_topic.clone(), raw_tx);
            }
            Some(command) = private_relay_receiver.recv() => {
                let request_id = swarm.behaviour_mut().private_relay.send_request(&command.peer, command.request);
                pending_private_relays.insert(request_id, command.reply);
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        info!("Listening on {address}/p2p/{local_peer_id}");
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                        info!("Connected {peer_id} via {}", endpoint.get_remote_address());
                    }
                    SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                        warn!("Disconnected {peer_id}: {cause:?}");
                        if let Some(ref boot) = boot_addr_owned {
                            // Only redial when the closed peer matches the bootnode multiaddr's peer id
                            let boot_peer = boot.iter().find_map(|p| match p {
                                libp2p::multiaddr::Protocol::P2p(pid) => Some(pid),
                                _ => None,
                            });
                            if boot_peer.map(|p| p == peer_id).unwrap_or(true) {
                                let opts = if let Some(pid) = boot_peer {
                                    DialOpts::peer_id(pid)
                                        .addresses(vec![boot.clone()])
                                        .condition(PeerCondition::DisconnectedAndNotDialing)
                                        .build()
                                } else {
                                    DialOpts::unknown_peer_id()
                                        .address(boot.clone())
                                        .build()
                                };
                                if let Err(e) = swarm.dial(opts) {
                                    tracing::debug!("bootnode redial deferred: {e}");
                                }
                            }
                        }
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Gossipsub(
                        gossipsub::Event::Subscribed { peer_id, topic },
                    )) if topic == sync_topic.hash() => {
                        info!("{peer_id} joined sync topic; requesting blocks");
                        request_blocks(&mut swarm, &chain_clone, &sync_topic);
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Mdns(mdns::Event::Discovered(list))) => {
                        for (peer_id, multiaddr) in list {
                            info!("mDNS discovered peer: {peer_id} at {multiaddr}");
                            swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                            let opts = DialOpts::peer_id(peer_id)
                                .addresses(vec![multiaddr])
                                .condition(PeerCondition::DisconnectedAndNotDialing)
                                .build();
                            let _ = swarm.dial(opts);
                        }
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Mdns(mdns::Event::Expired(list))) => {
                        for (peer_id, _) in list {
                            swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer_id);
                        }
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Gossipsub(gossipsub::Event::Message { message, .. })) => {
                        if message.topic == block_topic.hash() {
                            if let Ok(block) = bincode::deserialize::<Block>(&message.data) {
                                let mut chain = lock_chain(&chain_clone);
                                let need_sync = block.index as usize > chain.blocks.len();
                                let accepted = chain.apply_incoming_block(block);
                                drop(chain);
                                if !accepted && need_sync && last_sync_request.elapsed() >= sync_cooldown {
                                    last_sync_request = std::time::Instant::now();
                                    request_blocks(&mut swarm, &chain_clone, &sync_topic);
                                }
                            }
                        } else if message.topic == tx_topic.hash() {
                            if let Ok(tx) = bincode::deserialize::<Transaction>(&message.data) {
                                let mut chain = lock_chain(&chain_clone);
                                let _ = chain.push_mempool(tx);
                            }
                        } else if message.topic == sync_topic.hash() {
                            if let Ok(msg) = bincode::deserialize::<SyncMessage>(&message.data) {
                                match msg {
                                    SyncMessage::RequestBlocks { from_index } => {
                                        let chain = lock_chain(&chain_clone);
                                        if (from_index as usize) < chain.blocks.len() {
                                            let mut blocks = Vec::new();
                                            let mut bytes_est = 0usize;
                                            for b in chain.blocks.iter().skip(from_index as usize) {
                                                let enc = bincode::serialize(b).unwrap_or_default();
                                                if !blocks.is_empty() && bytes_est + enc.len() > 800 * 1024 {
                                                    break;
                                                }
                                                if blocks.len() >= 50 {
                                                    break;
                                                }
                                                bytes_est += enc.len();
                                                blocks.push(b.clone());
                                            }
                                            let resp = SyncMessage::BlocksResponse { blocks };
                                            if let Ok(bytes) = bincode::serialize(&resp) {
                                                if let Err(e) = swarm.behaviour_mut().gossipsub.publish(sync_topic.clone(), bytes) {
                                                    warn!("sync response publish failed: {e}");
                                                }
                                            }
                                        }
                                    }
                                    SyncMessage::RequestBlocksLocator { locators } => {
                                        let chain = lock_chain(&chain_clone);
                                        let blocks = chain.blocks_after_locators(&locators);
                                        if !blocks.is_empty() {
                                            let resp = SyncMessage::BlocksResponse { blocks };
                                            if let Ok(bytes) = bincode::serialize(&resp) {
                                                if let Err(e) = swarm.behaviour_mut().gossipsub.publish(sync_topic.clone(), bytes) {
                                                    warn!("sync locator response publish failed: {e}");
                                                }
                                            }
                                        }
                                    }
                                    SyncMessage::BlocksResponse { blocks } => {
                                        let before = lock_chain(&chain_clone).blocks.len();
                                        let before_tip = lock_chain(&chain_clone)
                                            .blocks
                                            .last()
                                            .map(|b| b.hash.clone())
                                            .unwrap_or_default();
                                        {
                                            let mut chain = lock_chain(&chain_clone);
                                            for b in blocks {
                                                chain.apply_incoming_block(b);
                                            }
                                        }
                                        let after = lock_chain(&chain_clone).blocks.len();
                                        let after_tip = lock_chain(&chain_clone)
                                            .blocks
                                            .last()
                                            .map(|b| b.hash.clone())
                                            .unwrap_or_default();
                                        if after > before || after_tip != before_tip {
                                            last_sync_request = std::time::Instant::now();
                                            request_blocks(&mut swarm, &chain_clone, &sync_topic);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::PrivateRelay(event)) => {
                        match event {
                            request_response::Event::Message { peer, message } => match message {
                                request_response::Message::Request { request, channel, .. } => {
                                    let response = process_private_relay_request(request, &private_domains);
                                    if let Err(_response) = swarm.behaviour_mut().private_relay.send_response(channel, response) {
                                        warn!("private relay response channel closed for peer {peer}");
                                    }
                                }
                                request_response::Message::Response { request_id, response } => {
                                    if let Some(reply) = pending_private_relays.remove(&request_id) {
                                        let _ = reply.send(Ok(response));
                                    }
                                }
                            },
                            request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                                if let Some(reply) = pending_private_relays.remove(&request_id) {
                                    let _ = reply.send(Err(format!("private relay to {peer} failed: {error}")));
                                }
                            }
                            request_response::Event::InboundFailure { peer, error, .. } => {
                                warn!("private relay inbound request from {peer} failed: {error}");
                            }
                            request_response::Event::ResponseSent { peer, .. } => {
                                tracing::debug!("private relay response sent to {peer}");
                            }
                        }
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Ping(ev)) => {
                        tracing::debug!("ping event: {ev:?}");
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Identify(ev)) => {
                        tracing::debug!("identify event: {ev:?}");
                    }
                    _ => {}
                }
            }
        }
    }
}

// יְהֹוָה יִרְאֶה


// -----------------------------------------------------------------------------
// METHALOX HYBRID PRIVATE-DOMAIN IMPLEMENTATION (v13 research prototype)
// -----------------------------------------------------------------------------
// This module provides ML-KEM-768 recipient key encapsulation, authenticated
// envelopes, Bulletproof range/balance-conservation proofs, signed cross-domain
// escrow receipts, selective disclosure and redb persistence. It remains a
// research prototype: domain authority governance, distributed consensus/finality,
// network-wide recovery and independent audits are not complete. Do not use real funds.

const PRIVATE_PROTOCOL_VERSION: &str = "methalox-private-v3";
const PRIVATE_REQUEST_PROTOCOL_VERSION: &str = "methalox-private-request-v1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum PrivatePermission {
    AdministerDomain,
    InitiateTransfer,
    ReceiveTransfer,
    ViewTransaction,
    AuditTransaction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateParticipant {
    pub participant_id: String,
    pub signing_public_key_hex: String,
    /// Current ML-KEM-768 encapsulation key. Never store the private decapsulation key here.
    #[serde(default)]
    pub encryption_public_key_hex: Option<String>,
    #[serde(default)]
    pub encryption_key_version: u64,
    #[serde(default)]
    pub encryption_key_active: bool,
    pub permissions: HashSet<PrivatePermission>,
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateTransferRequest {
    pub domain_id: String,
    pub from: String,
    pub to: String,
    pub asset: String,
    pub amount: u64,
    pub nonce: u64,
    pub timestamp: u64,
    pub memo: String,
    /// Disclosure recipients are included in the sender's signature.
    #[serde(default)]
    pub disclosure_readers: Vec<String>,
    pub signature: Vec<u8>,
}

impl PrivateTransferRequest {
    /// Canonical signing payload. The signature itself is deliberately excluded.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        bincode::serialize(&(
            PRIVATE_REQUEST_PROTOCOL_VERSION,
            &self.domain_id,
            &self.from,
            &self.to,
            &self.asset,
            self.amount,
            self.nonce,
            self.timestamp,
            &self.memo,
            &self.disclosure_readers,
        ))
        .map_err(|e| format!("private request serialization failed: {e}"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateTransferPayload {
    pub protocol_version: String,
    pub domain_id: String,
    pub transaction_id: String,
    pub from: String,
    pub to: String,
    pub asset: String,
    pub amount: u64,
    pub blinding_factor: [u8; 32],
    /// Pedersen commitment to the amount, bound to the balance proof below.
    pub pedersen_amount_commitment: String,
    pub nonce: u64,
    pub timestamp: u64,
    pub memo: String,
    pub amount_commitment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateEnvelope {
    pub recipient_id: String,
    /// ML-KEM-768 encapsulated shared secret for this recipient.
    pub kem_ciphertext: Vec<u8>,
    pub key_version: u64,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkBalanceTransferProof {
    pub transaction_id: String,
    /// Eight Pedersen commitments: sender-before, recipient-before, sender-after,
    /// recipient-after, amount, plus three padding commitments for 8-way aggregation.
    pub commitments: Vec<String>,
    pub proof: Vec<u8>,
    pub bit_length: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateTransferRecord {
    pub transaction_id: String,
    pub sender_id: String,
    pub recipient_id: String,
    pub asset: String,
    /// Hash commitment retained for recipient-side payload consistency checks.
    pub amount_commitment: String,
    /// Pedersen commitment used by the public anchor; hides the amount and is proof-bound.
    pub pedersen_amount_commitment: String,
    pub zk_balance_proof: ZkBalanceTransferProof,
    pub event_hash: String,
    pub envelopes: BTreeMap<String, PrivateEnvelope>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateDisclosurePackage {
    pub transaction_id: String,
    pub reader_id: String,
    pub envelope: PrivateEnvelope,
    pub zk_balance_proof: ZkBalanceTransferProof,
    pub amount_commitment: String,
    pub pedersen_amount_commitment: String,
    pub event_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicSettlementAnchor {
    pub domain_id: String,
    pub transaction_id: String,
    pub amount_commitment: String,
    pub event_hash: String,
}

#[derive(Clone, Debug)]
pub struct PrivateDomain {
    domain_id: String,
    storage_path: Option<PathBuf>,
    participants: HashMap<String, PrivateParticipant>,
    /// Balances are visible only inside this domain's trusted execution boundary.
    balances: HashMap<String, HashMap<String, u64>>,
    nonces: HashMap<String, u64>,
    transactions: BTreeMap<String, PrivateTransferRecord>,
    outgoing_escrows: HashMap<String, EscrowLocalRecord>,
    incoming_escrows: HashMap<String, EscrowLocalRecord>,
    trusted_domain_keys: HashMap<String, String>,
}

fn private_amount_commitment(
    domain_id: &str,
    transaction_id: &str,
    asset: &str,
    amount: u64,
    blinding_factor: &[u8; 32],
) -> String {
    let mut h = Sha256::new();
    h.update(b"METHALOX_AMOUNT_COMMITMENT_V1");
    h.update((domain_id.len() as u64).to_be_bytes());
    h.update(domain_id.as_bytes());
    h.update((transaction_id.len() as u64).to_be_bytes());
    h.update(transaction_id.as_bytes());
    h.update((asset.len() as u64).to_be_bytes());
    h.update(asset.as_bytes());
    h.update(amount.to_be_bytes());
    h.update(blinding_factor);
    hex::encode(h.finalize())
}

fn private_aad(domain_id: &str, transaction_id: &str, recipient_id: &str) -> Vec<u8> {
    format!("{PRIVATE_PROTOCOL_VERSION}|{domain_id}|{transaction_id}|{recipient_id}").into_bytes()
}

#[derive(Serialize, Deserialize)]
struct PrivateDomainSnapshot {
    format_version: u32,
    domain_id: String,
    participants: HashMap<String, PrivateParticipant>,
    balances: HashMap<String, HashMap<String, u64>>,
    nonces: HashMap<String, u64>,
    transactions: BTreeMap<String, PrivateTransferRecord>,
    outgoing_escrows: HashMap<String, EscrowLocalRecord>,
    incoming_escrows: HashMap<String, EscrowLocalRecord>,
    trusted_domain_keys: HashMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum EscrowPhase {
    SourceLocked,
    DestinationReserved,
    SourceCommitted,
    DestinationCommitted,
    AbortIntent,
    DestinationCancelled,
    Released,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EscrowReceipt {
    pub workflow_id: String,
    pub source_domain: String,
    pub destination_domain: String,
    pub sender_id: String,
    pub sender_signing_public_key_hex: String,
    pub sender_authorization_signature: Vec<u8>,
    pub recipient_id: String,
    pub asset: String,
    pub amount: u64,
    pub created_at: u64,
    /// An operational deadline only. It is not, by itself, authority to unlock funds.
    pub expires_at: u64,
    pub phase: EscrowPhase,
    pub signer_domain: String,
    pub signer_public_key_hex: String,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EscrowLocalRecord {
    workflow_id: String,
    source_domain: String,
    destination_domain: String,
    sender_id: String,
    recipient_id: String,
    asset: String,
    amount: u64,
    expires_at: u64,
    phase: EscrowPhase,
    last_receipt: EscrowReceipt,
}

const PRIVATE_RELAY_PROTOCOL_VERSION: &str = "methalox-escrow-relay-v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PrivateRelayRequest {
    protocol_version: String,
    target_domain_id: String,
    receipt: EscrowReceipt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PrivateRelayResponse {
    protocol_version: String,
    ok: bool,
    target_domain_id: String,
    workflow_id: String,
    phase: Option<EscrowPhase>,
    receipt: Option<EscrowReceipt>,
    message: String,
}

const PRIVATE_DOMAIN_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("private_domain_state_v13");

#[derive(Serialize, Deserialize)]
struct PrivateStateBlob {
    magic: [u8; 8],
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
    mac: [u8; 32],
}

#[derive(Deserialize)]
struct PrivateStateBlobV13 {
    magic: [u8; 8],
    digest: [u8; 32],
    payload: Vec<u8>,
}

const PRIVATE_STATE_MAGIC: [u8; 8] = *b"MLXPRV14";
const PRIVATE_STATE_MAGIC_V13: [u8; 8] = *b"MLXPRV13";

/// Master key is held outside the database. Separate encryption and authentication keys
/// are derived with domain-separated HKDF labels; the master is never written to redb.
fn private_db_master_key() -> Result<[u8; 32], String> {
    let configured = std::env::var("METHALOX_PRIVATE_DB_MASTER_KEY_HEX")
        .or_else(|_| std::env::var("METHALOX_PRIVATE_DB_MAC_KEY_HEX"));
    let encoded = match configured {
        Ok(value) => value,
        Err(_) => {
            #[cfg(test)]
            { return Ok([0x6d; 32]); }
            #[cfg(not(test))]
            { return Err("METHALOX_PRIVATE_DB_MASTER_KEY_HEX must be configured (64 hex characters)".into()); }
        }
    };
    let decoded = hex::decode(encoded)
        .map_err(|_| "METHALOX_PRIVATE_DB_MASTER_KEY_HEX must be valid hex".to_string())?;
    decoded.try_into().map_err(|_| "METHALOX_PRIVATE_DB_MASTER_KEY_HEX must decode to exactly 32 bytes".to_string())
}

fn private_state_subkeys() -> Result<([u8; 32], [u8; 32]), String> {
    let master = private_db_master_key()?;
    let hkdf = Hkdf::<Sha256>::new(Some(b"METHALOX_PRIVATE_DB_KDF_V1"), &master);
    let mut encryption_key = [0u8; 32];
    let mut authentication_key = [0u8; 32];
    hkdf.expand(b"private-state-encryption-key-v1", &mut encryption_key)
        .map_err(|_| "cannot derive private state encryption key".to_string())?;
    hkdf.expand(b"private-state-authentication-key-v1", &mut authentication_key)
        .map_err(|_| "cannot derive private state authentication key".to_string())?;
    Ok((encryption_key, authentication_key))
}

fn private_state_mac(
    magic: &[u8; 8], nonce: &[u8; 24], ciphertext: &[u8],
) -> Result<[u8; 32], String> {
    let (_, key) = private_state_subkeys()?;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key)
        .map_err(|_| "cannot initialize private state HMAC".to_string())?;
    mac.update(magic);
    mac.update(nonce);
    mac.update(ciphertext);
    let digest = mac.finalize().into_bytes();
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    Ok(output)
}

/// (XChaCha20 nonce, AEAD ciphertext, integrity MAC) of a sealed private-state snapshot.
type SealedPrivateState = ([u8; 24], Vec<u8>, [u8; 32]);

fn encrypt_private_state(payload: &[u8]) -> Result<SealedPrivateState, String> {
    let (key, _) = private_state_subkeys()?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "cannot initialize private state encryption".to_string())?;
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher.encrypt(
        XNonce::from_slice(&nonce),
        Payload { msg: payload, aad: &PRIVATE_STATE_MAGIC },
    ).map_err(|_| "encrypt private state snapshot failed".to_string())?;
    let mac = private_state_mac(&PRIVATE_STATE_MAGIC, &nonce, &ciphertext)?;
    Ok((nonce, ciphertext, mac))
}

fn decrypt_private_state(blob: &PrivateStateBlob) -> Result<Vec<u8>, String> {
    let expected_mac = private_state_mac(&blob.magic, &blob.nonce, &blob.ciphertext)?;
    if expected_mac.ct_eq(&blob.mac).unwrap_u8() != 1 {
        return Err("private state authentication failed; refusing to load modified or corrupted data".into());
    }
    let (key, _) = private_state_subkeys()?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "cannot initialize private state decryption".to_string())?;
    cipher.decrypt(
        XNonce::from_slice(&blob.nonce),
        Payload { msg: &blob.ciphertext, aad: &blob.magic },
    ).map_err(|_| "private state decryption failed; wrong key or corrupted data".to_string())
}

fn open_private_db(path: &Path, create: bool) -> Result<Database, String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("create private database directory: {e}"))?;
    }
    let db = if path.exists() {
        Database::open(path).map_err(|e| format!("open private redb database: {e}"))?
    } else if create {
        Database::create(path).map_err(|e| format!("create private redb database: {e}"))?
    } else {
        return Err("private redb database does not exist".into());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("restrict private database permissions: {e}"))?;
    }
    Ok(db)
}

fn write_private_db(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let db = open_private_db(path, true)?;
    let write_txn = db.begin_write().map_err(|e| format!("begin private DB write: {e}"))?;
    {
        let mut table = write_txn.open_table(PRIVATE_DOMAIN_TABLE)
            .map_err(|e| format!("open private DB table: {e}"))?;
        table.insert("snapshot", bytes).map_err(|e| format!("write private DB snapshot: {e}"))?;
    }
    write_txn.commit().map_err(|e| format!("commit private DB snapshot: {e}"))?;
    Ok(())
}

fn read_private_db(path: &Path) -> Result<Vec<u8>, String> {
    let db = open_private_db(path, false)?;
    let read_txn = db.begin_read().map_err(|e| format!("begin private DB read: {e}"))?;
    let table = read_txn.open_table(PRIVATE_DOMAIN_TABLE)
        .map_err(|e| format!("open private DB table: {e}"))?;
    let value = table.get("snapshot").map_err(|e| format!("read private DB snapshot: {e}"))?
        .ok_or_else(|| "private DB snapshot is missing".to_string())?;
    Ok(value.value().to_vec())
}

fn verify_mldsa_secret_matches(public_key_hex: &str, secret_key: &mldsa44::SecretKey) -> Result<(), String> {
    let pk_bytes = hex::decode(public_key_hex).map_err(|_| "domain authority public key is not hex".to_string())?;
    let pk = mldsa44::PublicKey::from_bytes(&pk_bytes).map_err(|_| "invalid domain authority ML-DSA key".to_string())?;
    let probe = b"METHALOX_ESCROW_AUTHORITY_PROBE_V1";
    let sig = mldsa44::detached_sign(probe, secret_key);
    mldsa44::verify_detached_signature(&sig, probe, &pk)
        .map_err(|_| "domain authority secret key does not match its public key".to_string())
}

pub fn private_signing_key_rotation_bytes(
    domain_id: &str,
    participant_id: &str,
    current_public_key_hex: &str,
    new_public_key_hex: &str,
) -> Result<Vec<u8>, String> {
    if domain_id.trim().is_empty() || participant_id.trim().is_empty()
        || current_public_key_hex == new_public_key_hex
    {
        return Err("invalid participant signing-key rotation fields".into());
    }
    bincode::serialize(&(
        "METHALOX_PARTICIPANT_SIGNING_KEY_ROTATION_V1",
        domain_id,
        participant_id,
        current_public_key_hex,
        new_public_key_hex,
    )).map_err(|e| format!("serialize participant signing-key rotation: {e}"))
}

pub fn escrow_authorization_signing_bytes(
    source_domain: &str,
    workflow_id: &str,
    destination_domain: &str,
    sender_id: &str,
    recipient_id: &str,
    asset: &str,
    amount: u64,
    expires_at: u64,
) -> Result<Vec<u8>, String> {
    bincode::serialize(&(
        "METHALOX_ESCROW_AUTHORIZATION_V1", source_domain, workflow_id,
        destination_domain, sender_id, recipient_id, asset, amount, expires_at,
    )).map_err(|e| format!("serialize escrow authorization: {e}"))
}

fn escrow_receipt_signing_bytes(receipt: &EscrowReceipt) -> Result<Vec<u8>, String> {
    let mut unsigned = receipt.clone();
    unsigned.signature.clear();
    bincode::serialize(&unsigned).map_err(|e| format!("serialize escrow receipt: {e}"))
}

fn sign_escrow_receipt(
    mut receipt: EscrowReceipt,
    signer_public_key_hex: &str,
    signer_secret_key: &mldsa44::SecretKey,
) -> Result<EscrowReceipt, String> {
    verify_mldsa_secret_matches(signer_public_key_hex, signer_secret_key)?;
    receipt.signer_public_key_hex = signer_public_key_hex.to_string();
    receipt.signature.clear();
    let bytes = escrow_receipt_signing_bytes(&receipt)?;
    receipt.signature = mldsa44::detached_sign(&bytes, signer_secret_key).as_bytes().to_vec();
    Ok(receipt)
}

fn verify_escrow_receipt(receipt: &EscrowReceipt, trusted_public_key_hex: &str) -> Result<(), String> {
    if receipt.signature.is_empty()
        || receipt.signer_public_key_hex != trusted_public_key_hex
        || receipt.amount == 0
        || receipt.workflow_id.trim().is_empty()
    {
        return Err("escrow receipt fields or trusted signer do not match".into());
    }
    let pk_bytes = hex::decode(trusted_public_key_hex).map_err(|_| "trusted domain key is not hex".to_string())?;
    let pk = mldsa44::PublicKey::from_bytes(&pk_bytes).map_err(|_| "trusted domain key is invalid".to_string())?;
    let sender_pk_bytes = hex::decode(&receipt.sender_signing_public_key_hex)
        .map_err(|_| "escrow sender signing key is not hex".to_string())?;
    let sender_pk = mldsa44::PublicKey::from_bytes(&sender_pk_bytes)
        .map_err(|_| "escrow sender signing key is invalid".to_string())?;
    let sender_sig = mldsa44::DetachedSignature::from_bytes(&receipt.sender_authorization_signature)
        .map_err(|_| "invalid escrow sender authorization signature encoding".to_string())?;
    let authorization = escrow_authorization_signing_bytes(
        &receipt.source_domain, &receipt.workflow_id, &receipt.destination_domain,
        &receipt.sender_id, &receipt.recipient_id, &receipt.asset, receipt.amount, receipt.expires_at,
    )?;
    mldsa44::verify_detached_signature(&sender_sig, &authorization, &sender_pk)
        .map_err(|_| "escrow sender authorization signature verification failed".to_string())?;

    let sig = mldsa44::DetachedSignature::from_bytes(&receipt.signature)
        .map_err(|_| "invalid escrow receipt signature encoding".to_string())?;
    let bytes = escrow_receipt_signing_bytes(receipt)?;
    mldsa44::verify_detached_signature(&sig, &bytes, &pk)
        .map_err(|_| "escrow receipt signature verification failed".to_string())
}

fn private_kem_aead_key(
    shared_secret: &[u8], domain_id: &str, transaction_id: &str,
    recipient_id: &str, key_version: u64,
) -> Result<[u8; 32], String> {
    let hkdf = Hkdf::<Sha256>::new(Some(b"METHALOX_MLKEM768_HKDF_SALT_V1"), shared_secret);
    let mut info = Vec::new();
    info.extend_from_slice(b"METHALOX_MLKEM768_XCHACHA_KEY_V1");
    for field in [domain_id.as_bytes(), transaction_id.as_bytes(), recipient_id.as_bytes()] {
        info.extend_from_slice(&(field.len() as u64).to_be_bytes());
        info.extend_from_slice(field);
    }
    info.extend_from_slice(&key_version.to_be_bytes());
    let mut output = [0u8; 32];
    hkdf.expand(&info, &mut output)
        .map_err(|_| "HKDF output length is invalid".to_string())?;
    Ok(output)
}

fn encrypt_private_payload_kem(
    recipient_id: &str, recipient_public_key_hex: &str, key_version: u64,
    domain_id: &str, transaction_id: &str, plaintext: &[u8],
) -> Result<PrivateEnvelope, String> {
    let pk_bytes = hex::decode(recipient_public_key_hex)
        .map_err(|_| format!("ML-KEM public key for {recipient_id} is not hex"))?;
    let pk = EncapsulationKey::<MlKem768>::new_from_slice(&pk_bytes)
        .map_err(|_| format!("invalid ML-KEM-768 public key for {recipient_id}"))?;
    let (kem_ciphertext, shared) = pk.encapsulate();
    let key = private_kem_aead_key(shared.as_slice(), domain_id, transaction_id, recipient_id, key_version)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "invalid derived XChaCha20 key".to_string())?;
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let aad = private_aad(domain_id, transaction_id, recipient_id);
    let ciphertext = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad })
        .map_err(|_| "private payload encryption failed".to_string())?;
    Ok(PrivateEnvelope {
        recipient_id: recipient_id.to_string(),
        kem_ciphertext: kem_ciphertext.as_slice().to_vec(),
        key_version,
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

fn decrypt_private_payload_kem(
    secret_key_bytes: &[u8], domain_id: &str, transaction_id: &str,
    envelope: &PrivateEnvelope,
) -> Result<Vec<u8>, String> {
    if envelope.nonce.len() != 24 {
        return Err("invalid XChaCha20 nonce length".into());
    }
    let sk = DecapsulationKey::<MlKem768>::new_from_slice(secret_key_bytes)
        .map_err(|_| "invalid ML-KEM-768 decapsulation seed".to_string())?;
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(envelope.kem_ciphertext.as_slice())
        .map_err(|_| "invalid ML-KEM-768 ciphertext length".to_string())?;
    let shared = sk.decapsulate(&ct);
    let key = private_kem_aead_key(shared.as_slice(), domain_id, transaction_id, &envelope.recipient_id, envelope.key_version)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "invalid derived XChaCha20 key".to_string())?;
    let aad = private_aad(domain_id, transaction_id, &envelope.recipient_id);
    cipher.decrypt(XNonce::from_slice(&envelope.nonce), Payload { msg: &envelope.ciphertext, aad: &aad })
        .map_err(|_| "private payload authentication failed".to_string())
}

fn create_zk_balance_transfer_proof(
    transaction_id: &str, sender_before: u64, recipient_before: u64,
    sender_after: u64, recipient_after: u64, amount: u64,
) -> Result<ZkBalanceTransferProof, String> {
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(64, 8);
    let mut rng = OsRng;
    let r_sender_before = Scalar::random(&mut rng);
    let r_recipient_before = Scalar::random(&mut rng);
    let r_amount = Scalar::random(&mut rng);
    // These blinding relations make the Pedersen equations prove both sides
    // of the transfer: sender_before = sender_after + amount, and
    // recipient_after = recipient_before + amount.
    let r_sender_after = r_sender_before - r_amount;
    let r_recipient_after = r_recipient_before + r_amount;
    let blindings = vec![
        r_sender_before, r_recipient_before, r_sender_after,
        r_recipient_after, r_amount, Scalar::random(&mut rng),
        Scalar::random(&mut rng), Scalar::random(&mut rng),
    ];
    let values = [sender_before, recipient_before, sender_after, recipient_after, amount, 0, 0, 0];
    let mut transcript = Transcript::new(b"METHALOX_BULLETPROOF_BALANCE_TRANSFER_V1");
    transcript.append_message(b"transaction_id", transaction_id.as_bytes());
    let (proof, commitments) = RangeProof::prove_multiple(
        &bp_gens, &pc_gens, &mut transcript, &values, &blindings, 64,
    ).map_err(|e| format!("create Bulletproof range/balance proof: {e}"))?;
    Ok(ZkBalanceTransferProof {
        transaction_id: transaction_id.to_string(),
        commitments: commitments.iter().map(|c| hex::encode(c.to_bytes())).collect(),
        proof: proof.to_bytes(),
        bit_length: 64,
    })
}

pub fn verify_zk_balance_transfer(proof: &ZkBalanceTransferProof) -> bool {
    if proof.bit_length != 64 || proof.commitments.len() != 8 || proof.transaction_id.is_empty() {
        return false;
    }
    let mut commitments = Vec::with_capacity(8);
    for encoded in &proof.commitments {
        let Ok(bytes) = hex::decode(encoded) else { return false; };
        let Ok(array): Result<[u8; 32], _> = bytes.try_into() else { return false; };
        commitments.push(CompressedRistretto(array));
    }
    let Ok(range_proof) = RangeProof::from_bytes(&proof.proof) else { return false; };
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(64, 8);
    let mut transcript = Transcript::new(b"METHALOX_BULLETPROOF_BALANCE_TRANSFER_V1");
    transcript.append_message(b"transaction_id", proof.transaction_id.as_bytes());
    if range_proof.verify_multiple(&bp_gens, &pc_gens, &mut transcript, &commitments, 64).is_err() {
        return false;
    }
    let (Some(sb), Some(rb), Some(sa), Some(ra), Some(amount)) = (
        commitments[0].decompress(), commitments[1].decompress(),
        commitments[2].decompress(), commitments[3].decompress(),
        commitments[4].decompress(),
    ) else { return false; };
    // Verify the actual transfer equations, not merely aggregate conservation.
    sb == sa + amount && ra == rb + amount
}

impl PrivateDomain {
    pub fn new(domain_id: impl Into<String>) -> Result<Self, String> {
        let domain_id = domain_id.into();
        if domain_id.trim().is_empty() {
            return Err("domain_id cannot be empty".into());
        }
        Ok(Self {
            domain_id,
            storage_path: None,
            participants: HashMap::new(),
            balances: HashMap::new(),
            nonces: HashMap::new(),
            transactions: BTreeMap::new(),
            outgoing_escrows: HashMap::new(),
            incoming_escrows: HashMap::new(),
            trusted_domain_keys: HashMap::new(),
        })
    }

    /// Create a persistent private domain and immediately write its initial state.
    pub fn create_persistent(domain_id: impl Into<String>, path: impl Into<PathBuf>) -> Result<Self, String> {
        let mut domain = Self::new(domain_id)?;
        domain.storage_path = Some(path.into());
        domain.persist_if_configured()?;
        Ok(domain)
    }

    /// Load an existing private domain and bind future mutations to the same state file.
    pub fn load_persistent(path: impl Into<PathBuf>, expected_domain_id: &str) -> Result<Self, String> {
        let path = path.into();
        let stored = read_private_db(&path)?;
        let header: [u8; 8] = stored.get(..8)
            .ok_or_else(|| "private DB state is shorter than its header".to_string())?
            .try_into().map_err(|_| "invalid private DB header".to_string())?;

        let (snapshot, needs_v13_upgrade) = if header == PRIVATE_STATE_MAGIC {
            let blob: PrivateStateBlob = bincode::deserialize(&stored)
                .map_err(|e| format!("decode private DB blob: {e}"))?;
            let plaintext = decrypt_private_state(&blob)?;
            let snapshot: PrivateDomainSnapshot = bincode::deserialize(&plaintext)
                .map_err(|e| format!("decode private state snapshot: {e}"))?;
            if snapshot.format_version != 14 {
                return Err(format!("unsupported private state version {} (want 14)", snapshot.format_version));
            }
            (snapshot, false)
        } else if header == PRIVATE_STATE_MAGIC_V13 {
            let blob: PrivateStateBlobV13 = bincode::deserialize(&stored)
                .map_err(|e| format!("decode legacy v13 private DB blob: {e}"))?;
            let mut hasher = Sha256::new();
            hasher.update(blob.magic);
            hasher.update(&blob.payload);
            let actual_digest: [u8; 32] = hasher.finalize().into();
            if actual_digest != blob.digest {
                return Err("legacy v13 private state checksum mismatch".into());
            }
            let snapshot: PrivateDomainSnapshot = bincode::deserialize(&blob.payload)
                .map_err(|e| format!("decode legacy v13 private state: {e}"))?;
            if snapshot.format_version != 13 {
                return Err(format!("unsupported legacy private state version {} (want 13)", snapshot.format_version));
            }
            (snapshot, true)
        } else {
            return Err("private DB state has an unsupported header".into());
        };

        if snapshot.domain_id != expected_domain_id {
            return Err("private state domain identifier mismatch".into());
        }
        let domain = Self {
            domain_id: snapshot.domain_id,
            storage_path: Some(path.clone()),
            participants: snapshot.participants,
            balances: snapshot.balances,
            nonces: snapshot.nonces,
            transactions: snapshot.transactions,
            outgoing_escrows: snapshot.outgoing_escrows,
            incoming_escrows: snapshot.incoming_escrows,
            trusted_domain_keys: snapshot.trusted_domain_keys,
        };
        if needs_v13_upgrade {
            // Legacy v13 data is upgraded to encrypted v14. The external database key
            // must be configured before migration; the redb replacement is transactional.
            domain.save_to_path(&path)?;
        }
        Ok(domain)
    }

    /// Persist encrypted private-domain state in redb. The 32-byte master key is external;
    /// independent HKDF subkeys protect confidentiality and integrity.
    pub fn save_to_path(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let snapshot = PrivateDomainSnapshot {
            format_version: 14,
            domain_id: self.domain_id.clone(),
            participants: self.participants.clone(),
            balances: self.balances.clone(),
            nonces: self.nonces.clone(),
            transactions: self.transactions.clone(),
            outgoing_escrows: self.outgoing_escrows.clone(),
            incoming_escrows: self.incoming_escrows.clone(),
            trusted_domain_keys: self.trusted_domain_keys.clone(),
        };
        let payload = bincode::serialize(&snapshot)
            .map_err(|e| format!("serialize private state: {e}"))?;
        let (nonce, ciphertext, mac) = encrypt_private_state(&payload)?;
        let blob = PrivateStateBlob {
            magic: PRIVATE_STATE_MAGIC,
            nonce,
            ciphertext,
            mac,
        };
        let encoded = bincode::serialize(&blob)
            .map_err(|e| format!("serialize private DB blob: {e}"))?;
        write_private_db(path.as_ref(), &encoded)
    }

    fn persist_if_configured(&self) -> Result<(), String> {
        if let Some(path) = &self.storage_path {
            self.save_to_path(path)
        } else {
            Ok(())
        }
    }

    pub fn register_participant(
        &mut self,
        participant_id: impl Into<String>,
        signing_public_key_hex: impl Into<String>,
        permissions: HashSet<PrivatePermission>,
    ) -> Result<(), String> {
        let participant_id = participant_id.into();
        let signing_public_key_hex = signing_public_key_hex.into();
        if participant_id.trim().is_empty() {
            return Err("participant_id cannot be empty".into());
        }
        let key_bytes = hex::decode(&signing_public_key_hex)
            .map_err(|_| "participant public key is not valid hex".to_string())?;
        mldsa44::PublicKey::from_bytes(&key_bytes)
            .map_err(|_| "participant public key is not a valid ML-DSA-44 key".to_string())?;
        if self.participants.contains_key(&participant_id) {
            return Err("participant already registered".into());
        }
        self.participants.insert(
            participant_id.clone(),
            PrivateParticipant {
                participant_id: participant_id.clone(),
                signing_public_key_hex,
                encryption_public_key_hex: None,
                encryption_key_version: 0,
                encryption_key_active: false,
                permissions,
                active: true,
            },
        );
        if let Err(error) = self.persist_if_configured() {
            self.participants.remove(&participant_id);
            return Err(error);
        }
        Ok(())
    }

    pub fn set_initial_balance(
        &mut self,
        administrator_id: &str,
        participant_id: &str,
        asset: &str,
        amount: u64,
    ) -> Result<(), String> {
        let admin = self.participants.get(administrator_id)
            .ok_or_else(|| "unknown administrator".to_string())?;
        if !admin.active || !admin.permissions.contains(&PrivatePermission::AdministerDomain) {
            return Err("participant lacks domain administration permission".into());
        }
        if !self.participants.get(participant_id).map(|p| p.active).unwrap_or(false) {
            return Err("unknown or inactive balance owner".into());
        }
        if !self.transactions.is_empty() || !self.outgoing_escrows.is_empty() || !self.incoming_escrows.is_empty() {
            return Err("initial balance provisioning is locked after the domain begins activity".into());
        }
        if asset.trim().is_empty() {
            return Err("asset cannot be empty".into());
        }
        if self.balances.get(participant_id).and_then(|assets| assets.get(asset)).is_some() {
            return Err("initial balance for this participant and asset was already provisioned".into());
        }
        let previous = self.balance_of(participant_id, asset);
        self.balances.entry(participant_id.to_string())
            .or_default().insert(asset.to_string(), amount);
        if let Err(error) = self.persist_if_configured() {
            self.balances.entry(participant_id.to_string()).or_default().insert(asset.to_string(), previous);
            return Err(error);
        }
        Ok(())
    }

    /// Pin a remote domain's ML-DSA authority key. This is an out-of-band trust decision;
    /// receipt-provided keys are never trusted automatically. Existing pins cannot be silently replaced.
    pub fn trust_domain(&mut self, remote_domain_id: &str, authority_public_key_hex: &str) -> Result<(), String> {
        if remote_domain_id.trim().is_empty() || remote_domain_id == self.domain_id {
            return Err("remote domain identifier must be nonempty and different from this domain".into());
        }
        let bytes = hex::decode(authority_public_key_hex)
            .map_err(|_| "remote domain authority key is not hex".to_string())?;
        mldsa44::PublicKey::from_bytes(&bytes)
            .map_err(|_| "remote domain authority key is invalid".to_string())?;
        if self.trusted_domain_keys.contains_key(remote_domain_id) {
            return Err("remote domain key is already pinned; use a controlled key-rotation process".into());
        }
        self.trusted_domain_keys.insert(remote_domain_id.to_string(), authority_public_key_hex.to_string());
        if let Err(error) = self.persist_if_configured() {
            self.trusted_domain_keys.remove(remote_domain_id);
            return Err(error);
        }
        Ok(())
    }

    pub fn next_nonce_for(&self, participant_id: &str) -> Result<u64, String> {
        let participant = self.participants.get(participant_id)
            .ok_or_else(|| "unknown participant".to_string())?;
        if !participant.active || !participant.permissions.contains(&PrivatePermission::InitiateTransfer) {
            return Err("participant is not authorized to initiate transfers".into());
        }
        self.nonces.get(participant_id).copied().unwrap_or(0)
            .checked_add(1).ok_or_else(|| "participant nonce overflow".into())
    }

    /// Rotate the participant ML-DSA signing key. Authorization must be signed by
    /// the currently registered key; the new key is used only for future requests.
    pub fn rotate_signing_key(
        &mut self,
        participant_id: &str,
        new_public_key_hex: &str,
        old_key_authorization: &[u8],
    ) -> Result<(), String> {
        let new_key_bytes = hex::decode(new_public_key_hex)
            .map_err(|_| "new participant signing key is not hex".to_string())?;
        mldsa44::PublicKey::from_bytes(&new_key_bytes)
            .map_err(|_| "new participant signing key is not valid ML-DSA-44".to_string())?;
        let participant = self.participants.get(participant_id)
            .ok_or_else(|| "unknown participant".to_string())?;
        if !participant.active {
            return Err("inactive participant cannot rotate its signing key".into());
        }
        let old_public_key_hex = participant.signing_public_key_hex.clone();
        if old_public_key_hex == new_public_key_hex {
            return Err("new signing key must differ from the current key".into());
        }
        let old_key_bytes = hex::decode(&old_public_key_hex)
            .map_err(|_| "stored participant signing key is invalid".to_string())?;
        let old_public_key = mldsa44::PublicKey::from_bytes(&old_key_bytes)
            .map_err(|_| "stored participant signing key is invalid".to_string())?;
        let message = private_signing_key_rotation_bytes(
            &self.domain_id, participant_id, &old_public_key_hex, new_public_key_hex,
        )?;
        let signature = mldsa44::DetachedSignature::from_bytes(old_key_authorization)
            .map_err(|_| "invalid signing-key rotation authorization signature".to_string())?;
        mldsa44::verify_detached_signature(&signature, &message, &old_public_key)
            .map_err(|_| "signing-key rotation was not authorized by the current key".to_string())?;

        self.participants.get_mut(participant_id).unwrap().signing_public_key_hex = new_public_key_hex.to_string();
        if let Err(error) = self.persist_if_configured() {
            self.participants.get_mut(participant_id).unwrap().signing_public_key_hex = old_public_key_hex;
            return Err(error);
        }
        Ok(())
    }

    pub fn balance_of(&self, participant_id: &str, asset: &str) -> u64 {
        self.balances.get(participant_id)
            .and_then(|m| m.get(asset)).copied().unwrap_or(0)
    }

    /// Register a participant with an ML-KEM-768 public encapsulation key.
    /// Private decapsulation keys remain with the participant and are never stored by the domain.
    pub fn register_participant_with_kem(
        &mut self,
        participant_id: impl Into<String>,
        signing_public_key_hex: impl Into<String>,
        kem_public_key_hex: impl Into<String>,
        permissions: HashSet<PrivatePermission>,
    ) -> Result<(), String> {
        let participant_id = participant_id.into();
        let signing_public_key_hex = signing_public_key_hex.into();
        let kem_public_key_hex = kem_public_key_hex.into();
        if participant_id.trim().is_empty() {
            return Err("participant_id cannot be empty".into());
        }
        let signing_bytes = hex::decode(&signing_public_key_hex)
            .map_err(|_| "participant signing public key is not hex".to_string())?;
        mldsa44::PublicKey::from_bytes(&signing_bytes)
            .map_err(|_| "participant signing public key is invalid".to_string())?;
        let kem_bytes = hex::decode(&kem_public_key_hex)
            .map_err(|_| "ML-KEM-768 public key is not hex".to_string())?;
        EncapsulationKey::<MlKem768>::new_from_slice(&kem_bytes)
            .map_err(|_| "invalid ML-KEM-768 public key".to_string())?;
        if self.participants.contains_key(&participant_id) {
            return Err("participant already registered".into());
        }
        self.participants.insert(participant_id.clone(), PrivateParticipant {
            participant_id: participant_id.clone(),
            signing_public_key_hex,
            encryption_public_key_hex: Some(kem_public_key_hex),
            encryption_key_version: 1,
            encryption_key_active: true,
            permissions,
            active: true,
        });
        if let Err(error) = self.persist_if_configured() {
            self.participants.remove(&participant_id);
            return Err(error);
        }
        Ok(())
    }

    /// Rotate a participant's ML-KEM public key for future envelopes. Previously issued
    /// envelopes remain decryptable only with their matching historical private key.
    pub fn rotate_encryption_key(
        &mut self, participant_id: &str, new_public_key_hex: &str,
    ) -> Result<u64, String> {
        let bytes = hex::decode(new_public_key_hex)
            .map_err(|_| "new ML-KEM public key is not hex".to_string())?;
        EncapsulationKey::<MlKem768>::new_from_slice(&bytes)
            .map_err(|_| "new ML-KEM public key is invalid".to_string())?;
        let participant = self.participants.get(participant_id)
            .ok_or_else(|| "unknown participant".to_string())?;
        let old_key = participant.encryption_public_key_hex.clone();
        let old_version = participant.encryption_key_version;
        let old_active = participant.encryption_key_active;
        let version = old_version.checked_add(1)
            .ok_or_else(|| "encryption key version overflow".to_string())?;
        {
            let participant = self.participants.get_mut(participant_id).unwrap();
            participant.encryption_public_key_hex = Some(new_public_key_hex.to_string());
            participant.encryption_key_version = version;
            participant.encryption_key_active = true;
        }
        if let Err(error) = self.persist_if_configured() {
            let participant = self.participants.get_mut(participant_id).unwrap();
            participant.encryption_public_key_hex = old_key;
            participant.encryption_key_version = old_version;
            participant.encryption_key_active = old_active;
            return Err(error);
        }
        Ok(version)
    }

    /// Revoke the current key for future transfers. This cannot claw back plaintext
    /// already disclosed or make previously copied private keys disappear.
    pub fn revoke_encryption_key(&mut self, participant_id: &str) -> Result<(), String> {
        let participant = self.participants.get_mut(participant_id)
            .ok_or_else(|| "unknown participant".to_string())?;
        let old_active = participant.encryption_key_active;
        participant.encryption_key_active = false;
        if let Err(error) = self.persist_if_configured() {
            self.participants.get_mut(participant_id).unwrap().encryption_key_active = old_active;
            return Err(error);
        }
        Ok(())
    }

    pub fn transfer(
        &mut self,
        request: PrivateTransferRequest,
        reader_ids: &[String],
    ) -> Result<String, String> {
        if request.domain_id != self.domain_id {
            return Err("private transaction domain mismatch".into());
        }
        if request.from == request.to {
            return Err("self-transfers are not supported".into());
        }
        if request.amount == 0 || request.asset.trim().is_empty() {
            return Err("amount and asset must be valid".into());
        }
        let now = now_secs();
        if request.timestamp > now.saturating_add(MAX_FUTURE_SKEW_SECS)
            || now.saturating_sub(request.timestamp) > 24 * 60 * 60 {
            return Err("private transaction timestamp is outside the accepted time window".into());
        }
        let mut signed_readers = request.disclosure_readers.clone();
        let signed_count = signed_readers.len();
        signed_readers.sort();
        signed_readers.dedup();
        let mut supplied_readers = reader_ids.to_vec();
        let supplied_count = supplied_readers.len();
        supplied_readers.sort();
        supplied_readers.dedup();
        if signed_readers.len() != signed_count || supplied_readers.len() != supplied_count
            || signed_readers != supplied_readers {
            return Err("disclosure recipient list must exactly match the sender-signed request".into());
        }
        let sender = self.participants.get(&request.from)
            .ok_or_else(|| "unknown sender".to_string())?;
        let recipient = self.participants.get(&request.to)
            .ok_or_else(|| "unknown recipient".to_string())?;
        if !sender.active || !sender.permissions.contains(&PrivatePermission::InitiateTransfer) {
            return Err("sender is not authorized to initiate transfers".into());
        }
        if !recipient.active || !recipient.permissions.contains(&PrivatePermission::ReceiveTransfer) {
            return Err("recipient is not authorized to receive transfers".into());
        }
        let signing_bytes = request.signing_bytes()?;
        let sender_pk_bytes = hex::decode(&sender.signing_public_key_hex)
            .map_err(|_| "stored sender public key is invalid".to_string())?;
        let sender_pk = mldsa44::PublicKey::from_bytes(&sender_pk_bytes)
            .map_err(|_| "stored sender public key is invalid".to_string())?;
        let signature = mldsa44::DetachedSignature::from_bytes(&request.signature)
            .map_err(|_| "invalid private transaction signature".to_string())?;
        mldsa44::verify_detached_signature(&signature, &signing_bytes, &sender_pk)
            .map_err(|_| "private transaction signature verification failed".to_string())?;

        let expected_nonce = self.nonces.get(&request.from).copied().unwrap_or(0)
            .checked_add(1).ok_or_else(|| "sender nonce overflow".to_string())?;
        if request.nonce != expected_nonce {
            return Err(format!("invalid private transaction nonce; expected {expected_nonce}"));
        }
        let sender_balance = self.balance_of(&request.from, &request.asset);
        let new_sender_balance = sender_balance.checked_sub(request.amount)
            .ok_or_else(|| "insufficient private-domain balance".to_string())?;
        let recipient_balance = self.balance_of(&request.to, &request.asset);
        let new_recipient_balance = recipient_balance.checked_add(request.amount)
            .ok_or_else(|| "recipient balance overflow".to_string())?;
        let mut tx_hash_input = signing_bytes.clone();
        tx_hash_input.extend_from_slice(&request.signature);
        let transaction_id = hex::encode(Sha256::digest(&tx_hash_input));
        if self.transactions.contains_key(&transaction_id) {
            return Err("duplicate private transaction".into());
        }

        let zk_balance_proof = create_zk_balance_transfer_proof(
            &transaction_id, sender_balance, recipient_balance,
            new_sender_balance, new_recipient_balance, request.amount,
        )?;
        if !verify_zk_balance_transfer(&zk_balance_proof) {
            return Err("locally generated balance proof failed verification".into());
        }
        let pedersen_amount_commitment = zk_balance_proof.commitments[4].clone();
        let mut blinding_factor = [0u8; 32];
        OsRng.fill_bytes(&mut blinding_factor);
        let amount_commitment = private_amount_commitment(
            &self.domain_id, &transaction_id, &request.asset, request.amount, &blinding_factor,
        );
        let payload = PrivateTransferPayload {
            protocol_version: PRIVATE_PROTOCOL_VERSION.to_string(),
            domain_id: self.domain_id.clone(),
            transaction_id: transaction_id.clone(),
            from: request.from.clone(),
            to: request.to.clone(),
            asset: request.asset.clone(),
            amount: request.amount,
            blinding_factor,
            pedersen_amount_commitment: pedersen_amount_commitment.clone(),
            nonce: request.nonce,
            timestamp: request.timestamp,
            memo: request.memo.clone(),
            amount_commitment: amount_commitment.clone(),
        };
        let plaintext = bincode::serialize(&payload)
            .map_err(|e| format!("private payload serialization failed: {e}"))?;

        let mut readers = BTreeSet::new();
        readers.insert(request.from.clone());
        readers.insert(request.to.clone());
        for reader_id in reader_ids {
            if reader_id == &request.from || reader_id == &request.to { continue; }
            let participant = self.participants.get(reader_id)
                .ok_or_else(|| format!("unknown disclosure recipient: {reader_id}"))?;
            if !participant.active || !(participant.permissions.contains(&PrivatePermission::ViewTransaction)
                || participant.permissions.contains(&PrivatePermission::AuditTransaction)) {
                return Err(format!("{reader_id} is not authorized for transaction disclosure"));
            }
            readers.insert(reader_id.clone());
        }

        let mut envelopes = BTreeMap::new();
        for reader_id in readers {
            let participant = self.participants.get(&reader_id)
                .ok_or_else(|| format!("unknown envelope recipient: {reader_id}"))?;
            if !participant.active || !participant.encryption_key_active {
                return Err(format!("recipient {reader_id} has no active encryption key"));
            }
            let public_key = participant.encryption_public_key_hex.as_deref()
                .ok_or_else(|| format!("recipient {reader_id} has no registered ML-KEM key"))?;
            let envelope = encrypt_private_payload_kem(
                &reader_id, public_key, participant.encryption_key_version,
                &self.domain_id, &transaction_id, &plaintext,
            )?;
            envelopes.insert(reader_id, envelope);
        }

        let mut event_hasher = Sha256::new();
        event_hasher.update(b"METHALOX_PRIVATE_EVENT_V2");
        event_hasher.update(self.domain_id.as_bytes());
        event_hasher.update(transaction_id.as_bytes());
        event_hasher.update(pedersen_amount_commitment.as_bytes());
        let record = PrivateTransferRecord {
            transaction_id: transaction_id.clone(),
            sender_id: request.from.clone(),
            recipient_id: request.to.clone(),
            asset: request.asset.clone(),
            amount_commitment,
            pedersen_amount_commitment,
            zk_balance_proof,
            event_hash: hex::encode(event_hasher.finalize()),
            envelopes,
        };

        self.balances.entry(request.from.clone()).or_default()
            .insert(request.asset.clone(), new_sender_balance);
        self.balances.entry(request.to.clone()).or_default()
            .insert(request.asset.clone(), new_recipient_balance);
        let previous_nonce = self.nonces.get(&request.from).copied();
        self.nonces.insert(request.from.clone(), request.nonce);
        self.transactions.insert(transaction_id.clone(), record);
        if let Err(error) = self.persist_if_configured() {
            self.balances.entry(request.from.clone()).or_default().insert(request.asset.clone(), sender_balance);
            self.balances.entry(request.to.clone()).or_default().insert(request.asset.clone(), recipient_balance);
            match previous_nonce {
                Some(value) => { self.nonces.insert(request.from.clone(), value); }
                None => { self.nonces.remove(&request.from); }
            }
            self.transactions.remove(&transaction_id);
            return Err(error);
        }
        Ok(transaction_id)
    }

    pub fn disclosure_package_for(
        &self,
        transaction_id: &str,
        viewer_id: &str,
    ) -> Result<PrivateDisclosurePackage, String> {
        let participant = self.participants.get(viewer_id)
            .ok_or_else(|| "unknown disclosure viewer".to_string())?;
        if !participant.active {
            return Err("disclosure viewer is inactive".into());
        }
        let record = self.transactions.get(transaction_id)
            .ok_or_else(|| "unknown private transaction".to_string())?;
        let is_party = viewer_id == record.sender_id || viewer_id == record.recipient_id;
        let is_authorized_viewer = participant.permissions.contains(&PrivatePermission::ViewTransaction)
            || participant.permissions.contains(&PrivatePermission::AuditTransaction);
        if !is_party && !is_authorized_viewer {
            return Err("viewer is not authorized to retrieve this transaction disclosure".into());
        }
        let envelope = record.envelopes.get(viewer_id)
            .cloned().ok_or_else(|| "no disclosure envelope exists for this viewer".to_string())?;
        Ok(PrivateDisclosurePackage {
            transaction_id: transaction_id.to_string(),
            reader_id: viewer_id.to_string(),
            envelope,
            zk_balance_proof: record.zk_balance_proof.clone(),
            amount_commitment: record.amount_commitment.clone(),
            pedersen_amount_commitment: record.pedersen_amount_commitment.clone(),
            event_hash: record.event_hash.clone(),
        })
    }

    pub fn open_for(
        &self, transaction_id: &str, viewer_id: &str, kem_secret_key_bytes: &[u8],
    ) -> Result<PrivateTransferPayload, String> {
        let participant = self.participants.get(viewer_id)
            .ok_or_else(|| "unknown disclosure viewer".to_string())?;
        if !participant.active {
            return Err("disclosure viewer is inactive".into());
        }
        let record = self.transactions.get(transaction_id)
            .ok_or_else(|| "unknown private transaction".to_string())?;
        let is_party = viewer_id == record.sender_id || viewer_id == record.recipient_id;
        let is_authorized_viewer = participant.permissions.contains(&PrivatePermission::ViewTransaction)
            || participant.permissions.contains(&PrivatePermission::AuditTransaction);
        if !is_party && !is_authorized_viewer {
            return Err("viewer is not authorized to inspect this transaction".into());
        }
        let envelope = record.envelopes.get(viewer_id)
            .ok_or_else(|| "no disclosure envelope exists for this viewer".to_string())?;
        let plaintext = decrypt_private_payload_kem(
            kem_secret_key_bytes, &self.domain_id, transaction_id, envelope,
        )?;
        let payload: PrivateTransferPayload = bincode::deserialize(&plaintext)
            .map_err(|e| format!("private payload decoding failed: {e}"))?;
        if payload.transaction_id != transaction_id
            || record.zk_balance_proof.transaction_id != transaction_id
            || payload.amount_commitment != record.amount_commitment
            || payload.pedersen_amount_commitment != record.pedersen_amount_commitment
            || record.zk_balance_proof.commitments.get(4) != Some(&record.pedersen_amount_commitment)
            || !verify_private_amount_commitment(&payload)
            || !verify_zk_balance_transfer(&record.zk_balance_proof)
        {
            return Err("private payload commitment or ZK balance proof verification failed".into());
        }
        Ok(payload)
    }

    pub fn open_for_auditor(
        &self,
        transaction_id: &str,
        auditor_id: &str,
        kem_secret_key_bytes: &[u8],
    ) -> Result<PrivateTransferPayload, String> {
        let auditor = self.participants.get(auditor_id)
            .ok_or_else(|| "unknown auditor".to_string())?;
        if !auditor.active || !auditor.permissions.contains(&PrivatePermission::AuditTransaction) {
            return Err("participant is not an authorized auditor".into());
        }
        self.open_for(transaction_id, auditor_id, kem_secret_key_bytes)
    }

    /// Require sender authorization, lock source funds and issue a signed source-lock receipt. Calling this twice
    /// with the same workflow is idempotent; mismatched reuse of a workflow ID is rejected.
    pub fn prepare_outgoing_escrow(
        &mut self,
        workflow_id: &str,
        destination_domain: &str,
        sender_id: &str,
        recipient_id: &str,
        asset: &str,
        amount: u64,
        expires_at: u64,
        sender_authorization_signature: &[u8],
        source_authority_public_key_hex: &str,
        source_authority_secret_key: &mldsa44::SecretKey,
    ) -> Result<EscrowReceipt, String> {
        if workflow_id.trim().is_empty() || destination_domain.trim().is_empty()
            || destination_domain == self.domain_id || asset.trim().is_empty() || amount == 0 {
            return Err("invalid escrow identifiers, asset, or amount".into());
        }
        if expires_at <= now_secs() {
            return Err("escrow expiry must be in the future".into());
        }
        if !self.trusted_domain_keys.contains_key(destination_domain) {
            return Err("destination domain authority key must be pinned before locking source funds".into());
        }
        verify_mldsa_secret_matches(source_authority_public_key_hex, source_authority_secret_key)?;
        let sender = self.participants.get(sender_id)
            .ok_or_else(|| "unknown escrow sender".to_string())?;
        if !sender.active || !sender.permissions.contains(&PrivatePermission::InitiateTransfer) {
            return Err("escrow sender lacks transfer permission".into());
        }
        let sender_pk_bytes = hex::decode(&sender.signing_public_key_hex)
            .map_err(|_| "stored escrow sender public key is invalid".to_string())?;
        let sender_pk = mldsa44::PublicKey::from_bytes(&sender_pk_bytes)
            .map_err(|_| "stored escrow sender public key is invalid".to_string())?;
        let authorization = escrow_authorization_signing_bytes(
            &self.domain_id, workflow_id, destination_domain, sender_id, recipient_id,
            asset, amount, expires_at,
        )?;
        let sender_sig = mldsa44::DetachedSignature::from_bytes(sender_authorization_signature)
            .map_err(|_| "invalid sender escrow authorization signature encoding".to_string())?;
        mldsa44::verify_detached_signature(&sender_sig, &authorization, &sender_pk)
            .map_err(|_| "sender did not authorize this escrow".to_string())?;
        if let Some(existing) = self.outgoing_escrows.get(workflow_id) {
            if existing.destination_domain == destination_domain
                && existing.sender_id == sender_id && existing.recipient_id == recipient_id
                && existing.asset == asset && existing.amount == amount
                && existing.expires_at == expires_at {
                if existing.phase == EscrowPhase::SourceLocked {
                    return Ok(existing.last_receipt.clone());
                }
                return Err(format!("workflow already advanced to {:?}", existing.phase));
            }
            return Err("workflow ID already exists with different escrow terms".into());
        }
        let old_balance = self.balance_of(sender_id, asset);
        let new_balance = old_balance.checked_sub(amount)
            .ok_or_else(|| "insufficient source balance for escrow lock".to_string())?;
        let receipt = sign_escrow_receipt(EscrowReceipt {
            workflow_id: workflow_id.to_string(),
            source_domain: self.domain_id.clone(),
            destination_domain: destination_domain.to_string(),
            sender_id: sender_id.to_string(),
            sender_signing_public_key_hex: sender.signing_public_key_hex.clone(),
            sender_authorization_signature: sender_authorization_signature.to_vec(),
            recipient_id: recipient_id.to_string(),
            asset: asset.to_string(),
            amount,
            created_at: now_secs(),
            expires_at,
            phase: EscrowPhase::SourceLocked,
            signer_domain: self.domain_id.clone(),
            signer_public_key_hex: String::new(),
            signature: Vec::new(),
        }, source_authority_public_key_hex, source_authority_secret_key)?;
        self.balances.entry(sender_id.to_string()).or_default()
            .insert(asset.to_string(), new_balance);
        self.outgoing_escrows.insert(workflow_id.to_string(), EscrowLocalRecord {
            workflow_id: workflow_id.to_string(),
            source_domain: self.domain_id.clone(),
            destination_domain: destination_domain.to_string(),
            sender_id: sender_id.to_string(),
            recipient_id: recipient_id.to_string(),
            asset: asset.to_string(),
            amount,
            expires_at,
            phase: EscrowPhase::SourceLocked,
            last_receipt: receipt.clone(),
        });
        if let Err(error) = self.persist_if_configured() {
            self.balances.entry(sender_id.to_string()).or_default().insert(asset.to_string(), old_balance);
            self.outgoing_escrows.remove(workflow_id);
            return Err(error);
        }
        Ok(receipt)
    }

    /// Destination verifies the source's lock proof and reserves the incoming credit.
    /// Reservation is not spendable and is not credited to the recipient until source commit.
    pub fn prepare_incoming_escrow(
        &mut self,
        source_lock: &EscrowReceipt,
        destination_authority_public_key_hex: &str,
        destination_authority_secret_key: &mldsa44::SecretKey,
    ) -> Result<EscrowReceipt, String> {
        let trusted_source_public_key_hex = self.trusted_domain_keys.get(&source_lock.source_domain)
            .ok_or_else(|| "source domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(source_lock, trusted_source_public_key_hex)?;
        if source_lock.phase != EscrowPhase::SourceLocked
            || source_lock.signer_domain != source_lock.source_domain
            || source_lock.destination_domain != self.domain_id {
            return Err("source lock receipt is not for this destination".into());
        }
        if source_lock.expires_at <= now_secs() {
            return Err("source lock receipt has expired; no funds were released".into());
        }
        verify_mldsa_secret_matches(destination_authority_public_key_hex, destination_authority_secret_key)?;
        if let Some(existing) = self.incoming_escrows.get(&source_lock.workflow_id) {
            if existing.source_domain == source_lock.source_domain
                && existing.sender_id == source_lock.sender_id
                && existing.recipient_id == source_lock.recipient_id
                && existing.asset == source_lock.asset && existing.amount == source_lock.amount
                && existing.expires_at == source_lock.expires_at
                && existing.phase == EscrowPhase::DestinationReserved {
                return Ok(existing.last_receipt.clone());
            }
            return Err("destination workflow ID already exists or is no longer reservable".into());
        }
        let recipient = self.participants.get(&source_lock.recipient_id)
            .ok_or_else(|| "unknown destination recipient".to_string())?;
        if !recipient.active || !recipient.permissions.contains(&PrivatePermission::ReceiveTransfer) {
            return Err("destination recipient lacks receive permission".into());
        }
        self.balance_of(&source_lock.recipient_id, &source_lock.asset)
            .checked_add(source_lock.amount)
            .ok_or_else(|| "destination balance would overflow".to_string())?;
        let receipt = sign_escrow_receipt(EscrowReceipt {
            workflow_id: source_lock.workflow_id.clone(),
            source_domain: source_lock.source_domain.clone(),
            destination_domain: self.domain_id.clone(),
            sender_id: source_lock.sender_id.clone(),
            sender_signing_public_key_hex: source_lock.sender_signing_public_key_hex.clone(),
            sender_authorization_signature: source_lock.sender_authorization_signature.clone(),
            recipient_id: source_lock.recipient_id.clone(),
            asset: source_lock.asset.clone(),
            amount: source_lock.amount,
            created_at: now_secs(),
            expires_at: source_lock.expires_at,
            phase: EscrowPhase::DestinationReserved,
            signer_domain: self.domain_id.clone(),
            signer_public_key_hex: String::new(),
            signature: Vec::new(),
        }, destination_authority_public_key_hex, destination_authority_secret_key)?;
        self.incoming_escrows.insert(source_lock.workflow_id.clone(), EscrowLocalRecord {
            workflow_id: source_lock.workflow_id.clone(),
            source_domain: source_lock.source_domain.clone(),
            destination_domain: self.domain_id.clone(),
            sender_id: source_lock.sender_id.clone(),
            recipient_id: source_lock.recipient_id.clone(),
            asset: source_lock.asset.clone(),
            amount: source_lock.amount,
            expires_at: source_lock.expires_at,
            phase: EscrowPhase::DestinationReserved,
            last_receipt: receipt.clone(),
        });
        if let Err(error) = self.persist_if_configured() {
            self.incoming_escrows.remove(&source_lock.workflow_id);
            return Err(error);
        }
        Ok(receipt)
    }

    /// Source commits its locked debit only after verifying the destination's signed reservation.
    /// Once this returns a SourceCommitted receipt, this source workflow cannot be aborted.
    pub fn commit_outgoing_escrow(
        &mut self,
        destination_reservation: &EscrowReceipt,
        source_authority_public_key_hex: &str,
        source_authority_secret_key: &mldsa44::SecretKey,
    ) -> Result<EscrowReceipt, String> {
        let trusted_destination_public_key_hex = self.trusted_domain_keys.get(&destination_reservation.destination_domain)
            .ok_or_else(|| "destination domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(destination_reservation, trusted_destination_public_key_hex)?;
        if destination_reservation.phase != EscrowPhase::DestinationReserved
            || destination_reservation.signer_domain != destination_reservation.destination_domain
            || destination_reservation.source_domain != self.domain_id {
            return Err("destination reservation receipt is invalid for this source".into());
        }
        verify_mldsa_secret_matches(source_authority_public_key_hex, source_authority_secret_key)?;
        let current = self.outgoing_escrows.get(&destination_reservation.workflow_id)
            .cloned().ok_or_else(|| "unknown outgoing escrow".to_string())?;
        if current.source_domain != destination_reservation.source_domain
            || current.destination_domain != destination_reservation.destination_domain
            || current.sender_id != destination_reservation.sender_id
            || current.recipient_id != destination_reservation.recipient_id
            || current.asset != destination_reservation.asset
            || current.amount != destination_reservation.amount
            || current.expires_at != destination_reservation.expires_at {
            return Err("source escrow terms do not match destination reservation".into());
        }
        if current.phase == EscrowPhase::SourceCommitted {
            return Ok(current.last_receipt.clone());
        }
        if current.phase != EscrowPhase::SourceLocked || current.expires_at <= now_secs() {
            return Err("source escrow state does not match destination reservation".into());
        }
        let receipt = sign_escrow_receipt(EscrowReceipt {
            workflow_id: current.workflow_id.clone(),
            source_domain: self.domain_id.clone(),
            destination_domain: current.destination_domain.clone(),
            sender_id: current.sender_id.clone(),
            sender_signing_public_key_hex: current.last_receipt.sender_signing_public_key_hex.clone(),
            sender_authorization_signature: current.last_receipt.sender_authorization_signature.clone(),
            recipient_id: current.recipient_id.clone(),
            asset: current.asset.clone(),
            amount: current.amount,
            created_at: now_secs(),
            expires_at: current.expires_at,
            phase: EscrowPhase::SourceCommitted,
            signer_domain: self.domain_id.clone(),
            signer_public_key_hex: String::new(),
            signature: Vec::new(),
        }, source_authority_public_key_hex, source_authority_secret_key)?;
        let record = self.outgoing_escrows.get_mut(&destination_reservation.workflow_id).unwrap();
        record.phase = EscrowPhase::SourceCommitted;
        record.last_receipt = receipt.clone();
        if let Err(error) = self.persist_if_configured() {
            let record = self.outgoing_escrows.get_mut(&destination_reservation.workflow_id).unwrap();
            record.phase = EscrowPhase::SourceLocked;
            record.last_receipt = current.last_receipt;
            return Err(error);
        }
        Ok(receipt)
    }

    /// Destination finalizes exactly once after authenticating the source's commit receipt.
    /// Replayed commit messages are idempotent and cannot credit the balance twice.
    pub fn finalize_incoming_escrow(
        &mut self,
        source_commit: &EscrowReceipt,
        destination_authority_public_key_hex: &str,
        destination_authority_secret_key: &mldsa44::SecretKey,
    ) -> Result<EscrowReceipt, String> {
        let trusted_source_public_key_hex = self.trusted_domain_keys.get(&source_commit.source_domain)
            .ok_or_else(|| "source domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(source_commit, trusted_source_public_key_hex)?;
        if source_commit.phase != EscrowPhase::SourceCommitted
            || source_commit.signer_domain != source_commit.source_domain
            || source_commit.destination_domain != self.domain_id {
            return Err("source commit receipt is invalid for this destination".into());
        }
        verify_mldsa_secret_matches(destination_authority_public_key_hex, destination_authority_secret_key)?;
        let current = self.incoming_escrows.get(&source_commit.workflow_id)
            .cloned().ok_or_else(|| "unknown incoming escrow reservation".to_string())?;
        if current.source_domain != source_commit.source_domain
            || current.destination_domain != source_commit.destination_domain
            || current.sender_id != source_commit.sender_id
            || current.recipient_id != source_commit.recipient_id
            || current.asset != source_commit.asset || current.amount != source_commit.amount
            || current.expires_at != source_commit.expires_at {
            return Err("destination reservation terms do not match source commit".into());
        }
        if current.phase == EscrowPhase::DestinationCommitted {
            if current.last_receipt.phase == EscrowPhase::DestinationCommitted
                && current.last_receipt.signer_domain == self.domain_id {
                return Ok(current.last_receipt.clone());
            }
            // Migrate an older v13 snapshot where the destination had credited the
            // balance but had stored the source receipt instead of a signed acknowledgement.
            let destination_receipt = sign_escrow_receipt(EscrowReceipt {
                workflow_id: source_commit.workflow_id.clone(),
                source_domain: source_commit.source_domain.clone(),
                destination_domain: self.domain_id.clone(),
                sender_id: source_commit.sender_id.clone(),
                sender_signing_public_key_hex: source_commit.sender_signing_public_key_hex.clone(),
                sender_authorization_signature: source_commit.sender_authorization_signature.clone(),
                recipient_id: source_commit.recipient_id.clone(),
                asset: source_commit.asset.clone(),
                amount: source_commit.amount,
                created_at: now_secs(),
                expires_at: source_commit.expires_at,
                phase: EscrowPhase::DestinationCommitted,
                signer_domain: self.domain_id.clone(),
                signer_public_key_hex: String::new(),
                signature: Vec::new(),
            }, destination_authority_public_key_hex, destination_authority_secret_key)?;
            let record = self.incoming_escrows.get_mut(&source_commit.workflow_id).unwrap();
            record.last_receipt = destination_receipt.clone();
            if let Err(error) = self.persist_if_configured() {
                self.incoming_escrows.insert(source_commit.workflow_id.clone(), current);
                return Err(error);
            }
            return Ok(destination_receipt);
        }
        if current.phase != EscrowPhase::DestinationReserved {
            return Err("destination reservation does not match source commit".into());
        }
        let old_balance = self.balance_of(&current.recipient_id, &current.asset);
        let new_balance = old_balance.checked_add(current.amount)
            .ok_or_else(|| "destination recipient balance overflow".to_string())?;
        let destination_receipt = sign_escrow_receipt(EscrowReceipt {
            workflow_id: source_commit.workflow_id.clone(),
            source_domain: source_commit.source_domain.clone(),
            destination_domain: self.domain_id.clone(),
            sender_id: source_commit.sender_id.clone(),
            sender_signing_public_key_hex: source_commit.sender_signing_public_key_hex.clone(),
            sender_authorization_signature: source_commit.sender_authorization_signature.clone(),
            recipient_id: source_commit.recipient_id.clone(),
            asset: source_commit.asset.clone(),
            amount: source_commit.amount,
            created_at: now_secs(),
            expires_at: source_commit.expires_at,
            phase: EscrowPhase::DestinationCommitted,
            signer_domain: self.domain_id.clone(),
            signer_public_key_hex: String::new(),
            signature: Vec::new(),
        }, destination_authority_public_key_hex, destination_authority_secret_key)?;
        let mut updated = current.clone();
        updated.phase = EscrowPhase::DestinationCommitted;
        updated.last_receipt = destination_receipt.clone();
        self.balances.entry(updated.recipient_id.clone()).or_default()
            .insert(updated.asset.clone(), new_balance);
        self.incoming_escrows.insert(source_commit.workflow_id.clone(), updated);
        if let Err(error) = self.persist_if_configured() {
            self.balances.entry(current.recipient_id.clone()).or_default()
                .insert(current.asset.clone(), old_balance);
            self.incoming_escrows.insert(source_commit.workflow_id.clone(), current);
            return Err(error);
        }
        Ok(destination_receipt)
    }

    /// Persist the destination's signed finality acknowledgement at the source.
    /// This changes workflow status only; the source debit was applied at lock time.
    pub fn acknowledge_destination_commit(&mut self, receipt: &EscrowReceipt) -> Result<(), String> {
        let trusted_destination_public_key_hex = self.trusted_domain_keys.get(&receipt.destination_domain)
            .ok_or_else(|| "destination domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(receipt, trusted_destination_public_key_hex)?;
        if receipt.phase != EscrowPhase::DestinationCommitted
            || receipt.signer_domain != receipt.destination_domain
            || receipt.source_domain != self.domain_id {
            return Err("destination commit acknowledgement is invalid for this source".into());
        }
        let current = self.outgoing_escrows.get(&receipt.workflow_id)
            .cloned().ok_or_else(|| "unknown outgoing escrow".to_string())?;
        if current.source_domain != receipt.source_domain
            || current.destination_domain != receipt.destination_domain
            || current.sender_id != receipt.sender_id
            || current.recipient_id != receipt.recipient_id
            || current.asset != receipt.asset
            || current.amount != receipt.amount
            || current.expires_at != receipt.expires_at {
            return Err("destination commit acknowledgement terms do not match source escrow".into());
        }
        if current.phase == EscrowPhase::DestinationCommitted {
            return Ok(());
        }
        if current.phase != EscrowPhase::SourceCommitted {
            return Err("source escrow has not committed; destination finality cannot be acknowledged".into());
        }
        let mut updated = current.clone();
        updated.phase = EscrowPhase::DestinationCommitted;
        updated.last_receipt = receipt.clone();
        self.outgoing_escrows.insert(receipt.workflow_id.clone(), updated);
        if let Err(error) = self.persist_if_configured() {
            self.outgoing_escrows.insert(receipt.workflow_id.clone(), current);
            return Err(error);
        }
        Ok(())
    }

    /// The source permanently chooses abort before asking the destination to cancel.
    /// This transition is mutually exclusive with SourceCommitted.
    pub fn begin_escrow_abort(
        &mut self, workflow_id: &str, source_authority_public_key_hex: &str,
        source_authority_secret_key: &mldsa44::SecretKey,
    ) -> Result<EscrowReceipt, String> {
        verify_mldsa_secret_matches(source_authority_public_key_hex, source_authority_secret_key)?;
        let current = self.outgoing_escrows.get(workflow_id)
            .cloned().ok_or_else(|| "unknown outgoing escrow".to_string())?;
        if current.phase == EscrowPhase::AbortIntent {
            return Ok(current.last_receipt.clone());
        }
        if current.phase != EscrowPhase::SourceLocked {
            return Err("only a source-locked escrow can enter abort intent".into());
        }
        let receipt = sign_escrow_receipt(EscrowReceipt {
            workflow_id: current.workflow_id.clone(), source_domain: self.domain_id.clone(),
            destination_domain: current.destination_domain.clone(), sender_id: current.sender_id.clone(),
            sender_signing_public_key_hex: current.last_receipt.sender_signing_public_key_hex.clone(),
            sender_authorization_signature: current.last_receipt.sender_authorization_signature.clone(),
            recipient_id: current.recipient_id.clone(), asset: current.asset.clone(), amount: current.amount,
            created_at: now_secs(), expires_at: current.expires_at, phase: EscrowPhase::AbortIntent,
            signer_domain: self.domain_id.clone(), signer_public_key_hex: String::new(), signature: Vec::new(),
        }, source_authority_public_key_hex, source_authority_secret_key)?;
        let record = self.outgoing_escrows.get_mut(workflow_id).unwrap();
        record.phase = EscrowPhase::AbortIntent;
        record.last_receipt = receipt.clone();
        if let Err(error) = self.persist_if_configured() {
            let record = self.outgoing_escrows.get_mut(workflow_id).unwrap();
            record.phase = EscrowPhase::SourceLocked;
            record.last_receipt = current.last_receipt;
            return Err(error);
        }
        Ok(receipt)
    }

    /// Destination releases its reservation only after a signed source AbortIntent.
    pub fn cancel_incoming_escrow(
        &mut self, abort_intent: &EscrowReceipt,
        destination_authority_public_key_hex: &str,
        destination_authority_secret_key: &mldsa44::SecretKey,
    ) -> Result<EscrowReceipt, String> {
        let trusted_source_public_key_hex = self.trusted_domain_keys.get(&abort_intent.source_domain)
            .ok_or_else(|| "source domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(abort_intent, trusted_source_public_key_hex)?;
        if abort_intent.phase != EscrowPhase::AbortIntent
            || abort_intent.signer_domain != abort_intent.source_domain
            || abort_intent.destination_domain != self.domain_id {
            return Err("abort intent is invalid for this destination".into());
        }
        verify_mldsa_secret_matches(destination_authority_public_key_hex, destination_authority_secret_key)?;
        let current = self.incoming_escrows.get(&abort_intent.workflow_id).cloned();
        if let Some(existing) = &current {
            if existing.source_domain != abort_intent.source_domain
                || existing.destination_domain != self.domain_id
                || existing.sender_id != abort_intent.sender_id
                || existing.recipient_id != abort_intent.recipient_id
                || existing.amount != abort_intent.amount
                || existing.asset != abort_intent.asset
                || existing.expires_at != abort_intent.expires_at {
                return Err("abort intent does not match incoming escrow terms".into());
            }
            if existing.phase == EscrowPhase::DestinationCancelled {
                return Ok(existing.last_receipt.clone());
            }
            if existing.phase != EscrowPhase::DestinationReserved {
                return Err("incoming escrow cannot be cancelled in its current state".into());
            }
        }
        // Also acknowledge cancellation if the original lock/reservation message never
        // arrived. This is required to recover a source lock after a network interruption.
        let receipt = sign_escrow_receipt(EscrowReceipt {
            workflow_id: abort_intent.workflow_id.clone(), source_domain: abort_intent.source_domain.clone(),
            destination_domain: self.domain_id.clone(), sender_id: abort_intent.sender_id.clone(),
            sender_signing_public_key_hex: abort_intent.sender_signing_public_key_hex.clone(),
            sender_authorization_signature: abort_intent.sender_authorization_signature.clone(),
            recipient_id: abort_intent.recipient_id.clone(), asset: abort_intent.asset.clone(), amount: abort_intent.amount,
            created_at: now_secs(), expires_at: abort_intent.expires_at, phase: EscrowPhase::DestinationCancelled,
            signer_domain: self.domain_id.clone(), signer_public_key_hex: String::new(), signature: Vec::new(),
        }, destination_authority_public_key_hex, destination_authority_secret_key)?;
        let updated = EscrowLocalRecord {
            workflow_id: abort_intent.workflow_id.clone(), source_domain: abort_intent.source_domain.clone(),
            destination_domain: self.domain_id.clone(), sender_id: abort_intent.sender_id.clone(),
            recipient_id: abort_intent.recipient_id.clone(), asset: abort_intent.asset.clone(),
            amount: abort_intent.amount, expires_at: abort_intent.expires_at,
            phase: EscrowPhase::DestinationCancelled, last_receipt: receipt.clone(),
        };
        self.incoming_escrows.insert(abort_intent.workflow_id.clone(), updated);
        if let Err(error) = self.persist_if_configured() {
            match current {
                Some(previous) => { self.incoming_escrows.insert(abort_intent.workflow_id.clone(), previous); }
                None => { self.incoming_escrows.remove(&abort_intent.workflow_id); }
            }
            return Err(error);
        }
        Ok(receipt)
    }

    /// Source returns locked value to spendable balance only after verifying the
    /// destination's signed cancellation acknowledgement. Local time alone is never enough.
    pub fn release_outgoing_escrow(
        &mut self, destination_cancel: &EscrowReceipt,
    ) -> Result<(), String> {
        let trusted_destination_public_key_hex = self.trusted_domain_keys.get(&destination_cancel.destination_domain)
            .ok_or_else(|| "destination domain authority key is not pinned".to_string())?;
        verify_escrow_receipt(destination_cancel, trusted_destination_public_key_hex)?;
        if destination_cancel.phase != EscrowPhase::DestinationCancelled
            || destination_cancel.signer_domain != destination_cancel.destination_domain
            || destination_cancel.source_domain != self.domain_id {
            return Err("destination cancellation receipt is invalid for this source".into());
        }
        let current = self.outgoing_escrows.get(&destination_cancel.workflow_id)
            .cloned().ok_or_else(|| "unknown outgoing escrow".to_string())?;
        if current.source_domain != destination_cancel.source_domain
            || current.destination_domain != destination_cancel.destination_domain
            || current.sender_id != destination_cancel.sender_id
            || current.recipient_id != destination_cancel.recipient_id
            || current.amount != destination_cancel.amount || current.asset != destination_cancel.asset
            || current.expires_at != destination_cancel.expires_at {
            return Err("destination cancellation terms do not match source escrow".into());
        }
        if current.phase == EscrowPhase::Released { return Ok(()); }
        if current.phase != EscrowPhase::AbortIntent {
            return Err("source escrow is not eligible for release".into());
        }
        let old_balance = self.balance_of(&current.sender_id, &current.asset);
        let new_balance = old_balance.checked_add(current.amount)
            .ok_or_else(|| "source sender balance overflow on escrow release".to_string())?;
        let mut updated = current.clone();
        updated.phase = EscrowPhase::Released;
        updated.last_receipt = destination_cancel.clone();
        self.balances.entry(updated.sender_id.clone()).or_default()
            .insert(updated.asset.clone(), new_balance);
        self.outgoing_escrows.insert(destination_cancel.workflow_id.clone(), updated.clone());
        if let Err(error) = self.persist_if_configured() {
            self.balances.entry(updated.sender_id).or_default().insert(updated.asset, old_balance);
            self.outgoing_escrows.insert(destination_cancel.workflow_id.clone(), current.clone());
            return Err(error);
        }
        Ok(())
    }

    pub fn public_anchor(&self, transaction_id: &str) -> Result<PublicSettlementAnchor, String> {
        let record = self.transactions.get(transaction_id)
            .ok_or_else(|| "unknown private transaction".to_string())?;
        if record.zk_balance_proof.transaction_id != record.transaction_id
            || record.zk_balance_proof.commitments.get(4) != Some(&record.pedersen_amount_commitment)
            || !verify_zk_balance_transfer(&record.zk_balance_proof) {
            return Err("private record has an invalid or mismatched Bulletproof commitment".into());
        }
        let mut event_hasher = Sha256::new();
        event_hasher.update(b"METHALOX_PRIVATE_EVENT_V2");
        event_hasher.update(self.domain_id.as_bytes());
        event_hasher.update(record.transaction_id.as_bytes());
        event_hasher.update(record.pedersen_amount_commitment.as_bytes());
        let expected_event_hash = hex::encode(event_hasher.finalize());
        if expected_event_hash != record.event_hash {
            return Err("private record event hash mismatch".into());
        }
        Ok(PublicSettlementAnchor {
            domain_id: self.domain_id.clone(),
            transaction_id: record.transaction_id.clone(),
            amount_commitment: record.pedersen_amount_commitment.clone(),
            event_hash: record.event_hash.clone(),
        })
    }
}

/// Apply one authenticated receipt to the named local domain. Each phase is idempotent
/// in the domain state machine, so a retry after a network timeout is safe.
fn apply_private_relay_receipt(
    domain: &mut PrivateDomain,
    target_domain_id: &str,
    receipt: &EscrowReceipt,
    authority: Option<(&str, &mldsa44::SecretKey)>,
) -> Result<(Option<EscrowReceipt>, Option<EscrowPhase>, String), String> {
    if target_domain_id != domain.domain_id {
        return Err("relay request targets a different local domain".into());
    }
    let expected_target = match &receipt.phase {
        EscrowPhase::SourceLocked | EscrowPhase::SourceCommitted | EscrowPhase::AbortIntent => {
            if receipt.signer_domain != receipt.source_domain {
                return Err("source receipt is not signed by the source domain".into());
            }
            receipt.destination_domain.as_str()
        }
        EscrowPhase::DestinationReserved | EscrowPhase::DestinationCancelled | EscrowPhase::DestinationCommitted => {
            if receipt.signer_domain != receipt.destination_domain {
                return Err("destination receipt is not signed by the destination domain".into());
            }
            receipt.source_domain.as_str()
        }
        EscrowPhase::Released => {
            return Err("Released receipts are terminal and are not relay inputs".into());
        }
    };
    if expected_target != target_domain_id {
        return Err("receipt is addressed to a different domain".into());
    }

    match &receipt.phase {
        EscrowPhase::SourceLocked => {
            let (public_key, secret_key) = authority.ok_or_else(|| "destination authority key is unavailable".to_string())?;
            let response = domain.prepare_incoming_escrow(receipt, public_key, secret_key)?;
            Ok((Some(response), Some(EscrowPhase::DestinationReserved), "destination reserved incoming value".into()))
        }
        EscrowPhase::DestinationReserved => {
            let (public_key, secret_key) = authority.ok_or_else(|| "source authority key is unavailable".to_string())?;
            let response = domain.commit_outgoing_escrow(receipt, public_key, secret_key)?;
            Ok((Some(response), Some(EscrowPhase::SourceCommitted), "source committed locked value".into()))
        }
        EscrowPhase::SourceCommitted => {
            let (public_key, secret_key) = authority.ok_or_else(|| "destination authority key is unavailable".to_string())?;
            let response = domain.finalize_incoming_escrow(receipt, public_key, secret_key)?;
            Ok((Some(response), Some(EscrowPhase::DestinationCommitted), "destination credited recipient and signed finality acknowledgement".into()))
        }
        EscrowPhase::AbortIntent => {
            let (public_key, secret_key) = authority.ok_or_else(|| "destination authority key is unavailable".to_string())?;
            let response = domain.cancel_incoming_escrow(receipt, public_key, secret_key)?;
            Ok((Some(response), Some(EscrowPhase::DestinationCancelled), "destination acknowledged cancellation".into()))
        }
        EscrowPhase::DestinationCancelled => {
            domain.release_outgoing_escrow(receipt)?;
            Ok((None, Some(EscrowPhase::Released), "source released funds after destination cancellation".into()))
        }
        EscrowPhase::DestinationCommitted => {
            domain.acknowledge_destination_commit(receipt)?;
            Ok((None, Some(EscrowPhase::DestinationCommitted), "source recorded destination finality acknowledgement".into()))
        }
        EscrowPhase::Released => unreachable!(),
    }
}

fn process_private_relay_request(
    request: PrivateRelayRequest,
    domains: &Arc<Mutex<HashMap<String, PrivateDomain>>>,
) -> PrivateRelayResponse {
    let workflow_id = request.receipt.workflow_id.clone();
    let target_domain_id = request.target_domain_id.clone();
    let failure = |message: String| PrivateRelayResponse {
        protocol_version: PRIVATE_RELAY_PROTOCOL_VERSION.to_string(),
        ok: false,
        target_domain_id: target_domain_id.clone(),
        workflow_id: workflow_id.clone(),
        phase: None,
        receipt: None,
        message,
    };
    if request.protocol_version != PRIVATE_RELAY_PROTOCOL_VERSION {
        return failure("unsupported private relay protocol version".into());
    }
    let authority_required = matches!(
        &request.receipt.phase,
        EscrowPhase::SourceLocked | EscrowPhase::DestinationReserved
            | EscrowPhase::SourceCommitted | EscrowPhase::AbortIntent
    );
    let authority = if authority_required {
        match load_private_domain_authority_for(&target_domain_id) {
            Ok((public_key, secret_key)) => Some((public_key, secret_key)),
            Err(error) => return failure(error),
        }
    } else {
        None
    };
    let mut all = match domains.lock() {
        Ok(guard) => guard,
        Err(_) => return failure("private domain registry lock poisoned".into()),
    };
    let Some(domain) = all.get_mut(&target_domain_id) else {
        return failure("target private domain is not open on this node".into());
    };
    let authority_ref = authority.as_ref().map(|(public_key, secret_key)| (public_key.as_str(), secret_key));
    match apply_private_relay_receipt(domain, &target_domain_id, &request.receipt, authority_ref) {
        Ok((receipt, phase, message)) => PrivateRelayResponse {
            protocol_version: PRIVATE_RELAY_PROTOCOL_VERSION.to_string(),
            ok: true,
            target_domain_id: target_domain_id.clone(),
            workflow_id: workflow_id.clone(),
            phase,
            receipt,
            message,
        },
        Err(error) => failure(error),
    }
}

async fn send_private_relay_request(
    sender: &mpsc::UnboundedSender<PrivateRelayCommand>,
    peer: PeerId,
    target_domain_id: String,
    receipt: EscrowReceipt,
) -> Result<PrivateRelayResponse, String> {
    let expected_target = target_domain_id.clone();
    let expected_workflow = receipt.workflow_id.clone();
    let (reply, response) = oneshot::channel();
    let request = PrivateRelayRequest {
        protocol_version: PRIVATE_RELAY_PROTOCOL_VERSION.to_string(),
        target_domain_id,
        receipt,
    };
    sender.send(PrivateRelayCommand { peer, request, reply })
        .map_err(|_| "private relay network loop is unavailable".to_string())?;
    match time::timeout(Duration::from_secs(30), response).await {
        Ok(Ok(Ok(result))) => {
            if result.protocol_version != PRIVATE_RELAY_PROTOCOL_VERSION
                || result.target_domain_id != expected_target
                || result.workflow_id != expected_workflow {
                return Err("private relay response binding does not match the request".into());
            }
            let phase_matches_receipt = match (&result.receipt, &result.phase) {
                (Some(receipt), Some(phase)) => &receipt.phase == phase,
                (None, Some(EscrowPhase::Released | EscrowPhase::DestinationCommitted)) => true,
                (None, None) => true,
                _ => false,
            };
            if !phase_matches_receipt {
                return Err("private relay response phase does not match its signed receipt".into());
            }
            if !result.ok {
                return Err(format!("remote private domain rejected escrow receipt: {}", result.message));
            }
            Ok(result)
        }
        Ok(Ok(Err(error))) => Err(error),
        Ok(Err(_)) => Err("private relay network loop dropped the response".into()),
        Err(_) => Err("private relay request timed out after 30 seconds".into()),
    }
}

pub fn verify_private_amount_commitment(payload: &PrivateTransferPayload) -> bool {
    private_amount_commitment(
        &payload.domain_id,
        &payload.transaction_id,
        &payload.asset,
        payload.amount,
        &payload.blinding_factor,
    ) == payload.amount_commitment
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CrossDomainState {
    AwaitingPrepare,
    ReadyToCommit,
    Committed,
    Aborted,
    RecoveryRequired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
/// State-only coordination sketch retained for compatibility. It does not lock assets,
/// authenticate remote receipts, or provide atomic settlement. Use the signed
/// `PrivateDomain` escrow methods below for the local escrow protocol prototype.
pub struct CrossDomainWorkflow {
    pub workflow_id: String,
    pub source_domain: String,
    pub destination_domain: String,
    pub prepared_domains: BTreeSet<String>,
    pub state: CrossDomainState,
}

impl CrossDomainWorkflow {
    pub fn new(
        workflow_id: impl Into<String>,
        source_domain: impl Into<String>,
        destination_domain: impl Into<String>,
    ) -> Result<Self, String> {
        let workflow_id = workflow_id.into();
        let source_domain = source_domain.into();
        let destination_domain = destination_domain.into();
        if workflow_id.trim().is_empty() || source_domain.trim().is_empty()
            || destination_domain.trim().is_empty() || source_domain == destination_domain {
            return Err("workflow and two distinct domain identifiers are required".into());
        }
        Ok(Self {
            workflow_id,
            source_domain,
            destination_domain,
            prepared_domains: BTreeSet::new(),
            state: CrossDomainState::AwaitingPrepare,
        })
    }

    pub fn mark_prepared(&mut self, domain_id: &str) -> Result<(), String> {
        if self.state != CrossDomainState::AwaitingPrepare
            && self.state != CrossDomainState::ReadyToCommit {
            return Err("workflow is no longer accepting prepare confirmations".into());
        }
        if domain_id != self.source_domain && domain_id != self.destination_domain {
            return Err("unexpected domain prepare confirmation".into());
        }
        self.prepared_domains.insert(domain_id.to_string());
        if self.prepared_domains.contains(&self.source_domain)
            && self.prepared_domains.contains(&self.destination_domain) {
            self.state = CrossDomainState::ReadyToCommit;
        }
        Ok(())
    }

    pub fn commit(&mut self) -> Result<(), String> {
        if self.state != CrossDomainState::ReadyToCommit {
            return Err("both domains must prepare before commit".into());
        }
        self.state = CrossDomainState::Committed;
        Ok(())
    }

    pub fn abort(&mut self) -> Result<(), String> {
        if self.state != CrossDomainState::AwaitingPrepare {
            return Err("abort is only allowed before both domains prepare; resolve uncertain states".into());
        }
        self.state = CrossDomainState::Aborted;
        Ok(())
    }

    pub fn require_recovery(&mut self) -> Result<(), String> {
        if self.state == CrossDomainState::Committed || self.state == CrossDomainState::Aborted {
            return Err("terminal workflow cannot enter recovery".into());
        }
        self.state = CrossDomainState::RecoveryRequired;
        Ok(())
    }
}

#[cfg(test)]
mod hybrid_private_tests {
    use super::*;
    use redb::ReadableTable;

    fn test_keypair() -> (String, mldsa44::SecretKey) {
        let (pk, sk) = mldsa44::keypair();
        (hex::encode(pk.as_bytes()), sk)
    }

    fn chain_with_founder(founder: &str, sk: mldsa44::SecretKey) -> MethaloxChain {
        let mut chain = MethaloxChain::new_with_founder(founder.to_string(), founder.to_string());
        chain.validator_sk = Some(sk);
        chain
    }

    fn make_request_with_readers(
        domain: &str, from: &str, to: &str, amount: u64, nonce: u64,
        disclosure_readers: Vec<String>, sk: &mldsa44::SecretKey,
    ) -> PrivateTransferRequest {
        let mut request = PrivateTransferRequest {
            domain_id: domain.to_string(), from: from.to_string(), to: to.to_string(),
            asset: "XSX".to_string(), amount, nonce, timestamp: now_secs(),
            memo: "private test transfer".to_string(), disclosure_readers, signature: Vec::new(),
        };
        request.signature = mldsa44::detached_sign(&request.signing_bytes().unwrap(), sk).as_bytes().to_vec();
        request
    }

    fn make_request(domain: &str, from: &str, to: &str, amount: u64, nonce: u64,
                    sk: &mldsa44::SecretKey) -> PrivateTransferRequest {
        make_request_with_readers(domain, from, to, amount, nonce, Vec::new(), sk)
    }

    fn fixture() -> (PrivateDomain, mldsa44::SecretKey, HashMap<String, Vec<u8>>) {
        let (admin_pk, _admin_sk) = mldsa44::keypair();
        let (sender_pk, sender_sk) = mldsa44::keypair();
        let (recipient_pk, _) = mldsa44::keypair();
        let (auditor_pk, _) = mldsa44::keypair();
        let (outsider_pk, _) = mldsa44::keypair();
        let (alice_kem_sk, alice_kem_pk) = MlKem768::generate_keypair();
        let (bob_kem_sk, bob_kem_pk) = MlKem768::generate_keypair();
        let (auditor_kem_sk, auditor_kem_pk) = MlKem768::generate_keypair();
        let (outsider_kem_sk, outsider_kem_pk) = MlKem768::generate_keypair();
        let mut domain = PrivateDomain::new("bank-domain-a").unwrap();
        domain.register_participant("admin", hex::encode(admin_pk.as_bytes()),
            [PrivatePermission::AdministerDomain].into_iter().collect()).unwrap();
        domain.register_participant_with_kem("alice", hex::encode(sender_pk.as_bytes()),
            hex::encode(alice_kem_pk.to_bytes().as_slice()),
            [PrivatePermission::InitiateTransfer, PrivatePermission::ViewTransaction].into_iter().collect()).unwrap();
        domain.register_participant_with_kem("bob", hex::encode(recipient_pk.as_bytes()),
            hex::encode(bob_kem_pk.to_bytes().as_slice()),
            [PrivatePermission::ReceiveTransfer, PrivatePermission::ViewTransaction].into_iter().collect()).unwrap();
        domain.register_participant_with_kem("auditor", hex::encode(auditor_pk.as_bytes()),
            hex::encode(auditor_kem_pk.to_bytes().as_slice()),
            [PrivatePermission::AuditTransaction].into_iter().collect()).unwrap();
        domain.register_participant_with_kem("outsider", hex::encode(outsider_pk.as_bytes()),
            hex::encode(outsider_kem_pk.to_bytes().as_slice()), HashSet::new()).unwrap();
        domain.set_initial_balance("admin", "alice", "XSX", 1_000).unwrap();
        let mut keys = HashMap::new();
        keys.insert("alice".to_string(), alice_kem_sk.to_bytes().as_slice().to_vec());
        keys.insert("bob".to_string(), bob_kem_sk.to_bytes().as_slice().to_vec());
        keys.insert("auditor".to_string(), auditor_kem_sk.to_bytes().as_slice().to_vec());
        keys.insert("outsider".to_string(), outsider_kem_sk.to_bytes().as_slice().to_vec());
        (domain, sender_sk, keys)
    }

    #[test]
    fn persistent_private_domain_survives_reload_and_detects_corruption() {
        let (mut domain, sender_sk, _) = fixture();
        let path = std::env::temp_dir().join(format!("methalox-private-{}-{}.redb", std::process::id(), now_secs()));
        domain.storage_path = Some(path.clone());
        domain.persist_if_configured().unwrap();
        let request = make_request_with_readers(
            "bank-domain-a", "alice", "bob", 125, 1, vec!["auditor".to_string()], &sender_sk,
        );
        let txid = domain.transfer(request, &["auditor".to_string()]).unwrap();
        let loaded = PrivateDomain::load_persistent(&path, "bank-domain-a").unwrap();
        assert_eq!(loaded.balance_of("alice", "XSX"), 875);
        assert_eq!(loaded.balance_of("bob", "XSX"), 125);
        assert_eq!(loaded.nonces.get("alice"), Some(&1));
        assert_eq!(loaded.public_anchor(&txid).unwrap().transaction_id, txid);
        let db = Database::open(&path).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(PRIVATE_DOMAIN_TABLE).unwrap();
            let mut corrupt = table.get("snapshot").unwrap().unwrap().value().to_vec();
            assert!(!corrupt.windows(b"alice".len()).any(|window| window == b"alice"));
            assert!(!corrupt.windows(b"bank-domain-a".len()).any(|window| window == b"bank-domain-a"));
            let last = corrupt.len() - 1;
            corrupt[last] ^= 0x01;
            table.insert("snapshot", corrupt.as_slice()).unwrap();
        }
        write.commit().unwrap();
        assert!(PrivateDomain::load_persistent(&path, "bank-domain-a").is_err());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn public_chain_records_private_anchor_once_without_public_amount() {
        let (founder, sk) = test_keypair();
        let mut chain = chain_with_founder(&founder, sk);
        let domain_id = "bank-domain-a".to_string();
        let transaction_id = "11".repeat(32);
        let amount_commitment = "22".repeat(32);
        let mut event_hasher = Sha256::new();
        event_hasher.update(b"METHALOX_PRIVATE_EVENT_V2");
        event_hasher.update(domain_id.as_bytes());
        event_hasher.update(transaction_id.as_bytes());
        event_hasher.update(amount_commitment.as_bytes());
        let anchor = PublicSettlementAnchor {
            domain_id,
            transaction_id,
            amount_commitment,
            event_hash: hex::encode(event_hasher.finalize()),
        };
        let tx = sign_private_anchor_transaction(anchor.clone(), &founder, 1, &sk).unwrap();
        assert!(chain.validate_tx(&tx).is_ok());
        assert!(chain.validate_block_txs_on_tip(std::slice::from_ref(&tx)));
        chain.apply_tx_effects(&tx);
        assert!(chain.anchored_private_txs.contains(&(anchor.domain_id.clone(), anchor.transaction_id.clone())));
        let duplicate = sign_private_anchor_transaction(anchor, &founder, 2, &sk).unwrap();
        assert!(chain.validate_tx(&duplicate).is_err());
        assert!(!chain.validate_block_txs_on_tip(&[duplicate]));

        let snapshot = MethaloxChainStateV12 {
            base: chain.to_state(),
            format_version: 12,
            anchored_private_txs: chain.anchored_private_txs.clone(),
        };
        let encoded = bincode::serialize(&snapshot).unwrap();
        let decoded: MethaloxChainStateV12 = bincode::deserialize(&encoded).unwrap();
        assert_eq!(decoded.format_version, 12);
        assert!(decoded.anchored_private_txs.contains(&("bank-domain-a".into(), "11".repeat(32))));
    }

    #[test]
    fn initial_balance_cannot_be_overwritten() {
        let (mut domain, _sender_sk, _keys) = fixture();
        assert!(domain.set_initial_balance("admin", "alice", "XSX", 2_000).is_err());
        assert_eq!(domain.balance_of("alice", "XSX"), 1_000);
    }

    #[test]
    fn confidential_transfer_selectively_discloses_to_parties_and_auditor() {
        let (mut domain, sender_sk, keys) = fixture();
        let request = make_request_with_readers(
            "bank-domain-a", "alice", "bob", 250, 1, vec!["auditor".to_string()], &sender_sk,
        );
        let txid = domain.transfer(request, &["auditor".to_string()]).unwrap();
        assert_eq!(domain.balance_of("alice", "XSX"), 750);
        assert_eq!(domain.balance_of("bob", "XSX"), 250);
        assert_eq!(domain.open_for(&txid, "alice", keys.get("alice").unwrap().as_slice()).unwrap().amount, 250);
        assert_eq!(domain.open_for(&txid, "bob", keys.get("bob").unwrap().as_slice()).unwrap().amount, 250);
        assert_eq!(domain.open_for_auditor(&txid, "auditor", keys.get("auditor").unwrap().as_slice()).unwrap().amount, 250);
        assert!(domain.open_for(&txid, "outsider", keys.get("outsider").unwrap().as_slice()).is_err());
        let auditor_package = domain.disclosure_package_for(&txid, "auditor").unwrap();
        assert_eq!(auditor_package.transaction_id, txid);
        assert_eq!(auditor_package.reader_id, "auditor");
        assert_eq!(auditor_package.envelope.recipient_id, "auditor");
        assert!(verify_zk_balance_transfer(&auditor_package.zk_balance_proof));
        assert!(domain.disclosure_package_for(&txid, "outsider").is_err());
        let anchor = domain.public_anchor(&txid).unwrap();
        let public_json = serde_json::to_value(&anchor).unwrap();
        assert!(public_json.get("amount").is_none());
        assert!(public_json.get("from").is_none());
        assert_eq!(anchor.transaction_id, txid);
    }

    #[test]
    fn wrong_key_cannot_decrypt_private_envelope() {
        let (mut domain, sender_sk, _) = fixture();
        let request = make_request("bank-domain-a", "alice", "bob", 25, 1, &sender_sk);
        let txid = domain.transfer(request, &[]).unwrap();
        assert!(domain.open_for(&txid, "alice", &[9u8; 2400]).is_err());
    }

    #[test]
    fn auditor_without_envelope_cannot_disclose_old_transaction() {
        let (mut domain, sender_sk, keys) = fixture();
        let request = make_request("bank-domain-a", "alice", "bob", 25, 1, &sender_sk);
        let txid = domain.transfer(request, &[]).unwrap();
        assert!(domain.open_for_auditor(&txid, "auditor", keys.get("auditor").unwrap().as_slice()).is_err());
    }

    #[test]
    fn failed_private_transfer_does_not_mutate_balances_or_nonce() {
        let (mut domain, sender_sk, _) = fixture();
        let request = make_request("bank-domain-a", "alice", "bob", 5_000, 1, &sender_sk);
        assert!(domain.transfer(request, &[]).is_err());
        assert_eq!(domain.balance_of("alice", "XSX"), 1_000);
        assert_eq!(domain.balance_of("bob", "XSX"), 0);
        assert_eq!(domain.nonces.get("alice").copied().unwrap_or(0), 0);
    }

    #[test]
    fn private_transfer_rejects_tampered_signature() {
        let (mut domain, sender_sk, _) = fixture();
        let mut request = make_request("bank-domain-a", "alice", "bob", 10, 1, &sender_sk);
        request.amount = 11;
        assert!(domain.transfer(request, &[]).is_err());
        assert_eq!(domain.balance_of("alice", "XSX"), 1_000);
    }

    #[test]
    fn zk_balance_proof_rejects_commitment_tampering() {
        let (mut domain, sender_sk, _) = fixture();
        let request = make_request("bank-domain-a", "alice", "bob", 250, 1, &sender_sk);
        let txid = domain.transfer(request, &[]).unwrap();
        let record = domain.transactions.get(&txid).unwrap();
        assert!(verify_zk_balance_transfer(&record.zk_balance_proof));
        let mut corrupted = record.zk_balance_proof.clone();
        corrupted.commitments[0] = "00".repeat(32);
        assert!(!verify_zk_balance_transfer(&corrupted));
    }

    #[test]
    fn encryption_key_rotation_preserves_old_envelopes_and_revocation_blocks_new_ones() {
        let (mut domain, sender_sk, keys) = fixture();
        let old_secret = keys.get("alice").unwrap().clone();
        let first = domain.transfer(
            make_request("bank-domain-a", "alice", "bob", 1, 1, &sender_sk), &[],
        ).unwrap();
        assert_eq!(domain.open_for(&first, "alice", &old_secret).unwrap().amount, 1);

        let (new_secret, new_public) = MlKem768::generate_keypair();
        let new_secret_bytes = new_secret.to_bytes().as_slice().to_vec();
        let version = domain.rotate_encryption_key("alice", &hex::encode(new_public.to_bytes().as_slice())).unwrap();
        assert_eq!(version, 2);
        let second = domain.transfer(
            make_request("bank-domain-a", "alice", "bob", 1, 2, &sender_sk), &[],
        ).unwrap();
        assert_eq!(domain.open_for(&second, "alice", &new_secret_bytes).unwrap().amount, 1);
        assert_eq!(domain.open_for(&first, "alice", &old_secret).unwrap().amount, 1);

        domain.revoke_encryption_key("alice").unwrap();
        assert!(domain.transfer(
            make_request("bank-domain-a", "alice", "bob", 1, 3, &sender_sk), &[],
        ).is_err());
        assert_eq!(domain.balance_of("alice", "XSX"), 998);
        assert_eq!(new_secret_bytes.len(), 64);
    }

    fn escrow_domain_pair() -> (PrivateDomain, PrivateDomain, String, mldsa44::SecretKey, String, mldsa44::SecretKey, mldsa44::SecretKey) {
        let (source_authority_pk, source_authority_sk) = mldsa44::keypair();
        let (destination_authority_pk, destination_authority_sk) = mldsa44::keypair();
        let (alice_pk, alice_sk) = mldsa44::keypair();
        let (bob_pk, _) = mldsa44::keypair();
        let source_public = hex::encode(source_authority_pk.as_bytes());
        let destination_public = hex::encode(destination_authority_pk.as_bytes());
        let mut source = PrivateDomain::new("domain-a").unwrap();
        let mut destination = PrivateDomain::new("domain-b").unwrap();
        source.register_participant("alice", hex::encode(alice_pk.as_bytes()),
            [PrivatePermission::InitiateTransfer].into_iter().collect()).unwrap();
        source.register_participant("source-admin", source_public.clone(),
            [PrivatePermission::AdministerDomain].into_iter().collect()).unwrap();
        source.set_initial_balance("source-admin", "alice", "XSX", 1_000).unwrap();
        destination.register_participant("bob", hex::encode(bob_pk.as_bytes()),
            [PrivatePermission::ReceiveTransfer].into_iter().collect()).unwrap();
        source.trust_domain("domain-b", &destination_public).unwrap();
        destination.trust_domain("domain-a", &source_public).unwrap();
        (source, destination, source_public, source_authority_sk, destination_public, destination_authority_sk, alice_sk)
    }

    fn sign_test_escrow_authorization(
        sender_sk: &mldsa44::SecretKey, workflow: &str, destination: &str, amount: u64, expiry: u64,
    ) -> Vec<u8> {
        let bytes = escrow_authorization_signing_bytes(
            "domain-a", workflow, destination, "alice", "bob", "XSX", amount, expiry,
        ).unwrap();
        mldsa44::detached_sign(&bytes, sender_sk).as_bytes().to_vec()
    }

    #[test]
    fn private_domain_nonce_helper_tracks_authorized_sender() {
        let (mut domain, sender_sk, _keys) = fixture();
        assert_eq!(domain.next_nonce_for("alice").unwrap(), 1);
        assert!(domain.next_nonce_for("auditor").is_err());
        let request = make_request("bank-domain-a", "alice", "bob", 1, 1, &sender_sk);
        domain.transfer(request, &[]).unwrap();
        assert_eq!(domain.next_nonce_for("alice").unwrap(), 2);
    }

    #[test]
    fn participant_signing_key_rotation_requires_current_key_authorization() {
        let (mut domain, old_secret, _keys) = fixture();
        let old_public = domain.participants.get("alice").unwrap().signing_public_key_hex.clone();
        let (new_public, new_secret) = test_keypair();
        let rotation = private_signing_key_rotation_bytes(
            "bank-domain-a", "alice", &old_public, &new_public,
        ).unwrap();
        let authorization = mldsa44::detached_sign(&rotation, &old_secret);
        domain.rotate_signing_key("alice", &new_public, authorization.as_bytes()).unwrap();
        assert_eq!(domain.participants.get("alice").unwrap().signing_public_key_hex, new_public);
        let old_signed_request = make_request("bank-domain-a", "alice", "bob", 1, 1, &old_secret);
        assert!(domain.transfer(old_signed_request, &[]).is_err());
        let new_signed_request = make_request("bank-domain-a", "alice", "bob", 1, 1, &new_secret);
        assert!(domain.transfer(new_signed_request, &[]).is_ok());
        let (third_public, _third_secret) = test_keypair();
        assert!(domain.rotate_signing_key("alice", &third_public, authorization.as_bytes()).is_err());
    }

    #[test]
    fn disclosure_recipients_must_be_in_sender_signed_payload() {
        let (mut domain, sender_sk, _keys) = fixture();
        let request = make_request("bank-domain-a", "alice", "bob", 1, 1, &sender_sk);
        assert!(domain.transfer(request, &["auditor".to_string()]).is_err());
    }

    #[test]
    fn cross_domain_escrow_commits_once_and_replay_is_idempotent() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) = escrow_domain_pair();
        let expiry = now_secs() + 300;
        let sender_authorization = sign_test_escrow_authorization(&alice_sk, "escrow-commit-1", "domain-b", 125, expiry);
        let lock = source.prepare_outgoing_escrow(
            "escrow-commit-1", "domain-b", "alice", "bob", "XSX", 125, expiry,
            &sender_authorization, &source_pub, &source_sk,
        ).unwrap();
        assert_eq!(source.balance_of("alice", "XSX"), 875);
        let reservation = destination.prepare_incoming_escrow(&lock, &dest_pub, &dest_sk).unwrap();
        assert_eq!(destination.balance_of("bob", "XSX"), 0);
        let source_commit = source.commit_outgoing_escrow(&reservation, &source_pub, &source_sk).unwrap();
        assert!(source.begin_escrow_abort("escrow-commit-1", &source_pub, &source_sk).is_err());
        let destination_commit = destination.finalize_incoming_escrow(&source_commit, &dest_pub, &dest_sk).unwrap();
        let replayed_destination_commit = destination.finalize_incoming_escrow(&source_commit, &dest_pub, &dest_sk).unwrap();
        assert_eq!(destination_commit.signature, replayed_destination_commit.signature);
        assert_eq!(destination_commit.phase, EscrowPhase::DestinationCommitted);
        source.acknowledge_destination_commit(&destination_commit).unwrap();
        source.acknowledge_destination_commit(&destination_commit).unwrap();
        assert_eq!(source.outgoing_escrows.get("escrow-commit-1").unwrap().phase, EscrowPhase::DestinationCommitted);
        assert_eq!(destination.balance_of("bob", "XSX"), 125);
        assert_eq!(source.balance_of("alice", "XSX"), 875);
    }

    #[test]
    fn signed_relay_receipts_complete_both_domain_state_machines() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) = escrow_domain_pair();
        let expiry = now_secs() + 300;
        let auth = sign_test_escrow_authorization(&alice_sk, "escrow-relay-flow-1", "domain-b", 90, expiry);
        let lock = source.prepare_outgoing_escrow(
            "escrow-relay-flow-1", "domain-b", "alice", "bob", "XSX", 90, expiry,
            &auth, &source_pub, &source_sk,
        ).unwrap();

        let (reservation, phase, _) = apply_private_relay_receipt(
            &mut destination, "domain-b", &lock, Some((&dest_pub, &dest_sk)),
        ).unwrap();
        assert_eq!(phase, Some(EscrowPhase::DestinationReserved));
        let reservation = reservation.unwrap();

        let (source_commit, phase, _) = apply_private_relay_receipt(
            &mut source, "domain-a", &reservation, Some((&source_pub, &source_sk)),
        ).unwrap();
        assert_eq!(phase, Some(EscrowPhase::SourceCommitted));
        let source_commit = source_commit.unwrap();

        let (destination_commit, phase, _) = apply_private_relay_receipt(
            &mut destination, "domain-b", &source_commit, Some((&dest_pub, &dest_sk)),
        ).unwrap();
        assert_eq!(phase, Some(EscrowPhase::DestinationCommitted));
        let destination_commit = destination_commit.unwrap();

        let (_, phase, _) = apply_private_relay_receipt(
            &mut source, "domain-a", &destination_commit, None,
        ).unwrap();
        assert_eq!(phase, Some(EscrowPhase::DestinationCommitted));
        assert_eq!(source.outgoing_escrows.get("escrow-relay-flow-1").unwrap().phase, EscrowPhase::DestinationCommitted);
        assert_eq!(destination.balance_of("bob", "XSX"), 90);
        assert_eq!(source.balance_of("alice", "XSX"), 910);
    }

    #[test]
    fn cross_domain_escrow_abort_requires_destination_ack_before_unlock() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) = escrow_domain_pair();
        let expiry = now_secs() + 300;
        let sender_authorization = sign_test_escrow_authorization(&alice_sk, "escrow-abort-1", "domain-b", 200, expiry);
        let lock = source.prepare_outgoing_escrow(
            "escrow-abort-1", "domain-b", "alice", "bob", "XSX", 200, expiry,
            &sender_authorization, &source_pub, &source_sk,
        ).unwrap();
        let reservation = destination.prepare_incoming_escrow(&lock, &dest_pub, &dest_sk).unwrap();
        assert_eq!(reservation.phase, EscrowPhase::DestinationReserved);
        let abort_intent = source.begin_escrow_abort("escrow-abort-1", &source_pub, &source_sk).unwrap();
        assert!(source.commit_outgoing_escrow(&reservation, &source_pub, &source_sk).is_err());
        // Source remains debited until the destination's signed cancellation acknowledgement arrives.
        assert_eq!(source.balance_of("alice", "XSX"), 800);
        let cancelled = destination.cancel_incoming_escrow(&abort_intent, &dest_pub, &dest_sk).unwrap();
        source.release_outgoing_escrow(&cancelled).unwrap();
        source.release_outgoing_escrow(&cancelled).unwrap();
        assert_eq!(source.balance_of("alice", "XSX"), 1_000);
        assert_eq!(destination.balance_of("bob", "XSX"), 0);
    }

    #[test]
    fn cross_domain_escrow_requires_sender_authorization() {
        let (mut source, _destination, source_pub, source_sk, _dest_pub, _dest_sk, _alice_sk) = escrow_domain_pair();
        let expiry = now_secs() + 300;
        let invalid_signature = vec![0u8; 64];
        assert!(source.prepare_outgoing_escrow(
            "escrow-unauthorized-1", "domain-b", "alice", "bob", "XSX", 10, expiry,
            &invalid_signature, &source_pub, &source_sk,
        ).is_err());
        assert_eq!(source.balance_of("alice", "XSX"), 1_000);
    }

    #[test]
    fn cross_domain_escrow_rejects_tampered_receipt_terms() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) = escrow_domain_pair();
        let expiry = now_secs() + 300;
        let sender_authorization = sign_test_escrow_authorization(&alice_sk, "escrow-trust-1", "domain-b", 10, expiry);
        let lock = source.prepare_outgoing_escrow(
            "escrow-trust-1", "domain-b", "alice", "bob", "XSX", 10, expiry,
            &sender_authorization, &source_pub, &source_sk,
        ).unwrap();
        let mut forged = lock.clone();
        forged.amount = 11;
        assert!(destination.prepare_incoming_escrow(&forged, &dest_pub, &dest_sk).is_err());
    }

    #[test]
    fn escrow_abort_recovers_when_destination_never_received_lock() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) = escrow_domain_pair();
        let expiry = now_secs() + 300;
        let sender_authorization = sign_test_escrow_authorization(&alice_sk, "escrow-no-lock-1", "domain-b", 75, expiry);
        let lock = source.prepare_outgoing_escrow(
            "escrow-no-lock-1", "domain-b", "alice", "bob", "XSX", 75, expiry,
            &sender_authorization, &source_pub, &source_sk,
        ).unwrap();
        let abort_intent = source.begin_escrow_abort("escrow-no-lock-1", &source_pub, &source_sk).unwrap();
        let cancelled = destination.cancel_incoming_escrow(&abort_intent, &dest_pub, &dest_sk).unwrap();
        source.release_outgoing_escrow(&cancelled).unwrap();
        assert_eq!(source.balance_of("alice", "XSX"), 1_000);
        assert!(destination.prepare_incoming_escrow(&lock, &dest_pub, &dest_sk).is_err());
    }

    #[test]
    fn cross_domain_workflow_requires_both_prepares_before_commit() {
        let mut w = CrossDomainWorkflow::new("wf-1", "domain-a", "domain-b").unwrap();
        assert!(w.commit().is_err());
        w.mark_prepared("domain-a").unwrap();
        assert!(w.commit().is_err());
        w.mark_prepared("domain-b").unwrap();
        assert_eq!(w.state, CrossDomainState::ReadyToCommit);
        w.commit().unwrap();
        assert_eq!(w.state, CrossDomainState::Committed);
        assert!(w.mark_prepared("domain-a").is_err());
    }

    #[test]
    fn cross_domain_workflow_rejects_unknown_domain_and_tracks_recovery() {
        let mut w = CrossDomainWorkflow::new("wf-2", "domain-a", "domain-b").unwrap();
        assert!(w.mark_prepared("domain-c").is_err());
        w.require_recovery().unwrap();
        assert_eq!(w.state, CrossDomainState::RecoveryRequired);
        assert!(w.commit().is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair() -> (String, mldsa44::SecretKey) {
        let (pk, sk) = mldsa44::keypair();
        (hex::encode(pk.as_bytes()), sk)
    }

    fn chain_with_founder(founder: &str, sk: mldsa44::SecretKey) -> MethaloxChain {
        let mut c = MethaloxChain::new_with_founder(founder.to_string(), founder.to_string());
        c.validator_sk = Some(sk);
        c
    }

    fn sign_tx(sk: &mldsa44::SecretKey, mut tx: Transaction) -> Transaction {
        tx.signature.clear();
        let msg = bincode::serialize(&tx).unwrap();
        let sig = mldsa44::detached_sign(&msg, sk);
        tx.signature = sig.as_bytes().to_vec();
        tx
    }

    #[test]
    fn state_loader_rejects_balances_that_do_not_match_canonical_replay() {
        let (founder, sk) = test_keypair();
        let chain = chain_with_founder(&founder, sk);
        let good_state = chain.to_state();
        assert!(MethaloxChain::from_state(good_state.clone(), founder.clone()).is_ok());

        let mut tampered = good_state;
        let entry = tampered.balances.get_mut(&founder).unwrap().get_mut("XSX").unwrap();
        entry.0 = entry.0.checked_add(1).unwrap();
        assert!(MethaloxChain::from_state(tampered, founder).is_err());
    }

    #[test]
    fn forged_block_rejected() {
        let (founder, sk) = test_keypair();
        let (attacker, ask) = test_keypair();
        let mut c = chain_with_founder(&founder, sk);
        // craft a block claiming founder eligibility but signed by attacker
        let last = c.blocks.last().unwrap().clone();
        let total: u64 = c.staked.values().sum();
        let vid = validator_id_from_pubkey_hex(&founder);
        let stake = *c.staked.get(&vid).unwrap();
        // force produce only if eligible — use real create path with wrong key
        c.validator_keys.insert(vid.clone(), founder.clone());
        // attacker tries to sign as founder id without founder key
        let mut block = Block {
            index: last.index + 1,
            timestamp: now_secs(),
            transactions: vec![],
            prev_hash: last.hash.clone(),
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: vid,
            fees_collected: BTreeMap::new(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        if !MethaloxChain::is_reward_eligible(&block.prev_hash, &block.validator, stake, total, round_for(last.timestamp, block.timestamp)) {
            // still check signature path: sign with attacker and assert verify fails
            block.hash = MethaloxChain::hash_block(&block);
            block.validator_signature = MethaloxChain::sign_block_hash(&block.hash, &ask);
            assert!(!c.verify_block_signature(&block));
            return;
        }
        block.hash = MethaloxChain::hash_block(&block);
        block.validator_signature = MethaloxChain::sign_block_hash(&block.hash, &ask);
        assert!(!c.verify_block_signature(&block));
        assert!(!c.validate_block(&block));
        let _ = attacker;
    }

    #[test]
    fn unsigned_block_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let last = c.blocks.last().unwrap().clone();
        let vid = validator_id_from_pubkey_hex(&founder);
        let mut block = Block {
            index: last.index + 1,
            timestamp: now_secs(),
            transactions: vec![],
            prev_hash: last.hash.clone(),
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: vid,
            fees_collected: BTreeMap::new(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        block.hash = MethaloxChain::hash_block(&block);
        assert!(!c.validate_block(&block));
    }

    #[test]
    fn fee_mismatch_rejected() {
        let (founder, sk) = test_keypair();
        let mut c = chain_with_founder(&founder, sk);
        // produce a valid empty block then tamper fees
        if let Some(bytes) = c.create_block_if_leader() {
            let mut block: Block = bincode::deserialize(&bytes).unwrap();
            block.fees_collected.insert("XSX".into(), 999);
            block.validator_signature.clear();
            block.hash = MethaloxChain::hash_block(&block);
            block.validator_signature = MethaloxChain::sign_block_hash(&block.hash, &sk);
            // A correctly signed block whose fee map does not match its transactions must fail.
            // (The producing chain already holds this height, so validate on a fresh peer.)
            let peer = MethaloxChain::new_with_founder("follower".into(), founder.clone());
            assert!(!peer.validate_block(&block));
            // Direct check on a fresh chain: empty block that claims a 1 XSX fee.
            let mut c2 = chain_with_founder(&founder, sk);
            let _ = c2.create_block_if_leader();
            let last = c2.blocks.last().unwrap().clone();
            let vid = validator_id_from_pubkey_hex(&founder);
            let mut bad = Block {
                index: last.index + 1,
                timestamp: now_secs(),
                transactions: vec![],
                prev_hash: last.hash.clone(),
                hash: String::new(),
                validator_signature: Vec::new(),
                validator: vid,
                fees_collected: BTreeMap::from([("XSX".into(), 1u64)]),
                vrf_proof: vec![],
                vrf_output: vec![],
            };
            bad.hash = MethaloxChain::hash_block(&bad);
            bad.validator_signature = MethaloxChain::sign_block_hash(&bad.hash, c2.validator_sk.as_ref().unwrap());
            // empty txs => expected fees empty map; mismatch
            assert!(!c2.validate_block(&bad));
        }
    }

    #[test]
    fn saved_chain_balances_are_rebuilt_from_canonical_blocks() {
        let (founder, sk) = test_keypair();
        let mut chain = chain_with_founder(&founder, sk);
        let parent = chain.blocks.last().unwrap().clone();
        let mut block = Block {
            index: parent.index + 1,
            timestamp: parent.timestamp + 1,
            transactions: Vec::new(),
            prev_hash: parent.hash,
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: validator_id_from_pubkey_hex(&founder),
            fees_collected: BTreeMap::new(),
            vrf_proof: Vec::new(),
            vrf_output: Vec::new(),
        };
        block.hash = MethaloxChain::hash_block(&block);
        block.validator_signature = MethaloxChain::sign_block_hash(&block.hash, &sk);
        assert!(chain.validate_block(&block));
        chain.blocks.push(block.clone());
        chain.apply_fees(&block.fees_collected, &block.validator);
        chain.distribute_tail_reward();

        let expected_height = chain.height();
        let rebuilt = rebuild_and_verify_saved_chain(chain).unwrap();
        assert_eq!(rebuilt.height(), expected_height);
        assert!(rebuilt.xsx_circulating >= 21_000_000_000);

        let mut tampered_snapshot = chain_with_founder(&founder, sk);
        let (balance, nonce) = tampered_snapshot.balance_of(&founder, "XSX");
        MethaloxChain::get_balance_mut(&mut tampered_snapshot.balances, &founder, "XSX").0 = balance - 1;
        MethaloxChain::get_balance_mut(&mut tampered_snapshot.balances, &founder, "XSX").1 = nonce;
        assert!(rebuild_and_verify_saved_chain(tampered_snapshot).is_err());
    }

    #[test]
    fn wrong_chain_tx_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let mut tx = Transaction {
            from: founder.clone(),
            to: founder.clone(),
            amount: 1,
            kind: TransactionKind::Transfer,
            signature: vec![],
            timestamp: now_secs(),
            nonce: 1,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
            chain_id: "wrong-chain".into(),
        };
        tx = sign_tx(&sk, tx);
        assert!(c.validate_tx(&tx).is_err());
    }

    #[test]
    fn stake_amount_must_equal_debit_to_prevent_burning_remainder() {
        let (founder, sk) = test_keypair();
        let chain = chain_with_founder(&founder, sk);
        let tx = Transaction {
            from: founder.clone(), to: founder.clone(), amount: 10,
            kind: TransactionKind::Stake { amount: 9, vrf_pubkey: vec![] },
            signature: Vec::new(), timestamp: now_secs(), nonce: 1,
            commitment: String::new(), blinding_factor: 0,
            asset: "XSX".into(), chain_id: CHAIN_ID.into(),
        };
        let tx = sign_tx(&sk, tx);
        assert!(chain.validate_tx(&tx).is_err());
    }

    #[test]
    fn oversized_block_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let last = c.blocks.last().unwrap().clone();
        let vid = validator_id_from_pubkey_hex(&founder);
        let mut txs = Vec::new();
        for i in 0..70 {
            txs.push(Transaction {
                from: format!("x{i}"),
                to: format!("y{i}"),
                amount: 1,
                kind: TransactionKind::Transfer,
                signature: vec![1; 32],
                timestamp: now_secs(),
                nonce: 1,
                commitment: String::new(),
                blinding_factor: 0,
                asset: "XSX".into(),
                chain_id: CHAIN_ID.into(),
            });
        }
        let mut block = Block {
            index: last.index + 1,
            timestamp: now_secs(),
            transactions: txs,
            prev_hash: last.hash.clone(),
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: vid,
            fees_collected: BTreeMap::new(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        block.hash = MethaloxChain::hash_block(&block);
        assert!(block.transactions.len() > MAX_TXS_PER_BLOCK);
        assert!(!c.validate_block(&block));
    }

    #[test]
    fn domain_authority_env_prefix_is_collision_free() {
        let a = domain_authority_env_prefix("bank-a").unwrap();
        let b = domain_authority_env_prefix("bank_a").unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with("METHALOX_DOMAIN_HEX_"));
        assert!(domain_authority_env_prefix(&"x".repeat(65)).is_err());
    }

    #[test]
    fn short_validator_id_is_64_hex() {
        let (founder, _) = test_keypair();
        let id = validator_id_from_pubkey_hex(&founder);
        assert_eq!(id.len(), 64);
        assert!(hex::decode(&id).is_ok());
    }
    #[test]
    fn duplicate_sender_in_block_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let mut tx1 = Transaction {
            from: founder.clone(),
            to: founder.clone(),
            amount: 1,
            kind: TransactionKind::Transfer,
            signature: vec![],
            timestamp: now_secs(),
            nonce: 1,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
            chain_id: CHAIN_ID.into(),
        };
        tx1 = sign_tx(&sk, tx1);
        let mut tx2 = tx1.clone();
        tx2.nonce = 2;
        tx2.signature.clear();
        tx2 = sign_tx(&sk, tx2);
        let last = c.blocks.last().unwrap().clone();
        let vid = validator_id_from_pubkey_hex(&founder);
        let mut block = Block {
            index: last.index + 1,
            timestamp: now_secs(),
            transactions: vec![tx1, tx2],
            prev_hash: last.hash.clone(),
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: vid,
            fees_collected: BTreeMap::new(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        block.fees_collected = expected_fees(&block.transactions).unwrap();
        block.hash = MethaloxChain::hash_block(&block);
        block.validator_signature = MethaloxChain::sign_block_hash(&block.hash, &sk);
        assert!(!c.validate_block(&block));
    }

    #[test]
    fn same_nonce_double_spend_not_both_in_block() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let mut tx_a = Transaction {
            from: founder.clone(),
            to: founder.clone(),
            amount: 10,
            kind: TransactionKind::Transfer,
            signature: vec![],
            timestamp: now_secs(),
            nonce: 1,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
            chain_id: CHAIN_ID.into(),
        };
        tx_a = sign_tx(&sk, tx_a);
        let mut tx_b = tx_a.clone();
        tx_b.amount = 11;
        tx_b.signature.clear();
        tx_b = sign_tx(&sk, tx_b);
        assert!(c.validate_tx(&tx_a).is_ok());
        assert!(c.validate_tx(&tx_b).is_ok());
        let last = c.blocks.last().unwrap().clone();
        let vid = validator_id_from_pubkey_hex(&founder);
        let mut block = Block {
            index: last.index + 1,
            timestamp: now_secs(),
            transactions: vec![tx_a, tx_b],
            prev_hash: last.hash.clone(),
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: vid,
            fees_collected: BTreeMap::new(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        block.fees_collected = expected_fees(&block.transactions).unwrap_or_default();
        block.hash = MethaloxChain::hash_block(&block);
        block.validator_signature = MethaloxChain::sign_block_hash(&block.hash, &sk);
        assert!(!c.validate_block(&block));
    }

    #[test]
    fn sole_staker_block_is_valid_positive_control() {
        // The "rejected" tests above only mean something if a good block IS accepted.
        let (founder, sk) = test_keypair();
        let mut c = MethaloxChain::new_with_founder(founder.clone(), founder.clone());
        c.validator_sk = Some(sk);
        let bytes = c.create_block_if_leader().expect("sole staker should produce");
        let block: Block = bincode::deserialize(&bytes).unwrap();
        assert_eq!(block.index, 1);
        assert_eq!(c.blocks.len(), 2);
        let peer = MethaloxChain::new_with_founder("follower".into(), founder);
        assert!(peer.validate_block(&block));
    }

    #[test]
    fn stake_balance_lookup_uses_validator_id_key() {
        let (address, sk) = test_keypair();
        let mut chain = chain_with_founder(&address, sk);
        let validator_id = validator_id_from_pubkey_hex(&address);
        chain.staked.insert(validator_id, 42_000);
        assert_eq!(chain.stake_of_address(&address), 42_000);
        assert_eq!(chain.stake_of_address("not-hex"), 0);
    }

    #[test]
    fn tail_reward_is_paid_to_spendable_address() {
        let (founder, sk) = test_keypair();
        let mut c = MethaloxChain::new_with_founder(founder.clone(), founder.clone());
        c.validator_sk = Some(sk);
        c.create_block_if_leader().expect("sole staker should produce");
        assert!(c.balance_of(&founder, "XSX").0 > 21_000_000_000u64);
        let vid = validator_id_from_pubkey_hex(&founder);
        assert_eq!(c.balance_of(&vid, "XSX").0, 0);
    }

    fn transfer(from: &str, to: &str, amount: u64, nonce: u64) -> Transaction {
        new_xsx_transaction(from, to, amount, TransactionKind::Transfer, nonce)
    }

    #[test]
    fn client_sign_transaction_matches_node_verification() {
        // The `transfer` / `stake` / `loadgen` CLI path must sign exactly what validate_tx checks.
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let mut tx = new_xsx_transaction(&founder, &founder, 5_000,
            TransactionKind::Stake { amount: 5_000, vrf_pubkey: Vec::new() }, 1);
        sign_transaction(&mut tx, &sk).unwrap();
        assert_eq!(c.validate_tx(&tx), Ok(()));
        // Re-signing is idempotent in shape (signature field is cleared before signing).
        sign_transaction(&mut tx, &sk).unwrap();
        assert_eq!(c.validate_tx(&tx), Ok(()));
    }

    #[test]
    fn mldsa44_signed_transfer_is_accepted_positive_control() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let tx = sign_tx(&sk, transfer(&founder, "recipient", 1_000, 1));
        assert_eq!(tx.signature.len(), mldsa44::signature_bytes());
        assert_eq!(c.validate_tx(&tx), Ok(()));
    }

    #[test]
    fn tampered_amount_after_signing_is_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let mut tx = sign_tx(&sk, transfer(&founder, "recipient", 1_000, 1));
        tx.amount = 999_999;
        assert_eq!(c.validate_tx(&tx), Err("Invalid signature".to_string()));
    }

    #[test]
    fn signature_from_other_ml_dsa_key_is_rejected() {
        let (founder, sk) = test_keypair();
        let (_other_pk, other_sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let tx = sign_tx(&other_sk, transfer(&founder, "recipient", 1_000, 1));
        assert_eq!(c.validate_tx(&tx), Err("Invalid signature".to_string()));
    }

    #[test]
    fn chain_id_is_bound_into_signed_payload() {
        // Sign for another chain, then relabel the tx as ours: the explicit chain-id check
        // passes, so only the signature binding can reject it.
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let mut tx = transfer(&founder, "recipient", 1_000, 1);
        tx.chain_id = "methalox-other-net".into();
        let mut tx = sign_tx(&sk, tx);
        tx.chain_id = CHAIN_ID.into();
        assert_eq!(c.validate_tx(&tx), Err("Invalid signature".to_string()));
    }

    #[test]
    fn transaction_field_order_is_frozen() {
        // bincode signs fields in declaration order, so reordering fields is a silent hard fork.
        let tx = transfer("A", "B", 7, 1);
        let json = serde_json::to_string(&tx).unwrap();
        let order = [
            "\"from\"", "\"to\"", "\"amount\"", "\"kind\"", "\"signature\"", "\"timestamp\"",
            "\"nonce\"", "\"commitment\"", "\"blinding_factor\"", "\"asset\"", "\"chain_id\"",
        ];
        let positions: Vec<usize> = order.iter().map(|k| json.find(k).expect(k)).collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "field order changed: {json}");
        // bincode layout starts with `from` (u64 length prefix + bytes), then `to`.
        let bytes = bincode::serialize(&tx).unwrap();
        assert_eq!(&bytes[0..8], &1u64.to_le_bytes());
        assert_eq!(bytes[8], b'A');
        assert_eq!(&bytes[9..17], &1u64.to_le_bytes());
        assert_eq!(bytes[17], b'B');
    }

    #[test]
    fn known_block_tracks_canonical_blocks() {
        let (founder, sk) = test_keypair();
        let mut c = chain_with_founder(&founder, sk);
        let genesis = c.blocks[0].hash.clone();
        assert!(c.known_block(&genesis));
        c.create_block_if_leader().expect("sole staker should produce");
        let tip = c.blocks.last().unwrap().hash.clone();
        assert!(c.known_block(&tip));
        assert!(!c.known_block(&"00".repeat(32)));
    }

    #[test]
    fn version_labels_are_consistent() {
        assert_eq!(NODE_VERSION, env!("CARGO_PKG_VERSION"));
        assert_eq!(CHAIN_ID, "methalox-v11");
    }

}
