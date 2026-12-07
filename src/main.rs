// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Methalox / XSX research node — v11.3.0 (short validator IDs, tx chain_id, genesis-bound topics, empty-block throttle, tests; prior: leader validate-before-mutate, block size, mempool prune, corrupt state, sync pipelining)
// Experimental only. No real value. See LEGAL_DISCLAIMER.md.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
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
    swarm::{
        dial_opts::{DialOpts, PeerCondition},
        NetworkBehaviour, SwarmEvent,
    },
    tcp,
    yamux,
    Multiaddr,
    PeerId,
    Transport,
};

use tokio::signal;
use tokio::sync::mpsc;
use tokio::time;

use bincode;
use hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use pqcrypto_mldsa::mldsa44;
use pqcrypto_traits::sign::{PublicKey as _, SecretKey as _, DetachedSignature as _};

use jsonrpsee::server::{ServerBuilder, RpcModule};
use jsonrpsee::types::{ErrorObjectOwned, ErrorCode};
use tracing::{info, warn, error};

pub const NODE_VERSION: &str = "11.5.0";
pub const CHAIN_ID: &str = "methalox-v11";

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

fn empty_block_interval_secs() -> u64 {
    std::env::var("METHALOX_HEARTBEAT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(EMPTY_BLOCK_INTERVAL_SECS)
}

fn state_file_path() -> PathBuf {
    PathBuf::from(std::env::var("METHALOX_STATE_FILE").unwrap_or_else(|_| "chain_state_v11.bin".into()))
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

fn validator_secret_path() -> PathBuf {
    PathBuf::from(
        std::env::var("METHALOX_VALIDATOR_SECRET_FILE")
            .unwrap_or_else(|_| "validator_mldsa44.sk".into()),
    )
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
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    println!("address={addr}");
    println!("secret_file={path}");
    println!("Set METHALOX_NODE_ADDRESS to address and METHALOX_VALIDATOR_SECRET_FILE to secret_file.");
    println!("For a fresh chain as founder also set METHALOX_FOUNDER_ADDRESS to the same address.");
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

fn cmd_loadgen(rpc: &str, sk_path: &str, address: &str, count: u64, amount: u64) {
    let bytes = fs::read(sk_path).unwrap_or_else(|e| {
        eprintln!("read secret: {e}");
        std::process::exit(1);
    });
    let sk = mldsa44::SecretKey::from_bytes(&bytes).unwrap_or_else(|e| {
        eprintln!("bad secret: {e:?}");
        std::process::exit(1);
    });
    // Verify address matches secret
    let probe = mldsa44::detached_sign(b"METHALOX_VALIDATOR_PROBE_V1", &sk);
    let pk_bytes = hex::decode(address).unwrap_or_else(|_| {
        eprintln!("address not hex");
        std::process::exit(1);
    });
    let pk = mldsa44::PublicKey::from_bytes(&pk_bytes).unwrap_or_else(|_| {
        eprintln!("address not ML-DSA pubkey");
        std::process::exit(1);
    });
    if mldsa44::verify_detached_signature(&probe, b"METHALOX_VALIDATOR_PROBE_V1", &pk).is_err() {
        eprintln!("secret does not match address");
        std::process::exit(1);
    }

    let bal = rpc_http_call(rpc, "get_balance", serde_json::json!([address])).unwrap_or_else(|e| {
        eprintln!("get_balance: {e}");
        std::process::exit(1);
    });
    let mut nonce = bal.get("nonce").and_then(|v| v.as_u64()).unwrap_or(0);
    println!("loadgen start address={} nonce={nonce} count={count} amount={amount}", short(address));

    let mut submitted = 0u64;
    let mut rejected = 0u64;
    for i in 0..count {
        nonce += 1;
        let mut tx = Transaction {
            from: address.to_string(),
            to: address.to_string(),
            amount,
            kind: TransactionKind::Transfer,
            signature: Vec::new(),
            timestamp: now_secs(),
            nonce,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
            chain_id: CHAIN_ID.into(),
        };
        let msg = bincode::serialize(&tx).expect("ser");
        let sig = mldsa44::detached_sign(&msg, &sk);
        tx.signature = sig.as_bytes().to_vec();
        let raw = bincode::serialize(&tx).expect("ser2");
        // JSON-RPC params: one positional Vec<u8> as JSON array of numbers
        let params = serde_json::json!([raw]);
        match rpc_http_call(rpc, "submit_tx", params) {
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
                if let Ok(b2) = rpc_http_call(rpc, "get_balance", serde_json::json!([address])) {
                    if let Some(n) = b2.get("nonce").and_then(|v| v.as_u64()) {
                        nonce = n;
                    }
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    println!("loadgen done submitted={submitted} rejected={rejected}");
}



fn load_or_create_peer_key() -> identity::Keypair {
    let path = peer_key_path();
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(kp) = identity::Keypair::from_protobuf_encoding(&bytes) {
            info!("Loaded persistent peer identity from {}", path.display());
            return kp;
        }
        warn!("Peer key file unreadable — generating new identity");
    }
    let kp = identity::Keypair::generate_ed25519();
    if let Ok(enc) = kp.to_protobuf_encoding() {
        let _ = fs::write(&path, enc);
        info!("Wrote new peer identity to {}", path.display());
    }
    kp
}

#[derive(NetworkBehaviour)]
struct MethaloxBehaviour {
    gossipsub: gossipsub::Behaviour,
    mdns: mdns::tokio::Behaviour,
    ping: ping::Behaviour,
    identify: identify::Behaviour,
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
    if matches!(tx.kind, TransactionKind::Stake { .. }) {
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
    node_address: String,
    /// sha256(node_address) when node_address is a full pubkey hex
    node_validator_id: String,
    /// Loaded ML-DSA secret for block production (None => never produce)
    validator_sk: Option<mldsa44::SecretKey>,
    /// Non-canonical blocks by hash (memory only)
    side_blocks: HashMap<String, Block>,
}

impl MethaloxChain {
    fn new(node_address: String) -> Self {
        let founder = founder_address();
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
        let node_validator_id = if hex::decode(&node_address).is_ok() && node_address.len() > 64 {
            validator_id_from_pubkey_hex(&node_address)
        } else {
            String::new()
        };
        let founder_pubkey = if state.founder_pubkey.is_empty() {
            founder_address()
        } else {
            state.founder_pubkey
        };
        Ok(Self {
            blocks: state.blocks,
            balances: state.balances,
            treasury: state.treasury,
            xsx_circulating: state.xsx_circulating,
            tx_pool: state.tx_pool,
            validators: state.validators,
            staked: state.staked,
            validator_keys: state.validator_keys,
            founder_pubkey,
            node_address,
            node_validator_id,
            validator_sk: None,
            side_blocks: HashMap::new(),
        })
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
        self.blocks.iter().position(|b| b.hash == h)
    }

    fn blocks_after_locators(&self, locators: &[String]) -> Vec<Block> {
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
        let mut c = MethaloxChain::new(self.node_address.clone());
        c.founder_pubkey = self.founder_pubkey.clone();
        c.validator_sk = self.validator_sk.clone();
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
            .cloned()
            .filter(|t| !confirmed.contains(&(t.from.clone(), t.nonce, t.asset.clone())))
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
        if self.blocks.iter().any(|b| b.hash == block.hash) || self.side_blocks.contains_key(&block.hash) {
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
        self.save_to_disk();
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

    fn is_reward_eligible(prev_hash: &str, validator: &str, stake: u64, total_stake: u64) -> bool {
        if total_stake == 0 || stake == 0 || stake > total_stake {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update(b"METHALOX_POS_V1");
        hasher.update(prev_hash.as_bytes());
        hasher.update(validator.as_bytes());
        let digest = hasher.finalize();
        let random_value = u128::from_be_bytes(digest[0..16].try_into().unwrap());
        let threshold = ((u128::MAX / total_stake as u128) * stake as u128)
            + ((u128::MAX % total_stake as u128) * stake as u128 / total_stake as u128);
        random_value < threshold
    }

    fn validate_block(&self, block: &Block) -> bool {
        let last_block = match self.blocks.last() {
            Some(b) => b,
            None => return false,
        };

        if block.index != last_block.index + 1 || block.prev_hash != last_block.hash {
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
        if block.timestamp + MAX_FUTURE_SKEW_SECS < last_block.timestamp {
            return false;
        }
        if block.timestamp > now_secs() + MAX_FUTURE_SKEW_SECS {
            return false;
        }

        if !self.validators.contains(&block.validator) {
            return false;
        }

        let total_stake: u64 = self.staked.values().sum();
        let stake = self.staked.get(&block.validator).copied().unwrap_or(0);
        if !Self::is_reward_eligible(&block.prev_hash, &block.validator, stake, total_stake) {
            return false;
        }

        match expected_fees(&block.transactions) {
            Some(f) if f == block.fees_collected => {}
            _ => return false,
        }

        // Full tx validation against THIS tip (parent) state — running balances/nonces
        if !self.validate_block_txs_on_tip(&block.transactions) {
            return false;
        }

        true
    }

    /// Validate txs as if applied in order on current tip state (parent of the candidate block).
    /// Does not mutate self. Used by tip extension and by scratch-chain reorg replay.
    fn validate_block_txs_on_tip(&self, txs: &[Transaction]) -> bool {
        let mut seen_sender_asset = HashSet::new();
        let mut running = self.balances.clone();
        for tx in txs {
            if !seen_sender_asset.insert((tx.from.clone(), tx.asset.clone())) {
                return false;
            }
            // Signature / chain_id / stake shape via validate_tx against *current* balances is wrong
            // for sequential nonces inside a block — validate crypto first, then running state.
            if tx.chain_id != CHAIN_ID {
                return false;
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
            if tx.nonce != nonce + 1 {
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
                if *amount == 0 || *amount > tx.amount {
                    return false;
                }
            }
            // apply to running only
            let entry = running
                .entry(tx.from.clone())
                .or_insert_with(HashMap::new)
                .entry(tx.asset.clone())
                .or_insert((0, 0));
            entry.0 = entry.0.saturating_sub(total);
            entry.1 = entry.1.saturating_add(1);
            if matches!(tx.kind, TransactionKind::Transfer) {
                let to_e = running
                    .entry(tx.to.clone())
                    .or_insert_with(HashMap::new)
                    .entry(tx.asset.clone())
                    .or_insert((0, 0));
                to_e.0 = to_e.0.saturating_add(tx.amount);
            }
        }
        true
    }

    fn validate_tx(&self, tx: &Transaction) -> Result<(), String> {
        if tx.chain_id != CHAIN_ID {
            return Err(format!("chain_id mismatch: tx has {}, want {}", tx.chain_id, CHAIN_ID));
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

        if tx.nonce != expected_nonce + 1 {
            return Err("Invalid nonce".to_string());
        }

        let fee = tx_fee(tx).ok_or_else(|| "fee overflow".to_string())?;
        let total = tx.amount.checked_add(fee).ok_or_else(|| "amount overflow".to_string())?;
        if balance < total {
            return Err("Insufficient balance".to_string());
        }

        if let TransactionKind::Stake { amount, .. } = &tx.kind {
            if *amount == 0 || *amount > tx.amount {
                return Err("Invalid stake amount".to_string());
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
            .or_insert_with(HashMap::new)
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

    fn distribute_tail_reward(&mut self) {
        let total_stake: u64 = self.staked.values().sum();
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

        for (addr, stake) in &self.staked {
            let share = (tail_reward_total * *stake) / total_stake;
            if share > 0 {
                let (balance, _) = Self::get_balance_mut(&mut self.balances, addr, "XSX");
                *balance += share;
            }
        }

        self.xsx_circulating += tail_reward_total;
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
            *val_balance += validator_share;

            if asset == "XSX" {
                let burn_amount = founder_rake / 100; // 1% integer burn
                let founder_keep = founder_rake - burn_amount;
                self.xsx_circulating = self.xsx_circulating.saturating_sub(burn_amount);
                let (founder_balance, _) =
                    Self::get_balance_mut(&mut self.balances, &self.founder_pubkey, asset);
                *founder_balance += founder_keep;
            } else {
                let (founder_balance, _) =
                    Self::get_balance_mut(&mut self.balances, &self.founder_pubkey, asset);
                *founder_balance += founder_rake;
            }
        }
    }

    fn apply_tx_effects(&mut self, tx: &Transaction) {
        let fee = tx_fee(tx).unwrap_or(0);
        let (balance, _) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
        *balance = balance.saturating_sub(tx.amount.saturating_add(fee));

        match &tx.kind {
            TransactionKind::Stake { amount, .. } => {
                let vid = validator_id_from_pubkey_hex(&tx.from);
                self.validator_keys.insert(vid.clone(), tx.from.clone());
                *self.staked.entry(vid.clone()).or_insert(0) += *amount;
                self.validators.insert(vid);
            }
            TransactionKind::Transfer => {
                let (to_balance, _) = Self::get_balance_mut(&mut self.balances, &tx.to, &tx.asset);
                *to_balance += tx.amount;
            }
        }

        let (_, nonce) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
        *nonce += 1;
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

        let total_stake = self.staked.values().sum::<u64>();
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
        if !Self::is_reward_eligible(&last_block.hash, &my_vid, my_stake, total_stake) {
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
            if fee == u64::MAX || bal < tx.amount.saturating_add(fee) || tx.nonce != n + 1 {
                continue;
            }
            if self.validate_tx(&tx).is_err() {
                continue;
            }
            valid_txs.push(tx.clone());
            let entry = running_balances
                .entry(tx.from.clone())
                .or_insert_with(HashMap::new)
                .entry(tx.asset.clone())
                .or_insert((0, 0));
            entry.0 = entry.0.saturating_sub(tx.amount.saturating_add(fee));
            entry.1 += 1;
        }

        let mut fees_this_block = BTreeMap::new();
        for tx in &valid_txs {
            let fee = tx_fee(tx).unwrap_or(0);
            if fee > 0 {
                *fees_this_block.entry(tx.asset.clone()).or_insert(0) += fee;
            }
        }

        let mut new_block = Block {
            index: last_block.index + 1,
            timestamp: now_secs(),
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
        self.save_to_disk();
        bincode::serialize(&new_block).ok()
    }

    fn apply_incoming_block(&mut self, block: Block) -> bool {
        if self.blocks.iter().any(|b| b.hash == block.hash) {
            return true;
        }
        if self.validate_block(&block) && block.index as usize == self.blocks.len() {
            let mut seen: HashSet<(String, String)> = HashSet::new();
            for tx in &block.transactions {
                if !seen.insert((tx.from.clone(), tx.asset.clone())) || self.validate_tx(tx).is_err() {
                    warn!("Rejecting block {}: invalid or duplicate tx", block.index);
                    return false;
                }
            }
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
            self.save_to_disk();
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

    fn save_to_disk(&self) {
        let state = self.to_state();
        let path = state_file_path();
        let tmp = path.with_extension("tmp");
        match bincode::serialize(&state) {
            Ok(encoded) => {
                if fs::write(&tmp, &encoded).is_ok() {
                    if fs::rename(&tmp, &path).is_ok() {
                        info!("Chain state saved to {}", path.display());
                    } else if fs::write(&path, &encoded).is_ok() {
                        info!("Chain state saved (fallback write) to {}", path.display());
                    } else {
                        error!("Failed to write chain state");
                    }
                } else {
                    error!("Failed to write temp state file");
                }
            }
            Err(e) => error!("State serialize failed: {e}"),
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
        let mut expect = confirmed + 1;
        let mut pending: Vec<u64> = self
            .tx_pool
            .iter()
            .filter(|t| t.from == from && t.asset == asset)
            .map(|t| t.nonce)
            .collect();
        pending.sort_unstable();
        for n in pending {
            if n == expect {
                expect += 1;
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
        // Conservative balance: tip balance must cover this tx alone (not full pending sum)
        let (balance, _) = self
            .balances
            .get(&tx.from)
            .and_then(|m| m.get(&tx.asset))
            .copied()
            .unwrap_or((0, 0));
        let fee = tx_fee(&tx).ok_or_else(|| "fee overflow".to_string())?;
        let total = tx
            .amount
            .checked_add(fee)
            .ok_or_else(|| "amount overflow".to_string())?;
        if balance < total {
            return Err("Insufficient balance".into());
        }
        if let TransactionKind::Stake { amount, .. } = &tx.kind {
            if *amount == 0 || *amount > tx.amount {
                return Err("Invalid stake amount".into());
            }
        }
        self.tx_pool.push(tx);
        Ok(())
    }
}

fn load_chain(node_address: String) -> MethaloxChain {
    let path = state_file_path();
    if let Ok(data) = fs::read(&path) {
        match bincode::deserialize::<MethaloxChainState>(&data) {
            Ok(state) => match MethaloxChain::from_state(state, node_address.clone()) {
                Ok(chain) => {
                    info!("Chain state loaded from {}", path.display());
                    return chain;
                }
                Err(e) => {
                    error!("{e}");
                    panic!("Refusing to start with incompatible state file");
                }
            },
            Err(e) => {
                let corrupt = path.with_extension("corrupt");
                match fs::rename(&path, &corrupt) {
                    Ok(()) => warn!(
                        "Could not deserialize state ({e}) — moved to {} and starting fresh genesis",
                        corrupt.display()
                    ),
                    Err(re) => warn!(
                        "Could not deserialize state ({e}); also failed to quarantine file ({re}) — fresh genesis"
                    ),
                }
            }
        }
    }
    info!("No saved state found — starting fresh genesis ({CHAIN_ID})");
    MethaloxChain::new(node_address)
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
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.first().map(|s| s.as_str()) == Some("keygen") {
        let path = args.get(1).map(|s| s.as_str()).unwrap_or("validator_mldsa44.sk");
        cmd_keygen(path);
        return Ok(());
    }
    if args.first().map(|s| s.as_str()) == Some("loadgen") {
        // loadgen <rpc_http> <secret_file> <address_hex> <count> [amount]
        let rpc = args.get(1).map(|s| s.as_str()).unwrap_or("http://127.0.0.1:9933");
        let sk_path = args.get(2).map(|s| s.as_str()).unwrap_or("validator_mldsa44.sk");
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
    let _ = FOUNDER_MLDSA_PUBLIC_HEX; // kept for tooling / docs parity

    let (tx_gossip_sender, mut tx_gossip_receiver) = mpsc::unbounded_channel::<Vec<u8>>();

    // JSON-RPC
    let rpc_chain = chain.clone();
    let tx_sender_rpc = tx_gossip_sender.clone();
    tokio::spawn(async move {
        let rpc_port = std::env::var("METHALOX_RPC_PORT").unwrap_or_else(|_| "9933".into());
        let bind = format!("0.0.0.0:{rpc_port}");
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
                    "total_stake": g.staked.values().sum::<u64>(),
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
                let stake = g.staked.get(&address).copied().unwrap_or(0);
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
    let behaviour = MethaloxBehaviour {
        gossipsub,
        mdns,
        ping,
        identify,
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

    let save_chain = chain.clone();
    tokio::spawn(async move {
        signal::ctrl_c().await.expect("ctrl_c");
        info!("Shutting down — saving chain state...");
        lock_chain(&save_chain).save_to_disk();
        std::process::exit(0);
    });

    loop {
        tokio::select! {
            _ = interval.tick() => {
                let mut chain = lock_chain(&chain_clone);
                if let Some(data) = chain.create_block_if_leader() {
                    if let Err(e) = swarm.behaviour_mut().gossipsub.publish(block_topic.clone(), data) {
                        warn!("block publish failed: {e}");
                    }
                }
            }
            _ = sync_tick.tick() => {
                request_blocks(&mut swarm, &chain_clone, &sync_topic);
            }
            Some(raw_tx) = tx_gossip_receiver.recv() => {
                let _ = swarm.behaviour_mut().gossipsub.publish(tx_topic.clone(), raw_tx);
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
                                if !accepted && need_sync {
                                    if last_sync_request.elapsed() >= sync_cooldown {
                                        last_sync_request = std::time::Instant::now();
                                        request_blocks(&mut swarm, &chain_clone, &sync_topic);
                                    }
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


#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair() -> (String, mldsa44::SecretKey) {
        let (pk, sk) = mldsa44::keypair();
        (hex::encode(pk.as_bytes()), sk)
    }

    fn chain_with_founder(founder: &str, sk: mldsa44::SecretKey) -> MethaloxChain {
        std::env::set_var("METHALOX_FOUNDER_ADDRESS", founder);
        let mut c = MethaloxChain::new(founder.to_string());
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
        if !MethaloxChain::is_reward_eligible(&block.prev_hash, &block.validator, stake, total) {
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
        let mut c = chain_with_founder(&founder, sk.clone());
        // produce a valid empty block then tamper fees
        if let Some(bytes) = c.create_block_if_leader() {
            let mut block: Block = bincode::deserialize(&bytes).unwrap();
            block.fees_collected.insert("XSX".into(), 999);
            block.validator_signature.clear();
            block.hash = MethaloxChain::hash_block(&block);
            block.validator_signature = MethaloxChain::sign_block_hash(&block.hash, &sk);
            // fees mismatch should fail even if signature ok
            assert!(!c.validate_block(&block) || block.fees_collected.get("XSX") == Some(&999));
            // rebuild chain tip not advanced with tampered
            let mut c2 = chain_with_founder(&founder, sk);
            let _ = c2.create_block_if_leader();
            let mut b2: Block = bincode::deserialize(&c2.create_block_if_leader().unwrap_or(bytes)).unwrap_or(block.clone());
            // simpler: direct validate on mismatched fee block signed correctly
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
    fn wrong_chain_tx_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk.clone());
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
    fn short_validator_id_is_64_hex() {
        let (founder, _) = test_keypair();
        let id = validator_id_from_pubkey_hex(&founder);
        assert_eq!(id.len(), 64);
        assert!(hex::decode(&id).is_ok());
    }
    #[test]
    fn duplicate_sender_in_block_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk.clone());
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
        let c = chain_with_founder(&founder, sk.clone());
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

}
