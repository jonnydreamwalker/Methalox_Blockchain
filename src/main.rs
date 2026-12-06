// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ

//! MethaloxChain node, v9 (XSX).
//!
//! v9 = v8 + the following, all consensus-visible changes marked with "v9":
//!  * Signature verification lives in [`sigverify`]: ML-DSA-44 (quantum-resistant, the primary
//!    scheme) and secp256k1 (33-byte compressed keys, for hardware wallets). secp256k1 accepts
//!    - 64/65-byte `r||s[||v]` ECDSA over SHA-256(message), **high-S is normalised before verifying**
//!      (external signers such as Tangem do not always emit low-S), and
//!    - 66-byte `0x19 || r || s || v` EIP-191 `personal_sign` signatures over SHA-256(message), the
//!      only thing the Ledger and Trezor Ethereum apps can produce. `v` must match the recovered key.
//!  * Chain-ID hardening: see [`CHAIN_ID`]. Old-chain peers/blocks/state are ignored.
//!  * Shared block-commit and pool code, pool de-duplication and pruning.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::stream::StreamExt;

use libp2p::{
    core::upgrade,
    gossipsub::{self, IdentTopic, IdentityTransform, MessageAuthenticity},
    identity,
    mdns,
    noise,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp,
    yamux,
    Multiaddr,
    PeerId,
    Transport,
};

use tokio::signal;
use tokio::sync::mpsc;
use tokio::time;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use pqcrypto_mldsa::mldsa44;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};

use jsonrpsee::server::{RpcModule, ServerBuilder};

/// Node software version (banner / logs).
const NODE_VERSION: &str = "v9";

/// Network identity. Everything that makes peers incompatible derives from this string:
///  1. the gossipsub *protocol id* (`/<CHAIN_ID>/1.1.0`): peers of another chain (including every
///     v8 node, which speaks plain `/meshsub/1.1.0`) cannot even negotiate gossip with us;
///  2. the gossipsub *topic names* (`<CHAIN_ID>/blocks|txs|sync`): defence in depth;
///  3. the *genesis block*: its `prev_hash` is the CHAIN_ID, so the genesis hash commits to the
///     chain id (and, through `validator`, to the founder address). Saved state with another
///     genesis (every v8 `chain_state.bin`) is discarded at startup, and sync messages carry the
///     sender's genesis hash and are ignored when it differs from ours.
/// Blocks cannot chain onto a foreign genesis: `validate_block` demands `prev_hash == our last hash`.
const CHAIN_ID: &str = "methalox-testnet-v9";
/// Deterministic genesis timestamp, so every fresh node derives the same genesis hash.
const GENESIS_TIMESTAMP: u64 = 1_700_000_000;

const TX_FEE_BPS: u64 = 10;
const SUPPLY_CAP: u64 = 105_000_000_000;
const BASE_TAIL_REWARD: u64 = 50;
const CAP_TO_MINT_RATIO: u64 = 10_000_000;
const GENESIS_FOUNDER_BALANCE: u64 = 21_000_000_000;
const GENESIS_FOUNDER_STAKE: u64 = 10_000_000;
/// Max accepted size of a block-header signature (ML-DSA-44 detached signature is 2420 bytes).
const MAX_BLOCK_SIGNATURE_BYTES: usize = 4096;
/// Max blocks returned per sync response.
const SYNC_BATCH: usize = 50;

// ═══════════════ FOUNDER CONSTANTS — the ONLY two lines to edit to set the founder ═══════════════
// The founder ML-DSA-44 key pair is generated offline by the owner; only the PUBLIC key and its short
// address are ever written here (never a private key). The node REFUSES TO START while these are
// placeholders, if the key is not a valid 1312-byte ML-DSA-44 public key, or if
// FOUNDER_ADDRESS != hex(SHA-256(public key)) (see `validate_founder`). Verify a pair before building:
//     methalox_end_game check-founder <PUBLIC_KEY_HEX> <ADDRESS>
const FOUNDER_ADDRESS: &str = "13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93";
const FOUNDER_MLDSA_PUBLIC_HEX: &str = "f37c28bf3e3f43434851a4ace54ea64de5c644a816f5652dcf51349dd53a838577d30948cb62fef10b60ec369577d366a802305879bb38a2b88d60c10f5b554585a4597f7b035c5c64edc39e340015b47fb7cef28ca701b631ce3b3c784f52c1003866a6f983bab61599c3b9df279934c868c38ae1f9873c1713aaba8423b78a8b94bcbdeab063d90479f6a4534e5e00a0aada3160375892c5cda393c1f4ed0d42d947f3d27be339302d62612accad699134bf7a51fc6fa0afab4f8b2d9fcd85e722254a7765b8cb103de7ec96b3988f4c14f55cc74164ee0e691031bbbcae28c5ab10f2d45c1916d9155787096bb2959e19060f4d37822bfa93c1798ea1ccf2d6cc279e8e3ed37f2497fd1d8129c56b83f9f09cc6175e5792e9a041ba71c92f6890c5db87526b6764e3c38c6de7b7cc2fb15086b2ab136bdfa92200a5f592f2915ac566d7d0ee25021144099b2da6f1113cc20873e0d102360a7e7db02cf64d8def709b1b1cc196b14da701d8e0a998c832bb9a64bb012938e25e82b826f8fe22cf7d49ccf4fdd3525d61c257e5616143776854e29adb36100449acc5750777ef0182773f8ccf71f3508193ae729a6575df77d62726388046e9a3be8cdaa65520a222ec74a6f0652caaec691092100cc8351f664bdd29b71e69c4d5ed95a2ca58a465254bd185533531504b664e09dd9bed2d36e7d3017f4678ee1ae46fd721a5d976c282396c78372fbfdbbc70b06a0c0915af5f0e4ee28b458e0c538679209c2d7bb0f3d9e38c90303ea3aea5ef20e73864aac806d92c92775718dfd24832d7bbaea26689403ed862c4c22c895aeba00b2432faf5c8073004103529c1a34c5b5edf66699ddaad0c806092076ad73662ed78fa26d9782f4aef992e0e987972347e582adc5449f82c2a1d05f00b7d6d9825b17017af948e266e2711eb2ce57d96c27fe35c802407b861be7b536b6e924e88a6f9c5c680c98ba9c7c4ea03a93772c516c7290ee5115ec08b1e57078f260df3c07734be79a27aaa16aa9c18e2f034335e5aabfb10de7a6459355abd6b21715a21bb02aa97c864e48da91d20bcbef4ed00b6bae17a3eb733c7d3d3f685fddb23541ff109b3af128865134a89711fbe1d4f5ad029ec6da19d1621465e47f79719d46738ae0850b1d7815e8d7075c9ee1db232f9bd817182d80294e87e83ed4c2b4762dc3cda24e58f89677cdf4ebeb00c5e405eec51217e5ec3ef994240b289fa7c8b7f492abe949fc2a570409dccd3930c21235e9a43a8f5dc2c7d0f564b5a01b22c1ea14ba25f256847b08348ced714402db993216b946121a5f211a26e84354f03d1773f99bd6e9efffb17cb32df8c1d4f7aec4300eae533e017861b27322bc6f5cacea2085204c7041ca337fb386eeab529197d2a30c5f481e4ccab76a18715daf30306efd4b8ef5b65a48cde6667d5c97d0bf116b97b668f21b8cb7161cdf52aff758114399125701a9a86e21dc77f917c34206200b50aee0fcdbeae34e260faa7ad0db9411f4deb136b0fccf7a582dac9abf72c17b551ed6985f90ba9aea121de28094d2efef9ca5c83cda4521e0d3ddeabae0c58b29091f68f23fdf0ea6955527d993dfeb7b4f120948481e1993ccc6f18390eca7e9049c4958e4b0bf910d637ebbc8a87ac31497fd67dba19519b294407955f28f20311108afca2c74216544b5a29647824be9a09a640c79da7d353c373e5f5d94a3666c598c4aa7601e69dc90a0898907290e625ae5261af77c29f606463814b14076677ac46162601a3c1149a5362336d1920642b2422f8e2e0168d98ca0f2aa9524d498c80912cb7ce97feabb313cc95589fe2d1b487";
// ═════════════════════════════════════════════════════════════════════════════════════════════════

/// Marks an unset founder constant.
const PLACEHOLDER_PREFIX: &str = "REPLACE_WITH_";
/// Founder addresses that can never be a founder again. The v8 founder key is retired: it appeared
/// in v8 sources, logs and wallets, so it must not be able to own the genesis allocation or mint fees.
const REVOKED_FOUNDER_ADDRESSES: &[&str] = &["87ec25a18ca508c24fe5eb4099ade846cd38a7159a828d2fb94fa70b6a7937f9"];
/// DEV ONLY (off by default): when set to a founder ML-DSA-44 public key (hex), the node uses it as
/// founder instead of the constants, on the separate chain id "<CHAIN_ID>-dev" so a dev node can never
/// join or be confused with the real network. For local smoke tests / end-to-end runs with a
/// throwaway key kept outside the repo; never set it on a real node. A loud warning is printed.
const DEV_FOUNDER_ENV: &str = "METHALOX_DEV_FOUNDER_PUBKEY_HEX";

fn state_file_path() -> String {
    std::env::var("METHALOX_STATE_FILE").unwrap_or_else(|_| "chain_state.bin".to_string())
}

/// Everything that identifies one chain: its id and its founder. Passed explicitly to the chain
/// (no global founder), so tests and dev runs inject their own.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ChainParams {
    chain_id: String,
    /// Short founder address, already validated against the founder public key.
    founder_address: String,
}

impl ChainParams {
    /// Validated parameters: the founder pair must pass `validate_founder`.
    fn new(chain_id: &str, founder_pubkey_hex: &str, founder_address: &str) -> Result<Self, String> {
        validate_founder(founder_pubkey_hex, founder_address)?;
        Ok(Self { chain_id: chain_id.to_string(), founder_address: founder_address.to_string() })
    }

    /// The real network: CHAIN_ID + the founder constants.
    fn production() -> Result<Self, String> {
        Self::new(CHAIN_ID, FOUNDER_MLDSA_PUBLIC_HEX, FOUNDER_ADDRESS)
    }

    /// Dev network: founder = the given public key, address derived from it, separate chain id.
    fn dev(founder_pubkey_hex: &str) -> Result<Self, String> {
        let pk = hex::decode(founder_pubkey_hex).map_err(|e| format!("{} is not hex: {}", DEV_FOUNDER_ENV, e))?;
        let address = MethaloxChain::address_from_public_key(&pk);
        Self::new(&format!("{}-dev", CHAIN_ID), founder_pubkey_hex, &address)
    }
}

/// The founder public key must be a real 1312-byte ML-DSA-44 key, the address must be
/// hex(SHA-256(key)) (lowercase), and the key must not be a retired founder.
fn validate_founder(pubkey_hex: &str, address: &str) -> Result<(), String> {
    if pubkey_hex.starts_with(PLACEHOLDER_PREFIX) || address.starts_with(PLACEHOLDER_PREFIX) {
        return Err("the founder constants are still placeholders: set FOUNDER_MLDSA_PUBLIC_HEX and FOUNDER_ADDRESS \
            in the node source (src/main.rs) to the founder's ML-DSA-44 public key (hex) and its short address, then rebuild"
            .to_string());
    }
    let pk = hex::decode(pubkey_hex).map_err(|e| format!("founder public key is not valid hex: {}", e))?;
    let want = mldsa44::public_key_bytes();
    if pk.len() != want {
        return Err(format!(
            "founder public key must be {} bytes ({} hex chars) for ML-DSA-44, got {} bytes",
            want,
            want * 2,
            pk.len()
        ));
    }
    mldsa44::PublicKey::from_bytes(&pk).map_err(|_| "founder public key is not a valid ML-DSA-44 public key".to_string())?;
    let computed = MethaloxChain::address_from_public_key(&pk);
    if computed != address {
        return Err(format!(
            "founder address mismatch: given {} but hex(SHA-256(public key)) = {}",
            address, computed
        ));
    }
    if REVOKED_FOUNDER_ADDRESSES.contains(&computed.as_str()) {
        return Err(format!("founder {} is a retired key (v8 founder) and can never be used as founder", computed));
    }
    Ok(())
}

/// Startup integrity check: resolve the chain parameters or explain why the node cannot start.
/// Production = constants (must be valid, non-placeholder); the DEV env override is opt-in.
fn startup_sanity_check() -> Result<ChainParams, String> {
    match std::env::var(DEV_FOUNDER_ENV) {
        Ok(hex) if !hex.is_empty() => {
            println!("WARNING: {} is set — DEV FOUNDER on chain '{}-dev'. Never use this on a real node.", DEV_FOUNDER_ENV, CHAIN_ID);
            ChainParams::dev(&hex)
        }
        _ => ChainParams::production(),
    }
}

/// Signature verification (consensus rules). Pure functions, no chain state.
mod sigverify {
    use super::*;
    use secp256k1::ecdsa::{RecoverableSignature, RecoveryId, Signature};
    use secp256k1::{Message, PublicKey, SECP256K1};
    use sha3::Keccak256;

    /// Length of a compressed secp256k1 public key; selects the secp256k1 scheme.
    pub const SECP256K1_PK_LEN: usize = 33;
    /// Marker byte of the 66-byte EIP-191 signature encoding (`0x19 || r || s || v`).
    pub const EIP191_MARKER: u8 = 0x19;
    const EIP191_PREFIX: &[u8] = b"\x19Ethereum Signed Message:\n32";

    /// Verify `signature` over `message` for `public_key`. The scheme is implied by the key length:
    /// 33 bytes = secp256k1, anything else = ML-DSA-44 (quantum-resistant primary scheme).
    pub fn verify(public_key: &[u8], signature: &[u8], message: &[u8]) -> Result<(), String> {
        if public_key.len() == SECP256K1_PK_LEN {
            verify_secp256k1(public_key, signature, message)
        } else {
            verify_mldsa44(public_key, signature, message)
        }
    }

    pub fn verify_mldsa44(public_key: &[u8], signature: &[u8], message: &[u8]) -> Result<(), String> {
        let pk = mldsa44::PublicKey::from_bytes(public_key).map_err(|_| "Invalid ML-DSA public key")?;
        let sig = mldsa44::DetachedSignature::from_bytes(signature).map_err(|_| "Invalid ML-DSA signature")?;
        mldsa44::verify_detached_signature(&sig, message, &pk).map_err(|_| "Invalid signature".to_string())
    }

    /// secp256k1 dispatch on the signature encoding:
    ///  * 66 bytes starting with `0x19`: EIP-191 (Ledger / Trezor Ethereum apps);
    ///  * 64 bytes `r||s` or 65 bytes `r||s||v` (v ignored): ECDSA over SHA-256(message).
    pub fn verify_secp256k1(pk_bytes: &[u8], sig_bytes: &[u8], message: &[u8]) -> Result<(), String> {
        let pk = PublicKey::from_slice(pk_bytes).map_err(|_| "Invalid secp256k1 public key")?;
        match sig_bytes.len() {
            66 if sig_bytes[0] == EIP191_MARKER => verify_eip191(&pk, &sig_bytes[1..], message),
            64 | 65 => verify_raw(&pk, &sig_bytes[..64], message),
            n => Err(format!("Unsupported secp256k1 signature length: {}", n)),
        }
    }

    /// Plain ECDSA over SHA-256(message). libsecp256k1 only verifies low-S signatures, so S is
    /// normalised first: a high-S signature and its low-S twin are both valid signatures of the
    /// same message (the transaction is identified by (from, asset, nonce), never by its bytes).
    fn verify_raw(pk: &PublicKey, compact: &[u8], message: &[u8]) -> Result<(), String> {
        let mut sig = Signature::from_compact(compact).map_err(|_| "Invalid secp256k1 signature")?;
        sig.normalize_s();
        let msg = Message::from_digest(Sha256::digest(message).into());
        SECP256K1
            .verify_ecdsa(&msg, &sig, pk)
            .map_err(|_| "Invalid secp256k1 signature".to_string())
    }

    /// EIP-191 `personal_sign` digest of a 32-byte hash:
    /// keccak256("\x19Ethereum Signed Message:\n32" || SHA-256(message)).
    pub fn eip191_digest(message: &[u8]) -> [u8; 32] {
        let mut keccak = Keccak256::new();
        keccak.update(EIP191_PREFIX);
        keccak.update(Sha256::digest(message));
        keccak.finalize().into()
    }

    /// Verify `r(32) || s(32) || v(1)` over the EIP-191 digest by recovering the signer: the
    /// recovered key must equal `pk`. `v` must be 0/1 or 27/28 and must be the *right* parity, which
    /// removes the `v` malleability and means high-S (with its flipped `v`) is accepted as well.
    fn verify_eip191(pk: &PublicKey, rsv: &[u8], message: &[u8]) -> Result<(), String> {
        if rsv.len() != 65 {
            return Err("EIP-191 signature must be r||s||v (65 bytes)".to_string());
        }
        let rec_id = match rsv[64] {
            0 | 27 => 0,
            1 | 28 => 1,
            _ => return Err("Invalid EIP-191 recovery id".to_string()),
        };
        let rec_id = RecoveryId::from_i32(rec_id).map_err(|_| "Invalid EIP-191 recovery id")?;
        let sig = RecoverableSignature::from_compact(&rsv[..64], rec_id)
            .map_err(|_| "Invalid EIP-191 secp256k1 signature")?;
        let digest = eip191_digest(message);
        let recovered = SECP256K1
            .recover_ecdsa(&Message::from_digest(digest), &sig)
            .map_err(|_| "Invalid EIP-191 secp256k1 signature")?;
        if &recovered == pk {
            Ok(())
        } else {
            Err("Invalid EIP-191 secp256k1 signature".to_string())
        }
    }
}

/// Gossipsub protocol id prefix of a chain: `/<chain id>` (negotiated as `/<chain id>/1.1.0` and
/// `/<chain id>/1.0.0`; libp2p requires the leading slash). Differs from v8's default `/meshsub`.
fn gossip_protocol_prefix(chain_id: &str) -> String {
    format!("/{}", chain_id)
}

/// Gossipsub configuration for a chain (chain-specific protocol id).
fn gossip_config(chain_id: &str) -> Result<gossipsub::Config, Box<dyn std::error::Error>> {
    Ok(gossipsub::ConfigBuilder::default()
        .heartbeat_interval(Duration::from_secs(5))
        .max_transmit_size(1024 * 1024)
        // Chain-ID hardening (1/3): chain-specific gossip protocol id.
        .protocol_id_prefix(gossip_protocol_prefix(chain_id))
        .build()
        .map_err(|e| format!("invalid gossipsub config for chain id '{}': {}", chain_id, e))?)
}

/// Gossip topics, namespaced by the chain id.
struct Topics {
    blocks: IdentTopic,
    txs: IdentTopic,
    sync: IdentTopic,
}

impl Topics {
    fn new(chain_id: &str) -> Self {
        let topic = |kind: &str| IdentTopic::new(format!("{}/{}", chain_id, kind));
        Self { blocks: topic("blocks"), txs: topic("txs"), sync: topic("sync") }
    }
}

#[derive(NetworkBehaviour)]
struct MethaloxBehaviour {
    gossipsub: gossipsub::Behaviour,
    mdns: mdns::tokio::Behaviour,
}

/// Sync messages carry the sender's genesis hash; a message for a different genesis is ignored.
#[derive(Serialize, Deserialize, Clone, Debug)]
enum SyncMessage {
    RequestBlocks { genesis_hash: String, from_index: u64 },
    BlocksResponse { genesis_hash: String, blocks: Vec<Block> },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
enum TransactionKind {
    Transfer,
    Stake { amount: u64, vrf_pubkey: Vec<u8> },
}

/// Field order is part of the wire/signing format (bincode) — do not reorder.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct Transaction {
    /// Short address: hex(SHA-256(public_key)).
    from: String,
    /// Full public key of the sender: 33 bytes = secp256k1 (compressed), otherwise ML-DSA-44.
    /// Included in the signed message (see `tx_signing_message`).
    public_key: Vec<u8>,
    to: String,
    amount: u64,
    kind: TransactionKind,
    signature: Vec<u8>,
    timestamp: u64,
    nonce: u64,
    commitment: String,
    blinding_factor: u64,
    asset: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Block {
    index: u64,
    timestamp: u64,
    transactions: Vec<Transaction>,
    prev_hash: String,
    hash: String,
    validator: String,
    fees_collected: HashMap<String, u64>,
    vrf_proof: Vec<u8>,
    vrf_output: Vec<u8>,
    /// Validator's signature over the block hash. EXCLUDED from the block hash (see `hash_block`).
    /// TODO: producers do not sign yet; this stays empty until validators have public keys on-chain.
    signature: Vec<u8>,
}

/// Result of the `get_stats` RPC method (v9 adds `chain_id` and `genesis_hash` at the end).
#[derive(Serialize, Deserialize, Clone, Debug)]
struct ChainStats {
    height: u64,
    circulating: u64,
    validators: usize,
    total_stake: u64,
    chain_id: String,
    genesis_hash: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct MethaloxChainState {
    blocks: Vec<Block>,
    balances: HashMap<String, HashMap<String, (u64, u64)>>,
    treasury: HashMap<String, u64>,
    xsx_circulating: u64,
    tx_pool: Vec<Transaction>,
    validators: HashSet<String>,
    staked: HashMap<String, u64>,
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
    node_address: String,
    params: ChainParams,
    /// Where `save_to_disk` writes; `None` = in-memory only (tests).
    state_path: Option<String>,
}

impl MethaloxChain {
    /// Deterministic genesis for `params` — every fresh node of a chain gets the exact same chain.
    /// The genesis hash commits to the chain id and the founder address.
    fn new(node_address: String, params: ChainParams) -> Self {
        let founder = params.founder_address.clone();
        let mut genesis = Block {
            index: 0,
            timestamp: GENESIS_TIMESTAMP,
            transactions: vec![],
            // The genesis "previous hash" is the chain id: it is hashed into the genesis hash.
            prev_hash: params.chain_id.clone(),
            hash: String::new(),
            validator: founder.clone(),
            fees_collected: HashMap::new(),
            vrf_proof: vec![],
            vrf_output: vec![],
            signature: vec![],
        };
        genesis.hash = Self::hash_block(&genesis);

        let mut balances = HashMap::new();
        balances.insert(
            founder.clone(),
            [("XSX".to_string(), (GENESIS_FOUNDER_BALANCE, 0u64))].into_iter().collect(),
        );

        let mut validators = HashSet::new();
        validators.insert(founder.clone());

        let mut staked = HashMap::new();
        staked.insert(founder, GENESIS_FOUNDER_STAKE);

        Self {
            blocks: vec![genesis],
            balances,
            treasury: HashMap::new(),
            xsx_circulating: GENESIS_FOUNDER_BALANCE,
            tx_pool: vec![],
            validators,
            staked,
            node_address,
            params,
            state_path: Some(state_file_path()),
        }
    }

    /// Disable persistence (unit tests must never touch `chain_state.bin`).
    #[cfg(test)]
    fn in_memory(mut self) -> Self {
        self.state_path = None;
        self
    }

    fn from_state(state: MethaloxChainState, node_address: String, params: ChainParams, state_path: Option<String>) -> Self {
        Self {
            blocks: state.blocks,
            balances: state.balances,
            treasury: state.treasury,
            xsx_circulating: state.xsx_circulating,
            tx_pool: state.tx_pool,
            validators: state.validators,
            staked: state.staked,
            node_address,
            params,
            state_path,
        }
    }

    fn to_state(&self) -> MethaloxChainState {
        MethaloxChainState {
            blocks: self.blocks.clone(),
            balances: self.balances.clone(),
            treasury: self.treasury.clone(),
            xsx_circulating: self.xsx_circulating,
            tx_pool: self.tx_pool.clone(),
            validators: self.validators.clone(),
            staked: self.staked.clone(),
            vrf_public_keys: HashMap::new(),
            node_vrf_public_bytes: vec![],
        }
    }

    fn genesis_hash(&self) -> &str {
        &self.blocks[0].hash
    }

    fn hash_block(block: &Block) -> String {
        // Block hash = SHA-256(bincode(block with `hash` and `signature` both emptied)).
        // The signature signs the hash, so it cannot be part of it.
        let mut temp = block.clone();
        temp.hash = String::new();
        temp.signature = Vec::new();
        let serialized = bincode::serialize(&temp).unwrap();
        hex::encode(Sha256::digest(&serialized))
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

    /// Header-level validation of a candidate block that would extend the current tip.
    /// Because `prev_hash` must equal our tip's hash, a block can only be accepted if it descends
    /// from *our* genesis; a block of a chain with a different genesis can never link up.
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

        if !self.validators.contains(&block.validator) {
            return false;
        }

        let total_stake: u64 = self.staked.values().sum();
        let stake = self.staked.get(&block.validator).copied().unwrap_or(0);
        if !Self::is_reward_eligible(&block.prev_hash, &block.validator, stake, total_stake) {
            return false;
        }

        // Optional signed header: an empty signature is accepted for now.
        if !block.signature.is_empty() && !Self::verify_block_signature(block) {
            return false;
        }

        true
    }

    /// Verify the validator's signature over `block.hash`.
    /// TODO(stub): the chain does not yet store validator public keys (addresses are hashes), so a
    /// real verification needs the key shipped with the block or registered at stake time.
    /// For now only a size sanity check is applied and the signature is otherwise accepted.
    fn verify_block_signature(block: &Block) -> bool {
        block.signature.len() <= MAX_BLOCK_SIGNATURE_BYTES
    }

    /// Short address of a public key: hex(SHA-256(public_key bytes)).
    fn address_from_public_key(public_key: &[u8]) -> String {
        hex::encode(Sha256::digest(public_key))
    }

    /// Fee for one transaction: 0.1% (TX_FEE_BPS) of the amount, none for stake transactions.
    /// Computed in u128 so huge amounts cannot overflow.
    fn tx_fee(tx: &Transaction) -> u64 {
        if matches!(tx.kind, TransactionKind::Stake { .. }) {
            0
        } else {
            ((tx.amount as u128 * TX_FEE_BPS as u128) / 10_000u128) as u64
        }
    }

    /// Per-asset total of the fees of all transactions in a block (only non-zero entries).
    fn compute_block_fees(txs: &[Transaction]) -> HashMap<String, u64> {
        let mut fees: HashMap<String, u64> = HashMap::new();
        for tx in txs {
            let fee = Self::tx_fee(tx);
            if fee > 0 {
                let e = fees.entry(tx.asset.clone()).or_insert(0);
                *e = e.saturating_add(fee);
            }
        }
        fees
    }

    /// Signing message (same for ML-DSA-44 and secp256k1 wallets):
    ///   message = bincode::serialize(tx with `signature` replaced by an empty Vec)
    /// i.e. the signature covers every field INCLUDING `public_key` (binding key to payload).
    /// secp256k1 signs SHA-256(message) (raw or EIP-191 wrapped); ML-DSA-44 signs `message` directly.
    fn tx_signing_message(tx: &Transaction) -> Result<Vec<u8>, String> {
        let mut tx_for_signing = tx.clone();
        tx_for_signing.signature = Vec::new();
        bincode::serialize(&tx_for_signing).map_err(|_| "Serialization failed".to_string())
    }

    /// (balance, last used nonce) of `address` for `asset`; (0, 0) when unknown.
    fn account(&self, address: &str, asset: &str) -> (u64, u64) {
        self.balances.get(address).and_then(|m| m.get(asset)).copied().unwrap_or((0, 0))
    }

    fn validate_tx(&self, tx: &Transaction) -> Result<(), String> {
        // 1. The sender address must be the hash of the supplied public key.
        if tx.public_key.is_empty() {
            return Err("Missing public key".to_string());
        }
        if Self::address_from_public_key(&tx.public_key) != tx.from {
            return Err("Address does not match SHA-256 of public key".to_string());
        }

        // 2. Signature over the canonical message (see `tx_signing_message`).
        let message = Self::tx_signing_message(tx)?;
        sigverify::verify(&tx.public_key, &tx.signature, &message)?;

        // 3. Stake transactions must debit exactly what they stake.
        if let TransactionKind::Stake { amount, .. } = &tx.kind {
            if *amount != tx.amount {
                return Err("Stake amount must equal transaction amount".to_string());
            }
        }

        // 4. Replay protection: the nonce must be exactly the next one for (from, asset).
        let (balance, last_nonce) = self.account(&tx.from, &tx.asset);
        if tx.nonce != last_nonce + 1 {
            return Err("Invalid nonce".to_string());
        }

        let fee = Self::tx_fee(tx);
        let total = tx.amount.checked_add(fee).ok_or_else(|| "Amount overflow".to_string())?;
        if balance < total {
            return Err("Insufficient balance".to_string());
        }

        Ok(())
    }

    /// Validate all transactions of a block: at most one per (sender, asset), each individually valid.
    fn validate_block_txs(&self, block: &Block) -> Result<(), String> {
        let mut seen: HashSet<(&str, &str)> = HashSet::new();
        for tx in &block.transactions {
            if !seen.insert((tx.from.as_str(), tx.asset.as_str())) {
                return Err("more than one tx from the same sender and asset".to_string());
            }
            self.validate_tx(tx).map_err(|e| format!("invalid transaction ({})", e))?;
        }
        Ok(())
    }

    /// Add a validated transaction to the pool.
    ///
    /// De-duplication / malleability: a transaction is identified by `(from, asset, nonce)` and
    /// *never* by its bytes or signature. `validate_tx` demands `nonce == last_nonce + 1`, committing
    /// a block advances `last_nonce`, so a given (from, asset, nonce) can be executed at most once,
    /// whatever form the signature takes (high-S/low-S twins, EIP-191 `v` 0/1/27/28 — secp256k1
    /// signatures are malleable, ML-DSA is not). The pool therefore keeps one entry per key, and
    /// `prune_pool` removes entries that a committed block made stale.
    fn add_to_pool(&mut self, tx: Transaction) -> Result<(), String> {
        self.validate_tx(&tx)?;
        let duplicate = self
            .tx_pool
            .iter()
            .any(|p| p.from == tx.from && p.asset == tx.asset && p.nonce == tx.nonce);
        if duplicate {
            return Err("Transaction already in pool (same sender, asset and nonce)".to_string());
        }
        self.tx_pool.push(tx);
        Ok(())
    }

    /// Drop pool entries that can no longer be included (nonce already used or balance too low).
    fn prune_pool(&mut self) {
        let pool = std::mem::take(&mut self.tx_pool);
        self.tx_pool = pool
            .into_iter()
            .filter(|tx| {
                let (balance, last_nonce) = self.account(&tx.from, &tx.asset);
                tx.nonce == last_nonce + 1
                    && tx.amount.checked_add(Self::tx_fee(tx)).map_or(false, |t| balance >= t)
            })
            .collect();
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

    /// Debit/credit the transactions of a (validated) block and bump nonces.
    fn apply_transactions(&mut self, txs: &[Transaction]) {
        for tx in txs {
            let fee = Self::tx_fee(tx);
            let (balance, _) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
            *balance -= tx.amount + fee;
            match &tx.kind {
                TransactionKind::Stake { amount, .. } => {
                    *self.staked.entry(tx.from.clone()).or_insert(0) += *amount;
                    self.validators.insert(tx.from.clone());
                }
                TransactionKind::Transfer => {
                    let (to_balance, _) = Self::get_balance_mut(&mut self.balances, &tx.to, &tx.asset);
                    *to_balance += tx.amount;
                }
            }
            let (_, nonce) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
            *nonce += 1;
        }
    }

    /// Split the fees of a block: half to the validator; the other half is the founder's cut
    /// (for XSX 1% of that cut is burned).
    fn distribute_fees(&mut self, fees: HashMap<String, u64>, validator: &str) {
        for (asset, total_fee) in fees {
            let validator_share = total_fee / 2;
            let founder_rake = total_fee - validator_share;
            let (val_balance, _) = Self::get_balance_mut(&mut self.balances, validator, &asset);
            *val_balance += validator_share;

            let founder_keep = if asset == "XSX" {
                let burn_amount = founder_rake / 100; // 1% integer burn
                self.xsx_circulating = self.xsx_circulating.saturating_sub(burn_amount);
                founder_rake - burn_amount
            } else {
                founder_rake
            };
            let founder = self.params.founder_address.clone();
            let (founder_balance, _) = Self::get_balance_mut(&mut self.balances, &founder, &asset);
            *founder_balance += founder_keep;
        }
    }

    /// Append an already validated block and apply its effects (one code path for blocks we
    /// produce and blocks we receive).
    fn commit_block(&mut self, block: Block) {
        let fees = Self::compute_block_fees(&block.transactions);
        self.apply_transactions(&block.transactions);
        self.distribute_fees(fees, &block.validator);
        self.distribute_tail_reward();
        self.blocks.push(block);
        self.prune_pool();
    }

    fn create_block_if_leader(&mut self) -> Option<Vec<u8>> {
        let last_block = self.blocks.last()?;

        let total_stake = self.staked.values().sum::<u64>();
        if total_stake == 0 {
            return None;
        }

        let my_stake = self.staked.get(&self.node_address).copied().unwrap_or(0);
        if !Self::is_reward_eligible(&last_block.hash, &self.node_address, my_stake, total_stake) {
            return None;
        }

        // At most one tx per (sender, asset) per block, matching `validate_block_txs`.
        let mut valid_txs: Vec<Transaction> = Vec::new();
        let mut seen: HashSet<(&str, &str)> = HashSet::new();
        for tx in &self.tx_pool {
            if !seen.contains(&(tx.from.as_str(), tx.asset.as_str())) && self.validate_tx(tx).is_ok() {
                seen.insert((tx.from.as_str(), tx.asset.as_str()));
                valid_txs.push(tx.clone());
            }
        }

        let mut new_block = Block {
            index: last_block.index + 1,
            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).expect("Time went backwards").as_secs(),
            fees_collected: Self::compute_block_fees(&valid_txs),
            transactions: valid_txs,
            prev_hash: last_block.hash.clone(),
            hash: String::new(),
            validator: self.node_address.clone(),
            vrf_proof: vec![],
            vrf_output: vec![],
            // TODO: sign the block hash once validator public keys are available on-chain.
            signature: vec![],
        };
        new_block.hash = Self::hash_block(&new_block);

        // Validate against the pre-block state first; only then change anything.
        if !self.validate_block(&new_block) {
            return None;
        }
        println!("BLOCK PRODUCED #{} by {}", new_block.index, new_block.validator);
        let data = bincode::serialize(&new_block).ok();
        self.commit_block(new_block);
        data
    }

    fn apply_incoming_block(&mut self, block: Block) -> bool {
        if !(self.validate_block(&block) && block.index as usize == self.blocks.len()) {
            return false;
        }
        // Atomic: all txs must be valid before any state change
        if let Err(e) = self.validate_block_txs(&block) {
            println!("Rejecting block {}: {}", block.index, e);
            return false;
        }

        // Independent fee verification: recompute fees from the transactions themselves.
        let expected_fees = Self::compute_block_fees(&block.transactions);
        if expected_fees != block.fees_collected {
            println!(
                "Rejecting block {}: fees_collected {:?} != expected {:?}",
                block.index, block.fees_collected, expected_fees
            );
            return false;
        }
        println!("Accepted incoming block {} from network (validator: {})", block.index, block.validator);
        self.commit_block(block);
        self.save_to_disk();
        true
    }

    /// Request for the blocks we are missing, for our genesis.
    fn sync_request(&self) -> SyncMessage {
        SyncMessage::RequestBlocks { genesis_hash: self.genesis_hash().to_string(), from_index: self.blocks.len() as u64 }
    }

    /// A block received over gossip. Returns a sync request if we are behind.
    fn handle_block(&mut self, block: Block) -> Option<SyncMessage> {
        let index = block.index as usize;
        let accepted = self.apply_incoming_block(block);
        (!accepted && index > self.blocks.len()).then(|| self.sync_request())
    }

    /// A transaction received over gossip: pooled when valid and new, silently dropped otherwise.
    fn handle_tx(&mut self, tx: Transaction) {
        let _ = self.add_to_pool(tx);
    }

    /// A sync message. Messages for another genesis (another chain) are ignored.
    /// Returns the reply to publish, if any.
    fn handle_sync(&mut self, msg: SyncMessage) -> Option<SyncMessage> {
        match msg {
            SyncMessage::RequestBlocks { genesis_hash, from_index } => {
                if genesis_hash != self.genesis_hash() {
                    return None;
                }
                let start = from_index as usize;
                if start >= self.blocks.len() {
                    return None;
                }
                let end = (start + SYNC_BATCH).min(self.blocks.len());
                Some(SyncMessage::BlocksResponse {
                    genesis_hash: self.genesis_hash().to_string(),
                    blocks: self.blocks[start..end].to_vec(),
                })
            }
            SyncMessage::BlocksResponse { genesis_hash, blocks } => {
                if genesis_hash != self.genesis_hash() {
                    println!("Ignoring sync response for a different genesis ({})", genesis_hash);
                    return None;
                }
                for b in blocks {
                    // Blocks are sequential: after the first rejection the rest cannot link up.
                    if !self.apply_incoming_block(b) {
                        break;
                    }
                }
                None
            }
        }
    }

    /// Crash-safe save: write `<path>.tmp`, flush + fsync, then atomically rename over `<path>`.
    fn save_to_disk(&self) {
        let path = match &self.state_path {
            Some(p) => p,
            None => return,
        };
        let encoded = match bincode::serialize(&self.to_state()) {
            Ok(e) => e,
            Err(e) => {
                println!("Failed to serialize chain state: {}", e);
                return;
            }
        };
        let tmp_path = format!("{}.tmp", path);
        let result = (|| -> std::io::Result<()> {
            let mut f = fs::File::create(&tmp_path)?;
            f.write_all(&encoded)?;
            f.flush()?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, path)
        })();
        match result {
            Ok(()) => println!("Chain state saved to {}", path),
            Err(e) => println!("Failed to save chain state to {}: {}", path, e),
        }
    }
}

/// Load saved state from `path`; a missing file starts a fresh genesis.
///
/// State whose genesis differs from this chain's genesis (every v8 `chain_state.bin`: other chain id
/// and other founder; or state of another founder / dev chain) is NOT used and NOT overwritten: the
/// node refuses to start and tells the operator to remove the file. Silently discarding it would
/// destroy data the operator may still want; silently using it would mix chains.
fn load_chain_from(path: &str, node_address: String, params: ChainParams) -> Result<MethaloxChain, String> {
    let fresh = MethaloxChain::new(node_address.clone(), params.clone());
    match fs::read(path) {
        Ok(data) => {
            let state = bincode::deserialize::<MethaloxChainState>(&data).map_err(|e| {
                format!(
                    "state file {} cannot be decoded ({}). It is corrupt or from another version; \
                     this node will not overwrite it. Remove it to start the chain: rm {}",
                    path, e, path
                )
            })?;
            match state.blocks.first() {
                Some(b) if b.hash == fresh.genesis_hash() => {
                    println!("Chain state loaded from {}", path);
                    Ok(MethaloxChain::from_state(state, node_address, params, Some(path.to_string())))
                }
                other => Err(format!(
                    "state file {} belongs to a different chain: its genesis is {} but this node's genesis is {} \
                     (chain id '{}', founder {}). It is probably a v8 chain_state.bin. This node will neither use \
                     nor overwrite it. Remove it to start the new chain: rm {}",
                    path,
                    other.map(|b| b.hash.as_str()).unwrap_or("(none)"),
                    fresh.genesis_hash(),
                    params.chain_id,
                    params.founder_address,
                    path
                )),
            }
        }
        Err(_) => {
            println!("No saved state found — starting fresh genesis");
            Ok(fresh)
        }
    }
}

/// Print an error and exit non-zero (no panic backtrace for operator errors).
fn die(msg: &str) -> ! {
    eprintln!("ERROR: {}", msg);
    std::process::exit(1)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `methalox_end_game check-founder <PUBLIC_KEY_HEX> <ADDRESS>`: verify a founder pair with the node's own rules.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("check-founder") {
        match (args.get(2), args.get(3), args.len()) {
            (Some(pk), Some(addr), 4) => match validate_founder(pk, addr) {
                Ok(()) => {
                    println!("OK: founder address {} = hex(SHA-256(ML-DSA-44 public key, {} bytes))", addr, pk.len() / 2);
                    return Ok(());
                }
                Err(e) => die(&e),
            },
            _ => die("usage: methalox_end_game check-founder <FOUNDER_PUBLIC_KEY_HEX> <FOUNDER_ADDRESS>"),
        }
    }

    let params = startup_sanity_check().unwrap_or_else(|e| die(&format!("startup sanity check failed: {}", e)));
    println!("MethaloxChain node {} | chain id: {}", NODE_VERSION, params.chain_id);
    println!("Founder address verified: {} (SHA-256 of ML-DSA-44 key)", params.founder_address);

    let node_address = std::env::var("METHALOX_NODE_ADDRESS").unwrap_or_else(|_| "node_001".to_string());
    let chain = load_chain_from(&state_file_path(), node_address.clone(), params.clone())
        .unwrap_or_else(|e| die(&e));
    let chain = Arc::new(Mutex::new(chain));
    println!("Genesis hash: {}", chain.lock().unwrap().genesis_hash());

    if node_address.len() != 64 || !node_address.chars().all(|c| c.is_ascii_hexdigit()) {
        println!("WARNING: METHALOX_NODE_ADDRESS is not a 64-hex short address (hex SHA-256 of a public key); this node cannot be a validator");
    }

    let (tx_gossip_sender, mut tx_gossip_receiver) = mpsc::unbounded_channel::<Vec<u8>>();

    let rpc_chain = chain.clone();
    let tx_sender_rpc = tx_gossip_sender.clone();
    tokio::spawn(async move {
        let rpc_port = std::env::var("METHALOX_RPC_PORT").unwrap_or_else(|_| "9933".to_string());
        let server = match ServerBuilder::default().build(format!("0.0.0.0:{}", rpc_port)).await {
            Ok(s) => s,
            Err(e) => {
                println!("RPC server failed to bind on port {}: {}", rpc_port, e);
                return;
            }
        };
        let mut module = RpcModule::new(());

        let submit_chain = rpc_chain.clone();
        let _ = module.register_async_method("submit_tx", move |params, _| {
            let rpc_chain = submit_chain.clone();
            let tx_sender = tx_sender_rpc.clone();
            async move {
                let tx_bytes: Vec<u8> = params.one()?;
                let tx: Transaction = bincode::deserialize(&tx_bytes)
                    .map_err(|_| jsonrpsee::core::Error::Custom("Invalid transaction format".to_string()))?;
                rpc_chain.lock().unwrap().add_to_pool(tx).map_err(jsonrpsee::core::Error::Custom)?;
                let _ = tx_sender.send(tx_bytes);
                Ok("Transaction submitted successfully".to_string())
            }
        });

        // get_balance(address, asset) -> u64   (0 for unknown address/asset)
        let c = rpc_chain.clone();
        let _ = module.register_method("get_balance", move |params, _| {
            let (address, asset): (String, String) = params.parse()?;
            Ok(c.lock().unwrap().account(&address, &asset).0)
        });

        // get_nonce(address, asset) -> u64
        // Nonces ARE tracked per (address, asset) in the state. Returns the last used nonce;
        // the next valid transaction must use get_nonce + 1.
        let c = rpc_chain.clone();
        let _ = module.register_method("get_nonce", move |params, _| {
            let (address, asset): (String, String) = params.parse()?;
            Ok(c.lock().unwrap().account(&address, &asset).1)
        });

        // get_block(index) -> Block | null
        let c = rpc_chain.clone();
        let _ = module.register_method("get_block", move |params, _| {
            let index: u64 = params.one()?;
            let chain = c.lock().unwrap();
            Ok(chain.blocks.get(index as usize).cloned())
        });

        // get_stats() -> {height, circulating, validators, total_stake, chain_id, genesis_hash}
        // height = index of the latest block (genesis = 0).
        let c = rpc_chain.clone();
        let _ = module.register_method("get_stats", move |_params, _| {
            let chain = c.lock().unwrap();
            Ok(ChainStats {
                height: chain.blocks.last().map(|b| b.index).unwrap_or(0),
                circulating: chain.xsx_circulating,
                validators: chain.validators.len(),
                total_stake: chain.staked.values().sum(),
                chain_id: chain.params.chain_id.clone(),
                genesis_hash: chain.genesis_hash().to_string(),
            })
        });

        // Keep the ServerHandle alive: dropping it would shut the server down immediately.
        match server.start(module) {
            Ok(handle) => {
                println!("JSON-RPC server listening on 0.0.0.0:{}", rpc_port);
                handle.stopped().await;
            }
            Err(e) => println!("RPC server failed to start: {}", e),
        }
    });

    let local_key = identity::Keypair::generate_ed25519();
    let local_peer_id = PeerId::from(local_key.public());
    println!("Local Peer ID: {} | Node Address: {}", local_peer_id, node_address);

    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(&local_key)?)
        .multiplex(yamux::Config::default())
        .boxed();

    let gossipsub_config = gossip_config(&params.chain_id)?;

    let mut gossipsub = gossipsub::Behaviour::<IdentityTransform>::new(
        MessageAuthenticity::Signed(local_key.clone()),
        gossipsub_config,
    )?;

    // Chain-ID hardening (2/3): chain-specific topic names.
    let topics = Topics::new(&params.chain_id);
    gossipsub.subscribe(&topics.blocks)?;
    gossipsub.subscribe(&topics.txs)?;
    gossipsub.subscribe(&topics.sync)?;

    let mdns = mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id)?;
    let behaviour = MethaloxBehaviour { gossipsub, mdns };

    let mut swarm = libp2p::Swarm::new(transport, behaviour, local_peer_id, libp2p::swarm::Config::with_tokio_executor());

    let listen_port = std::env::var("METHALOX_PORT").unwrap_or_else(|_| "4001".to_string());
    swarm.listen_on(format!("/ip4/0.0.0.0/tcp/{}", listen_port).parse()?)?;

    if let Ok(boot_addr_str) = std::env::var("METHALOX_BOOTNODE") {
        if let Ok(boot_addr) = boot_addr_str.parse::<Multiaddr>() {
            println!("Dialing bootstrap node: {}", boot_addr);
            let _ = swarm.dial(boot_addr);
        }
    }

    let chain_clone = chain.clone();
    let mut interval = time::interval(Duration::from_secs(1));

    let save_chain = chain.clone();
    tokio::spawn(async move {
        signal::ctrl_c().await.expect("Failed to listen for Ctrl+C");
        println!("Shutting down — saving chain state...");
        save_chain.lock().unwrap().save_to_disk();
        std::process::exit(0);
    });

    // Publish a sync message (best effort).
    fn publish_sync(swarm: &mut libp2p::Swarm<MethaloxBehaviour>, topic: &IdentTopic, msg: &SyncMessage) {
        if let Ok(bytes) = bincode::serialize(msg) {
            let _ = swarm.behaviour_mut().gossipsub.publish(topic.clone(), bytes);
        }
    }

    loop {
        tokio::select! {
            _ = interval.tick() => {
                let mut chain = chain_clone.lock().unwrap();
                if let Some(data) = chain.create_block_if_leader() {
                    if chain.blocks.len() % 10 == 0 {
                        chain.save_to_disk();
                    }
                    let _ = swarm.behaviour_mut().gossipsub.publish(topics.blocks.clone(), data);
                }
            }
            Some(raw_tx) = tx_gossip_receiver.recv() => {
                let _ = swarm.behaviour_mut().gossipsub.publish(topics.txs.clone(), raw_tx);
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        println!("Listening on {}/p2p/{}", address, local_peer_id);
                    }
                    SwarmEvent::ConnectionEstablished { .. } => {
                        let req = chain_clone.lock().unwrap().sync_request();
                        publish_sync(&mut swarm, &topics.sync, &req);
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Mdns(mdns::Event::Discovered(list))) => {
                        for (peer_id, multiaddr) in list {
                            println!("mDNS discovered peer: {} at {}", peer_id, multiaddr);
                            swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                            let _ = swarm.dial(multiaddr);
                        }
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Mdns(mdns::Event::Expired(list))) => {
                        for (peer_id, _) in list {
                            swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer_id);
                        }
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Gossipsub(gossipsub::Event::Message { message, .. })) => {
                        let reply = if message.topic == topics.blocks.hash() {
                            bincode::deserialize::<Block>(&message.data)
                                .ok()
                                .and_then(|block| chain_clone.lock().unwrap().handle_block(block))
                        } else if message.topic == topics.txs.hash() {
                            if let Ok(tx) = bincode::deserialize::<Transaction>(&message.data) {
                                chain_clone.lock().unwrap().handle_tx(tx);
                            }
                            None
                        } else if message.topic == topics.sync.hash() {
                            bincode::deserialize::<SyncMessage>(&message.data)
                                .ok()
                                .and_then(|msg| chain_clone.lock().unwrap().handle_sync(msg))
                        } else {
                            None
                        };
                        if let Some(reply) = reply {
                            publish_sync(&mut swarm, &topics.sync, &reply);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{ecdsa::RecoverableSignature, Message, PublicKey, SecretKey, SECP256K1};
    use sha3::Keccak256;

    // ── helpers ──────────────────────────────────────────────────────────────────────────────

    /// A throwaway ML-DSA-44 founder generated per test run. No test depends on the real founder
    /// constants; the private key never leaves memory and is never written anywhere.
    struct TestFounder {
        pubkey_hex: String,
        address: String,
    }

    fn test_founder() -> &'static TestFounder {
        static F: std::sync::OnceLock<TestFounder> = std::sync::OnceLock::new();
        F.get_or_init(|| {
            let (pk, _sk) = mldsa44::keypair();
            let address = MethaloxChain::address_from_public_key(pk.as_bytes());
            TestFounder { pubkey_hex: hex::encode(pk.as_bytes()), address }
        })
    }

    fn founder() -> String {
        test_founder().address.clone()
    }

    /// Params of the production chain id with the test founder (validated like a real founder).
    fn test_params() -> ChainParams {
        ChainParams::new(CHAIN_ID, &test_founder().pubkey_hex, &test_founder().address).unwrap()
    }

    /// Params of another chain (the v8 chain id) with the SAME founder key.
    fn foreign_params() -> ChainParams {
        ChainParams::new("methalox-testnet-v8", &test_founder().pubkey_hex, &test_founder().address).unwrap()
    }

    fn new_chain(node: &str) -> MethaloxChain {
        MethaloxChain::new(node.to_string(), test_params()).in_memory()
    }

    fn new_foreign_chain(node: &str) -> MethaloxChain {
        MethaloxChain::new(node.to_string(), foreign_params()).in_memory()
    }

    fn sk(byte: u8) -> SecretKey {
        SecretKey::from_slice(&[byte; 32]).unwrap()
    }

    /// Unsigned secp256k1 transfer from the account of `sk`.
    fn unsigned_tx(sk: &SecretKey, nonce: u64, amount: u64) -> Transaction {
        let pk = PublicKey::from_secret_key(SECP256K1, sk).serialize().to_vec();
        Transaction {
            from: MethaloxChain::address_from_public_key(&pk),
            public_key: pk,
            to: "bob".into(),
            amount,
            kind: TransactionKind::Transfer,
            signature: vec![],
            timestamp: 1,
            nonce,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
        }
    }

    /// Plain path: 64-byte compact ECDSA (always low-S) over SHA-256(message).
    fn sign_raw(tx: &Transaction, sk: &SecretKey) -> Vec<u8> {
        let msg = MethaloxChain::tx_signing_message(tx).unwrap();
        let digest: [u8; 32] = Sha256::digest(&msg).into();
        SECP256K1.sign_ecdsa(&Message::from_digest(digest), sk).serialize_compact().to_vec()
    }

    /// Ledger/Trezor path, built independently of `sigverify::eip191_digest`:
    /// 0x19 || r || s || v over keccak256("\x19Ethereum Signed Message:\n32" || SHA-256(message)).
    fn sign_eip191(tx: &Transaction, sk: &SecretKey) -> Vec<u8> {
        let msg = MethaloxChain::tx_signing_message(tx).unwrap();
        let mut k = Keccak256::new();
        k.update(b"\x19Ethereum Signed Message:\n32");
        k.update(Sha256::digest(&msg));
        let digest: [u8; 32] = k.finalize().into();
        let rec: RecoverableSignature = SECP256K1.sign_ecdsa_recoverable(&Message::from_digest(digest), sk);
        let (rid, compact) = rec.serialize_compact();
        let mut out = vec![0x19];
        out.extend_from_slice(&compact);
        out.push(27 + rid.to_i32() as u8);
        out
    }

    /// The high-S twin of a compact signature: s' = n - s (big-endian).
    fn high_s(compact: &[u8]) -> Vec<u8> {
        let n = secp256k1::constants::CURVE_ORDER;
        let mut out = compact[..64].to_vec();
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut d = n[i] as i16 - compact[32 + i] as i16 - borrow;
            borrow = if d < 0 { d += 256; 1 } else { 0 };
            out[32 + i] = d as u8;
        }
        out
    }

    fn with_sig(mut tx: Transaction, sig: Vec<u8>) -> Transaction {
        tx.signature = sig;
        tx
    }

    /// Chain with the founder as node address (always the leader) and `addr` funded.
    fn funded_chain(addr: &str, amount: u64) -> MethaloxChain {
        let mut c = new_chain(&founder());
        c.balances.entry(addr.to_string()).or_default().insert("XSX".into(), (amount, 0));
        c
    }

    fn secp_tx(sk_byte: u8, nonce: u64, amount: u64) -> (Transaction, String) {
        let key = sk(sk_byte);
        let tx = unsigned_tx(&key, nonce, amount);
        let tx = with_sig(tx.clone(), sign_raw(&tx, &key));
        let from = tx.from.clone();
        (tx, from)
    }

    fn tmp_path(name: &str) -> String {
        std::env::temp_dir()
            .join(format!("methalox_v9_test_{}_{}", std::process::id(), name))
            .to_string_lossy()
            .into_owned()
    }

    // ── v8 tests (founder constants now derived) ─────────────────────────────────────────────

    // ── founder constants / sanity check ─────────────────────────────────────────────────────

    #[test]
    fn founder_pair_accepted_when_consistent() {
        let f = test_founder();
        assert_eq!(f.pubkey_hex.len(), 2 * 1312);
        assert_eq!(f.address, hex::encode(Sha256::digest(hex::decode(&f.pubkey_hex).unwrap())));
        validate_founder(&f.pubkey_hex, &f.address).unwrap();
    }

    #[test]
    fn placeholders_fail_the_sanity_check() {
        let f = test_founder();
        let pk_ph = "REPLACE_WITH_FOUNDER_MLDSA44_PUBLIC_KEY_HEX";
        let addr_ph = "REPLACE_WITH_FOUNDER_SHORT_ADDRESS";
        for (pk, addr) in [(pk_ph, addr_ph), (pk_ph, f.address.as_str()), (f.pubkey_hex.as_str(), addr_ph)] {
            let e = validate_founder(pk, addr).unwrap_err();
            assert!(e.contains("placeholders"), "{}", e);
            assert!(ChainParams::new(CHAIN_ID, pk, addr).is_err());
        }
        // the shipped constants are either still placeholders (refused) or a fully valid pair
        match ChainParams::production() {
            Ok(_) => assert!(!FOUNDER_ADDRESS.starts_with(PLACEHOLDER_PREFIX) && !FOUNDER_MLDSA_PUBLIC_HEX.starts_with(PLACEHOLDER_PREFIX)),
            Err(e) => {
                assert!(FOUNDER_ADDRESS.starts_with(PLACEHOLDER_PREFIX) || FOUNDER_MLDSA_PUBLIC_HEX.starts_with(PLACEHOLDER_PREFIX), "{}", e);
                assert!(e.contains("placeholders"));
            }
        }
    }

    #[test]
    fn founder_key_length_hex_and_address_checked() {
        let f = test_founder();
        // wrong length: truncated, extended, empty, and a 33-byte secp256k1-sized key
        for bad in [f.pubkey_hex[..f.pubkey_hex.len() - 2].to_string(), format!("{}00", f.pubkey_hex), String::new(), "02".repeat(33)] {
            let addr = hex::encode(Sha256::digest(hex::decode(&bad).unwrap()));
            assert!(validate_founder(&bad, &addr).unwrap_err().contains("1312 bytes"), "len {}", bad.len() / 2);
        }
        assert!(validate_founder("zz", &f.address).unwrap_err().contains("not valid hex"));
        // address that is not the hash of the key (also: wrong case)
        let other = MethaloxChain::address_from_public_key(b"something else");
        assert!(validate_founder(&f.pubkey_hex, &other).unwrap_err().contains("mismatch"));
        assert!(validate_founder(&f.pubkey_hex, &f.address.to_uppercase()).unwrap_err().contains("mismatch"));
        assert!(validate_founder(&f.pubkey_hex, "").unwrap_err().contains("mismatch"));
    }

    #[test]
    fn retired_v8_founder_is_never_accepted() {
        // The revocation list holds the v8 founder address; the check runs on the computed address.
        assert!(REVOKED_FOUNDER_ADDRESSES.contains(&"87ec25a18ca508c24fe5eb4099ade846cd38a7159a828d2fb94fa70b6a7937f9"));
        assert!(!REVOKED_FOUNDER_ADDRESSES.contains(&test_founder().address.as_str()));
        // The v8 public key itself (read from the v8 source if present on this machine) is refused.
        let v8 = std::path::Path::new("/home/box/Desktop/Methalox_v8/src/main.rs");
        if let Ok(src) = fs::read_to_string(v8) {
            let start = src.find("FOUNDER_MLDSA_PUBLIC_HEX: &str = \"").unwrap() + "FOUNDER_MLDSA_PUBLIC_HEX: &str = \"".len();
            let pk = &src[start..start + src[start..].find('"').unwrap()];
            let addr = hex::encode(Sha256::digest(hex::decode(pk).unwrap()));
            assert!(validate_founder(pk, &addr).unwrap_err().contains("retired"));
            assert!(ChainParams::dev(pk).unwrap_err().contains("retired"));
        }
    }

    #[test]
    fn dev_founder_uses_a_separate_chain_id() {
        let f = test_founder();
        let dev = ChainParams::dev(&f.pubkey_hex).unwrap();
        assert_eq!(dev.founder_address, f.address);
        assert_eq!(dev.chain_id, format!("{}-dev", CHAIN_ID));
        assert_ne!(dev.chain_id, test_params().chain_id);
        let a = MethaloxChain::new("n".into(), dev).in_memory();
        assert_ne!(a.genesis_hash(), new_chain("n").genesis_hash(), "dev and production genesis never match");
        assert!(ChainParams::dev("not hex").is_err());
        assert!(ChainParams::dev(&"ab".repeat(100)).is_err(), "wrong length");
    }

    #[test]
    fn genesis_uses_founder_params() {
        let c = new_chain("x");
        let f = founder();
        assert_eq!(c.blocks[0].validator, f);
        assert_eq!(c.account(&f, "XSX").0, GENESIS_FOUNDER_BALANCE);
        assert!(c.validators.contains(&f));
        assert_eq!(c.staked[&f], GENESIS_FOUNDER_STAKE);
        // a different founder is a different chain
        let (pk, _sk) = mldsa44::keypair();
        let other_pk = hex::encode(pk.as_bytes());
        let other_addr = MethaloxChain::address_from_public_key(pk.as_bytes());
        let other = MethaloxChain::new("x".into(), ChainParams::new(CHAIN_ID, &other_pk, &other_addr).unwrap());
        assert_ne!(other.genesis_hash(), c.genesis_hash());
    }

    #[test]
    fn founder_cut_goes_to_the_params_founder() {
        let key = sk(61);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let tx = with_sig(base.clone(), sign_raw(&base, &key));
        let mut c = funded_chain(&base.from, 2_000_000);
        c.add_to_pool(tx).unwrap();
        // node is a non-founder validator? use the founder as node: half to node, other half (minus 1% burn) to founder
        let before = c.account(&founder(), "XSX").0;
        c.create_block_if_leader().unwrap();
        // fee 1000: validator(=founder) 500 + founder rake 500 - 5 burn = 995, plus the tail reward
        let gained = c.account(&founder(), "XSX").0 - before;
        assert!(gained >= 995, "founder gained {}", gained);
    }

    #[test]
    fn secp256k1_tx_validates_and_rejects_tampering() {
        let (tx, from) = secp_tx(7, 1, 1_000_000);
        let chain = funded_chain(&from, 2_000_000);
        assert!(chain.validate_tx(&tx).is_ok());
        let mut bad = tx.clone(); bad.amount += 1;
        assert!(chain.validate_tx(&bad).is_err());
        let mut bad = tx.clone(); bad.from = founder();
        assert!(chain.validate_tx(&bad).is_err());
        let mut bad = tx.clone(); bad.public_key = vec![];
        assert!(chain.validate_tx(&bad).is_err());
    }

    #[test]
    fn mldsa_tx_validates() {
        let (pk, sk) = mldsa44::keypair();
        let pkb = pk.as_bytes().to_vec();
        let from = MethaloxChain::address_from_public_key(&pkb);
        let mut tx = Transaction {
            from: from.clone(), public_key: pkb, to: "bob".into(), amount: 5_000,
            kind: TransactionKind::Transfer, signature: vec![], timestamp: 1, nonce: 1,
            commitment: String::new(), blinding_factor: 0, asset: "XSX".into(),
        };
        let msg = MethaloxChain::tx_signing_message(&tx).unwrap();
        tx.signature = mldsa44::detached_sign(&msg, &sk).as_bytes().to_vec();
        let chain = funded_chain(&from, 10_000);
        assert!(chain.validate_tx(&tx).is_ok());
        let mut bad = tx.clone(); bad.nonce = 2;
        assert!(chain.validate_tx(&bad).is_err());
        let mut bad = tx.clone(); bad.amount += 1;
        assert!(chain.validate_tx(&bad).is_err());
    }

    #[test]
    fn block_fee_check_and_signature_excluded_from_hash() {
        let (tx, from) = secp_tx(9, 1, 1_000_000);
        let mut chain = funded_chain(&from, 2_000_000);
        let last = chain.blocks.last().unwrap().clone();
        let mut blk = Block {
            index: 1, timestamp: 2, transactions: vec![tx], prev_hash: last.hash.clone(),
            hash: String::new(), validator: founder(),
            fees_collected: MethaloxChain::compute_block_fees(&[]), vrf_proof: vec![], vrf_output: vec![],
            signature: vec![],
        };
        blk.fees_collected.insert("XSX".into(), 999); // wrong on purpose (expected 1000)
        blk.hash = MethaloxChain::hash_block(&blk);
        let h0 = blk.hash.clone();
        blk.signature = vec![1, 2, 3];
        assert_eq!(MethaloxChain::hash_block(&blk), h0);
        // may or may not win the lottery, but the wrong-fee block must never be applied
        assert!(!chain.apply_incoming_block(blk));
        assert_eq!(chain.blocks.len(), 1);
    }

    #[test]
    fn fee_is_0_1_percent() {
        let (tx, _) = secp_tx(3, 1, 1_000_000);
        assert_eq!(MethaloxChain::tx_fee(&tx), 1_000);
    }

    #[test]
    fn transaction_field_order_is_fixed() {
        // bincode 1 encodes struct fields in declaration order: a field-by-field encoding must be
        // byte-identical to the derived one.
        let tx = Transaction {
            from: "ab".into(), public_key: vec![1, 2], to: "cd".into(), amount: 7,
            kind: TransactionKind::Transfer, signature: vec![9], timestamp: 5, nonce: 3,
            commitment: "e".into(), blinding_factor: 4, asset: "XSX".into(),
        };
        let mut expected = Vec::new();
        let s = |v: &str, out: &mut Vec<u8>| { out.extend((v.len() as u64).to_le_bytes()); out.extend(v.as_bytes()); };
        let b = |v: &[u8], out: &mut Vec<u8>| { out.extend((v.len() as u64).to_le_bytes()); out.extend(v); };
        s("ab", &mut expected);                       // from
        b(&[1, 2], &mut expected);                    // public_key
        s("cd", &mut expected);                       // to
        expected.extend(7u64.to_le_bytes());          // amount
        expected.extend(0u32.to_le_bytes());          // kind (Transfer = variant 0)
        b(&[9], &mut expected);                       // signature
        expected.extend(5u64.to_le_bytes());          // timestamp
        expected.extend(3u64.to_le_bytes());          // nonce
        s("e", &mut expected);                        // commitment
        expected.extend(4u64.to_le_bytes());          // blinding_factor
        s("XSX", &mut expected);                      // asset
        assert_eq!(bincode::serialize(&tx).unwrap(), expected);
    }

    // ── EIP-191 (Ledger / Trezor) ────────────────────────────────────────────────────────────

    #[test]
    fn eip191_signature_accepted() {
        let key = sk(21);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let sig = sign_eip191(&base, &key);
        assert_eq!(sig.len(), 66);
        assert_eq!(sig[0], 0x19);
        let tx = with_sig(base, sig.clone());
        let chain = funded_chain(&tx.from, 2_000_000);
        assert!(chain.validate_tx(&tx).is_ok());
        // v is also accepted in its 0/1 form
        let mut sig01 = sig;
        sig01[65] -= 27;
        assert!(chain.validate_tx(&with_sig(tx.clone(), sig01)).is_ok());
    }

    #[test]
    fn eip191_tampered_rejected() {
        let key = sk(22);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let tx = with_sig(base.clone(), sign_eip191(&base, &key));
        let chain = funded_chain(&tx.from, 2_000_000);
        assert!(chain.validate_tx(&tx).is_ok());
        // tampered transaction
        let mut bad = tx.clone(); bad.amount += 1;
        assert!(chain.validate_tx(&bad).is_err());
        let mut bad = tx.clone(); bad.to = "mallory".into();
        assert!(chain.validate_tx(&bad).is_err());
        // tampered signature (r, s)
        for i in [1usize, 33] {
            let mut bad = tx.clone(); bad.signature[i] ^= 1;
            assert!(chain.validate_tx(&bad).is_err(), "flip at {}", i);
        }
        // signed by a different key
        let other = sk(23);
        let bad = with_sig(base.clone(), sign_eip191(&base, &other));
        assert!(chain.validate_tx(&bad).is_err());
        // plain SHA-256 signature wrapped in the 0x19 marker is not an EIP-191 signature
        let mut fake = vec![0x19];
        fake.extend(sign_raw(&base, &key));
        fake.push(27);
        assert!(chain.validate_tx(&with_sig(base.clone(), fake)).is_err());
        // 66 bytes without the 0x19 marker, and wrong lengths
        let mut no_marker = tx.signature.clone(); no_marker[0] = 0x18;
        assert!(chain.validate_tx(&with_sig(base.clone(), no_marker)).is_err());
        for len in [0usize, 1, 63, 67, 100] {
            assert!(chain.validate_tx(&with_sig(base.clone(), vec![0x19; len])).is_err(), "len {}", len);
        }
    }

    #[test]
    fn eip191_bad_v_rejected() {
        let key = sk(24);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let tx = with_sig(base.clone(), sign_eip191(&base, &key));
        let chain = funded_chain(&tx.from, 2_000_000);
        for v in [2u8, 3, 26, 29, 30, 35, 255] {
            let mut bad = tx.clone(); bad.signature[65] = v;
            assert!(chain.validate_tx(&bad).is_err(), "v = {}", v);
        }
        // a valid-range v of the wrong parity recovers a different key and is rejected (no v malleability)
        let mut flipped = tx.clone();
        flipped.signature[65] = if tx.signature[65] == 27 { 28 } else { 27 };
        assert!(chain.validate_tx(&flipped).is_err());
    }

    #[test]
    fn eip191_high_s_accepted() {
        let key = sk(25);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let sig = sign_eip191(&base, &key);
        let mut twin = vec![0x19];
        twin.extend(high_s(&sig[1..65]));
        twin.push(if sig[65] == 27 { 28 } else { 27 }); // negating s flips the recovery parity
        let chain = funded_chain(&base.from, 2_000_000);
        assert!(chain.validate_tx(&with_sig(base.clone(), sig)).is_ok());
        assert!(chain.validate_tx(&with_sig(base, twin)).is_ok());
    }

    // ── plain secp256k1: high-S / low-S ──────────────────────────────────────────────────────

    #[test]
    fn high_s_accepted_after_normalize() {
        let key = sk(31);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let low = sign_raw(&base, &key);
        let high = high_s(&low);
        assert_ne!(low, high);

        // The test is meaningful: libsecp256k1 itself rejects the high-S form unless normalised.
        let msg = MethaloxChain::tx_signing_message(&base).unwrap();
        let digest: [u8; 32] = Sha256::digest(&msg).into();
        let pk = PublicKey::from_slice(&base.public_key).unwrap();
        let raw_high = secp256k1::ecdsa::Signature::from_compact(&high).unwrap();
        assert!(SECP256K1.verify_ecdsa(&Message::from_digest(digest), &raw_high, &pk).is_err());

        let chain = funded_chain(&base.from, 2_000_000);
        assert!(chain.validate_tx(&with_sig(base.clone(), high.clone())).is_ok());
        // 65-byte form (r||s||v), v ignored
        let mut high65 = high.clone(); high65.push(0);
        assert!(chain.validate_tx(&with_sig(base.clone(), high65)).is_ok());
        // a tampered high-S signature is still rejected
        let mut bad = high; bad[5] ^= 1;
        assert!(chain.validate_tx(&with_sig(base, bad)).is_err());
    }

    #[test]
    fn low_s_still_accepted() {
        let key = sk(32);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let low = sign_raw(&base, &key);
        let chain = funded_chain(&base.from, 2_000_000);
        assert!(chain.validate_tx(&with_sig(base.clone(), low.clone())).is_ok());
        let mut low65 = low; low65.push(1);
        assert!(chain.validate_tx(&with_sig(base, low65)).is_ok());
    }

    #[test]
    fn plain_signature_must_match_message_key_and_length() {
        let key = sk(33);
        let base = unsigned_tx(&key, 1, 1_000);
        let chain = funded_chain(&base.from, 10_000);
        let other = sk(34);
        assert!(chain.validate_tx(&with_sig(base.clone(), sign_raw(&base, &other))).is_err());
        for len in [0usize, 32, 63, 66, 67, 128] {
            // (66 bytes without the 0x19 marker is not a valid encoding either)
            assert!(chain.validate_tx(&with_sig(base.clone(), vec![1; len])).is_err(), "len {}", len);
        }
    }

    // ── malleability / de-duplication ────────────────────────────────────────────────────────

    #[test]
    fn signature_twins_are_one_transaction() {
        let key = sk(41);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let low = with_sig(base.clone(), sign_raw(&base, &key));
        let high = with_sig(base.clone(), high_s(&low.signature));
        let mut chain = funded_chain(&base.from, 2_000_000);

        assert!(chain.add_to_pool(low.clone()).is_ok());
        // the S-twin has different bytes but the same (from, asset, nonce): refused as a duplicate
        assert!(chain.add_to_pool(high.clone()).unwrap_err().contains("already in pool"));
        assert!(chain.add_to_pool(low.clone()).is_err());
        assert_eq!(chain.tx_pool.len(), 1);

        // include the low-S tx in a block...
        assert!(chain.create_block_if_leader().is_some());
        assert_eq!(chain.account(&base.from, "XSX"), (2_000_000 - 1_000_000 - 1_000, 1));
        // ...the twin (and the original) can no longer be replayed: the nonce is consumed
        assert_eq!(chain.validate_tx(&high).unwrap_err(), "Invalid nonce");
        assert_eq!(chain.validate_tx(&low).unwrap_err(), "Invalid nonce");
        assert!(chain.tx_pool.is_empty());
    }

    #[test]
    fn pool_pruned_when_block_makes_entry_stale() {
        let key = sk(42);
        let base = unsigned_tx(&key, 1, 1_000);
        let tx = with_sig(base.clone(), sign_raw(&base, &key));
        let mut leader = funded_chain(&base.from, 100_000);
        let mut follower = funded_chain(&base.from, 100_000);
        leader.add_to_pool(tx.clone()).unwrap();
        follower.add_to_pool(tx).unwrap();
        // the follower never produces; it learns the block from the network
        let data = leader.create_block_if_leader().expect("founder leads");
        let block: Block = bincode::deserialize(&data).unwrap();
        assert!(follower.apply_incoming_block(block));
        assert!(follower.tx_pool.is_empty(), "stale entry pruned on commit");
    }

    // ── block production / reception use one code path ───────────────────────────────────────

    #[test]
    fn produced_block_applies_identically_on_peer() {
        // an EIP-191 transaction and a plain secp256k1 transaction in the same block
        let (k1, k2) = (sk(51), sk(52));
        let t1 = unsigned_tx(&k1, 1, 1_000_000);
        let t1 = with_sig(t1.clone(), sign_eip191(&t1, &k1));
        let t2 = unsigned_tx(&k2, 1, 2_000_000);
        let t2 = with_sig(t2.clone(), sign_raw(&t2, &k2));

        let mut a = funded_chain(&t1.from, 5_000_000);
        a.balances.entry(t2.from.clone()).or_default().insert("XSX".into(), (5_000_000, 0));
        let mut b = funded_chain(&t1.from, 5_000_000);
        b.balances.entry(t2.from.clone()).or_default().insert("XSX".into(), (5_000_000, 0));

        a.add_to_pool(t1.clone()).unwrap();
        a.add_to_pool(t2.clone()).unwrap();
        let data = a.create_block_if_leader().expect("founder leads");
        let block: Block = bincode::deserialize(&data).unwrap();
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(block.fees_collected["XSX"], 1_000 + 2_000);
        assert!(b.apply_incoming_block(block));

        assert_eq!(a.balances, b.balances);
        assert_eq!(a.staked, b.staked);
        assert_eq!(a.xsx_circulating, b.xsx_circulating);
        assert_eq!(a.blocks.last().unwrap().hash, b.blocks.last().unwrap().hash);
        assert_eq!(a.account(&t1.from, "XSX"), (5_000_000 - 1_000_000 - 1_000, 1));
        assert_eq!(a.account("bob", "XSX").0, 3_000_000);
    }

    #[test]
    fn invalid_pool_entries_do_not_corrupt_state() {
        // a tx that became invalid after pooling is skipped; the block still builds and state stays consistent
        let key = sk(53);
        let base = unsigned_tx(&key, 1, 1_000);
        let tx = with_sig(base.clone(), sign_raw(&base, &key));
        let mut c = funded_chain(&base.from, 100_000);
        c.add_to_pool(tx).unwrap();
        c.balances.get_mut(&base.from).unwrap().get_mut("XSX").unwrap().0 = 0; // drained behind our back
        let data = c.create_block_if_leader().expect("empty block still produced");
        let block: Block = bincode::deserialize(&data).unwrap();
        assert!(block.transactions.is_empty());
        assert_eq!(c.account(&base.from, "XSX"), (0, 0));
    }

    // ── chain id / genesis ───────────────────────────────────────────────────────────────────

    #[test]
    fn genesis_commits_to_chain_id() {
        let a = new_chain("n");
        let a2 = new_chain("other-node");
        let v8 = new_foreign_chain("n");
        assert_eq!(a.genesis_hash(), a2.genesis_hash(), "genesis is independent of the node address");
        assert_ne!(a.genesis_hash(), v8.genesis_hash(), "genesis differs per chain id");
        assert_eq!(a.blocks[0].prev_hash, CHAIN_ID);
        assert_eq!(v8.blocks[0].prev_hash, "methalox-testnet-v8");
        assert_eq!(a.blocks[0].hash, MethaloxChain::hash_block(&a.blocks[0]));
    }

    #[test]
    fn topics_and_protocol_are_namespaced_by_chain_id() {
        let t = Topics::new(CHAIN_ID);
        for (topic, kind) in [(&t.blocks, "blocks"), (&t.txs, "txs"), (&t.sync, "sync")] {
            assert_eq!(topic.hash().into_string(), format!("{}/{}", CHAIN_ID, kind));
        }
        assert!(!CHAIN_ID.is_empty());
        assert_ne!(CHAIN_ID, "methalox-testnet-v8");
        // v8 used these bare names; they must not collide with v9 topics
        for old in ["methalox-blocks", "methalox-txs", "methalox-sync"] {
            for new in [&t.blocks, &t.txs, &t.sync] {
                assert_ne!(new.hash().into_string(), old);
            }
        }
    }

    #[test]
    fn gossip_protocol_is_chain_specific_and_valid() {
        // libp2p rejects protocol ids without a leading slash (caught by the first smoke run)
        for id in [CHAIN_ID.to_string(), format!("{}-dev", CHAIN_ID)] {
            gossip_config(&id).expect("valid gossipsub config");
            assert!(gossip_protocol_prefix(&id).starts_with('/'));
        }
        assert_ne!(gossip_protocol_prefix(CHAIN_ID), "/meshsub", "v8 peers speak /meshsub/1.1.0");
        assert_ne!(gossip_protocol_prefix(CHAIN_ID), gossip_protocol_prefix(&format!("{}-dev", CHAIN_ID)));
    }

    #[test]
    fn block_of_foreign_genesis_rejected() {
        let mut local = new_chain(&founder());
        let mut foreign = new_foreign_chain(&founder());
        assert_ne!(local.genesis_hash(), foreign.genesis_hash());

        // the foreign founder (same key!) produces valid blocks on its own chain
        let data = foreign.create_block_if_leader().expect("foreign leader produces");
        let foreign_block: Block = bincode::deserialize(&data).unwrap();
        assert_eq!(foreign_block.index, 1);
        assert_eq!(foreign_block.prev_hash, foreign.genesis_hash());
        assert!(!local.validate_block(&foreign_block));
        assert!(!local.apply_incoming_block(foreign_block.clone()));
        assert_eq!(local.blocks.len(), 1);
        // an attacker re-hashing it with our prev_hash cannot use it for free either: the hash must match
        let mut forged = foreign_block.clone();
        forged.prev_hash = local.genesis_hash().to_string();
        assert!(!local.apply_incoming_block(forged.clone()), "stale hash after editing prev_hash");
        // a gossip block from the foreign chain far ahead triggers a sync request, but only for OUR genesis
        let mut ahead = foreign_block;
        ahead.index = 99;
        match local.handle_block(ahead) {
            Some(SyncMessage::RequestBlocks { genesis_hash, from_index }) => {
                assert_eq!(genesis_hash, local.genesis_hash());
                assert_eq!(from_index, 1);
            }
            other => panic!("unexpected {:?}", other),
        }

        // positive control: a block of a chain with the SAME genesis is accepted
        let mut peer = new_chain(&founder());
        let data = peer.create_block_if_leader().unwrap();
        let good: Block = bincode::deserialize(&data).unwrap();
        assert!(local.apply_incoming_block(good));
        assert_eq!(local.blocks.len(), 2);
    }

    #[test]
    fn sync_for_wrong_genesis_ignored() {
        let mut local = new_chain(&founder());
        let mut peer = new_chain(&founder());
        for _ in 0..3 { peer.create_block_if_leader().unwrap(); }
        let mut foreign = new_foreign_chain(&founder());
        for _ in 0..3 { foreign.create_block_if_leader().unwrap(); }

        // requests for another genesis get no answer; ours do
        let wrong_req = SyncMessage::RequestBlocks { genesis_hash: foreign.genesis_hash().to_string(), from_index: 0 };
        assert!(peer.handle_sync(wrong_req).is_none());
        let req = local.sync_request();
        let resp = peer.handle_sync(req).expect("same genesis is answered");
        match &resp {
            SyncMessage::BlocksResponse { blocks, .. } => assert_eq!(blocks.len(), 3),
            other => panic!("unexpected {:?}", other),
        }

        // a response from the foreign chain is ignored entirely
        let foreign_resp = SyncMessage::BlocksResponse {
            genesis_hash: foreign.genesis_hash().to_string(),
            blocks: foreign.blocks[1..].to_vec(),
        };
        assert!(local.handle_sync(foreign_resp).is_none());
        assert_eq!(local.blocks.len(), 1);
        // even mislabelled with our genesis, the foreign blocks do not link up
        let mislabelled = SyncMessage::BlocksResponse {
            genesis_hash: local.genesis_hash().to_string(),
            blocks: foreign.blocks[1..].to_vec(),
        };
        assert!(local.handle_sync(mislabelled).is_none());
        assert_eq!(local.blocks.len(), 1);

        // valid blocks of OUR chain labelled with another genesis are ignored too: the genesis tag is
        // enforced on its own, not only through block linkage
        let relabelled = SyncMessage::BlocksResponse {
            genesis_hash: foreign.genesis_hash().to_string(),
            blocks: peer.blocks[1..].to_vec(),
        };
        assert!(local.handle_sync(relabelled).is_none());
        assert_eq!(local.blocks.len(), 1);

        // the honest response syncs us
        assert!(local.handle_sync(resp).is_none());
        assert_eq!(local.blocks.len(), 4);
        assert_eq!(local.blocks.last().unwrap().hash, peer.blocks.last().unwrap().hash);
    }

    #[test]
    fn state_of_another_chain_is_refused_on_load() {
        // a "v8 node" state file: same founder key, other chain id (the v8 genesis)
        let path = tmp_path("foreign_state.bin");
        let mut foreign = MethaloxChain::new(founder(), foreign_params());
        foreign.state_path = Some(path.clone());
        foreign.create_block_if_leader().unwrap();
        foreign.save_to_disk();
        let before = fs::read(&path).unwrap();

        let err = load_chain_from(&path, founder(), test_params()).err().expect("foreign state must be refused");
        assert!(err.contains("different chain"), "{}", err);
        assert!(err.contains(&format!("rm {}", path)), "tells the operator how to proceed: {}", err);
        assert!(err.contains("v8"), "{}", err);
        assert_eq!(fs::read(&path).unwrap(), before, "the foreign file is left untouched");

        // a state of the same chain id but another founder is refused too
        let (pk, _sk) = mldsa44::keypair();
        let other = ChainParams::new(CHAIN_ID, &hex::encode(pk.as_bytes()), &MethaloxChain::address_from_public_key(pk.as_bytes())).unwrap();
        assert!(load_chain_from(&path, founder(), other).is_err());

        // state of THIS chain is kept
        let mut mine = MethaloxChain::new(founder(), test_params());
        mine.state_path = Some(path.clone());
        mine.create_block_if_leader().unwrap();
        mine.create_block_if_leader().unwrap();
        mine.save_to_disk();
        let loaded = load_chain_from(&path, founder(), test_params()).unwrap();
        assert_eq!(loaded.blocks.len(), 3);
        assert_eq!(loaded.blocks.last().unwrap().hash, mine.blocks.last().unwrap().hash);

        // garbage is refused with an instruction (never silently overwritten); a missing file starts fresh
        fs::write(&path, b"not a state").unwrap();
        let err = load_chain_from(&path, "n".into(), test_params()).err().unwrap();
        assert!(err.contains("cannot be decoded") && err.contains(&format!("rm {}", path)), "{}", err);
        let _ = fs::remove_file(&path);
        assert_eq!(load_chain_from(&path, "n".into(), test_params()).unwrap().blocks.len(), 1);
    }
}

// יְהֹוָה יִרְאֶה
