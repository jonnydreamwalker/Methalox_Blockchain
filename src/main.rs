// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ

//! MethaloxChain node, v10 (XSX). v9 (unsigned blocks) is the previous version.
//!
//! v10 = v9 + fork prevention. It is a consensus change, so it runs on a new chain id
//! ([`CHAIN_ID`] = "methalox-testnet-v10"): v9/v8 peers, gossip and `chain_state.bin` are refused.
//!  * **Signed block headers.** Every block names its proposer (`validator`, a staking address) and
//!    the id of the proposer's registered ML-DSA-44 block key (`proposer_key_id`), and carries an
//!    ML-DSA-44 signature over a domain-separated header hash ([`header_hash`]) that commits to the
//!    chain id, height, slot, timestamp, prev hash, transaction root, fees and proposer.
//!  * **Validator keys are registered at stake time** ([`TransactionKind::Stake`]) and can only be
//!    rotated or unregistered by a transaction signed by the staking account. Each registration
//!    carries a proof of possession of the block key bound to the chain id and staking address. The
//!    genesis validator key is a constant ([`GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX`]); the founder key
//!    stays offline and is never needed by a node.
//!  * **One proposer per slot.** Time is cut into [`SLOT_SECONDS`]-second slots and every slot has
//!    exactly one stake-weighted, deterministic leader ([`Ledger::slot_leader`]). Unsigned, wrongly
//!    signed, unregistered-proposer and out-of-turn blocks are rejected and the relaying peer is
//!    penalised (gossip validation `Reject`, ban after [`PEER_BAN_THRESHOLD`] offences).
//!  * **Fork choice** ([`MethaloxChain::best_head`]): heaviest valid chain, where every block weighs 1
//!    (one won slot) except equivocating blocks, which weigh 0; ties go to the earlier tip slot, then
//!    to the lower tip hash. Reorgs deeper than [`FINALITY_DEPTH`] blocks are refused (checkpoint).
//!  * **Equivocation** (one validator signing two different blocks for the same slot) is detected;
//!    the evidence is kept (RPC `get_equivocations`). No slashing yet.
//!  * **Chain-bound transaction signatures** ([`tx_signing_message`]): a transaction signed for v9 or
//!    any other chain is invalid here, and the other way round.
//!
//! Kept from v9: ML-DSA-44 primary / secp256k1 for hardware wallets ([`sigverify`], incl. EIP-191 and
//! high-S normalisation), chain-id namespaced gossip, founder constants validated at startup, the
//! retired v8 founder key refused, foreign state never used or overwritten.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::hash::Hash;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::stream::StreamExt;

use libp2p::{
    core::upgrade,
    gossipsub::{self, IdentTopic, IdentityTransform, MessageAcceptance, MessageAuthenticity},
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
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};

use jsonrpsee::server::{RpcModule, ServerBuilder};

/// Node software version (banner / logs).
const NODE_VERSION: &str = "v10";

/// Network identity. Everything that makes peers incompatible derives from this string:
///  1. the gossipsub *protocol id* (`/<CHAIN_ID>/1.1.0`): v9 nodes speak `/methalox-testnet-v9/1.1.0`
///     and v8 nodes plain `/meshsub/1.1.0`, so neither can even negotiate gossip with us;
///  2. the gossipsub *topic names* (`<CHAIN_ID>/blocks|txs|sync`): defence in depth;
///  3. the *genesis block*: its `prev_hash` is the CHAIN_ID and its header hash commits to the chain
///     id, the founder address and the genesis validator key; sync messages carry the genesis hash;
///  4. the *signing domains*: block headers and transactions are signed over messages that contain
///     the chain id, so no signature made for another chain verifies here.
/// v10 changed consensus (signed headers, slot leaders, fork choice), hence a new id rather than v9's.
const CHAIN_ID: &str = "methalox-testnet-v10";
/// Chain ids of earlier versions; their state files, peers and signatures are refused.
const RETIRED_CHAIN_IDS: &[&str] = &["methalox-testnet-v9", "methalox-testnet-v8"];
/// Deterministic genesis timestamp (= start of slot 0), so every fresh node derives the same genesis.
const GENESIS_TIMESTAMP: u64 = 1_700_000_000;

/// Slot length. Each slot has exactly one eligible proposer, so honest validators never compete
/// for the same height: forks only appear when a block is missed by part of the network.
const SLOT_SECONDS: u64 = 2;
/// A block whose slot starts more than this far in our future is ignored for now (not penalised:
/// it is re-fetched by sync once its time has come). Equal to one slot, so a proposer can never
/// get more than one slot ahead of honest clocks.
const MAX_FUTURE_DRIFT_SECS: u64 = SLOT_SECONDS;
/// Finality checkpoint: the canonical block `FINALITY_DEPTH` below the tip is final. No reorg may
/// replace it, so a fork deeper than this many blocks is refused (≈ 2 minutes at 2 s slots).
const FINALITY_DEPTH: u64 = 64;
/// Max fork-candidate blocks kept above the checkpoint (they must be validly signed slot-leader
/// blocks, so only real validators can fill this).
const MAX_SIDE_BLOCKS: usize = 1024;
/// Max equivocation evidence entries kept in memory / state.
const MAX_EVIDENCE: usize = 1024;
/// Hard rejections (invalid block / sync message) after which a peer is banned.
const PEER_BAN_THRESHOLD: u32 = 3;

const TX_FEE_BPS: u64 = 10;
const SUPPLY_CAP: u64 = 105_000_000_000;
const BASE_TAIL_REWARD: u64 = 50;
const CAP_TO_MINT_RATIO: u64 = 10_000_000;
const GENESIS_FOUNDER_BALANCE: u64 = 21_000_000_000;
const GENESIS_FOUNDER_STAKE: u64 = 10_000_000;
/// The only asset that exists natively and the only one that can be staked.
const NATIVE_ASSET: &str = "XSX";
/// Max blocks returned per sync response.
const SYNC_BATCH: usize = 50;

// Domain separation tags: no signature or hash of one kind can be re-used as another.
const TX_SIGNING_DOMAIN: &[u8] = b"METHALOX-TX-V10\0";
const BLOCK_HEADER_DOMAIN: &[u8] = b"METHALOX-BLOCK-HEADER-V10\0";
const VALIDATOR_POP_DOMAIN: &[u8] = b"METHALOX-VALIDATOR-POP-V10\0";
const PROPOSER_SCHEDULE_DOMAIN: &[u8] = b"METHALOX-PROPOSER-V10\0";
/// RFC 6962 style Merkle prefixes (leaf / inner node), so a leaf can never pose as an inner node.
const MERKLE_LEAF: u8 = 0x00;
const MERKLE_NODE: u8 = 0x01;

/// Every v10 state file starts with this; v9/v8 files (raw bincode) never do.
const STATE_MAGIC: &[u8] = b"METHALOX-STATE-V10\n";
/// Header of a validator key file (followed by the ML-DSA-44 secret key and public key).
const VALIDATOR_KEY_MAGIC: &[u8] = b"METHALOX-VALIDATOR-KEY-V1\n";
/// Path of the node's validator key file (default `$HOME/.methalox/validator.key`).
const VALIDATOR_KEY_ENV: &str = "METHALOX_VALIDATOR_KEY";
/// Keep idle peer connections open this long (libp2p would otherwise close them immediately).
const IDLE_CONNECTION_SECS: u64 = 120;

// ═══════════════ FOUNDER CONSTANTS — the ONLY two lines to edit to set the founder ═══════════════
// The founder ML-DSA-44 key pair is generated offline by the owner; only the PUBLIC key and its short
// address are ever written here (never a private key). The node REFUSES TO START while these are
// placeholders, if the key is not a valid 1312-byte ML-DSA-44 public key, or if
// FOUNDER_ADDRESS != hex(SHA-256(public key)) (see `validate_founder`). Verify a pair before building:
//     methalox_end_game check-founder <PUBLIC_KEY_HEX> <ADDRESS>
const FOUNDER_ADDRESS: &str = "13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93";
const FOUNDER_MLDSA_PUBLIC_HEX: &str = "f37c28bf3e3f43434851a4ace54ea64de5c644a816f5652dcf51349dd53a838577d30948cb62fef10b60ec369577d366a802305879bb38a2b88d60c10f5b554585a4597f7b035c5c64edc39e340015b47fb7cef28ca701b631ce3b3c784f52c1003866a6f983bab61599c3b9df279934c868c38ae1f9873c1713aaba8423b78a8b94bcbdeab063d90479f6a4534e5e00a0aada3160375892c5cda393c1f4ed0d42d947f3d27be339302d62612accad699134bf7a51fc6fa0afab4f8b2d9fcd85e722254a7765b8cb103de7ec96b3988f4c14f55cc74164ee0e691031bbbcae28c5ab10f2d45c1916d9155787096bb2959e19060f4d37822bfa93c1798ea1ccf2d6cc279e8e3ed37f2497fd1d8129c56b83f9f09cc6175e5792e9a041ba71c92f6890c5db87526b6764e3c38c6de7b7cc2fb15086b2ab136bdfa92200a5f592f2915ac566d7d0ee25021144099b2da6f1113cc20873e0d102360a7e7db02cf64d8def709b1b1cc196b14da701d8e0a998c832bb9a64bb012938e25e82b826f8fe22cf7d49ccf4fdd3525d61c257e5616143776854e29adb36100449acc5750777ef0182773f8ccf71f3508193ae729a6575df77d62726388046e9a3be8cdaa65520a222ec74a6f0652caaec691092100cc8351f664bdd29b71e69c4d5ed95a2ca58a465254bd185533531504b664e09dd9bed2d36e7d3017f4678ee1ae46fd721a5d976c282396c78372fbfdbbc70b06a0c0915af5f0e4ee28b458e0c538679209c2d7bb0f3d9e38c90303ea3aea5ef20e73864aac806d92c92775718dfd24832d7bbaea26689403ed862c4c22c895aeba00b2432faf5c8073004103529c1a34c5b5edf66699ddaad0c806092076ad73662ed78fa26d9782f4aef992e0e987972347e582adc5449f82c2a1d05f00b7d6d9825b17017af948e266e2711eb2ce57d96c27fe35c802407b861be7b536b6e924e88a6f9c5c680c98ba9c7c4ea03a93772c516c7290ee5115ec08b1e57078f260df3c07734be79a27aaa16aa9c18e2f034335e5aabfb10de7a6459355abd6b21715a21bb02aa97c864e48da91d20bcbef4ed00b6bae17a3eb733c7d3d3f685fddb23541ff109b3af128865134a89711fbe1d4f5ad029ec6da19d1621465e47f79719d46738ae0850b1d7815e8d7075c9ee1db232f9bd817182d80294e87e83ed4c2b4762dc3cda24e58f89677cdf4ebeb00c5e405eec51217e5ec3ef994240b289fa7c8b7f492abe949fc2a570409dccd3930c21235e9a43a8f5dc2c7d0f564b5a01b22c1ea14ba25f256847b08348ced714402db993216b946121a5f211a26e84354f03d1773f99bd6e9efffb17cb32df8c1d4f7aec4300eae533e017861b27322bc6f5cacea2085204c7041ca337fb386eeab529197d2a30c5f481e4ccab76a18715daf30306efd4b8ef5b65a48cde6667d5c97d0bf116b97b668f21b8cb7161cdf52aff758114399125701a9a86e21dc77f917c34206200b50aee0fcdbeae34e260faa7ad0db9411f4deb136b0fccf7a582dac9abf72c17b551ed6985f90ba9aea121de28094d2efef9ca5c83cda4521e0d3ddeabae0c58b29091f68f23fdf0ea6955527d993dfeb7b4f120948481e1993ccc6f18390eca7e9049c4958e4b0bf910d637ebbc8a87ac31497fd67dba19519b294407955f28f20311108afca2c74216544b5a29647824be9a09a640c79da7d353c373e5f5d94a3666c598c4aa7601e69dc90a0898907290e625ae5261af77c29f606463814b14076677ac46162601a3c1149a5362336d1920642b2422f8e2e0168d98ca0f2aa9524d498c80912cb7ce97feabb313cc95589fe2d1b487";
// ═════════════════════════════════════════════════════════════════════════════════════════════════

// ═══════════ GENESIS VALIDATOR CONSTANT — set before the first real start (see SWITCHOVER.md) ═══════════
// The ML-DSA-44 *block-signing* public key of the node that produces the first blocks. Generate it on
// the validator machine with `methalox_end_game validator-keygen` (the secret stays in a 0600 file
// outside any repository; only this PUBLIC key is written here). It is bound to the founder address and
// the founder's genesis stake. It must NOT be the founder key: the founder key stays offline. The node
// REFUSES TO START while this is a placeholder. Check a key before building:
//     methalox_end_game check-genesis-validator <PUBLIC_KEY_HEX>
const GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX: &str = "REPLACE_WITH_GENESIS_VALIDATOR_MLDSA44_PUBLIC_KEY_HEX";
// ═════════════════════════════════════════════════════════════════════════════════════════════════

/// Marks an unset constant.
const PLACEHOLDER_PREFIX: &str = "REPLACE_WITH_";
/// Founder addresses that can never be a founder (or validator key) again. The v8 founder key is
/// retired: it appeared in v8 sources, logs and wallets.
const REVOKED_FOUNDER_ADDRESSES: &[&str] = &["87ec25a18ca508c24fe5eb4099ade846cd38a7159a828d2fb94fa70b6a7937f9"];
/// DEV ONLY (off by default): founder ML-DSA-44 public key (hex) for a throwaway dev chain. Must be
/// set together with [`DEV_GENESIS_VALIDATOR_ENV`]; the node then runs on the separate chain id
/// "<CHAIN_ID>-dev" so a dev node can never join or be confused with the real network. Never set
/// these on a real node. A loud warning is printed.
const DEV_FOUNDER_ENV: &str = "METHALOX_DEV_FOUNDER_PUBKEY_HEX";
/// DEV ONLY: genesis validator ML-DSA-44 public key (hex) for the dev chain.
const DEV_GENESIS_VALIDATOR_ENV: &str = "METHALOX_DEV_GENESIS_VALIDATOR_PUBKEY_HEX";

fn state_file_path() -> String {
    std::env::var("METHALOX_STATE_FILE").unwrap_or_else(|_| "chain_state.bin".to_string())
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Short address of a public key: hex(SHA-256(public_key bytes)). Also the id of a validator key.
fn address_from_public_key(public_key: &[u8]) -> String {
    hex::encode(Sha256::digest(public_key))
}

/// Id of a validator block key (same hash as an address, named for readability).
fn key_id(public_key: &[u8]) -> String {
    address_from_public_key(public_key)
}

fn dev_chain_id() -> String {
    format!("{}-dev", CHAIN_ID)
}

/// Everything that identifies one chain: its id, its founder and its genesis validator key.
/// Passed explicitly to the chain (no globals), so tests and dev runs inject their own.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ChainParams {
    chain_id: String,
    /// Short founder address, already validated against the founder public key.
    founder_address: String,
    /// ML-DSA-44 block key bound to the founder's genesis stake (validated, not the founder key).
    genesis_validator_key: Vec<u8>,
}

impl ChainParams {
    fn new(chain_id: &str, founder_pubkey_hex: &str, founder_address: &str, genesis_validator_hex: &str) -> Result<Self, String> {
        validate_founder(founder_pubkey_hex, founder_address)?;
        let genesis_validator_key = validate_genesis_validator(genesis_validator_hex, founder_pubkey_hex)?;
        Ok(Self { chain_id: chain_id.to_string(), founder_address: founder_address.to_string(), genesis_validator_key })
    }

    /// The real network: CHAIN_ID + the founder and genesis validator constants.
    fn production() -> Result<Self, String> {
        Self::new(CHAIN_ID, FOUNDER_MLDSA_PUBLIC_HEX, FOUNDER_ADDRESS, GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX)
    }

    /// Dev network: founder and genesis validator from the given keys, separate chain id.
    fn dev(founder_pubkey_hex: &str, genesis_validator_hex: &str) -> Result<Self, String> {
        let pk = hex::decode(founder_pubkey_hex).map_err(|e| format!("{} is not hex: {}", DEV_FOUNDER_ENV, e))?;
        let address = address_from_public_key(&pk);
        Self::new(&dev_chain_id(), founder_pubkey_hex, &address, genesis_validator_hex)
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
    let computed = address_from_public_key(&pk);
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

/// A validator block key must be a valid 1312-byte ML-DSA-44 public key (quantum first: blocks are
/// never signed with secp256k1) and must not be a retired key.
fn validate_validator_public_key(pk: &[u8]) -> Result<(), String> {
    let want = mldsa44::public_key_bytes();
    if pk.len() != want {
        return Err(format!("validator key must be a {}-byte ML-DSA-44 public key, got {} bytes", want, pk.len()));
    }
    mldsa44::PublicKey::from_bytes(pk).map_err(|_| "validator key is not a valid ML-DSA-44 public key".to_string())?;
    if REVOKED_FOUNDER_ADDRESSES.contains(&address_from_public_key(pk).as_str()) {
        return Err("validator key is a retired key (v8 founder) and can never be used".to_string());
    }
    Ok(())
}

/// The genesis validator constant: not a placeholder, a valid validator key, and not the founder key.
fn validate_genesis_validator(pubkey_hex: &str, founder_pubkey_hex: &str) -> Result<Vec<u8>, String> {
    if pubkey_hex.starts_with(PLACEHOLDER_PREFIX) {
        return Err("the genesis validator constant is still a placeholder: generate the validator's block key with \
            `methalox_end_game validator-keygen`, put its PUBLIC key in GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX \
            (src/main.rs) and rebuild"
            .to_string());
    }
    let pk = hex::decode(pubkey_hex).map_err(|e| format!("genesis validator key is not valid hex: {}", e))?;
    validate_validator_public_key(&pk).map_err(|e| format!("genesis validator: {}", e))?;
    if hex::decode(founder_pubkey_hex).map(|f| f == pk).unwrap_or(false) {
        return Err("the genesis validator key must not be the founder key: the founder key stays offline, the \
            validator key is a separate block-signing key that lives on the node"
            .to_string());
    }
    Ok(pk)
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Startup integrity check: resolve the chain parameters or explain why the node cannot start.
/// Production = constants (must be valid, non-placeholder); the DEV env override is opt-in.
fn startup_sanity_check() -> Result<ChainParams, String> {
    match (env_nonempty(DEV_FOUNDER_ENV), env_nonempty(DEV_GENESIS_VALIDATOR_ENV)) {
        (Some(founder), Some(validator)) => {
            println!(
                "WARNING: {} / {} are set — DEV chain '{}'. Never use this on a real node.",
                DEV_FOUNDER_ENV,
                DEV_GENESIS_VALIDATOR_ENV,
                dev_chain_id()
            );
            ChainParams::dev(&founder, &validator)
        }
        (None, None) => ChainParams::production(),
        _ => Err(format!(
            "dev mode needs both {} and {} (set neither for the real network)",
            DEV_FOUNDER_ENV, DEV_GENESIS_VALIDATOR_ENV
        )),
    }
}

/// The chain id this process works on (dev chain when the dev variables are set), without
/// validating the constants. Used by offline helper commands (`validator-pop`).
fn configured_chain_id() -> String {
    if env_nonempty(DEV_FOUNDER_ENV).is_some() || env_nonempty(DEV_GENESIS_VALIDATOR_ENV).is_some() {
        dev_chain_id()
    } else {
        CHAIN_ID.to_string()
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

/// Gossipsub configuration for a chain (chain-specific protocol id). `validate_messages`: nothing
/// is forwarded before the node has validated it, and every message is reported as Accept, Ignore
/// or Reject (Reject = invalid, penalises the peer that sent it).
fn gossip_config(chain_id: &str) -> Result<gossipsub::Config, Box<dyn std::error::Error>> {
    Ok(gossipsub::ConfigBuilder::default()
        .heartbeat_interval(Duration::from_secs(5))
        .max_transmit_size(1024 * 1024)
        .validate_messages()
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
/// `from_index` = first canonical height wanted; the answer holds up to [`SYNC_BATCH`] blocks.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
enum SyncMessage {
    RequestBlocks { genesis_hash: String, from_index: u64 },
    BlocksResponse { genesis_hash: String, blocks: Vec<Block> },
}

/// Binds an ML-DSA-44 block key to the staking address. `proof_of_possession` is the block key's
/// signature over [`pop_message`] (chain id + staking address): only the holder of the block key can
/// register it, and a registration cannot be moved to another address or chain.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct ValidatorRegistration {
    public_key: Vec<u8>,
    proof_of_possession: Vec<u8>,
}

/// Transaction kinds. Variant order is part of the wire/signing format (bincode) — append only.
/// Validator registration rides inside `kind` (which the account signature covers), so the
/// transaction's top-level fields stay exactly as in v9.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
enum TransactionKind {
    /// Move `amount` of `asset` to `to`. Fee 0.1%.
    Transfer,
    /// Stake `amount` XSX (`amount` must equal the tx amount, `to` = sender, asset XSX, no fee).
    /// The first stake of an address MUST register a block key; later stakes may omit it (top-up)
    /// or carry a new one (rotation).
    Stake { amount: u64, registration: Option<ValidatorRegistration> },
    /// Replace the sender's block key (amount 0, `to` = sender). Effective from the next block.
    RotateValidatorKey { registration: ValidatorRegistration },
    /// Remove the sender's block key: its stake stays locked but stops proposing and earning
    /// (amount 0, `to` = sender). Refused if it would leave the chain without a validator.
    UnregisterValidator,
}

/// Field order is part of the wire/signing format (bincode) — do not reorder.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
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

/// A v10 block. `hash` = hex([`header_hash`]); `signature` = the proposer's ML-DSA-44 signature over
/// the 32 header-hash bytes. Transactions are committed through `tx_root`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Block {
    /// Height (genesis = 0).
    index: u64,
    /// Slot number: `(timestamp - GENESIS_TIMESTAMP) / SLOT_SECONDS`; strictly increasing.
    slot: u64,
    timestamp: u64,
    prev_hash: String,
    /// Merkle root of the transactions ([`tx_root`]).
    tx_root: String,
    /// Proposer: the staking address that owns this slot.
    validator: String,
    /// hex(SHA-256(proposer's registered ML-DSA-44 block key)).
    proposer_key_id: String,
    fees_collected: BTreeMap<String, u64>,
    transactions: Vec<Transaction>,
    hash: String,
    signature: Vec<u8>,
}

/// Two different blocks signed by the same validator for the same slot. Each block is kept without
/// its transactions (the header, and so the signature, commits to them through `tx_root`), which is
/// enough for anyone to re-verify both signatures.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct EquivocationEvidence {
    validator: String,
    slot: u64,
    first: Block,
    second: Block,
}

/// Result of the `get_stats` RPC method (v10 appends `finalized_height`).
#[derive(Serialize, Deserialize, Clone, Debug)]
struct ChainStats {
    height: u64,
    circulating: u64,
    validators: usize,
    total_stake: u64,
    chain_id: String,
    genesis_hash: String,
    finalized_height: u64,
}

/// Result of the `get_head` RPC method.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct HeadInfo {
    height: u64,
    hash: String,
    slot: u64,
    finalized_height: u64,
    finalized_hash: String,
    fork_candidates: usize,
}

/// One entry of the `get_validators` RPC method.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct ValidatorInfo {
    address: String,
    stake: u64,
    key_id: Option<String>,
    /// Has stake and a registered block key: takes part in the proposer schedule.
    eligible: bool,
}

fn len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Transaction signing message (same for ML-DSA-44 and secp256k1 wallets):
///   TX_SIGNING_DOMAIN || u64le(len(chain_id)) || chain_id || bincode(tx with `signature` = [])
/// The signature covers every field INCLUDING `public_key`, and the chain id, so a transaction
/// signed for another chain (v9, v8, the dev chain) never verifies here. secp256k1 signs
/// SHA-256(message) (raw or EIP-191 wrapped); ML-DSA-44 signs `message` directly.
fn tx_signing_message(chain_id: &str, tx: &Transaction) -> Result<Vec<u8>, String> {
    let mut tx_for_signing = tx.clone();
    tx_for_signing.signature = Vec::new();
    let body = bincode::serialize(&tx_for_signing).map_err(|_| "Serialization failed".to_string())?;
    let mut message = TX_SIGNING_DOMAIN.to_vec();
    len_prefixed(&mut message, chain_id.as_bytes());
    message.extend_from_slice(&body);
    Ok(message)
}

/// What a validator block key signs to prove possession when it is registered for `address`.
fn pop_message(chain_id: &str, address: &str) -> Vec<u8> {
    let mut message = VALIDATOR_POP_DOMAIN.to_vec();
    len_prefixed(&mut message, chain_id.as_bytes());
    len_prefixed(&mut message, address.as_bytes());
    message
}

/// Merkle root of the transactions: leaves H(0x00 || bincode(tx)), inner nodes H(0x01 || l || r),
/// an odd last node is promoted unchanged (no duplication, so no CVE-2012-2459-style ambiguity).
/// Empty list: H("").
fn tx_root(txs: &[Transaction]) -> String {
    let mut level: Vec<[u8; 32]> = txs
        .iter()
        .map(|tx| {
            let mut h = Sha256::new();
            h.update([MERKLE_LEAF]);
            h.update(bincode::serialize(tx).expect("transaction serialization cannot fail"));
            h.finalize().into()
        })
        .collect();
    if level.is_empty() {
        return hex::encode(Sha256::digest([]));
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => {
                    let mut h = Sha256::new();
                    h.update([MERKLE_NODE]);
                    h.update(l);
                    h.update(r);
                    h.finalize().into()
                }
                [single] => *single,
                _ => unreachable!("chunks(2) yields 1 or 2 items"),
            })
            .collect();
    }
    hex::encode(level[0])
}

/// The signed part of a block header (everything except the transactions themselves, which are
/// committed through `tx_root`, and except `hash` / `signature`).
#[derive(Serialize)]
struct HeaderPreimage<'a> {
    chain_id: &'a str,
    index: u64,
    slot: u64,
    timestamp: u64,
    prev_hash: &'a str,
    tx_root: &'a str,
    fees_collected: &'a BTreeMap<String, u64>,
    validator: &'a str,
    proposer_key_id: &'a str,
}

/// Header hash = SHA-256(BLOCK_HEADER_DOMAIN || bincode(HeaderPreimage)). The block hash is its hex;
/// the proposer signs these 32 bytes with its ML-DSA-44 block key.
fn header_hash(chain_id: &str, block: &Block) -> [u8; 32] {
    let preimage = HeaderPreimage {
        chain_id,
        index: block.index,
        slot: block.slot,
        timestamp: block.timestamp,
        prev_hash: &block.prev_hash,
        tx_root: &block.tx_root,
        fees_collected: &block.fees_collected,
        validator: &block.validator,
        proposer_key_id: &block.proposer_key_id,
    };
    let mut h = Sha256::new();
    h.update(BLOCK_HEADER_DOMAIN);
    h.update(bincode::serialize(&preimage).expect("header serialization cannot fail"));
    h.finalize().into()
}

/// First second of `slot`, or None on overflow.
fn slot_start(slot: u64) -> Option<u64> {
    slot.checked_mul(SLOT_SECONDS).and_then(|s| s.checked_add(GENESIS_TIMESTAMP))
}

/// Slot containing unix time `now` (None before genesis).
fn slot_at(now: u64) -> Option<u64> {
    now.checked_sub(GENESIS_TIMESTAMP).map(|d| d / SLOT_SECONDS)
}

/// Fee for one transaction: 0.1% (TX_FEE_BPS) of the amount for transfers, none otherwise.
/// Computed in u128 so huge amounts cannot overflow.
fn tx_fee(tx: &Transaction) -> u64 {
    match tx.kind {
        TransactionKind::Transfer => ((tx.amount as u128 * TX_FEE_BPS as u128) / 10_000u128) as u64,
        _ => 0,
    }
}

/// Per-asset total of the fees of all transactions in a block (only non-zero entries).
fn compute_block_fees(txs: &[Transaction]) -> BTreeMap<String, u64> {
    let mut fees: BTreeMap<String, u64> = BTreeMap::new();
    for tx in txs {
        let fee = tx_fee(tx);
        if fee > 0 {
            let e = fees.entry(tx.asset.clone()).or_insert(0);
            *e = e.saturating_add(fee);
        }
    }
    fees
}

/// Account and validator state after some block. Pure data + deterministic rules; ordered maps so
/// every node iterates (and serialises) it identically.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
struct Ledger {
    /// address -> asset -> (balance, last used nonce)
    balances: BTreeMap<String, BTreeMap<String, (u64, u64)>>,
    xsx_circulating: u64,
    /// address -> staked XSX (locked; there is no unstake yet)
    staked: BTreeMap<String, u64>,
    /// address -> registered ML-DSA-44 block key
    validator_keys: BTreeMap<String, Vec<u8>>,
}

impl Ledger {
    /// Genesis state: the founder's allocation and stake, operated by the genesis validator key.
    fn genesis(params: &ChainParams) -> Self {
        let founder = params.founder_address.clone();
        let mut l = Ledger { xsx_circulating: GENESIS_FOUNDER_BALANCE, ..Default::default() };
        l.balances
            .entry(founder.clone())
            .or_default()
            .insert(NATIVE_ASSET.to_string(), (GENESIS_FOUNDER_BALANCE, 0));
        l.staked.insert(founder.clone(), GENESIS_FOUNDER_STAKE);
        l.validator_keys.insert(founder, params.genesis_validator_key.clone());
        l
    }

    /// (balance, last used nonce) of `address` for `asset`; (0, 0) when unknown.
    fn account(&self, address: &str, asset: &str) -> (u64, u64) {
        self.balances.get(address).and_then(|m| m.get(asset)).copied().unwrap_or((0, 0))
    }

    fn account_mut(&mut self, address: &str, asset: &str) -> &mut (u64, u64) {
        self.balances
            .entry(address.to_string())
            .or_default()
            .entry(asset.to_string())
            .or_insert((0, 0))
    }

    fn stake_of(&self, address: &str) -> u64 {
        self.staked.get(address).copied().unwrap_or(0)
    }

    /// Validators in the proposer schedule: stake > 0 AND a registered block key, address order.
    fn eligible_validators(&self) -> Vec<(&str, u64)> {
        self.validator_keys
            .keys()
            .filter_map(|a| match self.stake_of(a) {
                0 => None,
                s => Some((a.as_str(), s)),
            })
            .collect()
    }

    fn total_eligible_stake(&self) -> u128 {
        self.eligible_validators().iter().map(|(_, s)| *s as u128).sum()
    }

    /// Address a block key is registered to.
    fn key_owner(&self, public_key: &[u8]) -> Option<&str> {
        self.validator_keys.iter().find(|(_, k)| k.as_slice() == public_key).map(|(a, _)| a.as_str())
    }

    /// The single eligible proposer of `slot` (stake-weighted, deterministic):
    ///   r = u128(SHA-256(domain || chain id || genesis hash || slot)[0..16]) mod total eligible stake,
    /// then walk the eligible validators in address order until the cumulative stake exceeds r.
    /// The seed does not depend on any block content, so a proposer cannot grind the schedule by
    /// re-shuffling its block; the stake weights come from the parent block's state.
    fn slot_leader(&self, chain_id: &str, genesis_hash: &str, slot: u64) -> Option<String> {
        let eligible = self.eligible_validators();
        let total: u128 = eligible.iter().map(|(_, s)| *s as u128).sum();
        if total == 0 {
            return None;
        }
        let mut seed = PROPOSER_SCHEDULE_DOMAIN.to_vec();
        len_prefixed(&mut seed, chain_id.as_bytes());
        len_prefixed(&mut seed, genesis_hash.as_bytes());
        seed.extend_from_slice(&slot.to_le_bytes());
        let digest = Sha256::digest(&seed);
        let r = u128::from_be_bytes(digest[0..16].try_into().expect("16 bytes")) % total;
        let mut cumulative = 0u128;
        for (address, stake) in eligible {
            cumulative += stake as u128;
            if r < cumulative {
                return Some(address.to_string());
            }
        }
        None
    }

    /// A registration must carry a valid ML-DSA-44 key not owned by another address, with a valid
    /// proof of possession for `address` on `chain_id`.
    fn check_registration(&self, chain_id: &str, address: &str, r: &ValidatorRegistration) -> Result<(), String> {
        validate_validator_public_key(&r.public_key)?;
        if let Some(owner) = self.key_owner(&r.public_key) {
            if owner != address {
                return Err("validator key is already registered to another address".to_string());
            }
        }
        sigverify::verify_mldsa44(&r.public_key, &r.proof_of_possession, &pop_message(chain_id, address))
            .map_err(|_| "invalid validator proof of possession".to_string())
    }

    /// Full consensus validation of one transaction against this state.
    fn validate_tx(&self, chain_id: &str, tx: &Transaction) -> Result<(), String> {
        // 1. The sender address must be the hash of the supplied public key.
        if tx.public_key.is_empty() {
            return Err("Missing public key".to_string());
        }
        if address_from_public_key(&tx.public_key) != tx.from {
            return Err("Address does not match SHA-256 of public key".to_string());
        }

        // 2. Signature over the chain-bound canonical message (see `tx_signing_message`).
        let message = tx_signing_message(chain_id, tx)?;
        sigverify::verify(&tx.public_key, &tx.signature, &message)?;

        // 3. Kind-specific rules. Validator operations act on the sender's own XSX account.
        let own_xsx = || -> Result<(), String> {
            if tx.to != tx.from || tx.asset != NATIVE_ASSET {
                return Err("validator transactions must be sent to the sender's own address in XSX".to_string());
            }
            Ok(())
        };
        match &tx.kind {
            TransactionKind::Transfer => {}
            TransactionKind::Stake { amount, registration } => {
                own_xsx()?;
                if *amount != tx.amount {
                    return Err("Stake amount must equal transaction amount".to_string());
                }
                if *amount == 0 {
                    return Err("Stake amount must be greater than zero".to_string());
                }
                match registration {
                    Some(r) => self.check_registration(chain_id, &tx.from, r)?,
                    None if !self.validator_keys.contains_key(&tx.from) => {
                        return Err("the first stake of an address must register an ML-DSA-44 validator key".to_string())
                    }
                    None => {}
                }
            }
            TransactionKind::RotateValidatorKey { registration } => {
                own_xsx()?;
                if tx.amount != 0 {
                    return Err("key rotation must have amount 0".to_string());
                }
                let current = self
                    .validator_keys
                    .get(&tx.from)
                    .ok_or_else(|| "no validator key registered for this address".to_string())?;
                if *current == registration.public_key {
                    return Err("new validator key equals the registered one".to_string());
                }
                self.check_registration(chain_id, &tx.from, registration)?;
            }
            TransactionKind::UnregisterValidator => {
                own_xsx()?;
                if tx.amount != 0 {
                    return Err("unregistration must have amount 0".to_string());
                }
                if !self.validator_keys.contains_key(&tx.from) {
                    return Err("no validator key registered for this address".to_string());
                }
                if self.total_eligible_stake() <= self.stake_of(&tx.from) as u128 {
                    return Err("cannot unregister the last validator: the chain would halt".to_string());
                }
            }
        }

        // 4. Replay protection: the nonce must be exactly the next one for (from, asset).
        let (balance, last_nonce) = self.account(&tx.from, &tx.asset);
        if tx.nonce != last_nonce.wrapping_add(1) {
            return Err("Invalid nonce".to_string());
        }
        let total = tx.amount.checked_add(tx_fee(tx)).ok_or_else(|| "Amount overflow".to_string())?;
        if balance < total {
            return Err("Insufficient balance".to_string());
        }
        Ok(())
    }

    /// Apply a transaction that `validate_tx` accepted against this very state.
    fn apply_tx(&mut self, tx: &Transaction) {
        let fee = tx_fee(tx);
        let sender = self.account_mut(&tx.from, &tx.asset);
        sender.0 -= tx.amount + fee;
        sender.1 += 1;
        match &tx.kind {
            TransactionKind::Transfer => self.account_mut(&tx.to, &tx.asset).0 += tx.amount,
            TransactionKind::Stake { amount, registration } => {
                *self.staked.entry(tx.from.clone()).or_insert(0) += *amount;
                if let Some(r) = registration {
                    self.validator_keys.insert(tx.from.clone(), r.public_key.clone());
                }
            }
            TransactionKind::RotateValidatorKey { registration } => {
                self.validator_keys.insert(tx.from.clone(), registration.public_key.clone());
            }
            TransactionKind::UnregisterValidator => {
                self.validator_keys.remove(&tx.from);
            }
        }
    }

    /// Split the fees of a block: half to the proposer; the other half is the founder's cut
    /// (for XSX 1% of that cut is burned).
    fn distribute_fees(&mut self, fees: &BTreeMap<String, u64>, proposer: &str, founder: &str) {
        for (asset, total_fee) in fees {
            let proposer_share = total_fee / 2;
            let founder_rake = total_fee - proposer_share;
            self.account_mut(proposer, asset).0 += proposer_share;
            let founder_keep = if asset == NATIVE_ASSET {
                let burn_amount = founder_rake / 100; // 1% integer burn
                self.xsx_circulating = self.xsx_circulating.saturating_sub(burn_amount);
                founder_rake - burn_amount
            } else {
                founder_rake
            };
            self.account_mut(founder, asset).0 += founder_keep;
        }
    }

    /// Tail emission, shared by stake among the *eligible* validators. Circulating supply grows by
    /// exactly what was credited (integer remainders are not minted).
    fn distribute_tail_reward(&mut self) {
        let eligible: Vec<(String, u64)> = self.eligible_validators().into_iter().map(|(a, s)| (a.to_string(), s)).collect();
        let total_stake: u128 = eligible.iter().map(|(_, s)| *s as u128).sum();
        if total_stake == 0 {
            return;
        }
        let shortfall = SUPPLY_CAP.saturating_sub(self.xsx_circulating);
        let reward = (BASE_TAIL_REWARD + shortfall / CAP_TO_MINT_RATIO).min(shortfall);
        let mut minted = 0u64;
        for (address, stake) in eligible {
            let share = ((reward as u128 * stake as u128) / total_stake) as u64;
            if share > 0 {
                self.account_mut(&address, NATIVE_ASSET).0 += share;
                minted += share;
            }
        }
        self.xsx_circulating += minted;
    }

    /// State after `block`, validating every transaction against the running state (so the order
    /// inside the block matters, exactly as when it was built) and the declared fees. The header
    /// (signature, proposer, slot) is checked separately by `MethaloxChain::check_header`.
    fn apply_block(&self, params: &ChainParams, block: &Block) -> Result<Ledger, String> {
        let mut next = self.clone();
        let mut seen: HashSet<(&str, &str)> = HashSet::new();
        for tx in &block.transactions {
            if !seen.insert((tx.from.as_str(), tx.asset.as_str())) {
                return Err("more than one tx from the same sender and asset".to_string());
            }
            next.validate_tx(&params.chain_id, tx).map_err(|e| format!("invalid transaction ({})", e))?;
            next.apply_tx(tx);
        }
        let expected = compute_block_fees(&block.transactions);
        if expected != block.fees_collected {
            return Err(format!("fees_collected {:?} != expected {:?}", block.fees_collected, expected));
        }
        next.distribute_fees(&expected, &block.validator, &params.founder_address);
        next.distribute_tail_reward();
        Ok(next)
    }
}

/// Persistent "highest slot signed" record (slashing protection): a validator never signs two
/// blocks for the same slot, even across restarts. Written and fsynced BEFORE the signature leaves
/// the process; if it cannot be written, the node does not sign.
struct SigningGuard {
    path: Option<PathBuf>,
    last_slot: Option<u64>,
}

impl SigningGuard {
    #[cfg(test)]
    fn in_memory() -> Self {
        Self { path: None, last_slot: None }
    }

    fn load(path: PathBuf) -> Result<Self, String> {
        let last_slot = match fs::read_to_string(&path) {
            Ok(s) => Some(
                s.trim()
                    .parse::<u64>()
                    .map_err(|_| format!("signing guard {} is corrupt; inspect it before restarting", path.display()))?,
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("cannot read signing guard {}: {}", path.display(), e)),
        };
        Ok(Self { path: Some(path), last_slot })
    }

    /// Reserve `slot` for signing. False if a block for this or a later slot was already signed,
    /// or if the reservation could not be persisted.
    fn permit(&mut self, slot: u64) -> bool {
        if self.last_slot.map_or(false, |last| slot <= last) {
            return false;
        }
        if let Some(path) = &self.path {
            let tmp = {
                let mut t = path.as_os_str().to_owned();
                t.push(".tmp");
                PathBuf::from(t)
            };
            let written = (|| -> std::io::Result<()> {
                let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
                f.write_all(slot.to_string().as_bytes())?;
                f.sync_all()?;
                fs::rename(&tmp, path)
            })();
            if let Err(e) = written {
                println!("NOT signing slot {}: cannot persist signing guard {}: {}", slot, path.display(), e);
                return false;
            }
        }
        self.last_slot = Some(slot);
        true
    }
}

/// The node's ML-DSA-44 block-signing key (never the founder key).
struct ValidatorSigner {
    secret: mldsa44::SecretKey,
    public_key: Vec<u8>,
    guard: SigningGuard,
}

impl ValidatorSigner {
    /// Build from raw key bytes; proves the pair matches by a sign/verify round trip.
    fn from_bytes(public_key: &[u8], secret_key: &[u8], guard: SigningGuard) -> Result<Self, String> {
        validate_validator_public_key(public_key)?;
        let secret = mldsa44::SecretKey::from_bytes(secret_key).map_err(|_| "invalid ML-DSA-44 secret key".to_string())?;
        let probe = b"methalox validator key self-test";
        let sig = mldsa44::detached_sign(probe, &secret);
        sigverify::verify_mldsa44(public_key, sig.as_bytes(), probe)
            .map_err(|_| "validator secret key does not match its public key".to_string())?;
        Ok(Self { secret, public_key: public_key.to_vec(), guard })
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        mldsa44::detached_sign(message, &self.secret).as_bytes().to_vec()
    }

    /// Proof of possession for registering this key to `address` on `chain_id`.
    fn proof_of_possession(&self, chain_id: &str, address: &str) -> Vec<u8> {
        self.sign(&pop_message(chain_id, address))
    }
}

fn default_validator_key_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".methalox").join("validator.key"))
}

/// Path of the public-key sidecar written next to a key file.
fn validator_pub_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".pub");
    PathBuf::from(p)
}

/// Path of the signing guard kept next to a key file.
fn validator_guard_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".last-slot");
    PathBuf::from(p)
}

/// Key files must never end up in a repository: refuse paths inside a git work tree.
fn inside_git_repo(path: &Path) -> bool {
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let dir = fs::canonicalize(&dir).unwrap_or(dir);
    dir.ancestors().any(|d| d.join(".git").exists())
}

/// `validator-keygen`: create a new ML-DSA-44 block key at `path` (mode 0600, parent 0700), never
/// overwriting, never inside a git repository. Writes `<path>.pub` (public key hex). Returns the
/// public key.
fn generate_validator_key_file(path: &Path) -> Result<Vec<u8>, String> {
    if path.exists() {
        return Err(format!("{} already exists; refusing to overwrite a validator key", path.display()));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("cannot create {}: {}", parent.display(), e))?;
    }
    if inside_git_repo(path) {
        return Err(format!("{} is inside a git repository; keep validator keys outside every repository", path.display()));
    }
    let (pk, sk) = mldsa44::keypair();
    let mut content = VALIDATOR_KEY_MAGIC.to_vec();
    content.extend_from_slice(sk.as_bytes());
    content.extend_from_slice(pk.as_bytes());
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {}: {}", path.display(), e))?;
    f.write_all(&content).and_then(|_| f.sync_all()).map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
    fs::write(validator_pub_path(path), format!("{}\n", hex::encode(pk.as_bytes())))
        .map_err(|e| format!("cannot write the public key file: {}", e))?;
    Ok(pk.as_bytes().to_vec())
}

/// Load a validator key file written by `validator-keygen`. Refused unless it is private (no group
/// or other permission bits) and outside every git repository.
fn load_validator_key(path: &Path) -> Result<ValidatorSigner, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot read validator key {}: {}", path.display(), e))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "validator key {} is readable by other users (mode {:o}); run: chmod 600 {}",
            path.display(),
            meta.permissions().mode() & 0o777,
            path.display()
        ));
    }
    if inside_git_repo(path) {
        return Err(format!("validator key {} is inside a git repository; move it outside every repository", path.display()));
    }
    let data = fs::read(path).map_err(|e| format!("cannot read validator key {}: {}", path.display(), e))?;
    let (sk_len, pk_len) = (mldsa44::secret_key_bytes(), mldsa44::public_key_bytes());
    let body = data
        .strip_prefix(VALIDATOR_KEY_MAGIC)
        .filter(|b| b.len() == sk_len + pk_len)
        .ok_or_else(|| format!("{} is not a methalox validator key file", path.display()))?;
    ValidatorSigner::from_bytes(&body[sk_len..], &body[..sk_len], SigningGuard::load(validator_guard_path(path))?)
}

/// Why a block was rejected (all of these penalise the peer that sent it).
#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockError {
    /// Index/prev_hash do not follow the parent.
    BadLink,
    /// `hash` is not the header hash of this block on this chain.
    BadHash,
    /// No signature.
    Unsigned,
    /// Signature does not verify with the proposer's registered key.
    BadSignature,
    /// Proposer has no registered key or no stake at the parent block.
    UnregisteredProposer,
    /// `proposer_key_id` is not the proposer's registered key.
    WrongProposerKey,
    /// Proposer is not the leader of the block's slot.
    OutOfTurn,
    /// Slot not after the parent's slot (or overflowing).
    BadSlot,
    /// Timestamp outside the block's slot.
    BadTimestamp,
    /// Transactions do not match `tx_root`.
    BadTxRoot,
    /// A transaction or the fee accounting is invalid.
    InvalidBody(String),
    /// Someone sent a genesis block.
    Genesis,
}

/// What importing a block did.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ImportOutcome {
    /// Valid and now the canonical head (`reorg_depth` canonical blocks were replaced).
    NewHead { reorg_depth: u64 },
    /// Valid, kept as a fork candidate; the canonical head did not change to it.
    StoredFork,
    /// Valid, but its validator already signed another block for this slot: evidence recorded,
    /// both blocks weigh nothing in fork choice.
    Equivocation,
    /// Already known.
    Duplicate,
    /// Parent unknown (we are behind or on another fork): ask for blocks.
    Orphan,
    /// At or below the finality checkpoint: would need a reorg deeper than FINALITY_DEPTH.
    BelowFinality,
    /// Slot starts too far in the future; may become valid later.
    FromFuture,
    /// Too many fork candidates already.
    ForkStoreFull,
    /// Invalid.
    Rejected(BlockError),
}

/// Gossip validation result (mapped to libp2p's `MessageAcceptance`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Valid: forward it.
    Accept,
    /// Not invalid but not useful: drop without penalty.
    Ignore,
    /// Invalid: drop and penalise the sender.
    Reject,
}

impl ImportOutcome {
    fn verdict(&self) -> Verdict {
        match self {
            // Equivocating blocks are validly signed: forwarding them spreads the evidence, so
            // every node discounts both blocks the same way.
            ImportOutcome::NewHead { .. } | ImportOutcome::StoredFork | ImportOutcome::Equivocation => Verdict::Accept,
            ImportOutcome::Duplicate
            | ImportOutcome::Orphan
            | ImportOutcome::BelowFinality
            | ImportOutcome::FromFuture
            | ImportOutcome::ForkStoreFull => Verdict::Ignore,
            ImportOutcome::Rejected(_) => Verdict::Reject,
        }
    }
}

impl From<Verdict> for MessageAcceptance {
    fn from(v: Verdict) -> Self {
        match v {
            Verdict::Accept => MessageAcceptance::Accept,
            Verdict::Ignore => MessageAcceptance::Ignore,
            Verdict::Reject => MessageAcceptance::Reject,
        }
    }
}

/// Counts hard rejections per peer; a peer reaching the threshold is banned.
struct PeerPenalties<K> {
    strikes: HashMap<K, u32>,
    threshold: u32,
}

impl<K: Hash + Eq + Clone> PeerPenalties<K> {
    fn new(threshold: u32) -> Self {
        Self { strikes: HashMap::new(), threshold }
    }

    /// Record one offence; true exactly when the peer reaches the ban threshold.
    fn strike(&mut self, peer: &K) -> bool {
        let n = self.strikes.entry(peer.clone()).or_insert(0);
        *n += 1;
        *n == self.threshold
    }

    fn is_banned(&self, peer: &K) -> bool {
        self.strikes.get(peer).map_or(false, |n| *n >= self.threshold)
    }
}

/// On-disk state (after [`STATE_MAGIC`]). Only the canonical chain, the post-states of the blocks
/// above the finality checkpoint (so forks can still be evaluated after a restart), the pool and
/// the equivocation evidence are kept; fork candidates are re-learned from peers.
#[derive(Serialize, Deserialize)]
struct StateFile {
    chain_id: String,
    genesis_hash: String,
    blocks: Vec<Block>,
    window_states: Vec<(String, Ledger)>,
    tx_pool: Vec<Transaction>,
    equivocations: Vec<EquivocationEvidence>,
}

/// The chain: a block tree above the finality checkpoint, the canonical branch through it, and the
/// ledger state after every non-final block.
struct MethaloxChain {
    params: ChainParams,
    /// Canonical chain, `blocks[h].index == h`.
    blocks: Vec<Block>,
    /// Post-state of every known block from the checkpoint up (canonical and fork candidates).
    states: HashMap<String, Ledger>,
    /// Valid, non-canonical blocks above the checkpoint.
    side_blocks: HashMap<String, Block>,
    /// (validator, slot) -> first block hash seen signed by it for that slot.
    signed_slots: HashMap<(String, u64), String>,
    /// Hashes of blocks that are part of an equivocation (weigh 0 in fork choice).
    equivocating: HashSet<String>,
    equivocations: Vec<EquivocationEvidence>,
    tx_pool: Vec<Transaction>,
    /// This node's block key, if it is a validator node.
    signer: Option<ValidatorSigner>,
    /// Where `save_to_disk` writes; `None` = in-memory only (tests).
    state_path: Option<String>,
}

/// The deterministic genesis block of `params`; its hash commits to the chain id, the founder
/// address and the genesis validator key. Not signed: it is defined by the constants.
fn genesis_block(params: &ChainParams) -> Block {
    let mut genesis = Block {
        index: 0,
        slot: 0,
        timestamp: GENESIS_TIMESTAMP,
        // The genesis "previous hash" is the chain id.
        prev_hash: params.chain_id.clone(),
        tx_root: tx_root(&[]),
        validator: params.founder_address.clone(),
        proposer_key_id: key_id(&params.genesis_validator_key),
        fees_collected: BTreeMap::new(),
        transactions: vec![],
        hash: String::new(),
        signature: vec![],
    };
    genesis.hash = hex::encode(header_hash(&params.chain_id, &genesis));
    genesis
}

impl MethaloxChain {
    /// Fresh chain at genesis — every fresh node of a chain gets the exact same genesis.
    fn new(params: ChainParams, signer: Option<ValidatorSigner>) -> Self {
        let genesis = genesis_block(&params);
        let mut states = HashMap::new();
        states.insert(genesis.hash.clone(), Ledger::genesis(&params));
        Self {
            params,
            blocks: vec![genesis],
            states,
            side_blocks: HashMap::new(),
            signed_slots: HashMap::new(),
            equivocating: HashSet::new(),
            equivocations: Vec::new(),
            tx_pool: Vec::new(),
            signer,
            state_path: Some(state_file_path()),
        }
    }

    /// Disable persistence (unit tests must never touch `chain_state.bin`).
    #[cfg(test)]
    fn in_memory(mut self) -> Self {
        self.state_path = None;
        self
    }

    fn genesis_hash(&self) -> &str {
        &self.blocks[0].hash
    }

    fn tip(&self) -> &Block {
        self.blocks.last().expect("the chain always has a genesis block")
    }

    /// State after the canonical tip.
    fn ledger(&self) -> &Ledger {
        self.states.get(&self.tip().hash).expect("the tip always has a state")
    }

    #[cfg(test)]
    fn ledger_mut(&mut self) -> &mut Ledger {
        let tip = self.tip().hash.clone();
        self.states.get_mut(&tip).expect("the tip always has a state")
    }

    /// Height of the finality checkpoint: nothing at or below it can be replaced.
    fn finalized_height(&self) -> u64 {
        self.tip().index.saturating_sub(FINALITY_DEPTH)
    }

    /// Height of a canonical block above (or at) the checkpoint.
    fn canonical_index(&self, hash: &str) -> Option<u64> {
        let fin = self.finalized_height() as usize;
        self.blocks[fin..].iter().rev().find(|b| b.hash == hash).map(|b| b.index)
    }

    /// A known block at or above the checkpoint (canonical or fork candidate).
    fn block_by_hash(&self, hash: &str) -> Option<&Block> {
        self.side_blocks
            .get(hash)
            .or_else(|| self.canonical_index(hash).map(|i| &self.blocks[i as usize]))
    }

    /// Header rules of `b` as a child of `parent` (whose post-state is `parent_state`).
    fn check_header(&self, parent_state: &Ledger, parent: &Block, b: &Block, now: u64) -> Result<(), ImportOutcome> {
        let reject = |e: BlockError| Err(ImportOutcome::Rejected(e));
        if b.index != parent.index + 1 || b.prev_hash != parent.hash {
            return reject(BlockError::BadLink);
        }
        let digest = header_hash(&self.params.chain_id, b);
        if hex::encode(digest) != b.hash {
            return reject(BlockError::BadHash);
        }
        if b.signature.is_empty() {
            return reject(BlockError::Unsigned);
        }
        let start = match slot_start(b.slot) {
            Some(s) if b.slot > parent.slot => s,
            _ => return reject(BlockError::BadSlot),
        };
        if b.timestamp < start || b.timestamp - start >= SLOT_SECONDS {
            return reject(BlockError::BadTimestamp);
        }
        if start > now.saturating_add(MAX_FUTURE_DRIFT_SECS) {
            return Err(ImportOutcome::FromFuture);
        }
        let key = match parent_state.validator_keys.get(&b.validator) {
            Some(k) if parent_state.stake_of(&b.validator) > 0 => k,
            _ => return reject(BlockError::UnregisteredProposer),
        };
        if key_id(key) != b.proposer_key_id {
            return reject(BlockError::WrongProposerKey);
        }
        if parent_state.slot_leader(&self.params.chain_id, self.genesis_hash(), b.slot).as_deref() != Some(b.validator.as_str()) {
            return reject(BlockError::OutOfTurn);
        }
        if b.signature.len() != mldsa44::signature_bytes() || sigverify::verify_mldsa44(key, &b.signature, &digest).is_err() {
            return reject(BlockError::BadSignature);
        }
        if tx_root(&b.transactions) != b.tx_root {
            return reject(BlockError::BadTxRoot);
        }
        Ok(())
    }

    /// Validate a block against its parent, store it and run fork choice. The single entry point
    /// for blocks from gossip, from sync and from this node's own producer.
    fn import_block(&mut self, block: Block, now: u64) -> ImportOutcome {
        if self.states.contains_key(&block.hash) {
            return ImportOutcome::Duplicate;
        }
        if block.index == 0 {
            return ImportOutcome::Rejected(BlockError::Genesis);
        }
        if block.index <= self.finalized_height() {
            return ImportOutcome::BelowFinality;
        }
        // Every block from the checkpoint up has a state; a parent without one is unknown to us.
        let (parent, parent_state) = match (self.block_by_hash(&block.prev_hash), self.states.get(&block.prev_hash)) {
            (Some(p), Some(s)) => (p, s),
            _ => return ImportOutcome::Orphan,
        };
        if let Err(outcome) = self.check_header(parent_state, parent, &block, now) {
            return outcome;
        }
        let post = match parent_state.apply_block(&self.params, &block) {
            Ok(state) => state,
            Err(e) => return ImportOutcome::Rejected(BlockError::InvalidBody(e)),
        };
        if self.side_blocks.len() >= MAX_SIDE_BLOCKS && block.prev_hash != self.tip().hash {
            return ImportOutcome::ForkStoreFull;
        }

        // Equivocation: the same validator signed another block for this slot.
        let slot_key = (block.validator.clone(), block.slot);
        let equivocation = match self.signed_slots.get(&slot_key).cloned() {
            Some(first) => {
                let strip = |b: &Block| Block { transactions: vec![], ..b.clone() };
                if let Some(first_block) = self.block_by_hash(&first).map(strip) {
                    self.equivocations.push(EquivocationEvidence {
                        validator: block.validator.clone(),
                        slot: block.slot,
                        first: first_block,
                        second: strip(&block),
                    });
                }
                println!(
                    "EQUIVOCATION: validator {} signed two blocks for slot {} ({} and {}); both weigh 0 in fork choice",
                    block.validator, block.slot, first, block.hash
                );
                self.equivocating.insert(first);
                self.equivocating.insert(block.hash.clone());
                true
            }
            None => {
                self.signed_slots.insert(slot_key, block.hash.clone());
                false
            }
        };

        let hash = block.hash.clone();
        self.states.insert(hash.clone(), post);
        self.side_blocks.insert(hash.clone(), block);
        let head = self.best_head();
        let reorg_depth = if head != self.tip().hash { self.set_head(&head) } else { 0 };
        self.prune();
        if head == hash {
            ImportOutcome::NewHead { reorg_depth }
        } else if equivocation {
            ImportOutcome::Equivocation
        } else {
            ImportOutcome::StoredFork
        }
    }

    /// Fork choice. Among all known blocks from the checkpoint up, the head is the one with the
    /// highest chain weight, where the weight of a block is its parent's weight + 1, or + 0 if the
    /// block is part of an equivocation. Every block needs its slot leader's signature, so weight =
    /// number of (non-equivocating) slots won = stake-weighted participation. Ties: earlier tip
    /// slot wins (the block that was on time), then the lower tip hash. Fully deterministic: nodes
    /// that know the same blocks pick the same head regardless of arrival order.
    fn best_head(&self) -> String {
        let fin = self.finalized_height() as usize;
        let base = &self.blocks[fin];
        let mut weight: HashMap<&str, u64> = HashMap::new();
        weight.insert(base.hash.as_str(), base.index);
        let mut candidates: Vec<&Block> = self.blocks[fin + 1..].iter().chain(self.side_blocks.values()).collect();
        candidates.sort_by_key(|b| b.index);
        let mut best = (base.index, Reverse(base.slot), Reverse(base.hash.as_str()));
        for b in candidates {
            let Some(&parent_weight) = weight.get(b.prev_hash.as_str()) else { continue };
            let w = parent_weight + u64::from(!self.equivocating.contains(&b.hash));
            weight.insert(b.hash.as_str(), w);
            let key = (w, Reverse(b.slot), Reverse(b.hash.as_str()));
            if key > best {
                best = key;
            }
        }
        (best.2).0.to_string()
    }

    /// Make `head` canonical. Returns how many canonical blocks were replaced (reorg depth).
    /// `head` always descends from a canonical block at or above the checkpoint, so the depth is
    /// at most FINALITY_DEPTH. Transactions of replaced blocks go back to the pool.
    fn set_head(&mut self, head: &str) -> u64 {
        let mut branch = Vec::new();
        let mut cursor = head.to_string();
        while let Some(b) = self.side_blocks.get(&cursor) {
            branch.push(cursor.clone());
            cursor = b.prev_hash.clone();
        }
        let fork_index = match self.canonical_index(&cursor) {
            Some(i) if i >= self.finalized_height() => i,
            _ => {
                println!("Refusing head {}: it does not descend from the finality checkpoint", head);
                return 0;
            }
        };
        let replaced = self.blocks.split_off(fork_index as usize + 1);
        let depth = replaced.len() as u64;
        for h in branch.iter().rev() {
            let b = self.side_blocks.remove(h).expect("branch blocks are side blocks");
            self.blocks.push(b);
        }
        let mut returned = Vec::new();
        for b in replaced {
            returned.extend(b.transactions.iter().cloned());
            self.side_blocks.insert(b.hash.clone(), b);
        }
        self.prune_pool();
        for tx in returned {
            let _ = self.add_to_pool(tx);
        }
        if depth > 0 {
            println!("REORG: replaced {} block(s) above #{}; new head #{} {}", depth, fork_index, self.tip().index, head);
        }
        depth
    }

    /// Forget everything below the checkpoint except the canonical chain itself.
    fn prune(&mut self) {
        let fin = self.finalized_height() as usize;
        let mut keep: HashSet<String> = self.blocks[fin..].iter().map(|b| b.hash.clone()).collect();
        let mut side: Vec<(u64, String, String)> =
            self.side_blocks.values().map(|b| (b.index, b.hash.clone(), b.prev_hash.clone())).collect();
        side.sort();
        for (index, hash, prev) in side {
            if index as usize > fin && keep.contains(&prev) {
                keep.insert(hash);
            }
        }
        self.side_blocks.retain(|h, _| keep.contains(h));
        self.states.retain(|h, _| keep.contains(h));
        self.equivocating.retain(|h| keep.contains(h));
        let fin_slot = self.blocks[fin].slot;
        self.signed_slots.retain(|(_, slot), _| *slot > fin_slot);
        if self.equivocations.len() > MAX_EVIDENCE {
            let excess = self.equivocations.len() - MAX_EVIDENCE;
            self.equivocations.drain(..excess);
        }
    }

    /// Build and sign the block for slot(`now`) if this node's key is registered and is that slot's
    /// leader. Transactions are taken from the pool in order, each validated against the running state.
    fn produce_block(&mut self, now: u64) -> Option<Block> {
        let slot = slot_at(now)?;
        let block = {
            let tip = self.tip();
            if slot <= tip.slot {
                return None;
            }
            let signer = self.signer.as_ref()?;
            let ledger = self.ledger();
            let me = ledger.key_owner(&signer.public_key)?.to_string();
            if ledger.slot_leader(&self.params.chain_id, self.genesis_hash(), slot)? != me {
                return None;
            }
            let mut scratch = ledger.clone();
            let mut seen: HashSet<(String, String)> = HashSet::new();
            let mut txs = Vec::new();
            for tx in &self.tx_pool {
                let key = (tx.from.clone(), tx.asset.clone());
                if !seen.contains(&key) && scratch.validate_tx(&self.params.chain_id, tx).is_ok() {
                    scratch.apply_tx(tx);
                    seen.insert(key);
                    txs.push(tx.clone());
                }
            }
            Block {
                index: tip.index + 1,
                slot,
                timestamp: now,
                prev_hash: tip.hash.clone(),
                tx_root: tx_root(&txs),
                validator: me,
                proposer_key_id: key_id(&signer.public_key),
                fees_collected: compute_block_fees(&txs),
                transactions: txs,
                hash: String::new(),
                signature: Vec::new(),
            }
        };
        let mut block = block;
        let digest = header_hash(&self.params.chain_id, &block);
        block.hash = hex::encode(digest);
        let signer = self.signer.as_mut()?;
        if !signer.guard.permit(slot) {
            return None;
        }
        block.signature = signer.sign(&digest);
        Some(block)
    }

    /// Produce, import through the normal validation path, and return the bytes to gossip.
    fn produce(&mut self, now: u64) -> Option<Vec<u8>> {
        let block = self.produce_block(now)?;
        let data = bincode::serialize(&block).ok()?;
        let (index, slot, txs) = (block.index, block.slot, block.transactions.len());
        match self.import_block(block, now) {
            ImportOutcome::NewHead { .. } => {
                println!("BLOCK PRODUCED #{} slot {} ({} txs) by {}", index, slot, txs, self.tip().validator);
                Some(data)
            }
            other => {
                println!("Own block #{} was not adopted: {:?}", index, other);
                None
            }
        }
    }

    /// Add a validated transaction to the pool.
    ///
    /// De-duplication / malleability: a transaction is identified by `(from, asset, nonce)` and
    /// *never* by its bytes or signature. `validate_tx` demands `nonce == last_nonce + 1`, committing
    /// a block advances `last_nonce`, so a given (from, asset, nonce) can be executed at most once,
    /// whatever form the signature takes (high-S/low-S twins, EIP-191 `v` 0/1/27/28 — secp256k1
    /// signatures are malleable, ML-DSA is not).
    fn add_to_pool(&mut self, tx: Transaction) -> Result<(), String> {
        self.ledger().validate_tx(&self.params.chain_id, &tx)?;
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
        let tip = &self.blocks[self.blocks.len() - 1].hash;
        let ledger = &self.states[tip];
        self.tx_pool = pool
            .into_iter()
            .filter(|tx| {
                let (balance, last_nonce) = ledger.account(&tx.from, &tx.asset);
                tx.nonce == last_nonce + 1 && tx.amount.checked_add(tx_fee(tx)).map_or(false, |t| balance >= t)
            })
            .collect();
    }

    fn sync_request(&self, from_index: u64) -> SyncMessage {
        SyncMessage::RequestBlocks { genesis_hash: self.genesis_hash().to_string(), from_index }
    }

    /// Ask for the blocks after our tip.
    fn sync_request_next(&self) -> SyncMessage {
        self.sync_request(self.tip().index + 1)
    }

    /// The right sync request after an orphan at `index`: if it is ahead of us we are just behind;
    /// otherwise we are on another fork and re-fetch from just above the checkpoint.
    fn sync_request_for_orphan(&self, index: u64) -> SyncMessage {
        if index > self.tip().index + 1 {
            self.sync_request_next()
        } else {
            self.sync_request(self.finalized_height() + 1)
        }
    }

    /// A block received over gossip. Returns the outcome and, if useful, a sync request.
    fn handle_block(&mut self, block: Block, now: u64) -> (ImportOutcome, Option<SyncMessage>) {
        let (index, validator) = (block.index, block.validator.clone());
        let outcome = self.import_block(block, now);
        match &outcome {
            ImportOutcome::NewHead { .. } => {
                println!("Accepted block #{} from network (proposer {})", index, validator);
                self.save_to_disk();
            }
            ImportOutcome::Rejected(e) => println!("REJECTED block #{} (claimed proposer {}): {:?}", index, validator, e),
            _ => {}
        }
        let reply = matches!(outcome, ImportOutcome::Orphan).then(|| self.sync_request_for_orphan(index));
        (outcome, reply)
    }

    /// A transaction received over gossip: pooled when valid and new.
    fn handle_tx(&mut self, tx: Transaction) -> Verdict {
        match self.add_to_pool(tx) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Ignore,
        }
    }

    /// A sync message. Returns the gossip verdict and the message to publish, if any.
    fn handle_sync(&mut self, msg: SyncMessage, now: u64) -> (Verdict, Option<SyncMessage>) {
        match msg {
            SyncMessage::RequestBlocks { genesis_hash, from_index } => {
                if genesis_hash != self.genesis_hash() {
                    return (Verdict::Ignore, None);
                }
                let start = from_index.max(1) as usize;
                if start >= self.blocks.len() {
                    return (Verdict::Accept, None);
                }
                let end = (start + SYNC_BATCH).min(self.blocks.len());
                let reply = SyncMessage::BlocksResponse {
                    genesis_hash: self.genesis_hash().to_string(),
                    blocks: self.blocks[start..end].to_vec(),
                };
                (Verdict::Accept, Some(reply))
            }
            SyncMessage::BlocksResponse { genesis_hash, blocks } => {
                if genesis_hash != self.genesis_hash() {
                    println!("Ignoring sync response for a different genesis ({})", genesis_hash);
                    return (Verdict::Ignore, None);
                }
                let full = blocks.len() == SYNC_BATCH;
                let last_index = blocks.last().map(|b| b.index);
                let mut new_head = false;
                let mut next = None;
                for b in blocks {
                    let index = b.index;
                    match self.import_block(b, now) {
                        ImportOutcome::NewHead { .. } => new_head = true,
                        ImportOutcome::Rejected(e) => {
                            println!("REJECTED sync block #{}: {:?}", index, e);
                            if new_head {
                                self.save_to_disk();
                            }
                            return (Verdict::Reject, None);
                        }
                        ImportOutcome::Orphan => {
                            next = Some(self.sync_request_for_orphan(index));
                            break;
                        }
                        _ => {}
                    }
                }
                if new_head {
                    self.save_to_disk();
                }
                if next.is_none() && full && last_index.map_or(false, |i| i >= self.tip().index) {
                    next = last_index.map(|i| self.sync_request(i + 1));
                }
                (Verdict::Accept, next)
            }
        }
    }

    fn head_info(&self) -> HeadInfo {
        let fin = self.finalized_height();
        HeadInfo {
            height: self.tip().index,
            hash: self.tip().hash.clone(),
            slot: self.tip().slot,
            finalized_height: fin,
            finalized_hash: self.blocks[fin as usize].hash.clone(),
            fork_candidates: self.side_blocks.len(),
        }
    }

    fn validator_infos(&self) -> Vec<ValidatorInfo> {
        let l = self.ledger();
        let addresses: std::collections::BTreeSet<&String> = l.staked.keys().chain(l.validator_keys.keys()).collect();
        addresses
            .into_iter()
            .map(|a| ValidatorInfo {
                address: a.clone(),
                stake: l.stake_of(a),
                key_id: l.validator_keys.get(a).map(|k| key_id(k)),
                eligible: l.stake_of(a) > 0 && l.validator_keys.contains_key(a),
            })
            .collect()
    }

    fn to_state_file(&self) -> StateFile {
        let fin = self.finalized_height() as usize;
        StateFile {
            chain_id: self.params.chain_id.clone(),
            genesis_hash: self.genesis_hash().to_string(),
            blocks: self.blocks.clone(),
            window_states: self.blocks[fin..].iter().map(|b| (b.hash.clone(), self.states[&b.hash].clone())).collect(),
            tx_pool: self.tx_pool.clone(),
            equivocations: self.equivocations.clone(),
        }
    }

    /// Rebuild from a saved state that already passed the chain id / genesis checks.
    fn from_state_file(sf: StateFile, params: ChainParams, signer: Option<ValidatorSigner>, state_path: Option<String>) -> Result<Self, String> {
        let mut chain = Self::new(params, signer);
        chain.state_path = state_path;
        for (i, b) in sf.blocks.iter().enumerate() {
            if b.index != i as u64 || (i > 0 && b.prev_hash != sf.blocks[i - 1].hash) {
                return Err(format!("saved chain is not linked at height {}", i));
            }
        }
        chain.blocks = sf.blocks;
        chain.states = sf.window_states.into_iter().collect();
        let fin = chain.finalized_height() as usize;
        if chain.blocks[fin..].iter().any(|b| !chain.states.contains_key(&b.hash)) {
            return Err("saved state lacks the ledger of a block above the finality checkpoint".to_string());
        }
        for b in &chain.blocks[fin + 1..] {
            chain.signed_slots.insert((b.validator.clone(), b.slot), b.hash.clone());
        }
        chain.equivocations = sf.equivocations;
        chain.tx_pool = sf.tx_pool;
        chain.prune_pool();
        Ok(chain)
    }

    /// Crash-safe save: write `<path>.tmp`, flush + fsync, then atomically rename over `<path>`.
    fn save_to_disk(&self) {
        let path = match &self.state_path {
            Some(p) => p,
            None => return,
        };
        let mut encoded = STATE_MAGIC.to_vec();
        match bincode::serialize(&self.to_state_file()) {
            Ok(e) => encoded.extend_from_slice(&e),
            Err(e) => {
                println!("Failed to serialize chain state: {}", e);
                return;
            }
        }
        let tmp_path = format!("{}.tmp", path);
        let result = (|| -> std::io::Result<()> {
            let mut f = fs::File::create(&tmp_path)?;
            f.write_all(&encoded)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, path)
        })();
        if let Err(e) = result {
            println!("Failed to save chain state to {}: {}", path, e);
        }
    }
}

/// Load saved state from `path`; a missing file starts a fresh genesis.
///
/// A state file that is not a v10 file (every v9 and v8 `chain_state.bin`), or a v10 file of
/// another chain (other chain id, founder or genesis validator), is NOT used and NOT overwritten:
/// the node refuses to start and tells the operator to remove it. Silently discarding it would
/// destroy data the operator may still want; silently using it would mix chains.
fn load_chain_from(path: &str, params: ChainParams, signer: Option<ValidatorSigner>) -> Result<MethaloxChain, String> {
    let data = match fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("No saved state found — starting fresh genesis");
            return Ok(MethaloxChain::new(params, signer).with_state_path(path));
        }
        Err(e) => return Err(format!("cannot read state file {}: {}", path, e)),
    };
    let body = data.strip_prefix(STATE_MAGIC).ok_or_else(|| {
        format!(
            "state file {} is not a v10 state file: it is probably a chain_state.bin of a retired chain ({}). \
             v10 is a new chain with signed blocks; this node will neither use nor overwrite it. \
             Remove it to start the v10 chain: rm {}",
            path,
            RETIRED_CHAIN_IDS.join(", "),
            path
        )
    })?;
    let sf: StateFile = bincode::deserialize(body).map_err(|e| {
        format!(
            "state file {} cannot be decoded ({}). It is corrupt; this node will not overwrite it. \
             Remove it to start the chain: rm {}",
            path, e, path
        )
    })?;
    let genesis = genesis_block(&params);
    if sf.chain_id != params.chain_id || sf.genesis_hash != genesis.hash || sf.blocks.first().map(|b| &b.hash) != Some(&genesis.hash) {
        return Err(format!(
            "state file {} belongs to a different chain (chain id '{}', genesis {}) but this node runs chain id '{}' \
             with genesis {} (founder {}). This node will neither use nor overwrite it. Remove it to start: rm {}",
            path, sf.chain_id, sf.genesis_hash, params.chain_id, genesis.hash, params.founder_address, path
        ));
    }
    let chain = MethaloxChain::from_state_file(sf, params, signer, Some(path.to_string()))
        .map_err(|e| format!("state file {} is inconsistent ({}); remove it to resync: rm {}", path, e, path))?;
    println!("Chain state loaded from {} (height {})", path, chain.tip().index);
    Ok(chain)
}

impl MethaloxChain {
    fn with_state_path(mut self, path: &str) -> Self {
        self.state_path = Some(path.to_string());
        self
    }
}

/// DEV-ONLY adversary (cargo feature `dev-adversary`; never part of a normal or release build).
/// Publishes invalid blocks so a live test can prove that honest nodes reject them and ban the
/// sender. Refuses to run on any chain id that is not a dev chain. Attacks (comma-separated list in
/// `METHALOX_DEV_ADVERSARY`, used in rotation, one per slot):
///  * `unsigned`        — the slot leader's address and key id, no signature;
///  * `forged-proposer` — the slot leader's address and key id, signed with a key that is not theirs;
///  * `unregistered`    — signed by a key that was never registered (self-consistent block);
///  * `out-of-turn`     — signed with this node's real registered key in a slot it does not lead.
#[cfg(feature = "dev-adversary")]
mod adversary {
    use super::*;

    const ENV: &str = "METHALOX_DEV_ADVERSARY";
    const SYNCED_WITHIN_SLOTS: u64 = 5;

    #[derive(Clone, Copy, Debug)]
    enum Attack {
        Unsigned,
        ForgedProposer,
        Unregistered,
        OutOfTurn,
    }

    pub(super) struct Adversary {
        attacks: Vec<Attack>,
        next: usize,
        last_slot: u64,
        rogue_secret: mldsa44::SecretKey,
        rogue_public: Vec<u8>,
    }

    impl Adversary {
        pub(super) fn from_env(params: &ChainParams) -> Result<Option<Self>, String> {
            let Some(spec) = env_nonempty(ENV) else { return Ok(None) };
            if params.chain_id != dev_chain_id() {
                return Err(format!("{} only works on the dev chain ({}), not on '{}'", ENV, dev_chain_id(), params.chain_id));
            }
            let attacks = spec
                .split(',')
                .map(|s| match s.trim() {
                    "unsigned" => Ok(Attack::Unsigned),
                    "forged-proposer" => Ok(Attack::ForgedProposer),
                    "unregistered" => Ok(Attack::Unregistered),
                    "out-of-turn" => Ok(Attack::OutOfTurn),
                    other => Err(format!("{}: unknown attack '{}'", ENV, other)),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let (pk, sk) = mldsa44::keypair();
            println!("DEV ADVERSARY active {:?}: this node publishes INVALID blocks and never produces honestly", attacks);
            Ok(Some(Self { attacks, next: 0, last_slot: 0, rogue_secret: sk, rogue_public: pk.as_bytes().to_vec() }))
        }

        /// One invalid block per slot: a fork attempt against the tip (same slot, built on the
        /// tip's parent, the other second of the slot so the header never equals the honest one).
        /// Honest nodes must reject it and keep the tip.
        pub(super) fn forge(&mut self, chain: &MethaloxChain, now: u64) -> Option<Vec<u8>> {
            let now_slot = slot_at(now)?;
            let tip = chain.tip();
            if now_slot <= self.last_slot {
                return None;
            }
            // Attack only on top of the live tip: while still syncing, a forged block would be
            // stale before any peer looked at it.
            if now_slot > tip.slot.saturating_add(SYNCED_WITHIN_SLOTS) {
                return None;
            }
            if tip.index == 0 {
                return None;
            }
            let (parent, slot) = (&chain.blocks[tip.index as usize - 1], tip.slot);
            let start = slot_start(slot)?;
            let timestamp = if tip.timestamp == start { start + 1 } else { start };
            let ledger = chain.states.get(&parent.hash)?;
            let leader = ledger.slot_leader(&chain.params.chain_id, chain.genesis_hash(), slot)?;
            let attack = self.attacks[self.next % self.attacks.len()];
            let (validator, proposer_key_id) = match attack {
                Attack::Unsigned | Attack::ForgedProposer => (leader.clone(), key_id(ledger.validator_keys.get(&leader)?)),
                Attack::Unregistered => (address_from_public_key(&self.rogue_public), key_id(&self.rogue_public)),
                Attack::OutOfTurn => {
                    let signer = chain.signer.as_ref()?;
                    let me = ledger.key_owner(&signer.public_key)?;
                    if me == leader {
                        return None; // wait for a slot this key does NOT lead
                    }
                    (me.to_string(), key_id(&signer.public_key))
                }
            };
            let mut block = Block {
                index: parent.index + 1,
                slot,
                timestamp,
                prev_hash: parent.hash.clone(),
                tx_root: tx_root(&[]),
                validator,
                proposer_key_id,
                fees_collected: BTreeMap::new(),
                transactions: vec![],
                hash: String::new(),
                signature: vec![],
            };
            let digest = header_hash(&chain.params.chain_id, &block);
            block.hash = hex::encode(digest);
            block.signature = match attack {
                Attack::Unsigned => vec![],
                Attack::ForgedProposer | Attack::Unregistered => mldsa44::detached_sign(&digest, &self.rogue_secret).as_bytes().to_vec(),
                Attack::OutOfTurn => chain.signer.as_ref()?.sign(&digest),
            };
            self.last_slot = now_slot;
            self.next += 1;
            println!("ADVERSARY published {:?} block #{} slot {} hash {} (claimed proposer {})", attack, block.index, slot, block.hash, block.validator);
            bincode::serialize(&block).ok()
        }
    }
}

/// Print an error and exit non-zero (no panic backtrace for operator errors).
fn die(msg: &str) -> ! {
    eprintln!("ERROR: {}", msg);
    std::process::exit(1)
}

const USAGE: &str = "usage:
  methalox_end_game                                   run the node (see README for the environment)
  methalox_end_game check-founder <PUBLIC_KEY_HEX> <ADDRESS>
  methalox_end_game check-genesis-validator <PUBLIC_KEY_HEX>
  methalox_end_game validator-keygen [KEY_PATH]       new ML-DSA-44 block key (0600, never overwrites)
  methalox_end_game validator-pubkey [KEY_PATH]       print the block key's public key (hex)
  methalox_end_game validator-pop <STAKER_ADDRESS> [KEY_PATH]
                                                      proof of possession for registering the key
KEY_PATH defaults to $METHALOX_VALIDATOR_KEY, else $HOME/.methalox/validator.key";

fn key_path_arg(arg: Option<&String>) -> PathBuf {
    arg.map(PathBuf::from)
        .or_else(|| env_nonempty(VALIDATOR_KEY_ENV).map(PathBuf::from))
        .or_else(default_validator_key_path)
        .unwrap_or_else(|| die("no key path given and neither METHALOX_VALIDATOR_KEY nor HOME is set"))
}

fn is_short_address(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// Offline helper commands. Returns false when the arguments are not a helper command.
fn run_subcommand(args: &[String]) -> bool {
    let arg = |i: usize| args.get(i);
    match arg(1).map(String::as_str) {
        Some("check-founder") => match (arg(2), arg(3), args.len()) {
            (Some(pk), Some(addr), 4) => match validate_founder(pk, addr) {
                Ok(()) => println!("OK: founder address {} = hex(SHA-256(ML-DSA-44 public key, {} bytes))", addr, pk.len() / 2),
                Err(e) => die(&e),
            },
            _ => die(USAGE),
        },
        Some("check-genesis-validator") => match (arg(2), args.len()) {
            (Some(pk), 3) => match validate_genesis_validator(pk, FOUNDER_MLDSA_PUBLIC_HEX) {
                Ok(key) => println!("OK: genesis validator key id {} (ML-DSA-44, {} bytes, not the founder key)", key_id(&key), key.len()),
                Err(e) => die(&e),
            },
            _ => die(USAGE),
        },
        Some("validator-keygen") if args.len() <= 3 => {
            let path = key_path_arg(arg(2));
            let pk = generate_validator_key_file(&path).unwrap_or_else(|e| die(&e));
            println!("Validator key created: {} (mode 0600; keep it on this machine, back it up offline)", path.display());
            println!("Public key file:       {}", validator_pub_path(&path).display());
            println!("Key id:                {}", key_id(&pk));
            println!("Public key (hex):      {}", hex::encode(&pk));
            println!("Genesis validator? put the public key in GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX. Otherwise register it with a");
            println!("Stake tx carrying `methalox_end_game validator-pop <STAKER_ADDRESS>` (see README).");
        }
        Some("validator-pubkey") if args.len() <= 3 => {
            let signer = load_validator_key(&key_path_arg(arg(2))).unwrap_or_else(|e| die(&e));
            println!("{}", hex::encode(&signer.public_key));
        }
        Some("validator-pop") if (3..=4).contains(&args.len()) => {
            let address = arg(2).map(|a| a.to_lowercase()).unwrap_or_default();
            if !is_short_address(&address) {
                die("STAKER_ADDRESS must be a 64-hex short address");
            }
            let signer = load_validator_key(&key_path_arg(arg(3))).unwrap_or_else(|e| die(&e));
            let chain_id = configured_chain_id();
            eprintln!("Proof of possession of key {} for staker {} on chain '{}':", key_id(&signer.public_key), address, chain_id);
            println!("{}", hex::encode(signer.proof_of_possession(&chain_id, &address)));
        }
        Some("help" | "--help" | "-h") => println!("{}", USAGE),
        Some(_) => die(USAGE),
        None => return false,
    }
    true
}

/// The node's block key: `METHALOX_VALIDATOR_KEY` if set (must load), else the default path if it
/// exists, else none (follower node).
fn load_signer() -> Result<Option<(PathBuf, ValidatorSigner)>, String> {
    let path = match env_nonempty(VALIDATOR_KEY_ENV) {
        Some(p) => PathBuf::from(p),
        None => match default_validator_key_path() {
            Some(p) if p.exists() => p,
            _ => return Ok(None),
        },
    };
    load_validator_key(&path).map(|s| Some((path, s)))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if run_subcommand(&args) {
        return Ok(());
    }

    let params = startup_sanity_check().unwrap_or_else(|e| die(&format!("startup sanity check failed: {}", e)));
    println!("MethaloxChain node {} | chain id: {}", NODE_VERSION, params.chain_id);
    println!("Founder address verified: {} (SHA-256 of ML-DSA-44 key)", params.founder_address);
    println!("Genesis validator key id: {}", key_id(&params.genesis_validator_key));
    if std::env::var_os("METHALOX_NODE_ADDRESS").is_some() {
        println!("NOTE: METHALOX_NODE_ADDRESS is ignored since v10: a validator produces for the address its block key is registered to");
    }

    let signer = load_signer().unwrap_or_else(|e| die(&e));
    let signer = signer.map(|(path, s)| {
        println!("Validator key loaded from {} (key id {})", path.display(), key_id(&s.public_key));
        s
    });
    let chain = load_chain_from(&state_file_path(), params.clone(), signer).unwrap_or_else(|e| die(&e));
    println!("Genesis hash: {}", chain.genesis_hash());
    match &chain.signer {
        Some(s) => match chain.ledger().key_owner(&s.public_key) {
            Some(owner) => println!("Validator: block key registered to {}", owner),
            None => println!("Validator: block key NOT registered on this chain yet — following only (register it with a Stake tx)"),
        },
        None => println!("No validator key: follower node"),
    }
    let chain = Arc::new(Mutex::new(chain));

    #[cfg(feature = "dev-adversary")]
    let mut adversary = adversary::Adversary::from_env(&params).unwrap_or_else(|e| die(&e));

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
            Ok(c.lock().unwrap().ledger().account(&address, &asset).0)
        });

        // get_nonce(address, asset) -> u64: the last used nonce; the next tx must use get_nonce + 1.
        let c = rpc_chain.clone();
        let _ = module.register_method("get_nonce", move |params, _| {
            let (address, asset): (String, String) = params.parse()?;
            Ok(c.lock().unwrap().ledger().account(&address, &asset).1)
        });

        // get_block(index) -> canonical Block | null
        let c = rpc_chain.clone();
        let _ = module.register_method("get_block", move |params, _| {
            let index: u64 = params.one()?;
            Ok(c.lock().unwrap().blocks.get(index as usize).cloned())
        });

        // get_stats() -> {height, circulating, validators, total_stake, chain_id, genesis_hash, finalized_height}
        let c = rpc_chain.clone();
        let _ = module.register_method("get_stats", move |_params, _| {
            let chain = c.lock().unwrap();
            let l = chain.ledger();
            Ok(ChainStats {
                height: chain.tip().index,
                circulating: l.xsx_circulating,
                validators: l.eligible_validators().len(),
                total_stake: l.staked.values().sum(),
                chain_id: chain.params.chain_id.clone(),
                genesis_hash: chain.genesis_hash().to_string(),
                finalized_height: chain.finalized_height(),
            })
        });

        // get_head() -> {height, hash, slot, finalized_height, finalized_hash, fork_candidates}
        let c = rpc_chain.clone();
        let _ = module.register_method("get_head", move |_params, _| Ok(c.lock().unwrap().head_info()));

        // get_validators() -> [{address, stake, key_id, eligible}]
        let c = rpc_chain.clone();
        let _ = module.register_method("get_validators", move |_params, _| Ok(c.lock().unwrap().validator_infos()));

        // get_equivocations() -> [EquivocationEvidence]
        let c = rpc_chain.clone();
        let _ = module.register_method("get_equivocations", move |_params, _| Ok(c.lock().unwrap().equivocations.clone()));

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
    println!("Local Peer ID: {}", local_peer_id);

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

    // libp2p 0.53 closes connections without an active stream at once (idle timeout 0); a
    // validator that is quiet between slots must stay connected to its peers.
    let swarm_config = libp2p::swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(IDLE_CONNECTION_SECS));
    let mut swarm = libp2p::Swarm::new(transport, behaviour, local_peer_id, swarm_config);

    let listen_port = std::env::var("METHALOX_PORT").unwrap_or_else(|_| "4001".to_string());
    swarm.listen_on(format!("/ip4/0.0.0.0/tcp/{}", listen_port).parse()?)?;

    if let Ok(boot_addr_str) = std::env::var("METHALOX_BOOTNODE") {
        if let Ok(boot_addr) = boot_addr_str.parse::<Multiaddr>() {
            println!("Dialing bootstrap node: {}", boot_addr);
            let _ = swarm.dial(boot_addr);
        }
    }

    let chain_clone = chain.clone();
    // Twice per slot, so a leader never misses the start of its slot by much.
    let mut interval = time::interval(Duration::from_millis(SLOT_SECONDS * 1000 / 4));
    let mut penalties: PeerPenalties<PeerId> = PeerPenalties::new(PEER_BAN_THRESHOLD);

    let save_chain = chain.clone();
    tokio::spawn(async move {
        let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(t) => t,
            Err(e) => die(&format!("cannot listen for SIGTERM: {}", e)),
        };
        tokio::select! {
            _ = signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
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
                let now = unix_now();
                let mut chain = chain_clone.lock().unwrap();
                #[cfg(feature = "dev-adversary")]
                let forged = adversary.as_mut().map(|a| a.forge(&chain, now));
                #[cfg(not(feature = "dev-adversary"))]
                let forged: Option<Option<Vec<u8>>> = None;
                match forged {
                    Some(Some(data)) => {
                        let _ = swarm.behaviour_mut().gossipsub.publish(topics.blocks.clone(), data);
                    }
                    Some(None) => {}
                    None => {
                        if let Some(data) = chain.produce(now) {
                            if chain.tip().index % 10 == 0 {
                                chain.save_to_disk();
                            }
                            let _ = swarm.behaviour_mut().gossipsub.publish(topics.blocks.clone(), data);
                        }
                    }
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
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        if penalties.is_banned(&peer_id) {
                            let _ = swarm.disconnect_peer_id(peer_id);
                        } else {
                            let req = chain_clone.lock().unwrap().sync_request_next();
                            publish_sync(&mut swarm, &topics.sync, &req);
                        }
                    }
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Mdns(mdns::Event::Discovered(list))) => {
                        for (peer_id, multiaddr) in list {
                            if penalties.is_banned(&peer_id) {
                                continue;
                            }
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
                    SwarmEvent::Behaviour(MethaloxBehaviourEvent::Gossipsub(gossipsub::Event::Message { propagation_source, message_id, message })) => {
                        let now = unix_now();
                        let (verdict, reply) = {
                            let mut chain = chain_clone.lock().unwrap();
                            if message.topic == topics.blocks.hash() {
                                match bincode::deserialize::<Block>(&message.data) {
                                    Ok(block) => {
                                        let (outcome, reply) = chain.handle_block(block, now);
                                        (outcome.verdict(), reply)
                                    }
                                    Err(_) => (Verdict::Reject, None),
                                }
                            } else if message.topic == topics.txs.hash() {
                                match bincode::deserialize::<Transaction>(&message.data) {
                                    Ok(tx) => (chain.handle_tx(tx), None),
                                    Err(_) => (Verdict::Reject, None),
                                }
                            } else if message.topic == topics.sync.hash() {
                                match bincode::deserialize::<SyncMessage>(&message.data) {
                                    Ok(msg) => chain.handle_sync(msg, now),
                                    Err(_) => (Verdict::Reject, None),
                                }
                            } else {
                                (Verdict::Ignore, None)
                            }
                        };
                        let _ = swarm.behaviour_mut().gossipsub.report_message_validation_result(&message_id, &propagation_source, verdict.into());
                        if verdict == Verdict::Reject {
                            println!("PENALTY: peer {} sent an invalid message", propagation_source);
                            if penalties.strike(&propagation_source) {
                                println!("BANNED peer {} after {} invalid messages", propagation_source, PEER_BAN_THRESHOLD);
                                swarm.behaviour_mut().gossipsub.blacklist_peer(&propagation_source);
                                let _ = swarm.disconnect_peer_id(propagation_source);
                            }
                        }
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

    // ── fixtures ─────────────────────────────────────────────────────────────────────────────
    // Throwaway ML-DSA-44 keys generated per test run (founder, genesis validator, others). No test
    // depends on the real constants; secret keys never leave memory and are never written anywhere.

    struct Key {
        pk: Vec<u8>,
        sk: Vec<u8>,
    }

    impl Key {
        fn new() -> Self {
            let (pk, sk) = mldsa44::keypair();
            Key { pk: pk.as_bytes().to_vec(), sk: sk.as_bytes().to_vec() }
        }
        fn hex(&self) -> String {
            hex::encode(&self.pk)
        }
        fn address(&self) -> String {
            address_from_public_key(&self.pk)
        }
        fn signer(&self) -> ValidatorSigner {
            ValidatorSigner::from_bytes(&self.pk, &self.sk, SigningGuard::in_memory()).unwrap()
        }
        fn sign(&self, msg: &[u8]) -> Vec<u8> {
            mldsa44::detached_sign(msg, &mldsa44::SecretKey::from_bytes(&self.sk).unwrap()).as_bytes().to_vec()
        }
        fn registration(&self, chain_id: &str, staker: &str) -> ValidatorRegistration {
            ValidatorRegistration { public_key: self.pk.clone(), proof_of_possession: self.sign(&pop_message(chain_id, staker)) }
        }
    }

    struct Fixture {
        founder: Key,
        genesis_validator: Key,
    }

    fn fx() -> &'static Fixture {
        static F: std::sync::OnceLock<Fixture> = std::sync::OnceLock::new();
        F.get_or_init(|| Fixture { founder: Key::new(), genesis_validator: Key::new() })
    }

    fn founder() -> String {
        fx().founder.address()
    }

    fn gv() -> &'static Key {
        &fx().genesis_validator
    }

    fn params_for(chain_id: &str) -> ChainParams {
        ChainParams::new(chain_id, &fx().founder.hex(), &founder(), &gv().hex()).unwrap()
    }

    fn test_params() -> ChainParams {
        params_for(CHAIN_ID)
    }

    fn node_with(key: Option<&Key>) -> MethaloxChain {
        MethaloxChain::new(test_params(), key.map(Key::signer)).in_memory()
    }

    /// A node holding the genesis validator key (the only validator at genesis).
    fn validator_node() -> MethaloxChain {
        node_with(Some(gv()))
    }

    fn follower() -> MethaloxChain {
        node_with(None)
    }

    /// "Now" for imports in tests that are not about clocks: far in the future.
    const LATE: u64 = u64::MAX / 4;

    fn at(slot: u64) -> u64 {
        slot_start(slot).unwrap()
    }

    /// Produce (and import) the next block this node leads after its tip.
    fn next_block(c: &mut MethaloxChain) -> Block {
        let first = c.tip().slot + 1;
        for slot in first..first + 10_000 {
            if let Some(b) = c.produce_block(at(slot)) {
                assert_eq!(c.import_block(b.clone(), at(slot)), ImportOutcome::NewHead { reorg_depth: 0 });
                return b;
            }
        }
        panic!("node never became slot leader");
    }

    /// Produce in every slot of `slots` that this node leads; returns the produced blocks.
    fn produce_in(c: &mut MethaloxChain, slots: std::ops::RangeInclusive<u64>) -> Vec<Block> {
        let mut out = Vec::new();
        for slot in slots {
            if let Some(b) = c.produce_block(at(slot)) {
                assert!(matches!(c.import_block(b.clone(), at(slot)), ImportOutcome::NewHead { .. }));
                out.push(b);
            }
        }
        out
    }

    fn import_all(c: &mut MethaloxChain, blocks: &[Block]) -> Vec<ImportOutcome> {
        blocks.iter().map(|b| c.import_block(b.clone(), LATE)).collect()
    }

    /// Give `key` a stake and a registered block key in the genesis state of `c` (test shortcut for
    /// fork tests; the real registration path is tested with Stake transactions).
    fn add_validator(c: &mut MethaloxChain, key: &Key, stake: u64) {
        assert_eq!(c.blocks.len(), 1, "only at genesis");
        let l = c.ledger_mut();
        l.staked.insert(key.address(), stake);
        l.validator_keys.insert(key.address(), key.pk.clone());
    }

    fn fund(c: &mut MethaloxChain, address: &str, amount: u64) {
        c.ledger_mut().account_mut(address, NATIVE_ASSET).0 = amount;
    }

    /// First slot after `after` led by `address` at the tip state of `c`.
    fn slot_led_by(c: &MethaloxChain, address: &str, after: u64) -> u64 {
        (after + 1..after + 10_000)
            .find(|s| c.ledger().slot_leader(CHAIN_ID, c.genesis_hash(), *s).as_deref() == Some(address))
            .expect("address leads some slot")
    }

    /// Recompute hash and (re)sign a hand-made block (`None` = leave unsigned).
    fn reseal(b: &mut Block, signer: Option<&Key>) {
        let digest = header_hash(CHAIN_ID, b);
        b.hash = hex::encode(digest);
        b.signature = signer.map(|k| k.sign(&digest)).unwrap_or_default();
    }

    /// A hand-made block on `parent` for `slot`, claiming `validator` with the key id of `claimed_key`.
    fn make_block(parent: &Block, slot: u64, validator: &str, claimed_key: &[u8], signer: Option<&Key>, txs: Vec<Transaction>) -> Block {
        let mut b = Block {
            index: parent.index + 1,
            slot,
            timestamp: at(slot),
            prev_hash: parent.hash.clone(),
            tx_root: tx_root(&txs),
            validator: validator.to_string(),
            proposer_key_id: key_id(claimed_key),
            fees_collected: compute_block_fees(&txs),
            transactions: txs,
            hash: String::new(),
            signature: vec![],
        };
        reseal(&mut b, signer);
        b
    }

    fn rejected(e: BlockError) -> ImportOutcome {
        ImportOutcome::Rejected(e)
    }

    // secp256k1 / transactions

    fn sk(byte: u8) -> SecretKey {
        SecretKey::from_slice(&[byte; 32]).unwrap()
    }

    fn secp_pk(sk: &SecretKey) -> Vec<u8> {
        PublicKey::from_secret_key(SECP256K1, sk).serialize().to_vec()
    }

    fn secp_address(byte: u8) -> String {
        address_from_public_key(&secp_pk(&sk(byte)))
    }

    /// Unsigned secp256k1 transfer from the account of `sk`.
    fn unsigned_tx(sk: &SecretKey, nonce: u64, amount: u64) -> Transaction {
        let pk = secp_pk(sk);
        Transaction {
            from: address_from_public_key(&pk),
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

    /// Plain path: 64-byte compact ECDSA (always low-S) over SHA-256(message) for `chain_id`.
    fn sign_raw_for(chain_id: &str, tx: &Transaction, sk: &SecretKey) -> Vec<u8> {
        let msg = tx_signing_message(chain_id, tx).unwrap();
        let digest: [u8; 32] = Sha256::digest(&msg).into();
        SECP256K1.sign_ecdsa(&Message::from_digest(digest), sk).serialize_compact().to_vec()
    }

    fn sign_raw(tx: &Transaction, sk: &SecretKey) -> Vec<u8> {
        sign_raw_for(CHAIN_ID, tx, sk)
    }

    /// Ledger/Trezor path, built independently of `sigverify::eip191_digest`:
    /// 0x19 || r || s || v over keccak256("\x19Ethereum Signed Message:\n32" || SHA-256(message)).
    fn sign_eip191(tx: &Transaction, sk: &SecretKey) -> Vec<u8> {
        let msg = tx_signing_message(CHAIN_ID, tx).unwrap();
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
            borrow = if d < 0 {
                d += 256;
                1
            } else {
                0
            };
            out[32 + i] = d as u8;
        }
        out
    }

    fn with_sig(mut tx: Transaction, sig: Vec<u8>) -> Transaction {
        tx.signature = sig;
        tx
    }

    fn secp_tx(sk_byte: u8, nonce: u64, amount: u64) -> Transaction {
        let key = sk(sk_byte);
        let tx = unsigned_tx(&key, nonce, amount);
        with_sig(tx.clone(), sign_raw(&tx, &key))
    }

    /// A signed secp256k1 validator transaction (to = sender, XSX).
    fn secp_validator_tx(sk_byte: u8, kind: TransactionKind, amount: u64, nonce: u64) -> Transaction {
        let key = sk(sk_byte);
        let mut tx = unsigned_tx(&key, nonce, amount);
        tx.to = tx.from.clone();
        tx.kind = kind;
        with_sig(tx.clone(), sign_raw(&tx, &key))
    }

    /// A signed ML-DSA-44 transaction from `key`.
    fn mldsa_tx(key: &Key, kind: TransactionKind, to: &str, amount: u64, nonce: u64) -> Transaction {
        let mut tx = Transaction {
            from: key.address(),
            public_key: key.pk.clone(),
            to: to.to_string(),
            amount,
            kind,
            signature: vec![],
            timestamp: 1,
            nonce,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
        };
        tx.signature = key.sign(&tx_signing_message(CHAIN_ID, &tx).unwrap());
        tx
    }

    /// Genesis ledger with `addr` funded.
    fn funded_ledger(addr: &str, amount: u64) -> Ledger {
        let mut l = Ledger::genesis(&test_params());
        l.account_mut(addr, NATIVE_ASSET).0 = amount;
        l
    }

    fn tmp_path(name: &str) -> String {
        std::env::temp_dir()
            .join(format!("methalox_v10_test_{}_{}", std::process::id(), name))
            .to_string_lossy()
            .into_owned()
    }

    // ── founder / genesis validator constants ────────────────────────────────────────────────

    #[test]
    fn founder_pair_accepted_when_consistent() {
        let f = &fx().founder;
        assert_eq!(f.hex().len(), 2 * 1312);
        validate_founder(&f.hex(), &f.address()).unwrap();
    }

    #[test]
    fn placeholders_fail_the_sanity_check() {
        let f = &fx().founder;
        let pk_ph = "REPLACE_WITH_FOUNDER_MLDSA44_PUBLIC_KEY_HEX";
        let addr_ph = "REPLACE_WITH_FOUNDER_SHORT_ADDRESS";
        for (pk, addr) in [(pk_ph.to_string(), addr_ph.to_string()), (pk_ph.to_string(), f.address()), (f.hex(), addr_ph.to_string())] {
            let e = validate_founder(&pk, &addr).unwrap_err();
            assert!(e.contains("placeholders"), "{}", e);
            assert!(ChainParams::new(CHAIN_ID, &pk, &addr, &gv().hex()).is_err());
        }
        let e = ChainParams::new(CHAIN_ID, &f.hex(), &f.address(), "REPLACE_WITH_GENESIS_VALIDATOR_MLDSA44_PUBLIC_KEY_HEX").unwrap_err();
        assert!(e.contains("genesis validator constant is still a placeholder"), "{}", e);
        // the shipped constants are either still placeholders (refused) or a fully valid set
        match ChainParams::production() {
            Ok(p) => {
                assert_eq!(p.chain_id, CHAIN_ID);
                assert!(!GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX.starts_with(PLACEHOLDER_PREFIX));
            }
            Err(e) => {
                assert!(GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX.starts_with(PLACEHOLDER_PREFIX) || FOUNDER_ADDRESS.starts_with(PLACEHOLDER_PREFIX), "{}", e);
                assert!(e.contains("placeholder"), "{}", e);
            }
        }
    }

    #[test]
    fn founder_key_length_hex_and_address_checked() {
        let f = &fx().founder;
        let full = f.hex();
        for bad in [full[..full.len() - 2].to_string(), format!("{}00", full), String::new(), "02".repeat(33)] {
            let addr = hex::encode(Sha256::digest(hex::decode(&bad).unwrap()));
            assert!(validate_founder(&bad, &addr).unwrap_err().contains("1312 bytes"), "len {}", bad.len() / 2);
        }
        assert!(validate_founder("zz", &f.address()).unwrap_err().contains("not valid hex"));
        let other = address_from_public_key(b"something else");
        assert!(validate_founder(&full, &other).unwrap_err().contains("mismatch"));
        assert!(validate_founder(&full, &f.address().to_uppercase()).unwrap_err().contains("mismatch"));
    }

    #[test]
    fn genesis_validator_rules() {
        let f = &fx().founder;
        // the founder key can never be the (node-resident) genesis validator key
        let e = validate_genesis_validator(&f.hex(), &f.hex()).unwrap_err();
        assert!(e.contains("must not be the founder key"), "{}", e);
        assert!(validate_genesis_validator("zz", &f.hex()).unwrap_err().contains("not valid hex"));
        // quantum first: a secp256k1-sized key is refused
        assert!(validate_genesis_validator(&"02".repeat(33), &f.hex()).unwrap_err().contains("1312-byte ML-DSA-44"));
        assert_eq!(validate_genesis_validator(&gv().hex(), &f.hex()).unwrap(), gv().pk);
    }

    #[test]
    fn retired_v8_founder_is_never_accepted() {
        assert!(REVOKED_FOUNDER_ADDRESSES.contains(&"87ec25a18ca508c24fe5eb4099ade846cd38a7159a828d2fb94fa70b6a7937f9"));
        assert!(!REVOKED_FOUNDER_ADDRESSES.contains(&founder().as_str()));
        // The v8 public key itself (read from the v8 source if present on this machine) is refused
        // as founder, as genesis validator and as any validator key.
        let v8 = std::path::Path::new("/home/box/Desktop/Methalox_v8/src/main.rs");
        if let Ok(src) = fs::read_to_string(v8) {
            let marker = "FOUNDER_MLDSA_PUBLIC_HEX: &str = \"";
            let start = src.find(marker).unwrap() + marker.len();
            let pk = &src[start..start + src[start..].find('"').unwrap()];
            let addr = hex::encode(Sha256::digest(hex::decode(pk).unwrap()));
            assert!(validate_founder(pk, &addr).unwrap_err().contains("retired"));
            assert!(ChainParams::dev(pk, &gv().hex()).unwrap_err().contains("retired"));
            assert!(validate_genesis_validator(pk, &fx().founder.hex()).unwrap_err().contains("retired"));
            assert!(validate_validator_public_key(&hex::decode(pk).unwrap()).unwrap_err().contains("retired"));
        }
    }

    #[test]
    fn dev_chain_uses_a_separate_chain_id() {
        let dev = ChainParams::dev(&fx().founder.hex(), &gv().hex()).unwrap();
        assert_eq!(dev.founder_address, founder());
        assert_eq!(dev.chain_id, "methalox-testnet-v10-dev");
        let a = MethaloxChain::new(dev, None).in_memory();
        assert_ne!(a.genesis_hash(), follower().genesis_hash(), "dev and production genesis never match");
        assert!(ChainParams::dev("not hex", &gv().hex()).is_err());
        assert!(ChainParams::dev(&fx().founder.hex(), &"ab".repeat(100)).is_err());
    }

    #[test]
    fn genesis_commits_to_chain_id_founder_and_validator_key() {
        let a = follower();
        assert_eq!(a.genesis_hash(), validator_node().genesis_hash(), "genesis is independent of the node's key");
        assert_eq!(a.blocks[0].prev_hash, CHAIN_ID);
        assert_eq!(a.blocks[0].hash, hex::encode(header_hash(CHAIN_ID, &a.blocks[0])));
        for old in RETIRED_CHAIN_IDS {
            assert_ne!(genesis_block(&params_for(old)).hash, a.genesis_hash());
        }
        let other_validator = Key::new();
        let p = ChainParams::new(CHAIN_ID, &fx().founder.hex(), &founder(), &other_validator.hex()).unwrap();
        assert_ne!(genesis_block(&p).hash, a.genesis_hash(), "the genesis validator key is part of the genesis");
        let other_founder = Key::new();
        let p = ChainParams::new(CHAIN_ID, &other_founder.hex(), &other_founder.address(), &gv().hex()).unwrap();
        assert_ne!(genesis_block(&p).hash, a.genesis_hash());
        // genesis state: founder allocation and stake, operated by the genesis validator key
        let l = a.ledger();
        assert_eq!(l.account(&founder(), "XSX").0, GENESIS_FOUNDER_BALANCE);
        assert_eq!(l.stake_of(&founder()), GENESIS_FOUNDER_STAKE);
        assert_eq!(l.validator_keys[&founder()], gv().pk);
        assert_eq!(l.eligible_validators(), vec![(founder().as_str(), GENESIS_FOUNDER_STAKE)]);
    }

    // ── signed blocks: accept / reject ───────────────────────────────────────────────────────

    #[test]
    fn signed_block_is_accepted_by_peer() {
        let mut v = validator_node();
        let mut f = follower();
        let b = next_block(&mut v);
        assert_eq!(b.validator, founder(), "the genesis validator key produces for the founder's stake");
        assert_eq!(b.proposer_key_id, key_id(&gv().pk));
        assert_eq!(b.signature.len(), mldsa44::signature_bytes());
        assert!(sigverify::verify_mldsa44(&gv().pk, &b.signature, &header_hash(CHAIN_ID, &b)).is_ok());
        assert_eq!(f.import_block(b.clone(), LATE), ImportOutcome::NewHead { reorg_depth: 0 });
        assert_eq!(f.tip().hash, v.tip().hash);
        assert_eq!(f.ledger(), v.ledger());
        assert_eq!(f.import_block(b, LATE), ImportOutcome::Duplicate);
        // a follower (no key) never produces
        assert!(f.produce_block(LATE).is_none());
    }

    #[test]
    fn unsigned_block_is_rejected() {
        let mut v = validator_node();
        let mut b = next_block(&mut v);
        b.signature.clear();
        assert_eq!(b.hash, hex::encode(header_hash(CHAIN_ID, &b)), "the hash does not cover the signature");
        let mut f = follower();
        assert_eq!(f.import_block(b, LATE), rejected(BlockError::Unsigned));
        assert_eq!(f.blocks.len(), 1);
        assert_eq!(rejected(BlockError::Unsigned).verdict(), Verdict::Reject);
    }

    #[test]
    fn badly_signed_or_tampered_block_is_rejected() {
        let mut v = validator_node();
        let good = next_block(&mut v);
        let mut f = follower();
        let mut flipped = good.clone();
        flipped.signature[100] ^= 1;
        assert_eq!(f.import_block(flipped, LATE), rejected(BlockError::BadSignature));
        let mut short = good.clone();
        short.signature.truncate(64);
        assert_eq!(f.import_block(short, LATE), rejected(BlockError::BadSignature));
        // the right claims, signed by someone else's key
        let mut forged = good.clone();
        reseal(&mut forged, Some(&Key::new()));
        assert_eq!(f.import_block(forged, LATE), rejected(BlockError::BadSignature));
        // header edited after signing: stale hash ...
        let mut edited = good.clone();
        edited.timestamp += 1;
        assert_eq!(f.import_block(edited.clone(), LATE), rejected(BlockError::BadHash));
        // ... or re-hashed but not re-signable without the key
        edited.hash = hex::encode(header_hash(CHAIN_ID, &edited));
        assert_eq!(f.import_block(edited, LATE), rejected(BlockError::BadSignature));
        assert_eq!(f.blocks.len(), 1);
        assert_eq!(f.import_block(good, LATE), ImportOutcome::NewHead { reorg_depth: 0 });
    }

    #[test]
    fn unregistered_proposer_is_rejected() {
        let mut f = follower();
        let rogue = Key::new();
        let g = f.tip().clone();
        let b = make_block(&g, 1, &rogue.address(), &rogue.pk, Some(&rogue), vec![]);
        assert_eq!(f.import_block(b, LATE), rejected(BlockError::UnregisteredProposer));
        // a staked address without a registered key cannot propose either
        f.ledger_mut().staked.insert(rogue.address(), 1_000_000_000);
        let b = make_block(&g, 2, &rogue.address(), &rogue.pk, Some(&rogue), vec![]);
        assert_eq!(f.import_block(b, LATE), rejected(BlockError::UnregisteredProposer));
    }

    #[test]
    fn wrong_proposer_key_is_rejected() {
        let mut f = follower();
        let other = Key::new();
        let g = f.tip().clone();
        // claims the founder's slot but presents (and signs with) a key the founder never registered
        let b = make_block(&g, 1, &founder(), &other.pk, Some(&other), vec![]);
        assert_eq!(f.import_block(b, LATE), rejected(BlockError::WrongProposerKey));
    }

    #[test]
    fn out_of_turn_block_is_rejected() {
        let kb = Key::new();
        let mut f = follower();
        add_validator(&mut f, &kb, GENESIS_FOUNDER_STAKE);
        let g = f.tip().clone();
        let a_slot = slot_led_by(&f, &founder(), 0);
        let b_slot = slot_led_by(&f, &kb.address(), 0);
        // B signs a perfectly formed block in a slot that belongs to A
        let out_of_turn = make_block(&g, a_slot, &kb.address(), &kb.pk, Some(&kb), vec![]);
        assert_eq!(f.import_block(out_of_turn, LATE), rejected(BlockError::OutOfTurn));
        // the same block in B's own slot is fine
        let in_turn = make_block(&g, b_slot, &kb.address(), &kb.pk, Some(&kb), vec![]);
        assert_eq!(f.import_block(in_turn, LATE), ImportOutcome::NewHead { reorg_depth: 0 });
    }

    #[test]
    fn slot_and_timestamp_rules() {
        let mut v = validator_node();
        let b1 = next_block(&mut v);
        let mut f = follower();
        f.import_block(b1.clone(), LATE);
        let s = slot_led_by(&f, &founder(), b1.slot);
        // slot not after the parent's
        let mut same_slot = make_block(&b1, b1.slot, &founder(), &gv().pk, Some(gv()), vec![]);
        assert_eq!(f.import_block(same_slot.clone(), LATE), rejected(BlockError::BadSlot));
        same_slot.slot = b1.slot - 1;
        reseal(&mut same_slot, Some(gv()));
        assert_eq!(f.import_block(same_slot, LATE), rejected(BlockError::BadSlot));
        // timestamp outside its slot
        let mut late_ts = make_block(&b1, s, &founder(), &gv().pk, Some(gv()), vec![]);
        late_ts.timestamp = at(s) + SLOT_SECONDS;
        reseal(&mut late_ts, Some(gv()));
        assert_eq!(f.import_block(late_ts, LATE), rejected(BlockError::BadTimestamp));
        // a block from the future is ignored (no penalty) and accepted once its time has come
        let future = make_block(&b1, s, &founder(), &gv().pk, Some(gv()), vec![]);
        let now = at(s) - MAX_FUTURE_DRIFT_SECS - 1;
        assert_eq!(f.import_block(future.clone(), now), ImportOutcome::FromFuture);
        assert_eq!(ImportOutcome::FromFuture.verdict(), Verdict::Ignore);
        assert_eq!(f.import_block(future.clone(), now + 1), ImportOutcome::NewHead { reorg_depth: 0 });
        // overflowing slot numbers are rejected, not wrapped
        let mut huge = make_block(&future, future.slot + 1, &founder(), &gv().pk, Some(gv()), vec![]);
        huge.slot = u64::MAX;
        reseal(&mut huge, Some(gv()));
        assert_eq!(f.import_block(huge, LATE), rejected(BlockError::BadSlot));
    }

    #[test]
    fn body_must_match_the_signed_header() {
        let key = sk(9);
        let staker = address_from_public_key(&secp_pk(&key));
        let mut v = validator_node();
        let mut f = follower();
        fund(&mut v, &staker, 2_000_000);
        fund(&mut f, &staker, 2_000_000);
        v.add_to_pool(secp_tx(9, 1, 1_000_000)).unwrap();
        let b = next_block(&mut v);
        assert_eq!(b.transactions.len(), 1);
        // transactions stripped / swapped after signing
        let mut stripped = b.clone();
        stripped.transactions.clear();
        assert_eq!(f.import_block(stripped, LATE), rejected(BlockError::BadTxRoot));
        // a correctly signed block with wrong fee accounting
        let mut wrong_fees = b.clone();
        wrong_fees.fees_collected.insert("XSX".into(), 999);
        reseal(&mut wrong_fees, Some(gv()));
        assert!(matches!(f.import_block(wrong_fees, LATE), ImportOutcome::Rejected(BlockError::InvalidBody(e)) if e.contains("fees_collected")));
        // a correctly signed block with an invalid transaction (overspend)
        let g = f.tip().clone();
        let bad_tx = secp_tx(9, 1, 5_000_000);
        let overspend = make_block(&g, b.slot, &founder(), &gv().pk, Some(gv()), vec![bad_tx]);
        assert!(matches!(f.import_block(overspend, LATE), ImportOutcome::Rejected(BlockError::InvalidBody(e)) if e.contains("Insufficient")));
        assert_eq!(f.import_block(b, LATE), ImportOutcome::NewHead { reorg_depth: 0 });
    }

    #[test]
    fn genesis_and_foreign_chain_blocks_are_refused() {
        let mut f = follower();
        assert_eq!(f.import_block(genesis_block(&params_for("x")), LATE), rejected(BlockError::Genesis));
        // the v9 chain id with the very same keys: its blocks cannot link to our genesis ...
        let mut v9 = MethaloxChain::new(params_for("methalox-testnet-v9"), Some(gv().signer())).in_memory();
        let foreign = next_block(&mut v9);
        assert_eq!(f.import_block(foreign.clone(), LATE), ImportOutcome::Orphan);
        assert_eq!(ImportOutcome::Orphan.verdict(), Verdict::Ignore);
        // ... and re-pointed at our genesis its signature no longer matches (the header commits to the chain id)
        let mut relinked = foreign;
        relinked.prev_hash = f.genesis_hash().to_string();
        relinked.hash = hex::encode(header_hash("methalox-testnet-v9", &relinked));
        assert_eq!(f.import_block(relinked, LATE), rejected(BlockError::BadHash));
        assert_eq!(f.blocks.len(), 1);
    }

    // ── equivocation ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn equivocation_is_detected_and_both_blocks_weigh_nothing() {
        // the genesis validator key in two processes (separate guards) signs two blocks for one slot
        let mut p = validator_node();
        let mut q = validator_node();
        let s = slot_led_by(&p, &founder(), 0);
        let first = p.produce_block(at(s)).unwrap();
        let second = q.produce_block(at(s) + 1).unwrap();
        assert_ne!(first.hash, second.hash);
        assert_eq!((first.slot, first.index), (second.slot, second.index));

        let mut r = follower();
        assert_eq!(r.import_block(first.clone(), LATE), ImportOutcome::NewHead { reorg_depth: 0 });
        assert_eq!(r.import_block(second.clone(), LATE), ImportOutcome::Equivocation);
        assert_eq!(ImportOutcome::Equivocation.verdict(), Verdict::Accept, "evidence is spread, not hidden");
        // both blocks weigh 0: the head falls back to their parent, the slot is effectively skipped
        assert_eq!(r.tip().index, 0, "neither equivocating block stays head");
        assert_eq!(r.equivocations.len(), 1);
        let ev = &r.equivocations[0];
        assert_eq!((ev.validator.as_str(), ev.slot), (founder().as_str(), s));
        // the evidence is self-contained: both headers verify under the same registered key
        for b in [&ev.first, &ev.second] {
            assert!(b.transactions.is_empty());
            let digest = header_hash(CHAIN_ID, b);
            assert_eq!(hex::encode(digest), b.hash);
            assert!(sigverify::verify_mldsa44(&gv().pk, &b.signature, &digest).is_ok());
        }
        assert_ne!(ev.first.hash, ev.second.hash);
        // arrival order does not matter: another node seeing them the other way round agrees
        let mut r2 = follower();
        r2.import_block(second, LATE);
        r2.import_block(first, LATE);
        assert_eq!(r2.tip().hash, r.tip().hash);
        // the next honest block (on the parent) becomes head
        let mut honest = validator_node();
        let next = honest.produce_block(at(slot_led_by(&honest, &founder(), s))).unwrap();
        assert_eq!(r.import_block(next.clone(), LATE), ImportOutcome::NewHead { reorg_depth: 0 });
        assert_eq!(r.tip().hash, next.hash);
    }

    #[test]
    fn a_validator_never_signs_twice_for_one_slot() {
        let mut v = validator_node();
        let s = slot_led_by(&v, &founder(), 0);
        assert!(v.produce_block(at(s)).is_some());
        assert!(v.produce_block(at(s) + 1).is_none(), "signing guard: one block per slot");
    }

    // ── fork choice ──────────────────────────────────────────────────────────────────────────
    // Deterministic forks: the sole validator's key in two nodes that do not hear each other,
    // producing in different slots (no equivocation).

    #[test]
    fn heavier_branch_wins_and_replaced_txs_return_to_the_pool() {
        let key = sk(11);
        let sender = address_from_public_key(&secp_pk(&key));
        let mut x = validator_node();
        let mut y = validator_node();
        fund(&mut x, &sender, 2_000_000);
        fund(&mut y, &sender, 2_000_000);
        let tx = secp_tx(11, 1, 1_000);
        x.add_to_pool(tx.clone()).unwrap();
        let xb = produce_in(&mut x, 1..=10);
        let yb = produce_in(&mut y, 11..=40);
        assert!(yb.len() > xb.len() && !xb.is_empty());
        assert_eq!(xb[0].transactions, vec![tx.clone()]);

        let outcomes = import_all(&mut x, &yb);
        assert!(outcomes.contains(&ImportOutcome::NewHead { reorg_depth: xb.len() as u64 }), "{:?}", outcomes);
        assert_eq!(x.tip().hash, yb.last().unwrap().hash);
        assert_eq!(x.ledger(), y.ledger());
        assert_eq!(x.tx_pool, vec![tx], "the replaced block's tx is pending again");
        assert_eq!(x.side_blocks.len(), xb.len(), "the lighter branch stays a fork candidate");
        // y does not move to the lighter branch
        assert!(import_all(&mut y, &xb).iter().all(|o| *o == ImportOutcome::StoredFork));
        assert_eq!(y.tip().hash, x.tip().hash);
    }

    #[test]
    fn equal_weight_tie_break_is_deterministic() {
        let mut x = validator_node();
        let mut y = validator_node();
        let sx = slot_led_by(&x, &founder(), 0);
        let sy = slot_led_by(&y, &founder(), sx);
        let bx = produce_in(&mut x, sx..=sx).remove(0);
        let by = produce_in(&mut y, sy..=sy).remove(0);
        assert!(bx.slot < by.slot);
        // one node sees x first, the other y first: both settle on the earlier slot
        let mut n1 = follower();
        let mut n2 = follower();
        assert_eq!(n1.import_block(bx.clone(), LATE), ImportOutcome::NewHead { reorg_depth: 0 });
        assert_eq!(n1.import_block(by.clone(), LATE), ImportOutcome::StoredFork);
        assert_eq!(n2.import_block(by.clone(), LATE), ImportOutcome::NewHead { reorg_depth: 0 });
        assert_eq!(n2.import_block(bx.clone(), LATE), ImportOutcome::NewHead { reorg_depth: 1 });
        assert_eq!(n1.tip().hash, bx.hash);
        assert_eq!(n2.tip().hash, bx.hash);
        // weight beats the tie-break: one more block on y's branch wins everywhere
        let by2 = produce_in(&mut y, sy + 1..=sy + 50).remove(0);
        for n in [&mut n1, &mut n2] {
            assert_eq!(n.import_block(by2.clone(), LATE), ImportOutcome::NewHead { reorg_depth: 1 });
            assert_eq!(n.tip().hash, by2.hash);
        }
    }

    #[test]
    fn reorgs_deeper_than_the_finality_checkpoint_are_refused() {
        let mut x = validator_node();
        let xb = produce_in(&mut x, 1..=(FINALITY_DEPTH + 30));
        let x_height = x.tip().index;
        assert_eq!(x.finalized_height(), x_height - FINALITY_DEPTH);
        // a much heavier branch from genesis (fork point below the checkpoint) is refused
        let mut y = validator_node();
        let yb = produce_in(&mut y, 1000..=1000 + 3 * FINALITY_DEPTH);
        assert!(yb.len() as u64 > 2 * x_height);
        let outcomes = import_all(&mut x, &yb);
        assert_eq!(outcomes[0], ImportOutcome::BelowFinality);
        assert!(outcomes.iter().all(|o| matches!(o, ImportOutcome::BelowFinality | ImportOutcome::Orphan)));
        assert_eq!(x.tip().index, x_height);
        assert_eq!(x.tip().hash, xb.last().unwrap().hash);
        // a heavier branch forking just above the checkpoint is accepted (reorg within the window)
        let fork_at = x.finalized_height() + 1;
        let mut z = validator_node();
        import_all(&mut z, &xb[..fork_at as usize]);
        assert_eq!(z.tip().index, fork_at);
        let zb = produce_in(&mut z, 5000..=5000 + 2 * FINALITY_DEPTH);
        let outcomes = import_all(&mut x, &zb);
        let depth = x_height - fork_at;
        assert!(outcomes.contains(&ImportOutcome::NewHead { reorg_depth: depth }), "{:?}", outcomes);
        assert!(depth <= FINALITY_DEPTH);
        assert_eq!(x.tip().hash, z.tip().hash);
        // the old branch and everything below the new checkpoint is pruned
        assert!(x.states.len() as u64 <= FINALITY_DEPTH + 1 + x.side_blocks.len() as u64);
        assert!(x.side_blocks.values().all(|b| b.index > x.finalized_height()));
    }

    // ── sync ─────────────────────────────────────────────────────────────────────────────────

    /// Run the request/response loop between `from` (serving) and `to` until `to` asks no more.
    fn sync_from(to: &mut MethaloxChain, from: &mut MethaloxChain, mut req: SyncMessage) -> usize {
        let mut rounds = 0;
        loop {
            rounds += 1;
            assert!(rounds < 100);
            let (verdict, resp) = from.handle_sync(req, LATE);
            assert_eq!(verdict, Verdict::Accept);
            let Some(resp) = resp else { return rounds };
            let (verdict, next) = to.handle_sync(resp, LATE);
            assert_eq!(verdict, Verdict::Accept);
            match next {
                Some(n) => req = n,
                None => return rounds,
            }
        }
    }

    #[test]
    fn lagging_node_catches_up_by_sync() {
        let mut v = validator_node();
        produce_in(&mut v, 1..=130);
        let mut f = follower();
        let req = f.sync_request_next();
        assert!(sync_from(&mut f, &mut v, req) >= 2, "more than one batch");
        assert_eq!(f.tip().hash, v.tip().hash);
        assert_eq!(f.ledger(), v.ledger());
    }

    #[test]
    fn node_on_a_lighter_fork_recovers_by_sync() {
        let mut x = validator_node();
        let mut y = validator_node();
        produce_in(&mut x, 1..=10);
        produce_in(&mut y, 11..=60);
        assert!(y.tip().index > x.tip().index);
        // x asks for what follows its tip; the first block it gets has an unknown parent (other fork),
        // so x re-asks from just above its checkpoint and reorganises onto the heavier chain
        let req = x.sync_request_next();
        sync_from(&mut x, &mut y, req);
        assert_eq!(x.tip().hash, y.tip().hash);
    }

    #[test]
    fn sync_of_another_genesis_or_with_invalid_blocks() {
        let mut v = validator_node();
        produce_in(&mut v, 1..=5);
        let mut foreign = MethaloxChain::new(params_for("methalox-testnet-v9"), Some(gv().signer())).in_memory();
        produce_in(&mut foreign, 1..=5);
        let mut f = follower();
        // requests and responses for another genesis are ignored
        let foreign_req = foreign.sync_request(1);
        assert_eq!(v.handle_sync(foreign_req, LATE), (Verdict::Ignore, None));
        let foreign_resp = SyncMessage::BlocksResponse { genesis_hash: foreign.genesis_hash().into(), blocks: foreign.blocks[1..].to_vec() };
        assert_eq!(f.handle_sync(foreign_resp, LATE).0, Verdict::Ignore);
        // foreign blocks mislabelled with our genesis do not link up (and nothing is adopted)
        let mislabelled = SyncMessage::BlocksResponse { genesis_hash: f.genesis_hash().into(), blocks: foreign.blocks[1..].to_vec() };
        f.handle_sync(mislabelled, LATE);
        assert_eq!(f.blocks.len(), 1);
        // a response carrying an unsigned block is rejected (and the sender penalised)
        let mut blocks = v.blocks[1..].to_vec();
        blocks[2].signature.clear();
        let poisoned = SyncMessage::BlocksResponse { genesis_hash: f.genesis_hash().into(), blocks };
        assert_eq!(f.handle_sync(poisoned, LATE).0, Verdict::Reject);
        assert_eq!(f.tip().index, 2, "the valid prefix was applied");
    }

    #[test]
    fn gossip_orphan_triggers_the_right_sync_request() {
        let mut v = validator_node();
        let vb = produce_in(&mut v, 1..=20);
        let mut f = follower();
        // far ahead: we are behind, ask from our tip
        let (outcome, req) = f.handle_block(vb.last().unwrap().clone(), LATE);
        assert_eq!(outcome, ImportOutcome::Orphan);
        assert_eq!(req, Some(SyncMessage::RequestBlocks { genesis_hash: f.genesis_hash().into(), from_index: 1 }));
    }

    #[test]
    fn peers_are_banned_after_repeated_invalid_messages() {
        let mut p: PeerPenalties<PeerId> = PeerPenalties::new(PEER_BAN_THRESHOLD);
        let bad = PeerId::random();
        let good = PeerId::random();
        for i in 1..PEER_BAN_THRESHOLD {
            assert!(!p.strike(&bad), "strike {}", i);
            assert!(!p.is_banned(&bad));
        }
        assert!(p.strike(&bad), "banned exactly at the threshold");
        assert!(p.is_banned(&bad));
        assert!(!p.strike(&bad), "reported once");
        assert!(!p.is_banned(&good));
        for (o, v) in [
            (ImportOutcome::NewHead { reorg_depth: 0 }, Verdict::Accept),
            (ImportOutcome::StoredFork, Verdict::Accept),
            (ImportOutcome::Duplicate, Verdict::Ignore),
            (ImportOutcome::BelowFinality, Verdict::Ignore),
            (ImportOutcome::ForkStoreFull, Verdict::Ignore),
            (rejected(BlockError::OutOfTurn), Verdict::Reject),
            (rejected(BlockError::BadSignature), Verdict::Reject),
        ] {
            assert_eq!(o.verdict(), v, "{:?}", o);
        }
        assert!(matches!(MessageAcceptance::from(Verdict::Reject), MessageAcceptance::Reject));
    }

    // ── validator registration / rotation / unregistration ──────────────────────────────────

    #[test]
    fn stake_tx_registers_a_validator_key_and_the_new_validator_produces() {
        // a secp256k1 (hardware-style) staker registers a node-resident ML-DSA-44 block key
        let staker = secp_address(70);
        let kb = Key::new();
        let mut a = validator_node();
        let mut b = node_with(Some(&kb));
        let mut f = follower();
        for n in [&mut a, &mut b, &mut f] {
            fund(n, &staker, 50_000_000);
        }
        let reg = kb.registration(CHAIN_ID, &staker);
        let stake = secp_validator_tx(70, TransactionKind::Stake { amount: GENESIS_FOUNDER_STAKE, registration: Some(reg) }, GENESIS_FOUNDER_STAKE, 1);
        a.add_to_pool(stake.clone()).unwrap();
        let b1 = next_block(&mut a);
        assert_eq!(b1.transactions, vec![stake]);
        for n in [&mut b, &mut f] {
            assert_eq!(n.import_block(b1.clone(), LATE), ImportOutcome::NewHead { reorg_depth: 0 });
        }
        let l = f.ledger();
        assert_eq!(l.validator_keys[&staker], kb.pk);
        assert_eq!(l.stake_of(&staker), GENESIS_FOUNDER_STAKE);
        let (balance, nonce) = l.account(&staker, "XSX");
        assert_eq!(nonce, 1);
        // stake debited without fee; the new validator already shares this block's tail reward
        assert!(balance >= 50_000_000 - GENESIS_FOUNDER_STAKE && balance < 50_000_000 - GENESIS_FOUNDER_STAKE + 1_000_000, "{}", balance);
        assert_eq!(l.eligible_validators().len(), 2);
        assert_eq!(l.key_owner(&kb.pk), Some(staker.as_str()));
        // both validators now produce in their own slots; everyone converges
        let mut produced = HashMap::new();
        for slot in b1.slot + 1..=b1.slot + 60 {
            for i in 0..2 {
                let block = [&mut a, &mut b][i].produce_block(at(slot));
                if let Some(block) = block {
                    *produced.entry(block.validator.clone()).or_insert(0) += 1;
                    for n in [&mut a, &mut b, &mut f] {
                        let o = n.import_block(block.clone(), at(slot));
                        assert!(matches!(o, ImportOutcome::NewHead { reorg_depth: 0 } | ImportOutcome::Duplicate), "{:?}", o);
                    }
                }
            }
        }
        assert!(produced.get(&staker).copied().unwrap_or(0) > 0 && produced.get(&founder()).copied().unwrap_or(0) > 0, "{:?}", produced);
        assert_eq!(a.tip().hash, b.tip().hash);
        assert_eq!(a.tip().hash, f.tip().hash);
        assert_eq!(a.ledger(), f.ledger());
    }

    #[test]
    fn registration_rules() {
        let staker = secp_address(71);
        let kb = Key::new();
        let l = funded_ledger(&staker, 50_000_000);
        let stake = |reg: Option<ValidatorRegistration>| secp_validator_tx(71, TransactionKind::Stake { amount: 1_000, registration: reg }, 1_000, 1);
        let err = |tx: &Transaction| l.validate_tx(CHAIN_ID, tx).unwrap_err();
        assert!(err(&stake(None)).contains("must register"));
        // proof of possession for another address / another chain / by another key
        assert!(err(&stake(Some(kb.registration(CHAIN_ID, &founder())))).contains("proof of possession"));
        assert!(err(&stake(Some(kb.registration("methalox-testnet-v9", &staker)))).contains("proof of possession"));
        let mut stolen = kb.registration(CHAIN_ID, &staker);
        stolen.public_key = Key::new().pk;
        assert!(err(&stake(Some(stolen))).contains("proof of possession"));
        // quantum first: a secp256k1 key cannot be a block key
        let secp_reg = ValidatorRegistration { public_key: secp_pk(&sk(5)), proof_of_possession: vec![] };
        assert!(err(&stake(Some(secp_reg))).contains("1312-byte ML-DSA-44"));
        // a key already registered to another address (the genesis validator key)
        assert!(err(&stake(Some(gv().registration(CHAIN_ID, &staker)))).contains("already registered to another address"));
        // validator txs act on the sender's own XSX account, amounts must match
        let mut to_other = unsigned_tx(&sk(71), 1, 1_000);
        to_other.kind = TransactionKind::Stake { amount: 1_000, registration: Some(kb.registration(CHAIN_ID, &staker)) };
        let to_other = with_sig(to_other.clone(), sign_raw(&to_other, &sk(71)));
        assert!(err(&to_other).contains("own address"));
        let mismatch = secp_validator_tx(71, TransactionKind::Stake { amount: 999, registration: Some(kb.registration(CHAIN_ID, &staker)) }, 1_000, 1);
        assert!(err(&mismatch).contains("must equal"));
        let zero = secp_validator_tx(71, TransactionKind::Stake { amount: 0, registration: Some(kb.registration(CHAIN_ID, &staker)) }, 0, 1);
        assert!(err(&zero).contains("greater than zero"));
        // the registration is covered by the account signature
        let good = stake(Some(kb.registration(CHAIN_ID, &staker)));
        l.validate_tx(CHAIN_ID, &good).unwrap();
        let mut swapped = good.clone();
        swapped.kind = TransactionKind::Stake { amount: 1_000, registration: Some(Key::new().registration(CHAIN_ID, &staker)) };
        assert!(err(&swapped).contains("signature"));
        assert_eq!(tx_fee(&good), 0);
        // after registering, a top-up stake needs no key
        let mut l2 = l.clone();
        l2.apply_tx(&good);
        let top_up = secp_validator_tx(71, TransactionKind::Stake { amount: 500, registration: None }, 500, 2);
        l2.validate_tx(CHAIN_ID, &top_up).unwrap();
    }

    #[test]
    fn rotation_and_unregistration_need_a_signed_tx() {
        let staker = secp_address(72);
        let (k1, k2) = (Key::new(), Key::new());
        let mut l = funded_ledger(&staker, 50_000_000);
        // nothing to rotate / unregister yet
        let rotate = |reg: ValidatorRegistration, nonce| secp_validator_tx(72, TransactionKind::RotateValidatorKey { registration: reg }, 0, nonce);
        let unregister = |nonce| secp_validator_tx(72, TransactionKind::UnregisterValidator, 0, nonce);
        assert!(l.validate_tx(CHAIN_ID, &rotate(k2.registration(CHAIN_ID, &staker), 1)).unwrap_err().contains("no validator key"));
        assert!(l.validate_tx(CHAIN_ID, &unregister(1)).unwrap_err().contains("no validator key"));
        let stake = secp_validator_tx(72, TransactionKind::Stake { amount: 1_000_000, registration: Some(k1.registration(CHAIN_ID, &staker)) }, 1_000_000, 1);
        l.validate_tx(CHAIN_ID, &stake).unwrap();
        l.apply_tx(&stake);
        // rotation: amount 0, a different key, valid proof of possession
        assert!(l.validate_tx(CHAIN_ID, &rotate(k1.registration(CHAIN_ID, &staker), 2)).unwrap_err().contains("equals the registered"));
        let mut paid = rotate(k2.registration(CHAIN_ID, &staker), 2);
        paid.amount = 5;
        let paid = with_sig(paid.clone(), sign_raw(&paid, &sk(72)));
        assert!(l.validate_tx(CHAIN_ID, &paid).unwrap_err().contains("amount 0"));
        let rot = rotate(k2.registration(CHAIN_ID, &staker), 2);
        l.validate_tx(CHAIN_ID, &rot).unwrap();
        l.apply_tx(&rot);
        assert_eq!(l.validator_keys[&staker], k2.pk);
        assert_eq!(l.key_owner(&k1.pk), None, "the old key is released");
        // unregistration keeps the stake locked but removes the key
        let unreg = unregister(3);
        l.validate_tx(CHAIN_ID, &unreg).unwrap();
        l.apply_tx(&unreg);
        assert!(!l.validator_keys.contains_key(&staker));
        assert_eq!(l.stake_of(&staker), 1_000_000);
        assert_eq!(l.eligible_validators().len(), 1);
        // the last validator can never unregister (the chain would halt)
        let founder_unreg = mldsa_tx(&fx().founder, TransactionKind::UnregisterValidator, &founder(), 0, 1);
        assert!(l.validate_tx(CHAIN_ID, &founder_unreg).unwrap_err().contains("last validator"));
    }

    #[test]
    fn rotated_out_key_can_no_longer_produce() {
        // the founder (offline key, signs this one tx) rotates the genesis validator key
        let new_key = Key::new();
        let mut a = validator_node();
        let mut f = follower();
        let rot = mldsa_tx(&fx().founder, TransactionKind::RotateValidatorKey { registration: new_key.registration(CHAIN_ID, &founder()) }, &founder(), 0, 1);
        a.add_to_pool(rot).unwrap();
        let b1 = next_block(&mut a);
        f.import_block(b1.clone(), LATE);
        assert_eq!(f.ledger().validator_keys[&founder()], new_key.pk);
        // the old key's node stops producing; its forged attempts are refused
        assert!(a.produce_block(at(b1.slot + 1)).is_none(), "old key is no longer registered");
        let s = slot_led_by(&f, &founder(), b1.slot);
        let old = make_block(&b1, s, &founder(), &gv().pk, Some(gv()), vec![]);
        assert_eq!(f.import_block(old, LATE), rejected(BlockError::WrongProposerKey));
        let claims_new = make_block(&b1, s, &founder(), &new_key.pk, Some(gv()), vec![]);
        assert_eq!(f.import_block(claims_new, LATE), rejected(BlockError::BadSignature));
        let new = make_block(&b1, s, &founder(), &new_key.pk, Some(&new_key), vec![]);
        assert_eq!(f.import_block(new, LATE), ImportOutcome::NewHead { reorg_depth: 0 });
    }

    // ── transaction signatures are bound to the chain id ────────────────────────────────────

    #[test]
    fn transaction_signatures_do_not_replay_across_chains() {
        let key = sk(73);
        let base = unsigned_tx(&key, 1, 1_000);
        let l = funded_ledger(&base.from, 10_000);
        let for_v9 = with_sig(base.clone(), sign_raw_for("methalox-testnet-v9", &base, &key));
        assert!(l.validate_tx(CHAIN_ID, &for_v9).is_err(), "a v9 signature is not valid on v10");
        assert!(l.validate_tx("methalox-testnet-v9", &for_v9).is_ok(), "(it is a valid v9 signature)");
        let for_v10 = with_sig(base.clone(), sign_raw(&base, &key));
        assert!(l.validate_tx(CHAIN_ID, &for_v10).is_ok());
        assert!(l.validate_tx(&dev_chain_id(), &for_v10).is_err(), "nor across production and dev");
        // the legacy v9 message (bincode of the tx, no domain) is not accepted either
        let mut legacy = base.clone();
        legacy.signature = vec![];
        let digest: [u8; 32] = Sha256::digest(bincode::serialize(&legacy).unwrap()).into();
        let legacy_sig = SECP256K1.sign_ecdsa(&Message::from_digest(digest), &key).serialize_compact().to_vec();
        assert!(l.validate_tx(CHAIN_ID, &with_sig(base, legacy_sig)).is_err());
        // ML-DSA-44 likewise
        let tx = mldsa_tx(&fx().founder, TransactionKind::Transfer, &"ab".repeat(32), 10, 1);
        let gl = Ledger::genesis(&test_params());
        assert!(gl.validate_tx(CHAIN_ID, &tx).is_ok());
        assert!(gl.validate_tx("methalox-testnet-v9", &tx).is_err());
        let msg = tx_signing_message(CHAIN_ID, &tx).unwrap();
        assert!(msg.starts_with(TX_SIGNING_DOMAIN));
    }

    // ── state files: old chains refused, own state round-trips ──────────────────────────────

    /// Mirror of the v9 on-disk layout (`MethaloxChainState` of the v9 node), to write a genuine
    /// v9-shaped chain_state.bin.
    #[derive(Serialize)]
    struct V9Block {
        index: u64,
        timestamp: u64,
        transactions: Vec<u8>,
        prev_hash: String,
        hash: String,
        validator: String,
        fees_collected: HashMap<String, u64>,
        vrf_proof: Vec<u8>,
        vrf_output: Vec<u8>,
        signature: Vec<u8>,
    }

    #[derive(Serialize)]
    struct V9State {
        blocks: Vec<V9Block>,
        balances: HashMap<String, HashMap<String, (u64, u64)>>,
        treasury: HashMap<String, u64>,
        xsx_circulating: u64,
        tx_pool: Vec<u8>,
        validators: HashSet<String>,
        staked: HashMap<String, u64>,
        vrf_public_keys: HashMap<String, Vec<u8>>,
        node_vrf_public_bytes: Vec<u8>,
    }

    #[test]
    fn v9_and_v8_state_files_are_refused_and_left_untouched() {
        let path = tmp_path("v9_state.bin");
        let v9 = V9State {
            blocks: vec![V9Block {
                index: 0,
                timestamp: GENESIS_TIMESTAMP,
                transactions: vec![],
                prev_hash: "methalox-testnet-v9".into(),
                hash: "ab".repeat(32),
                validator: founder(),
                fees_collected: HashMap::new(),
                vrf_proof: vec![],
                vrf_output: vec![],
                signature: vec![],
            }],
            balances: HashMap::new(),
            treasury: HashMap::new(),
            xsx_circulating: GENESIS_FOUNDER_BALANCE,
            tx_pool: vec![],
            validators: [founder()].into_iter().collect(),
            staked: [(founder(), GENESIS_FOUNDER_STAKE)].into_iter().collect(),
            vrf_public_keys: HashMap::new(),
            node_vrf_public_bytes: vec![],
        };
        fs::write(&path, bincode::serialize(&v9).unwrap()).unwrap();
        let before = fs::read(&path).unwrap();
        let err = load_chain_from(&path, test_params(), None).err().expect("v9 state must be refused");
        assert!(err.contains("not a v10 state file"), "{}", err);
        assert!(err.contains("methalox-testnet-v9") && err.contains("methalox-testnet-v8"), "{}", err);
        assert!(err.contains(&format!("rm {}", path)), "{}", err);
        assert_eq!(fs::read(&path).unwrap(), before, "the old file is left untouched");
        let _ = fs::remove_file(&path);

        // the real v9 chain_state.bin of this machine, if present, is refused the same way
        for real in ["/home/box/Desktop/Warroom Blockchain/chain_state.bin", "/home/box/Desktop/Methalox_v8/chain_state.bin"] {
            if let Ok(bytes) = fs::read(real) {
                let copy = tmp_path("real_old_state.bin");
                fs::write(&copy, &bytes).unwrap();
                let err = load_chain_from(&copy, test_params(), None).err().expect("old state refused");
                assert!(err.contains("not a v10 state file"), "{}: {}", real, err);
                let _ = fs::remove_file(&copy);
            }
        }
    }

    #[test]
    fn v10_state_of_another_chain_is_refused() {
        let path = tmp_path("other_chain_state.bin");
        let mut dev = MethaloxChain::new(params_for(&dev_chain_id()), Some(gv().signer())).with_state_path(&path);
        next_block(&mut dev);
        dev.save_to_disk();
        let err = load_chain_from(&path, test_params(), None).err().expect("other chain refused");
        assert!(err.contains("different chain") && err.contains(&format!("rm {}", path)), "{}", err);
        // same chain id, other genesis validator = other chain
        let other = ChainParams::new(CHAIN_ID, &fx().founder.hex(), &founder(), &Key::new().hex()).unwrap();
        let c = MethaloxChain::new(other, None).with_state_path(&path);
        c.save_to_disk();
        assert!(load_chain_from(&path, test_params(), None).err().unwrap().contains("different chain"));
        // corrupt body after the magic: refused, never overwritten
        let mut corrupt = STATE_MAGIC.to_vec();
        corrupt.extend_from_slice(b"garbage");
        fs::write(&path, &corrupt).unwrap();
        assert!(load_chain_from(&path, test_params(), None).err().unwrap().contains("cannot be decoded"));
        assert_eq!(fs::read(&path).unwrap(), corrupt);
        let _ = fs::remove_file(&path);
        // missing file: fresh genesis
        assert_eq!(load_chain_from(&path, test_params(), None).unwrap().blocks.len(), 1);
    }

    #[test]
    fn own_state_round_trips_and_the_node_continues() {
        let path = tmp_path("own_state.bin");
        let key = sk(74);
        let sender = address_from_public_key(&secp_pk(&key));
        let mut v = validator_node().with_state_path(&path);
        fund(&mut v, &sender, 1_000_000);
        produce_in(&mut v, 1..=(FINALITY_DEPTH + 10));
        v.add_to_pool(secp_tx(74, 1, 1_000)).unwrap();
        v.save_to_disk();
        assert!(fs::read(&path).unwrap().starts_with(STATE_MAGIC));
        let mut loaded = load_chain_from(&path, test_params(), Some(gv().signer())).unwrap();
        assert_eq!(loaded.blocks, v.blocks);
        assert_eq!(loaded.ledger(), v.ledger());
        assert_eq!(loaded.finalized_height(), v.finalized_height());
        assert_eq!(loaded.tx_pool, v.tx_pool);
        // the restored window still allows a reorg inside it and normal production
        assert_eq!(loaded.states.len() as u64, FINALITY_DEPTH + 1);
        let b = next_block(&mut loaded);
        assert_eq!(b.transactions.len(), 1);
        let _ = fs::remove_file(&path);
    }

    // ── validator key files ──────────────────────────────────────────────────────────────────

    #[test]
    fn validator_key_file_is_private_and_never_overwritten() {
        let dir = PathBuf::from(tmp_path("keys"));
        let path = dir.join("validator.key");
        let pk = generate_validator_key_file(&path).unwrap();
        assert_eq!(pk.len(), mldsa44::public_key_bytes());
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::read_to_string(validator_pub_path(&path)).unwrap().trim(), hex::encode(&pk));
        assert!(generate_validator_key_file(&path).unwrap_err().contains("refusing to overwrite"));
        let signer = load_validator_key(&path).unwrap();
        assert_eq!(signer.public_key, pk);
        let pop = signer.proof_of_possession(CHAIN_ID, &founder());
        assert!(sigverify::verify_mldsa44(&pk, &pop, &pop_message(CHAIN_ID, &founder())).is_ok());
        // readable by others: refused
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_validator_key(&path).err().unwrap().contains("chmod 600"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        // a damaged file is refused
        let bad = dir.join("bad.key");
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&bad).unwrap().write_all(b"nope").unwrap();
        assert!(load_validator_key(&bad).err().unwrap().contains("not a methalox validator key file"));
        // inside a git work tree: refused (keys must never end up in a repository)
        let repo = dir.join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        assert!(generate_validator_key_file(&repo.join("validator.key")).unwrap_err().contains("git repository"));
        fs::copy(&path, repo.join("copied.key")).unwrap();
        fs::set_permissions(repo.join("copied.key"), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_validator_key(&repo.join("copied.key")).err().unwrap().contains("git repository"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signing_guard_survives_restarts() {
        let dir = PathBuf::from(tmp_path("guard"));
        let path = dir.join("validator.key");
        generate_validator_key_file(&path).unwrap();
        let mut s = load_validator_key(&path).unwrap();
        assert!(s.guard.permit(5));
        assert!(!s.guard.permit(5));
        assert!(!s.guard.permit(4));
        let mut restarted = load_validator_key(&path).unwrap();
        assert!(!restarted.guard.permit(5), "a restart does not forget the last signed slot");
        assert!(restarted.guard.permit(6));
        assert_eq!(fs::metadata(validator_guard_path(&path)).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    // ── economics / formats ──────────────────────────────────────────────────────────────────

    #[test]
    fn tail_reward_goes_to_eligible_validators_and_supply_is_exact() {
        let mut v = validator_node();
        let keyless = secp_address(75);
        v.ledger_mut().staked.insert(keyless.clone(), GENESIS_FOUNDER_STAKE * 3);
        let before = v.ledger().clone();
        next_block(&mut v);
        let after = v.ledger();
        assert_eq!(after.account(&keyless, "XSX").0, 0, "stake without a block key earns nothing");
        let credited = after.account(&founder(), "XSX").0 - before.account(&founder(), "XSX").0;
        assert!(credited > 0);
        assert_eq!(after.xsx_circulating - before.xsx_circulating, credited, "circulating grows by exactly what was credited");
    }

    #[test]
    fn founder_cut_goes_to_the_params_founder() {
        let key = sk(61);
        let sender = address_from_public_key(&secp_pk(&key));
        let mut c = validator_node();
        fund(&mut c, &sender, 2_000_000);
        c.add_to_pool(secp_tx(61, 1, 1_000_000)).unwrap();
        let before = c.ledger().account(&founder(), "XSX").0;
        next_block(&mut c);
        // fee 1000: proposer(=founder) 500 + founder rake 500 - 5 burn = 995, plus the tail reward
        assert!(c.ledger().account(&founder(), "XSX").0 - before >= 995);
    }

    #[test]
    fn fee_is_0_1_percent_for_transfers_only() {
        assert_eq!(tx_fee(&secp_tx(3, 1, 1_000_000)), 1_000);
        let stake = secp_validator_tx(3, TransactionKind::UnregisterValidator, 0, 1);
        assert_eq!(tx_fee(&stake), 0);
    }

    /// Cross-implementation vectors: the wallet (Methalox_Wallet tests/wallet.rs) pins the same
    /// SHA-256 of the v10 signing message, so a format drift on either side fails a test.
    #[test]
    fn tx_signing_message_golden_vector() {
        let pk = hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
        let from = hex::encode(Sha256::digest(&pk));
        let tx = |to: &str, amount: u64, kind: TransactionKind, nonce: u64, timestamp: u64| Transaction {
            from: from.clone(), public_key: pk.clone(), to: to.into(), amount, kind,
            signature: vec![1, 2, 3], timestamp, nonce,
            commitment: String::new(), blinding_factor: 0, asset: "XSX".into(),
        };
        let digest = |t: &Transaction| hex::encode(Sha256::digest(tx_signing_message(CHAIN_ID, t).unwrap()));
        let transfer = tx(&"1".repeat(64), 1000, TransactionKind::Transfer, 1, 1_700_000_000);
        assert_eq!(digest(&transfer), "3e6193506e7c53125f347e51949ea1c7a42d0171c4482f9d91193f1fb5f3dd90");
        let registration = ValidatorRegistration { public_key: vec![7; 1312], proof_of_possession: vec![8; 2420] };
        let stake = tx(&from, 500, TransactionKind::Stake { amount: 500, registration: Some(registration) }, 2, 1_700_000_001);
        assert_eq!(digest(&stake), "5ad51722004ec1c6fef9d4d871233645398ad4c9d6fcd1f19cb4bed0fd9a0d10");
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
        // kind variants are append-only: Stake = 1 (amount, Option<registration>), Rotate = 2, Unregister = 3
        let reg = ValidatorRegistration { public_key: vec![7], proof_of_possession: vec![8, 9] };
        let mut stake = 1u32.to_le_bytes().to_vec();
        stake.extend(500u64.to_le_bytes());
        stake.push(1); // Some
        b(&[7], &mut stake);
        b(&[8, 9], &mut stake);
        assert_eq!(bincode::serialize(&TransactionKind::Stake { amount: 500, registration: Some(reg.clone()) }).unwrap(), stake);
        assert_eq!(bincode::serialize(&TransactionKind::Stake { amount: 500, registration: None }).unwrap()[12], 0);
        assert_eq!(bincode::serialize(&TransactionKind::RotateValidatorKey { registration: reg }).unwrap()[..4], 2u32.to_le_bytes());
        assert_eq!(bincode::serialize(&TransactionKind::UnregisterValidator).unwrap(), 3u32.to_le_bytes());
    }

    #[test]
    fn tx_root_commits_to_order_and_content() {
        let (a, b, c) = (secp_tx(1, 1, 10), secp_tx(2, 1, 20), secp_tx(4, 1, 30));
        assert_eq!(tx_root(&[]), hex::encode(Sha256::digest([])));
        assert_ne!(tx_root(&[a.clone(), b.clone()]), tx_root(&[b.clone(), a.clone()]));
        assert_ne!(tx_root(&[a.clone(), b.clone(), c.clone()]), tx_root(&[a.clone(), b.clone()]));
        // the odd last leaf is promoted, never duplicated: [a,b,c] != [a,b,c,c]
        assert_ne!(tx_root(&[a.clone(), b.clone(), c.clone()]), tx_root(&[a.clone(), b.clone(), c.clone(), c.clone()]));
        let mut tampered = a.clone();
        tampered.amount += 1;
        assert_ne!(tx_root(&[a]), tx_root(&[tampered]));
    }

    #[test]
    fn topics_and_protocol_are_namespaced_by_chain_id() {
        let t = Topics::new(CHAIN_ID);
        for (topic, kind) in [(&t.blocks, "blocks"), (&t.txs, "txs"), (&t.sync, "sync")] {
            assert_eq!(topic.hash().into_string(), format!("methalox-testnet-v10/{}", kind));
        }
        for old in RETIRED_CHAIN_IDS {
            assert_ne!(CHAIN_ID, *old);
            let o = Topics::new(old);
            for (new, old) in [(&t.blocks, &o.blocks), (&t.txs, &o.txs), (&t.sync, &o.sync)] {
                assert_ne!(new.hash(), old.hash());
            }
            assert_ne!(gossip_protocol_prefix(CHAIN_ID), gossip_protocol_prefix(old));
        }
        for old in ["methalox-blocks", "methalox-txs", "methalox-sync"] {
            assert!([&t.blocks, &t.txs, &t.sync].iter().all(|n| n.hash().into_string() != old));
        }
        for id in [CHAIN_ID.to_string(), dev_chain_id()] {
            gossip_config(&id).expect("valid gossipsub config");
            assert!(gossip_protocol_prefix(&id).starts_with('/'));
        }
        assert_ne!(gossip_protocol_prefix(CHAIN_ID), "/meshsub", "v8 peers speak /meshsub/1.1.0");
    }

    // ── secp256k1 / EIP-191 (hardware wallets), now over the chain-bound message ────────────

    #[test]
    fn secp256k1_tx_validates_and_rejects_tampering() {
        let tx = secp_tx(7, 1, 1_000_000);
        let l = funded_ledger(&tx.from, 2_000_000);
        assert!(l.validate_tx(CHAIN_ID, &tx).is_ok());
        let mut bad = tx.clone(); bad.amount += 1;
        assert!(l.validate_tx(CHAIN_ID, &bad).is_err());
        let mut bad = tx.clone(); bad.from = founder();
        assert!(l.validate_tx(CHAIN_ID, &bad).is_err());
        let mut bad = tx.clone(); bad.public_key = vec![];
        assert!(l.validate_tx(CHAIN_ID, &bad).is_err());
        let mut bad = tx.clone(); bad.nonce = 2;
        assert!(l.validate_tx(CHAIN_ID, &bad).is_err());
    }

    #[test]
    fn eip191_signature_accepted() {
        let key = sk(21);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let sig = sign_eip191(&base, &key);
        assert_eq!((sig.len(), sig[0]), (66, 0x19));
        let tx = with_sig(base, sig.clone());
        let l = funded_ledger(&tx.from, 2_000_000);
        assert!(l.validate_tx(CHAIN_ID, &tx).is_ok());
        let mut sig01 = sig;
        sig01[65] -= 27;
        assert!(l.validate_tx(CHAIN_ID, &with_sig(tx.clone(), sig01)).is_ok());
    }

    #[test]
    fn eip191_tampered_bad_v_or_foreign_rejected() {
        let key = sk(22);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let tx = with_sig(base.clone(), sign_eip191(&base, &key));
        let l = funded_ledger(&tx.from, 2_000_000);
        let mut bad = tx.clone(); bad.to = "mallory".into();
        assert!(l.validate_tx(CHAIN_ID, &bad).is_err());
        for i in [1usize, 33] {
            let mut bad = tx.clone(); bad.signature[i] ^= 1;
            assert!(l.validate_tx(CHAIN_ID, &bad).is_err(), "flip at {}", i);
        }
        assert!(l.validate_tx(CHAIN_ID, &with_sig(base.clone(), sign_eip191(&base, &sk(23)))).is_err());
        for v in [2u8, 3, 26, 29, 35, 255] {
            let mut bad = tx.clone(); bad.signature[65] = v;
            assert!(l.validate_tx(CHAIN_ID, &bad).is_err(), "v = {}", v);
        }
        let mut flipped = tx.clone();
        flipped.signature[65] = if tx.signature[65] == 27 { 28 } else { 27 };
        assert!(l.validate_tx(CHAIN_ID, &flipped).is_err());
        let mut fake = vec![0x19];
        fake.extend(sign_raw(&base, &key));
        fake.push(27);
        assert!(l.validate_tx(CHAIN_ID, &with_sig(base.clone(), fake)).is_err());
        for len in [0usize, 1, 63, 67, 100] {
            assert!(l.validate_tx(CHAIN_ID, &with_sig(base.clone(), vec![0x19; len])).is_err(), "len {}", len);
        }
    }

    #[test]
    fn high_s_accepted_after_normalize_low_s_too() {
        let key = sk(31);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let low = sign_raw(&base, &key);
        let high = high_s(&low);
        assert_ne!(low, high);
        let msg = tx_signing_message(CHAIN_ID, &base).unwrap();
        let digest: [u8; 32] = Sha256::digest(&msg).into();
        let pk = PublicKey::from_slice(&base.public_key).unwrap();
        let raw_high = secp256k1::ecdsa::Signature::from_compact(&high).unwrap();
        assert!(SECP256K1.verify_ecdsa(&Message::from_digest(digest), &raw_high, &pk).is_err(), "libsecp256k1 alone rejects high-S");
        let l = funded_ledger(&base.from, 2_000_000);
        for sig in [low.clone(), high.clone(), [low.clone(), vec![1]].concat(), [high.clone(), vec![0]].concat()] {
            assert!(l.validate_tx(CHAIN_ID, &with_sig(base.clone(), sig)).is_ok());
        }
        let mut bad = high; bad[5] ^= 1;
        assert!(l.validate_tx(CHAIN_ID, &with_sig(base.clone(), bad)).is_err());
        let twin = sign_eip191(&base, &key);
        let mut twin_high = vec![0x19];
        twin_high.extend(high_s(&twin[1..65]));
        twin_high.push(if twin[65] == 27 { 28 } else { 27 });
        assert!(l.validate_tx(CHAIN_ID, &with_sig(base.clone(), twin_high)).is_ok());
        for len in [0usize, 32, 63, 66, 67, 128] {
            assert!(l.validate_tx(CHAIN_ID, &with_sig(base.clone(), vec![1; len])).is_err(), "len {}", len);
        }
    }

    #[test]
    fn signature_twins_are_one_transaction() {
        let key = sk(41);
        let base = unsigned_tx(&key, 1, 1_000_000);
        let low = with_sig(base.clone(), sign_raw(&base, &key));
        let high = with_sig(base.clone(), high_s(&low.signature));
        let mut c = validator_node();
        fund(&mut c, &base.from, 2_000_000);
        c.add_to_pool(low.clone()).unwrap();
        assert!(c.add_to_pool(high.clone()).unwrap_err().contains("already in pool"));
        assert_eq!(c.tx_pool.len(), 1);
        next_block(&mut c);
        assert_eq!(c.ledger().account(&base.from, "XSX"), (2_000_000 - 1_000_000 - 1_000, 1));
        assert_eq!(c.ledger().validate_tx(CHAIN_ID, &high).unwrap_err(), "Invalid nonce");
        assert!(c.tx_pool.is_empty());
    }

    #[test]
    fn produced_block_applies_identically_on_peer() {
        let (k1, k2) = (sk(51), sk(52));
        let t1 = unsigned_tx(&k1, 1, 1_000_000);
        let t1 = with_sig(t1.clone(), sign_eip191(&t1, &k1));
        let t2 = unsigned_tx(&k2, 1, 2_000_000);
        let t2 = with_sig(t2.clone(), sign_raw(&t2, &k2));
        let mut a = validator_node();
        let mut b = follower();
        for n in [&mut a, &mut b] {
            fund(n, &t1.from, 5_000_000);
            fund(n, &t2.from, 5_000_000);
        }
        a.add_to_pool(t1.clone()).unwrap();
        a.add_to_pool(t2.clone()).unwrap();
        b.add_to_pool(t1.clone()).unwrap();
        let block = next_block(&mut a);
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(block.fees_collected["XSX"], 3_000);
        assert_eq!(b.import_block(block, LATE), ImportOutcome::NewHead { reorg_depth: 0 });
        assert_eq!(a.ledger(), b.ledger());
        assert!(b.tx_pool.is_empty(), "stale entry pruned on commit");
        assert_eq!(a.ledger().account("bob", "XSX").0, 3_000_000);
    }

    #[test]
    fn invalid_pool_entries_do_not_corrupt_state() {
        let tx = secp_tx(53, 1, 1_000);
        let mut c = validator_node();
        fund(&mut c, &tx.from, 100_000);
        c.add_to_pool(tx.clone()).unwrap();
        fund(&mut c, &tx.from, 0); // drained behind our back
        let block = next_block(&mut c);
        assert!(block.transactions.is_empty());
        assert_eq!(c.ledger().account(&tx.from, "XSX"), (0, 0));
    }
}

// יְהֹוָה יִרְאֶה
