// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ

use std::collections::{HashMap, HashSet};
use std::fs;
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

use bincode;
use hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use pqcrypto_mldsa::mldsa44;
use pqcrypto_traits::sign::{PublicKey as _, DetachedSignature as _};

use jsonrpsee::server::{ServerBuilder, RpcModule};

fn state_file_path() -> String {
    std::env::var("METHALOX_STATE_FILE").unwrap_or_else(|_| "chain_state.bin".to_string())
}

const TX_FEE_BPS: u64 = 10;
const SUPPLY_CAP: u64 = 105_000_000_000;
const FOUNDER_ADDRESS: &str = "cf78099b17aff30d53f4fdcc70d8451764626a0e8efb1b790133fd438e77be88a1d5e213c4bb0b30aa12233ea65713a3aba3e6aa97c26fc691855d9a4e7794ce33b9a30829f0a4614fee2d5e12ece35aa686c6bbb011f1962a9209556c8c8fa4be7c6447cf7040e73a1544fe79dfc1d646fc8317af1fa7299bb3e2cd316903dc86ea734afae1f321f9da197639acb85e5d9845e1c30b41be55d6478ebd53a78fe4a6b6341167aa08544beb3a463e57410ae6644aa2b6d4023ac173050cf00bbbd2ca38da4fb582097864fe8fae2357e5d6601b823c31ee94b4daf3e29b6294d1d05c91fa1b699994112ef05f3ad1c989ecab82321c3471e3634b8ebab0557315721524f18059007988f94ce9a77d866160d5aad46b47859123f4c541eb842f3dd1bf25da3c62e5c0c002823f4cf0689dc59968b7527e4e3e4585dcc6071421821229fbf9cc0df079112646bc4c52f3f7ef75ca24bb2a70097180f4bead42356f1cecc2f44ea9ef5bb6f60ad587d1a32fb7ee87991f5d2b95f0b904e4ac9fc773998d460ceec21acca58fe6e028c05df1559a200ee96d9b674cc4136cc5136da83a943a997b535e5f0ca6c3c37adb8b2841a6b7bae03be176bab02285e2f64db5b7b462664437f785ea831df23eb0b80906a6408c36fde38fc23f7bee1d1e237ae34d9ddcc3a842c0e844d0288951f9b00c2a2fa0647d8fbeba8a2d2fbbd1e711ff062c43be8a8e2591f921018e1acbe031d7d420394deb3572af72b2ee75858e5df4ef34456a342473df275e4747355a3e193d827c9784e0bbfc5599a127c12c6912a3f34fcc0a53dddd090960458ffd0e95a25c805ae96c032b5af51ebe5915422bdef67644db04724722408faf9bba928d0ed02f70439a97b4b14b5f2904e2850efe07245743cae433ae91a2fd253fa1ad7113df9785c84b81f572091f1c5c4f022da33386c31077162c81e86bf2a331d05a672f9f5fc1769556db15caadda0a50c6f2f8c9cfba1e59926252f8da133d89d1e57e983dc047b619f5c9bc7481d8d45f340aa2b491ea9ca05bd9bf3ee4d59bdcb1f381e0543a64d020a07dd289f8b1f89c73cbb87b717391cc7e032876dc714ba0be4ea1e8e34470b6e05f06cc2b0dccbe4791e17a7686a0877a0d39777f0ff384bffecf5bfb4c8576b2083ea1620d772935fe5be4bcc826ccc55ca24a80ae7625af40cf3c71d93ab69b4c15ba9ff6dd5ca9e0b7bfb21febbb324383d426d027451018de7774b8a80567dfb66ec1c1f710ce00174fbed022977f5833cd49c6be93dfd9af412c80f5acbcfd74a41c44a3b07a387b04bfac9be95e44d9ce662feac50ea6f217aa56433b5072f1d57bda3de95e60611727e82c4ee30c93e2ea8107255025c98080979c891aba1dda4db7ed35fdac03413c5c64d22f17c642cb4839eda1b255463d19981137dceadf9bcf7530a113698aeaa1ea41b78490bf205af8151032225f7a447eb408f1521d7d6809a7185bd863519e24e528786092e204dcacb89f5367842135c903d1e6d0ad39ba00d53317e1351cbbe877e559c8a772268f55368b6c09282325daba796604f274c3b3b39593ad9c7035ab2fb577557db4d56fd6a27fef264fe236b35977c6072c75206f4d4939117a16021999a26f1170d92afbeee29b2339f4926abeb66e25f180e8abc0612f5652b7b78b24198dc7c6d22f2ea8babf252915e3c093b8675c889f4007db9191b105b66d73c4277c72ada0c39a7cd6a46f4f82112f77d8daffb9488302568cb0133a663736c629600456be2920866e4c067c5ae1929f1e8f31c3b5123d90add1572589a67172ec3fe527c81913c78f16ea092278bf6338";
const FOUNDER_MLDSA_PUBLIC_HEX: &str = "cf78099b17aff30d53f4fdcc70d8451764626a0e8efb1b790133fd438e77be88a1d5e213c4bb0b30aa12233ea65713a3aba3e6aa97c26fc691855d9a4e7794ce33b9a30829f0a4614fee2d5e12ece35aa686c6bbb011f1962a9209556c8c8fa4be7c6447cf7040e73a1544fe79dfc1d646fc8317af1fa7299bb3e2cd316903dc86ea734afae1f321f9da197639acb85e5d9845e1c30b41be55d6478ebd53a78fe4a6b6341167aa08544beb3a463e57410ae6644aa2b6d4023ac173050cf00bbbd2ca38da4fb582097864fe8fae2357e5d6601b823c31ee94b4daf3e29b6294d1d05c91fa1b699994112ef05f3ad1c989ecab82321c3471e3634b8ebab0557315721524f18059007988f94ce9a77d866160d5aad46b47859123f4c541eb842f3dd1bf25da3c62e5c0c002823f4cf0689dc59968b7527e4e3e4585dcc6071421821229fbf9cc0df079112646bc4c52f3f7ef75ca24bb2a70097180f4bead42356f1cecc2f44ea9ef5bb6f60ad587d1a32fb7ee87991f5d2b95f0b904e4ac9fc773998d460ceec21acca58fe6e028c05df1559a200ee96d9b674cc4136cc5136da83a943a997b535e5f0ca6c3c37adb8b2841a6b7bae03be176bab02285e2f64db5b7b462664437f785ea831df23eb0b80906a6408c36fde38fc23f7bee1d1e237ae34d9ddcc3a842c0e844d0288951f9b00c2a2fa0647d8fbeba8a2d2fbbd1e711ff062c43be8a8e2591f921018e1acbe031d7d420394deb3572af72b2ee75858e5df4ef34456a342473df275e4747355a3e193d827c9784e0bbfc5599a127c12c6912a3f34fcc0a53dddd090960458ffd0e95a25c805ae96c032b5af51ebe5915422bdef67644db04724722408faf9bba928d0ed02f70439a97b4b14b5f2904e2850efe07245743cae433ae91a2fd253fa1ad7113df9785c84b81f572091f1c5c4f022da33386c31077162c81e86bf2a331d05a672f9f5fc1769556db15caadda0a50c6f2f8c9cfba1e59926252f8da133d89d1e57e983dc047b619f5c9bc7481d8d45f340aa2b491ea9ca05bd9bf3ee4d59bdcb1f381e0543a64d020a07dd289f8b1f89c73cbb87b717391cc7e032876dc714ba0be4ea1e8e34470b6e05f06cc2b0dccbe4791e17a7686a0877a0d39777f0ff384bffecf5bfb4c8576b2083ea1620d772935fe5be4bcc826ccc55ca24a80ae7625af40cf3c71d93ab69b4c15ba9ff6dd5ca9e0b7bfb21febbb324383d426d027451018de7774b8a80567dfb66ec1c1f710ce00174fbed022977f5833cd49c6be93dfd9af412c80f5acbcfd74a41c44a3b07a387b04bfac9be95e44d9ce662feac50ea6f217aa56433b5072f1d57bda3de95e60611727e82c4ee30c93e2ea8107255025c98080979c891aba1dda4db7ed35fdac03413c5c64d22f17c642cb4839eda1b255463d19981137dceadf9bcf7530a113698aeaa1ea41b78490bf205af8151032225f7a447eb408f1521d7d6809a7185bd863519e24e528786092e204dcacb89f5367842135c903d1e6d0ad39ba00d53317e1351cbbe877e559c8a772268f55368b6c09282325daba796604f274c3b3b39593ad9c7035ab2fb577557db4d56fd6a27fef264fe236b35977c6072c75206f4d4939117a16021999a26f1170d92afbeee29b2339f4926abeb66e25f180e8abc0612f5652b7b78b24198dc7c6d22f2ea8babf252915e3c093b8675c889f4007db9191b105b66d73c4277c72ada0c39a7cd6a46f4f82112f77d8daffb9488302568cb0133a663736c629600456be2920866e4c067c5ae1929f1e8f31c3b5123d90add1572589a67172ec3fe527c81913c78f16ea092278bf6338";

/// First byte of a 66-byte secp256k1 signature produced by a Ledger (EIP-191 personal_sign).
const EIP191_SIG_MARKER: u8 = 0x19;

const BASE_TAIL_REWARD: u64 = 50;
const CAP_TO_MINT_RATIO: u64 = 10_000_000;

#[derive(NetworkBehaviour)]
struct MethaloxBehaviour {
    gossipsub: gossipsub::Behaviour,
    mdns: mdns::tokio::Behaviour,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
enum SyncMessage {
    RequestBlocks { from_index: u64 },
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
}

/// Response of the `get_account` RPC (balance and nonce for one address/asset).
#[derive(Serialize, Deserialize, Clone, Debug)]
struct AccountInfo {
    address: String,
    asset: String,
    balance: u64,
    nonce: u64,
    next_nonce: u64,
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
}

impl MethaloxChain {
    fn new(node_address: String) -> Self {
        // Deterministic genesis — every fresh node gets the exact same chain
        const GENESIS_TIMESTAMP: u64 = 1_700_000_000;

        let mut genesis = Block {
            index: 0,
            timestamp: GENESIS_TIMESTAMP,
            transactions: vec![],
            prev_hash: "0".to_string(),
            hash: String::new(),
            validator: FOUNDER_ADDRESS.to_string(),
            fees_collected: HashMap::new(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        genesis.hash = Self::hash_block(&genesis);

        let mut balances = HashMap::new();
        balances.insert(
            FOUNDER_ADDRESS.to_string(),
            [("XSX".to_string(), (21_000_000_000u64, 0u64))].into_iter().collect(),
        );

        let mut validators = HashSet::new();
        validators.insert(FOUNDER_ADDRESS.to_string());

        let mut staked = HashMap::new();
        staked.insert(FOUNDER_ADDRESS.to_string(), 10_000_000u64);

        Self {
            blocks: vec![genesis],
            balances,
            treasury: HashMap::new(),
            xsx_circulating: 21_000_000_000u64,
            tx_pool: vec![],
            validators,
            staked,
            node_address,
        }
    }

    fn from_state(state: MethaloxChainState, node_address: String) -> Self {
        Self {
            blocks: state.blocks,
            balances: state.balances,
            treasury: state.treasury,
            xsx_circulating: state.xsx_circulating,
            tx_pool: state.tx_pool,
            validators: state.validators,
            staked: state.staked,
            node_address,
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

    fn hash_block(block: &Block) -> String {
        let mut temp = block.clone();
        temp.hash = String::new();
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

        true
    }

    fn validate_tx(&self, tx: &Transaction) -> Result<(), String> {
        let mut tx_for_signing = tx.clone();
        tx_for_signing.signature = Vec::new();
        let message = bincode::serialize(&tx_for_signing).map_err(|_| "Serialization failed")?;

        let pk_bytes = hex::decode(&tx.from).map_err(|_| "Invalid from address (hex)")?;

        if pk_bytes.len() == 33 {
            // secp256k1 compressed public key (for Ledger / Tangem hardware wallets)
            self.verify_secp256k1(&pk_bytes, &tx.signature, &message)?;
        } else {
            // ML-DSA-44 quantum-resistant signature
            let public_key = mldsa44::PublicKey::from_bytes(&pk_bytes)
                .map_err(|_| "Invalid ML-DSA public key")?;

            let signature = mldsa44::DetachedSignature::from_bytes(&tx.signature)
                .map_err(|_| "Invalid ML-DSA signature")?;

            mldsa44::verify_detached_signature(&signature, &message, &public_key)
                .map_err(|_| "Invalid signature".to_string())?;
        }

        let (balance, expected_nonce) = self.balances
            .get(&tx.from)
            .and_then(|m| m.get(&tx.asset))
            .copied()
            .unwrap_or((0, 0));

        if tx.nonce != expected_nonce + 1 {
            return Err("Invalid nonce".to_string());
        }

        // Checked arithmetic: a hostile amount must be rejected, never overflow/panic.
        let fee = if matches!(tx.kind, TransactionKind::Stake { .. }) {
            0
        } else {
            tx.amount.checked_mul(TX_FEE_BPS).ok_or("Amount overflow")? / 10000
        };
        let total = tx.amount.checked_add(fee).ok_or("Amount overflow")?;
        if balance < total {
            return Err("Insufficient balance".to_string());
        }

        Ok(())
    }

    /// Verify a secp256k1 ECDSA signature over SHA-256(message).
    /// Accepts 64-byte (r||s) or 65-byte signatures.
    /// Designed so Ledger / Tangem can sign the hash of the serialized transaction.
    fn verify_secp256k1(&self, pk_bytes: &[u8], sig_bytes: &[u8], message: &[u8]) -> Result<(), String> {
        use secp256k1::{ecdsa, Message, PublicKey, Secp256k1};

        if pk_bytes.len() != 33 {
            return Err("secp256k1 public key must be 33-byte compressed".to_string());
        }

        // Ledger Ethereum-app path (EIP-191 personal_sign over the 32-byte SHA-256 tx hash).
        if sig_bytes.len() == 66 && sig_bytes[0] == EIP191_SIG_MARKER {
            return Self::verify_secp256k1_eip191(pk_bytes, &sig_bytes[1..], message);
        }

        let secp = Secp256k1::new();
        let public_key = PublicKey::from_slice(pk_bytes)
            .map_err(|_| "Invalid secp256k1 public key")?;

        let msg_hash = Sha256::digest(message);
        let msg = Message::from_digest_slice(&msg_hash)
            .map_err(|_| "Failed to create secp256k1 message")?;

        // Support 64-byte compact or 65-byte recoverable
        let signature = if sig_bytes.len() == 64 {
            ecdsa::Signature::from_compact(sig_bytes)
                .map_err(|_| "Invalid 64-byte secp256k1 signature")?
        } else if sig_bytes.len() == 65 {
            // Try recoverable then convert, or just compact the first 64
            ecdsa::Signature::from_compact(&sig_bytes[..64])
                .map_err(|_| "Invalid 65-byte secp256k1 signature")?
        } else {
            return Err(format!("Unsupported secp256k1 signature length: {}", sig_bytes.len()));
        };

        secp.verify_ecdsa(&msg, &signature, &public_key)
            .map_err(|_| "Invalid secp256k1 signature".to_string())?;

        Ok(())
    }

    /// Ledger (Ethereum app) compatible verification.
    /// The Ledger Ethereum app cannot sign a raw SHA-256 digest; it signs
    /// keccak256("\x19Ethereum Signed Message:\n32" || payload) (EIP-191 personal_sign).
    /// Methalox wallets send payload = SHA-256(serialized tx without signature) and encode the
    /// signature as: 0x19 marker || r (32) || s (32) || v (1)  = 66 bytes.
    fn verify_secp256k1_eip191(pk_bytes: &[u8], rsv: &[u8], message: &[u8]) -> Result<(), String> {
        use secp256k1::{ecdsa, Message, PublicKey, Secp256k1};
        use sha3::Keccak256;

        if rsv.len() != 65 {
            return Err("EIP-191 signature must be r||s||v (65 bytes)".to_string());
        }
        if ![0u8, 1, 27, 28].contains(&rsv[64]) {
            return Err("Invalid EIP-191 recovery id".to_string());
        }
        let public_key = PublicKey::from_slice(pk_bytes)
            .map_err(|_| "Invalid secp256k1 public key")?;

        let tx_hash = Sha256::digest(message);
        let mut keccak = Keccak256::new();
        keccak.update(b"\x19Ethereum Signed Message:\n32");
        keccak.update(&tx_hash);
        let digest: [u8; 32] = keccak.finalize().into();
        let msg = Message::from_digest(digest);

        let mut signature = ecdsa::Signature::from_compact(&rsv[..64])
            .map_err(|_| "Invalid EIP-191 secp256k1 signature")?;
        signature.normalize_s();

        Secp256k1::verification_only()
            .verify_ecdsa(&msg, &signature, &public_key)
            .map_err(|_| "Invalid EIP-191 secp256k1 signature".to_string())
    }

    fn get_balance_mut<'a>(
        balances: &'a mut HashMap<String, HashMap<String, (u64, u64)>>,
        address: &str,
        asset: &str,
    ) -> &'a mut (u64, u64) {
        balances
            .entry(address.to_string())
            .or_insert(HashMap::new())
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

    fn create_block_if_leader(&mut self) -> Option<Vec<u8>> {
        let last_block = match self.blocks.last() {
            Some(b) => b,
            None => return None,
        };

        let total_stake = self.staked.values().sum::<u64>();
        if total_stake == 0 {
            return None;
        }

        let my_stake = self.staked.get(&self.node_address).copied().unwrap_or(0);
        if !Self::is_reward_eligible(&last_block.hash, &self.node_address, my_stake, total_stake) {
            return None;
        }

        let tx_pool_snapshot = self.tx_pool.clone();
        self.tx_pool.clear();

        let mut valid_txs = Vec::new();
        let mut running_balances = self.balances.clone();
        for tx in tx_pool_snapshot {
            // Sequential check against running candidate balances
            let (bal, _) = running_balances
                .get(&tx.from)
                .and_then(|m| m.get(&tx.asset))
                .copied()
                .unwrap_or((0, 0));
            let fee = if matches!(tx.kind, TransactionKind::Stake { .. }) { 0 } else { tx.amount * TX_FEE_BPS / 10000 };
            if bal >= tx.amount + fee && self.validate_tx(&tx).is_ok() {
                valid_txs.push(tx.clone());
                // Update running balance for next tx
                let entry = running_balances
                    .entry(tx.from.clone())
                    .or_insert(HashMap::new())
                    .entry(tx.asset.clone())
                    .or_insert((0, 0));
                entry.0 = entry.0.saturating_sub(tx.amount + fee);
            }
        }

        let mut fees_this_block = HashMap::new();
        for tx in &valid_txs {
            let fee = if matches!(tx.kind, TransactionKind::Stake { .. }) { 0 } else { tx.amount * TX_FEE_BPS / 10000 };
            if fee > 0 {
                *fees_this_block.entry(tx.asset.clone()).or_insert(0) += fee;
            }

            let (balance, _) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
            *balance -= tx.amount + fee;

            match &tx.kind {
                TransactionKind::Stake { amount, .. } => {
                    *self.staked.entry(tx.from.clone()).or_insert(0) += *amount;
                    self.validators.insert(tx.from.clone());
                }
                _ => {
                    let (to_balance, _) = Self::get_balance_mut(&mut self.balances, &tx.to, &tx.asset);
                    *to_balance += tx.amount;
                }
            }

            let (_, nonce) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
            *nonce += 1;
        }

        let mut new_block = Block {
            index: last_block.index + 1,
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("Time went backwards")
                .as_secs(),
            transactions: valid_txs,
            prev_hash: last_block.hash.clone(),
            hash: String::new(),
            validator: self.node_address.clone(),
            fees_collected: fees_this_block.clone(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };

        new_block.hash = Self::hash_block(&new_block);

        if self.validate_block(&new_block) {
            println!("BLOCK PRODUCED #{} by {}", new_block.index, new_block.validator);
            self.blocks.push(new_block.clone());

            for (asset, total_fee) in fees_this_block {
                let validator_share = total_fee / 2;
                let founder_rake = total_fee - validator_share;

                let (val_balance, _) = Self::get_balance_mut(&mut self.balances, &self.node_address, &asset);
                *val_balance += validator_share;

                if asset == "XSX" {
                    let burn_amount = founder_rake / 100; // 1% integer burn
                    let founder_keep = founder_rake - burn_amount;
                    self.xsx_circulating = self.xsx_circulating.saturating_sub(burn_amount);
                    let (founder_balance, _) = Self::get_balance_mut(&mut self.balances, FOUNDER_ADDRESS, &asset);
                    *founder_balance += founder_keep;
                } else {
                    let (founder_balance, _) = Self::get_balance_mut(&mut self.balances, FOUNDER_ADDRESS, &asset);
                    *founder_balance += founder_rake;
                }
            }

            self.distribute_tail_reward();
            bincode::serialize(&new_block).ok()
        } else {
            None
        }
    }

    fn apply_incoming_block(&mut self, block: Block) -> bool {
        if !(self.validate_block(&block) && block.index as usize == self.blocks.len()) {
            return false;
        }
        // Atomic: all txs must be valid before any state change
        for tx in &block.transactions {
            if self.validate_tx(tx).is_err() {
                println!("Rejecting block {}: invalid transaction", block.index);
                return false;
            }
        }
        println!("Accepted incoming block {} from network (validator: {})", block.index, block.validator);
        self.blocks.push(block.clone());

        for tx in &block.transactions {
            let fee = if matches!(tx.kind, TransactionKind::Stake { .. }) { 0 } else { tx.amount * TX_FEE_BPS / 10000 };
            let (balance, _) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
            *balance -= tx.amount + fee;
            match &tx.kind {
                TransactionKind::Stake { amount, .. } => {
                    *self.staked.entry(tx.from.clone()).or_insert(0) += *amount;
                    self.validators.insert(tx.from.clone());
                }
                _ => {
                    let (to_balance, _) = Self::get_balance_mut(&mut self.balances, &tx.to, &tx.asset);
                    *to_balance += tx.amount;
                }
            }
            let (_, nonce) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
            *nonce += 1;
        }

        for (asset, total_fee) in block.fees_collected {
            let validator_share = total_fee / 2;
            let founder_rake = total_fee - validator_share;
            let (val_balance, _) = Self::get_balance_mut(&mut self.balances, &block.validator, &asset);
            *val_balance += validator_share;

            if asset == "XSX" {
                let burn_amount = founder_rake / 100; // 1% integer burn
                let founder_keep = founder_rake - burn_amount;
                self.xsx_circulating = self.xsx_circulating.saturating_sub(burn_amount);
                let (founder_balance, _) = Self::get_balance_mut(&mut self.balances, FOUNDER_ADDRESS, &asset);
                *founder_balance += founder_keep;
            } else {
                let (founder_balance, _) = Self::get_balance_mut(&mut self.balances, FOUNDER_ADDRESS, &asset);
                *founder_balance += founder_rake;
            }
        }

        self.distribute_tail_reward();
        self.save_to_disk();
        true
    }

    fn save_to_disk(&self) {
        let state = self.to_state();
        if let Ok(encoded) = bincode::serialize(&state) {
            let path = state_file_path();
            let _ = fs::write(&path, encoded);
            println!("Chain state saved to {}", path);
        }
    }
}

fn load_chain(node_address: String) -> MethaloxChain {
    let path = state_file_path();
    if let Ok(data) = fs::read(&path) {
        if let Ok(state) = bincode::deserialize::<MethaloxChainState>(&data) {
            println!("Chain state loaded from {}", path);
            return MethaloxChain::from_state(state, node_address);
        }
    }
    println!("No saved state found — starting fresh genesis");
    MethaloxChain::new(node_address)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let node_address = std::env::var("METHALOX_NODE_ADDRESS").unwrap_or_else(|_| "node_001".to_string());
    let chain = Arc::new(Mutex::new(load_chain(node_address.clone())));

    let (tx_gossip_sender, mut tx_gossip_receiver) = mpsc::unbounded_channel::<Vec<u8>>();

    let rpc_chain = chain.clone();
    let rpc_chain_query = chain.clone();
    let tx_sender_rpc = tx_gossip_sender.clone();
    tokio::spawn(async move {
        let rpc_port = std::env::var("METHALOX_RPC_PORT").unwrap_or_else(|_| "9933".to_string());
        let server = ServerBuilder::default().build(format!("0.0.0.0:{}", rpc_port)).await.unwrap();
        let mut module = RpcModule::new(());
        let _ = module.register_async_method("submit_tx", move |params, _| {
            let rpc_chain = rpc_chain.clone();
            let tx_sender = tx_sender_rpc.clone();
            async move {
                let tx_bytes: Vec<u8> = params.one()?;
                let mut chain_guard = rpc_chain.lock().unwrap();
                let tx: Transaction = bincode::deserialize(&tx_bytes)
                    .map_err(|_| jsonrpsee::core::Error::Custom("Invalid transaction format".to_string()))?;
                if let Err(e) = chain_guard.validate_tx(&tx) {
                    return Err(jsonrpsee::core::Error::Custom(e));
                }
                chain_guard.tx_pool.push(tx);
                let _ = tx_sender.send(tx_bytes);
                Ok("Transaction submitted successfully".to_string())
            }
        });
        // Read-only account query used by the Methalox wallet (hot mode) to fetch balance + next nonce.
        let account_chain = rpc_chain_query.clone();
        let _ = module.register_method("get_account", move |params, _| {
            let (address, asset): (String, String) = params.parse()?;
            let chain_guard = account_chain.lock().unwrap();
            let (balance, nonce) = chain_guard.balances
                .get(&address)
                .and_then(|m| m.get(&asset))
                .copied()
                .unwrap_or((0, 0));
            Ok(AccountInfo { address, asset, balance, nonce, next_nonce: nonce + 1 })
        });
        // Keep the server handle alive so the RPC port keeps listening.
        let handle = server.start(module).unwrap();
        handle.stopped().await;
    });

    let local_key = identity::Keypair::generate_ed25519();
    let local_peer_id = PeerId::from(local_key.public());
    println!("Local Peer ID: {} | Node Address: {}", local_peer_id, node_address);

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

    let block_topic = IdentTopic::new("methalox-blocks");
    let tx_topic = IdentTopic::new("methalox-txs");
    let sync_topic = IdentTopic::new("methalox-sync");
    gossipsub.subscribe(&block_topic)?;
    gossipsub.subscribe(&tx_topic)?;
    gossipsub.subscribe(&sync_topic)?;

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

    loop {
        tokio::select! {
            _ = interval.tick() => {
                let mut chain = chain_clone.lock().unwrap();
                if let Some(data) = chain.create_block_if_leader() {
                    if chain.blocks.len() % 10 == 0 {
                        chain.save_to_disk();
                    }
                    let _ = swarm.behaviour_mut().gossipsub.publish(block_topic.clone(), data);
                }
            }
            Some(raw_tx) = tx_gossip_receiver.recv() => {
                let _ = swarm.behaviour_mut().gossipsub.publish(tx_topic.clone(), raw_tx);
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        println!("Listening on {}/p2p/{}", address, local_peer_id);
                    }
                    SwarmEvent::ConnectionEstablished { .. } => {
                        let chain = chain_clone.lock().unwrap();
                        let req = SyncMessage::RequestBlocks { from_index: chain.blocks.len() as u64 };
                        if let Ok(bytes) = bincode::serialize(&req) {
                            let _ = swarm.behaviour_mut().gossipsub.publish(sync_topic.clone(), bytes);
                        }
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
                        if message.topic == block_topic.hash() {
                            if let Ok(block) = bincode::deserialize::<Block>(&message.data) {
                                let mut chain = chain_clone.lock().unwrap();
                                let accepted = chain.apply_incoming_block(block.clone());
                                if !accepted && block.index as usize > chain.blocks.len() {
                                    let req = SyncMessage::RequestBlocks { from_index: chain.blocks.len() as u64 };
                                    if let Ok(bytes) = bincode::serialize(&req) {
                                        let _ = swarm.behaviour_mut().gossipsub.publish(sync_topic.clone(), bytes);
                                    }
                                }
                            }
                        } else if message.topic == tx_topic.hash() {
                            if let Ok(tx) = bincode::deserialize::<Transaction>(&message.data) {
                                let mut chain = chain_clone.lock().unwrap();
                                if chain.validate_tx(&tx).is_ok() {
                                    let already = chain.tx_pool.iter().any(|existing| 
                                        existing.from == tx.from && existing.nonce == tx.nonce && existing.asset == tx.asset
                                    );
                                    if !already {
                                        chain.tx_pool.push(tx);
                                    }
                                }
                            }
                        } else if message.topic == sync_topic.hash() {
                            if let Ok(msg) = bincode::deserialize::<SyncMessage>(&message.data) {
                                match msg {
                                    SyncMessage::RequestBlocks { from_index } => {
                                        let chain = chain_clone.lock().unwrap();
                                        if (from_index as usize) < chain.blocks.len() {
                                            let end = (from_index as usize + 50).min(chain.blocks.len());
                                            let blocks = chain.blocks[from_index as usize..end].to_vec();
                                            let resp = SyncMessage::BlocksResponse { blocks };
                                            if let Ok(bytes) = bincode::serialize(&resp) {
                                                let _ = swarm.behaviour_mut().gossipsub.publish(sync_topic.clone(), bytes);
                                            }
                                        }
                                    }
                                    SyncMessage::BlocksResponse { blocks } => {
                                        let mut chain = chain_clone.lock().unwrap();
                                        for b in blocks {
                                            chain.apply_incoming_block(b);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

// יְהֹוָה יִרְאֶה

#[cfg(test)]
mod dualsig_tests {
    use super::*;
    use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
    use sha3::Keccak256;

    fn base_tx(from: String) -> Transaction {
        Transaction {
            from,
            to: "abcd".to_string(),
            amount: 1000,
            kind: TransactionKind::Transfer,
            signature: Vec::new(),
            timestamp: 1_700_000_000,
            nonce: 1,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".to_string(),
        }
    }

    fn signing_message(tx: &Transaction) -> Vec<u8> {
        let mut t = tx.clone();
        t.signature = Vec::new();
        bincode::serialize(&t).unwrap()
    }

    fn funded_chain(addr: &str) -> MethaloxChain {
        let mut chain = MethaloxChain::new("test_node".to_string());
        chain.balances.insert(addr.to_string(), [("XSX".to_string(), (1_000_000u64, 0u64))].into_iter().collect());
        chain
    }

    fn secp_key() -> (SecretKey, String) {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk);
        (sk, hex::encode(pk.serialize()))
    }

    fn secp_sign_sha256(sk: &SecretKey, msg: &[u8]) -> Vec<u8> {
        let d: [u8; 32] = Sha256::digest(msg).into();
        Secp256k1::new().sign_ecdsa(&Message::from_digest(d), sk).serialize_compact().to_vec()
    }

    fn eip191_sign(sk: &SecretKey, msg: &[u8]) -> Vec<u8> {
        let h = Sha256::digest(msg);
        let mut k = Keccak256::new();
        k.update(b"\x19Ethereum Signed Message:\n32");
        k.update(&h);
        let d: [u8; 32] = k.finalize().into();
        let sig = Secp256k1::new().sign_ecdsa(&Message::from_digest(d), sk).serialize_compact();
        let mut out = vec![EIP191_SIG_MARKER];
        out.extend_from_slice(&sig);
        out.push(27);
        out
    }

    /// Golden vector shared with Methalox_Wallet (tests/golden.rs): SHA-256 of the signing bytes.
    #[test]
    fn signing_message_golden_vector() {
        let from = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_string();
        let tx = base_tx(from);
        let msg = signing_message(&tx);
        assert_eq!(hex::encode(Sha256::digest(&msg)), GOLDEN_SIGNING_SHA256);
        // Signature field must not influence the signing message.
        let mut t2 = tx.clone();
        t2.signature = vec![1, 2, 3];
        assert_eq!(signing_message(&t2), msg);
    }
    const GOLDEN_SIGNING_SHA256: &str = "bf1a866dcbe4269530ae6bfd080e4b39d68fb617d3a60c41d5c24d83b6c6f823";

    #[test]
    fn secp256k1_valid_64_and_65_byte() {
        let (sk, addr) = secp_key();
        let chain = funded_chain(&addr);
        let mut tx = base_tx(addr);
        let sig = secp_sign_sha256(&sk, &signing_message(&tx));
        tx.signature = sig.clone();
        assert_eq!(chain.validate_tx(&tx), Ok(()));
        let mut sig65 = sig;
        sig65.push(0);
        tx.signature = sig65;
        assert_eq!(chain.validate_tx(&tx), Ok(()));
    }

    #[test]
    fn secp256k1_tampered_rejected() {
        let (sk, addr) = secp_key();
        let chain = funded_chain(&addr);
        let mut tx = base_tx(addr);
        tx.signature = secp_sign_sha256(&sk, &signing_message(&tx));
        tx.amount += 1;
        assert!(chain.validate_tx(&tx).unwrap_err().contains("Invalid secp256k1 signature"));
    }

    #[test]
    fn secp256k1_malformed_rejected_without_panic() {
        let (sk, addr) = secp_key();
        let chain = funded_chain(&addr);
        // invalid curve point (33 bytes)
        let mut tx = base_tx(hex::encode([0x02u8; 33]));
        tx.signature = vec![1u8; 64];
        assert!(chain.validate_tx(&tx).is_err());
        let mut tx = base_tx(hex::encode([0x00u8; 33]));
        tx.signature = vec![1u8; 64];
        assert!(chain.validate_tx(&tx).is_err());
        // bad signature lengths / encodings
        for sig in [vec![], vec![0u8; 10], vec![0xFFu8; 64], vec![0u8; 64], vec![0u8; 63], vec![0u8; 67], vec![0x19u8; 66]] {
            let mut tx = base_tx(addr.clone());
            tx.signature = sig;
            assert!(chain.validate_tx(&tx).is_err());
        }
        // not hex / odd hex
        let mut tx = base_tx("zz-not-hex".to_string());
        tx.signature = secp_sign_sha256(&sk, b"x");
        assert!(chain.validate_tx(&tx).is_err());
        let mut tx = base_tx("abc".to_string());
        tx.signature = vec![0u8; 64];
        assert!(chain.validate_tx(&tx).is_err());
    }

    #[test]
    fn eip191_ledger_path() {
        let (sk, addr) = secp_key();
        let chain = funded_chain(&addr);
        let mut tx = base_tx(addr);
        tx.signature = eip191_sign(&sk, &signing_message(&tx));
        assert_eq!(chain.validate_tx(&tx), Ok(()));
        // bad recovery id
        let mut bad = tx.clone();
        bad.signature[65] = 5;
        assert!(chain.validate_tx(&bad).is_err());
        // tampered tx
        let mut bad = tx.clone();
        bad.to = "beef".to_string();
        assert!(chain.validate_tx(&bad).is_err());
        // EIP-191 sig is not accepted as plain SHA-256 ECDSA (no marker)
        let mut bad = tx.clone();
        bad.signature = bad.signature[1..65].to_vec();
        assert!(chain.validate_tx(&bad).is_err());
    }

    #[test]
    fn mldsa44_valid_and_malformed() {
        let (pk, sk) = mldsa44::keypair();
        let addr = hex::encode(pk.as_bytes());
        let chain = funded_chain(&addr);
        let mut tx = base_tx(addr.clone());
        tx.signature = mldsa44::detached_sign(&signing_message(&tx), &sk).as_bytes().to_vec();
        assert_eq!(chain.validate_tx(&tx), Ok(()));
        let mut bad = tx.clone();
        bad.amount = 999;
        assert!(chain.validate_tx(&bad).is_err());
        let mut bad = tx.clone();
        bad.signature.truncate(100);
        assert!(chain.validate_tx(&bad).is_err());
        let mut bad = tx.clone();
        bad.signature = vec![];
        assert!(chain.validate_tx(&bad).is_err());
        // wrong-length public keys go to the ML-DSA path and are rejected
        for from in ["".to_string(), hex::encode([1u8; 32]), hex::encode([1u8; 34]), hex::encode([1u8; 1311])] {
            let mut bad = tx.clone();
            bad.from = from;
            assert!(chain.validate_tx(&bad).is_err());
        }
    }

    #[test]
    fn huge_amount_rejected_without_overflow() {
        let (sk, addr) = secp_key();
        let chain = funded_chain(&addr);
        let mut tx = base_tx(addr);
        tx.amount = u64::MAX;
        tx.signature = secp_sign_sha256(&sk, &signing_message(&tx));
        assert_eq!(chain.validate_tx(&tx), Err("Amount overflow".to_string()));
    }
}
