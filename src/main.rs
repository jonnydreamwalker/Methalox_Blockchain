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
    swarm::{NetworkBehaviour, SwarmBuilder, SwarmEvent},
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
use pqcrypto_traits::sign::{PublicKey as _, DetachedSignature as _, VerificationError};

use jsonrpsee::server::{ServerBuilder, RpcModule};

const STATE_FILE: &str = "chain_state.bin";

const TX_FEE_BPS: u64 = 10;
const SUPPLY_CAP: u64 = 105_000_000_000;
const FOUNDER_ADDRESS: &str = "0x0e5f08ed743d1c6d9745f590e9850fd5169d8be2";
const FOUNDER_MLDSA_PUBLIC_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const XSX_BURN_RATE: f64 = 0.01;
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
        let genesis_timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_secs();

        let mut genesis = Block {
            index: 0,
            timestamp: genesis_timestamp,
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

    fn is_lottery_winner(prev_hash: &str, validator: &str, stake: u64, total_stake: u64) -> bool {
        if total_stake == 0 || stake == 0 {
            return false;
        }
        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(validator.as_bytes());
        let hash = hasher.finalize();
        let value = u64::from_le_bytes(hash[0..8].try_into().unwrap());
        let threshold = u64::MAX - (u64::MAX / total_stake) * stake;
        value <= threshold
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
        if !Self::is_lottery_winner(&block.prev_hash, &block.validator, stake, total_stake) {
            return false;
        }

        true
    }

    fn validate_tx(&self, tx: &Transaction) -> Result<(), String> {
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

        let (balance, expected_nonce) = self.balances
            .get(&tx.from)
            .and_then(|m| m.get(&tx.asset))
            .copied()
            .unwrap_or((0, 0));

        if tx.nonce != expected_nonce + 1 {
            return Err("Invalid nonce".to_string());
        }

        let fee = tx.amount * TX_FEE_BPS / 10000;
        if balance < tx.amount + fee {
            return Err("Insufficient balance".to_string());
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
        let tail_reward_total = BASE_TAIL_REWARD + dynamic;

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
        if !Self::is_lottery_winner(&last_block.hash, &self.node_address, my_stake, total_stake) {
            return None;
        }

        let tx_pool_snapshot = self.tx_pool.clone();
        self.tx_pool.clear();

        let mut valid_txs = Vec::new();
        for tx in tx_pool_snapshot {
            if self.validate_tx(&tx).is_ok() {
                valid_txs.push(tx);
            }
        }

        let mut fees_this_block = HashMap::new();
        for tx in &valid_txs {
            if !matches!(tx.kind, TransactionKind::Stake { .. }) {
                let fee = tx.amount * TX_FEE_BPS / 10000;
                *fees_this_block.entry(tx.asset.clone()).or_insert(0) += fee;
            }

            let fee = tx.amount * TX_FEE_BPS / 10000;
            let (balance, _) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
            *balance -= tx.amount + fee;

            let (to_balance, _) = Self::get_balance_mut(&mut self.balances, &tx.to, &tx.asset);
            *to_balance += tx.amount;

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
                    let burn_amount = (founder_rake as f64 * XSX_BURN_RATE) as u64;
                    let founder_keep = founder_rake - burn_amount;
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
        if self.validate_block(&block) && block.index as usize == self.blocks.len() {
            println!("Accepted incoming block {} from network (validator: {})", block.index, block.validator);
            self.blocks.push(block.clone());

            for tx in &block.transactions {
                if self.validate_tx(tx).is_err() {
                    continue;
                }
                let fee = tx.amount * TX_FEE_BPS / 10000;
                let (balance, _) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
                *balance -= tx.amount + fee;
                let (to_balance, _) = Self::get_balance_mut(&mut self.balances, &tx.to, &tx.asset);
                *to_balance += tx.amount;
                let (_, nonce) = Self::get_balance_mut(&mut self.balances, &tx.from, &tx.asset);
                *nonce += 1;
            }

            for (asset, total_fee) in block.fees_collected {
                let validator_share = total_fee / 2;
                let founder_rake = total_fee - validator_share;
                let (val_balance, _) = Self::get_balance_mut(&mut self.balances, &block.validator, &asset);
                *val_balance += validator_share;

                if asset == "XSX" {
                    let burn_amount = (founder_rake as f64 * XSX_BURN_RATE) as u64;
                    let founder_keep = founder_rake - burn_amount;
                    let (founder_balance, _) = Self::get_balance_mut(&mut self.balances, FOUNDER_ADDRESS, &asset);
                    *founder_balance += founder_keep;
                } else {
                    let (founder_balance, _) = Self::get_balance_mut(&mut self.balances, FOUNDER_ADDRESS, &asset);
                    *founder_balance += founder_rake;
                }
            }

            self.distribute_tail_reward();
            true
        } else {
            false
        }
    }

    fn save_to_disk(&self) {
        let state = self.to_state();
        if let Ok(encoded) = bincode::serialize(&state) {
            let _ = fs::write(STATE_FILE, encoded);
            println!("Chain state saved to {}", STATE_FILE);
        }
    }
}

fn load_chain(node_address: String) -> MethaloxChain {
    if let Ok(data) = fs::read(STATE_FILE) {
        if let Ok(state) = bincode::deserialize::<MethaloxChainState>(&data) {
            println!("Chain state loaded from {}", STATE_FILE);
            return MethaloxChain::from_state(state, node_address);
        }
    }
    println!("No saved state found — starting fresh genesis");
    MethaloxChain::new(node_address)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let node_address = "node_001".to_string();
    let chain = Arc::new(Mutex::new(load_chain(node_address.clone())));

    let (tx_gossip_sender, mut tx_gossip_receiver) = mpsc::unbounded_channel::<Vec<u8>>();

    let rpc_chain = chain.clone();
    let tx_sender_rpc = tx_gossip_sender.clone();
    tokio::spawn(async move {
        let server = ServerBuilder::default().build("0.0.0.0:9933").await.unwrap();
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
        server.start(module).unwrap();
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

    let mut swarm = SwarmBuilder::with_tokio_executor(transport, behaviour, local_peer_id).build();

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
                                    chain.tx_pool.push(tx);
                                }
                            }
                        } else if message.topic == sync_topic.hash() {
                            if let Ok(msg) = bincode::deserialize::<SyncMessage>(&message.data) {
                                match msg {
                                    SyncMessage::RequestBlocks { from_index } => {
                                        let chain = chain_clone.lock().unwrap();
                                        if (from_index as usize) < chain.blocks.len() {
                                            let blocks = chain.blocks[from_index as usize..].to_vec();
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
