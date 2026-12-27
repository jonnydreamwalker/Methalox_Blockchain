// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Consensus: MethaloxChain (block production and validation, fork choice, sync, replay,
//! persistence binding). Moved from the v13.5.1 node; behavior, logs and messages unchanged.

use methalox_crypto::mldsa44;
use methalox_crypto::*;
use methalox_ledger::*;
use methalox_mempool::*;
use methalox_store::*;
use methalox_types::{valid_public_anchor, Block, Transaction, TransactionKind, CHAIN_ID};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tracing::{error, info, warn};

pub mod finality;
pub use finality::{
    bft_payload_for_block_hash, block_id_for_canonical_block, FinalityConfig, FinalityError,
    FinalityTracker, FinalizedCheckpoint,
};

/// Block hash = SHA-256(BLOCK_HASH_DOMAIN ‖ u64le(len chain_id) ‖ chain_id ‖ bincode(header)).
pub const BLOCK_HASH_DOMAIN: &[u8] = b"METHALOX-BLOCK-HASH-V13\0";
/// Validators sign BLOCK_SIGNING_DOMAIN ‖ u64le(len chain_id) ‖ chain_id ‖ hash (ML-DSA-44 only).
pub const BLOCK_SIGNING_DOMAIN: &[u8] = b"METHALOX-BLOCK-SIG-V13\0";

/// Built-in founder ML-DSA-44 public key hex (override with METHALOX_FOUNDER_ADDRESS).
pub const FOUNDER_ADDRESS: &str = "f37c28bf3e3f43434851a4ace54ea64de5c644a816f5652dcf51349dd53a838577d30948cb62fef10b60ec369577d366a802305879bb38a2b88d60c10f5b554585a4597f7b035c5c64edc39e340015b47fb7cef28ca701b631ce3b3c784f52c1003866a6f983bab61599c3b9df279934c868c38ae1f9873c1713aaba8423b78a8b94bcbdeab063d90479f6a4534e5e00a0aada3160375892c5cda393c1f4ed0d42d947f3d27be339302d62612accad699134bf7a51fc6fa0afab4f8b2d9fcd85e722254a7765b8cb103de7ec96b3988f4c14f55cc74164ee0e691031bbbcae28c5ab10f2d45c1916d9155787096bb2959e19060f4d37822bfa93c1798ea1ccf2d6cc279e8e3ed37f2497fd1d8129c56b83f9f09cc6175e5792e9a041ba71c92f6890c5db87526b6764e3c38c6de7b7cc2fb15086b2ab136bdfa92200a5f592f2915ac566d7d0ee25021144099b2da6f1113cc20873e0d102360a7e7db02cf64d8def709b1b1cc196b14da701d8e0a998c832bb9a64bb012938e25e82b826f8fe22cf7d49ccf4fdd3525d61c257e5616143776854e29adb36100449acc5750777ef0182773f8ccf71f3508193ae729a6575df77d62726388046e9a3be8cdaa65520a222ec74a6f0652caaec691092100cc8351f664bdd29b71e69c4d5ed95a2ca58a465254bd185533531504b664e09dd9bed2d36e7d3017f4678ee1ae46fd721a5d976c282396c78372fbfdbbc70b06a0c0915af5f0e4ee28b458e0c538679209c2d7bb0f3d9e38c90303ea3aea5ef20e73864aac806d92c92775718dfd24832d7bbaea26689403ed862c4c22c895aeba00b2432faf5c8073004103529c1a34c5b5edf66699ddaad0c806092076ad73662ed78fa26d9782f4aef992e0e987972347e582adc5449f82c2a1d05f00b7d6d9825b17017af948e266e2711eb2ce57d96c27fe35c802407b861be7b536b6e924e88a6f9c5c680c98ba9c7c4ea03a93772c516c7290ee5115ec08b1e57078f260df3c07734be79a27aaa16aa9c18e2f034335e5aabfb10de7a6459355abd6b21715a21bb02aa97c864e48da91d20bcbef4ed00b6bae17a3eb733c7d3d3f685fddb23541ff109b3af128865134a89711fbe1d4f5ad029ec6da19d1621465e47f79719d46738ae0850b1d7815e8d7075c9ee1db232f9bd817182d80294e87e83ed4c2b4762dc3cda24e58f89677cdf4ebeb00c5e405eec51217e5ec3ef994240b289fa7c8b7f492abe949fc2a570409dccd3930c21235e9a43a8f5dc2c7d0f564b5a01b22c1ea14ba25f256847b08348ced714402db993216b946121a5f211a26e84354f03d1773f99bd6e9efffb17cb32df8c1d4f7aec4300eae533e017861b27322bc6f5cacea2085204c7041ca337fb386eeab529197d2a30c5f481e4ccab76a18715daf30306efd4b8ef5b65a48cde6667d5c97d0bf116b97b668f21b8cb7161cdf52aff758114399125701a9a86e21dc77f917c34206200b50aee0fcdbeae34e260faa7ad0db9411f4deb136b0fccf7a582dac9abf72c17b551ed6985f90ba9aea121de28094d2efef9ca5c83cda4521e0d3ddeabae0c58b29091f68f23fdf0ea6955527d993dfeb7b4f120948481e1993ccc6f18390eca7e9049c4958e4b0bf910d637ebbc8a87ac31497fd67dba19519b294407955f28f20311108afca2c74216544b5a29647824be9a09a640c79da7d353c373e5f5d94a3666c598c4aa7601e69dc90a0898907290e625ae5261af77c29f606463814b14076677ac46162601a3c1149a5362336d1920642b2422f8e2e0168d98ca0f2aa9524d498c80912cb7ce97feabb313cc95589fe2d1b487";

pub const MAX_TXS_PER_BLOCK: usize = 64;
pub const MAX_BLOCK_BYTES: usize = 600 * 1024; // keep under gossip 1 MiB
pub const MAX_FUTURE_SKEW_SECS: u64 = 120;
pub const GENESIS_TIMESTAMP: u64 = 1_700_000_000;
pub const EMPTY_BLOCK_INTERVAL_SECS: u64 = 20; // empty-block heartbeat (prod default)
pub const MAX_REORG_DEPTH: u64 = 64;
pub const ROUND_SECS: u64 = 10; // eligibility re-rolls every ROUND_SECS after the parent block (liveness)
pub const MAX_LOCATORS: usize = 40; // honest locator lists have <= 33 entries
pub const MAX_SIDE_BLOCKS_PER_VALIDATOR: usize = 64;

/// Which eligibility round a block at `ts` falls in, relative to its parent's timestamp.
pub fn round_for(parent_ts: u64, ts: u64) -> u64 {
    ts.saturating_sub(parent_ts) / ROUND_SECS
}

pub fn empty_block_interval_secs() -> u64 {
    std::env::var("METHALOX_HEARTBEAT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(EMPTY_BLOCK_INTERVAL_SECS)
}

#[cfg(not(any(test, feature = "test-state-paths")))]
pub fn state_file_path() -> PathBuf {
    PathBuf::from(
        std::env::var("METHALOX_STATE_FILE").unwrap_or_else(|_| "chain_state_v13.bin".into()),
    )
}

/// Unit tests run in parallel threads and every produced/accepted block is persisted, so each
/// test thread gets its own throwaway state file under the system temp dir instead of racing on
/// `./chain_state_v11.bin` in the package directory.
#[cfg(any(test, feature = "test-state-paths"))]
pub fn state_file_path() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("methalox-unit-tests-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("create unit-test state dir");
    let thread = format!("{:?}", std::thread::current().id())
        .replace(|c: char| !c.is_ascii_alphanumeric(), "");
    dir.join(format!("chain_state-{thread}.bin"))
}

/// Current time (system clock in production; injectable in tests via methalox-env).
pub use methalox_env::now_secs;

pub fn founder_address() -> String {
    std::env::var("METHALOX_FOUNDER_ADDRESS").unwrap_or_else(|_| FOUNDER_ADDRESS.to_string())
}

pub fn genesis_fp_from_hash(genesis_hash: &str) -> String {
    genesis_hash.chars().take(8).collect()
}

pub fn short(a: &str) -> String {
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

pub struct MethaloxChain {
    pub ledger: LedgerState,
    pub store: ChainStore,
    pub mempool: Mempool,
    pub node_address: String,
    /// Validator ID of node_address when it is a full ML-DSA-44 public key hex
    pub node_validator_id: String,
    /// Loaded ML-DSA secret for block production (None => never produce)
    pub validator_sk: Option<MlDsaSigner>,
    /// Verified BFT finality checkpoints (empty/unconfigured by default so v13.5.1 is unchanged).
    pub finality: FinalityTracker,
}

impl MethaloxChain {
    pub fn new(node_address: String) -> Self {
        Self::new_with_founder(node_address, founder_address())
    }

    pub fn new_with_founder(node_address: String, founder: String) -> Self {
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
            founder_vid.clone(),
            [("XSX".to_string(), (21_000_000_000u64, 0u64))]
                .into_iter()
                .collect(),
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
            ledger: LedgerState {
                balances,
                treasury: HashMap::new(),
                xsx_circulating: 21_000_000_000u64,
                validators,
                staked,
                validator_keys,
                founder_pubkey: founder,
                anchored_private_txs: HashSet::new(),
            },
            store: ChainStore {
                blocks: vec![genesis],
                side_blocks: HashMap::new(),
            },
            mempool: Mempool { tx_pool: vec![] },
            node_address,
            node_validator_id,
            validator_sk: None,
            finality: FinalityTracker::default(),
        }
    }

    pub fn from_state(state: MethaloxChainState, node_address: String) -> Result<Self, String> {
        if state.format_version != STATE_FORMAT_VERSION {
            return Err(format!(
                "Unsupported state format_version {} (want {STATE_FORMAT_VERSION} / {CHAIN_ID})",
                state.format_version
            ));
        }
        if state.chain_id != CHAIN_ID {
            return Err(format!(
                "chain_id mismatch: got {}, want {}",
                state.chain_id, CHAIN_ID
            ));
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
        if state.blocks[0].hash != replay.store.blocks[0].hash {
            return Err("saved genesis block does not match the configured founder/genesis".into());
        }
        for block in state.blocks.iter().skip(1) {
            if !replay.validate_block(block) {
                return Err(format!(
                    "canonical block {} failed validation during state replay",
                    block.index
                ));
            }
            for tx in &block.transactions {
                replay.ledger.apply_tx_effects(tx);
            }
            replay.store.blocks.push(block.clone());
            replay
                .ledger
                .apply_fees(&block.fees_collected, &block.validator);
            replay.ledger.distribute_tail_reward();
        }

        if replay.ledger.balances != state.balances {
            return Err("saved balance snapshot does not match canonical block replay".into());
        }
        if replay.ledger.treasury != state.treasury {
            return Err("saved treasury snapshot does not match canonical block replay".into());
        }
        if replay.ledger.xsx_circulating != state.xsx_circulating {
            return Err("saved circulating supply does not match canonical block replay".into());
        }
        if replay.ledger.validators != state.validators {
            return Err("saved validator set does not match canonical block replay".into());
        }
        if replay.ledger.staked != state.staked {
            return Err("saved stake balances do not match canonical block replay".into());
        }
        if replay.ledger.validator_keys != state.validator_keys {
            return Err(
                "saved validator key registry does not match canonical block replay".into(),
            );
        }

        replay.ledger.founder_pubkey = founder_pubkey;
        replay.node_address = node_address;
        replay.node_validator_id = node_validator_id;
        replay.mempool.tx_pool.clear(); // mempool is intentionally not restored from disk
        Ok(replay)
    }

    pub fn to_state(&self) -> MethaloxChainState {
        MethaloxChainState {
            format_version: STATE_FORMAT_VERSION,
            chain_id: CHAIN_ID.to_string(),
            blocks: self.store.blocks.clone(),
            balances: self.ledger.balances.clone(),
            treasury: self.ledger.treasury.clone(),
            xsx_circulating: self.ledger.xsx_circulating,
            // Do not persist mempool (can be tens of MB rewritten every block)
            tx_pool: Vec::new(),
            validators: self.ledger.validators.clone(),
            staked: self.ledger.staked.clone(),
            validator_keys: self.ledger.validator_keys.clone(),
            founder_pubkey: self.ledger.founder_pubkey.clone(),
            vrf_public_keys: HashMap::new(),
            node_vrf_public_bytes: vec![],
        }
    }

    /// Account address of this node's ML-DSA-44 key (used for its own anchor transactions).
    pub fn node_account(&self) -> String {
        validator_id_from_pubkey_hex(&self.node_address)
    }

    pub fn genesis_fingerprint(&self) -> String {
        self.store
            .blocks
            .first()
            .map(|b| genesis_fp_from_hash(&b.hash))
            .unwrap_or_else(|| "00000000".into())
    }

    pub fn sync_locators(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.store.blocks.is_empty() {
            return out;
        }
        let tip = self.store.blocks.len() - 1;
        out.push(self.store.blocks[tip].hash.clone());
        let mut step = 1usize;
        while step <= tip {
            out.push(self.store.blocks[tip - step].hash.clone());
            step = step.saturating_mul(2);
            if out.len() >= 32 {
                break;
            }
        }
        if let Some(g) = self.store.blocks.first() {
            if out.last().map(|h| h != &g.hash).unwrap_or(true) {
                out.push(g.hash.clone());
            }
        }
        out
    }

    pub fn index_of_hash(&self, h: &str) -> Option<usize> {
        self.store.blocks.iter().rposition(|b| b.hash == h) // locators sit near the tip
    }

    pub fn blocks_after_locators(&self, locators: &[String]) -> Vec<Block> {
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
        for b in self.store.blocks.iter().skip(start) {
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

    pub fn known_block(&self, hash: &str) -> bool {
        self.store.blocks.iter().any(|b| b.hash == hash)
            || self.store.side_blocks.contains_key(hash)
    }

    pub fn chain_better(a_len: usize, a_tip: &str, b_len: usize, b_tip: &str) -> bool {
        if a_len != b_len {
            a_len > b_len
        } else {
            a_tip < b_tip
        }
    }

    pub fn build_chain_to_hash(&self, tip_hash: &str) -> Option<Vec<Block>> {
        let mut path = Vec::new();
        let mut cur = tip_hash.to_string();
        for _ in 0..10_000 {
            if let Some(b) = self.store.blocks.iter().find(|b| b.hash == cur) {
                path.push(b.clone());
                if b.index == 0 {
                    path.reverse();
                    return Some(path);
                }
                cur = b.prev_hash.clone();
                continue;
            }
            if let Some(b) = self.store.side_blocks.get(&cur) {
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

    pub fn replay_from_blocks(&self, blocks: Vec<Block>) -> Option<MethaloxChain> {
        if blocks.is_empty() || blocks[0].index != 0 {
            return None;
        }
        if !self.finality_allows_chain(&blocks) {
            warn!("refusing chain replay that violates verified BFT finality");
            return None;
        }
        let mut c = MethaloxChain::new_with_founder(
            self.node_address.clone(),
            self.ledger.founder_pubkey.clone(),
        );
        c.ledger.founder_pubkey = self.ledger.founder_pubkey.clone();
        c.validator_sk = self.validator_sk.clone();
        c.node_validator_id = self.node_validator_id.clone();
        c.finality = self.finality.clone();
        if blocks[0].hash != c.store.blocks[0].hash {
            return None;
        }
        for b in blocks.iter().skip(1) {
            if !c.validate_block(b) {
                return None;
            }
            for tx in &b.transactions {
                c.ledger.apply_tx_effects(tx);
            }
            c.store.blocks.push(b.clone());
            c.ledger.apply_fees(&b.fees_collected, &b.validator);
            c.ledger.distribute_tail_reward();
        }
        let confirmed: HashSet<(String, u64, String)> = blocks
            .iter()
            .flat_map(|b| {
                b.transactions
                    .iter()
                    .map(|t| (t.from.clone(), t.nonce, t.asset.clone()))
            })
            .collect();
        let mut pool: Vec<Transaction> = self
            .mempool
            .tx_pool
            .iter()
            .filter(|&t| !confirmed.contains(&(t.from.clone(), t.nonce, t.asset.clone())))
            .cloned()
            .collect();
        // also salvage txs from orphaned canonical suffix not in new chain
        let new_hashes: HashSet<String> = blocks.iter().map(|b| b.hash.clone()).collect();
        for b in &self.store.blocks {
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
        c.mempool.tx_pool = pool;
        // Keep side blocks not on the new canonical path (capped)
        let new_hashes: HashSet<String> = c.store.blocks.iter().map(|b| b.hash.clone()).collect();
        c.store.side_blocks = self
            .store
            .side_blocks
            .iter()
            .filter(|(h, _)| !new_hashes.contains(*h))
            .map(|(h, b)| (h.clone(), b.clone()))
            .take(10_000)
            .collect();
        c.prune_mempool();
        Some(c)
    }

    pub fn consider_side_block(&mut self, block: Block) {
        if self.known_block(&block.hash) {
            return;
        }
        // Only keep blocks that could still matter: within the reorg window, and a bounded number
        // per validator. Without this, any single staker can fill memory with signed junk and
        // lock out legitimate fork blocks.
        let tip_idx = (self.store.blocks.len() as u64).saturating_sub(1);
        if block.index + MAX_REORG_DEPTH < tip_idx || block.index > tip_idx + MAX_REORG_DEPTH {
            return;
        }
        if self
            .store
            .side_blocks
            .values()
            .filter(|b| b.validator == block.validator)
            .count()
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
        for b in self
            .store
            .blocks
            .iter()
            .chain(self.store.side_blocks.values())
        {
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
        if let Some(fh) = self.finalized_height() {
            if block.index <= fh {
                warn!(
                    "ignoring side block #{} ({}) at or below finalized height {}",
                    block.index,
                    short(&block.hash),
                    fh
                );
                return;
            }
        }
        if self.store.side_blocks.len() < 10_000 {
            self.store
                .side_blocks
                .insert(block.hash.clone(), block.clone());
        }
        let tip = self
            .store
            .blocks
            .last()
            .map(|b| b.hash.clone())
            .unwrap_or_default();
        let tip_len = self.store.blocks.len();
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
            .take_while(|(i, b)| {
                self.store
                    .blocks
                    .get(*i)
                    .map(|x| x.hash == b.hash)
                    .unwrap_or(false)
            })
            .count();
        let depth = tip_len.saturating_sub(common);
        if depth as u64 > MAX_REORG_DEPTH {
            warn!("refusing reorg deeper than {MAX_REORG_DEPTH} (ancestor depth={depth})");
            return;
        }
        if !self.finality_allows_chain(&path) {
            if let Some(cp) = self.finalized_checkpoint() {
                warn!(
                    "refusing reorg across finalized height {} (finalized block {} cannot be reorganised)",
                    cp.height,
                    short(&cp.block_hash)
                );
            }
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
            short(
                new_c
                    .store
                    .blocks
                    .last()
                    .map(|b| b.hash.as_str())
                    .unwrap_or("")
            ),
            new_c.store.blocks.len().saturating_sub(1)
        );
        *self = new_c;
        self.save_to_disk().unwrap_or_else(|error| {
            panic!("FATAL: canonical reorganization could not be durably saved: {error}");
        });
    }

    pub fn prune_side_blocks(&mut self) {
        let tip_idx = (self.store.blocks.len() as u64).saturating_sub(1);
        let finalized_floor = self.finalized_height();
        self.store.side_blocks.retain(|_, b| {
            b.index + MAX_REORG_DEPTH >= tip_idx
                && finalized_floor.map(|fh| b.index > fh).unwrap_or(true)
        });
    }

    pub fn height(&self) -> u64 {
        self.store.blocks.last().map(|b| b.index).unwrap_or(0)
    }

    /// Enable BFT finality verification with caller-supplied `[OPEN]` parameters.
    pub fn configure_finality(&mut self, config: FinalityConfig) {
        self.finality.configure(config);
    }

    /// Highest verified BFT finality checkpoint, if any.
    pub fn finalized_checkpoint(&self) -> Option<&FinalizedCheckpoint> {
        self.finality.latest()
    }

    /// Highest finalized canonical block height, if any.
    pub fn finalized_height(&self) -> Option<u64> {
        self.finality.finalized_height()
    }

    /// True iff `candidate` preserves every verified finalized checkpoint (cannot truncate below
    /// or diverge at/before any finalized height).
    pub fn finality_allows_chain(&self, candidate: &[Block]) -> bool {
        self.finality.allows_chain(candidate)
    }

    /// Build a `methalox-bft` `ValidatorSet` from the current ledger's active staked validators.
    pub fn bft_validator_set(&self) -> Result<methalox_bft::ValidatorSet, FinalityError> {
        finality::validator_set_from_ledger(&self.ledger)
    }

    /// Verify a `methalox-bft` `CommitCertificate` against the current ledger's active validator
    /// set and monotonically advance the finalized floor to `height`.
    pub fn apply_finality_certificate(
        &mut self,
        height: u64,
        certificate: methalox_bft::CommitCertificate,
    ) -> Result<&FinalizedCheckpoint, FinalityError> {
        let validators = self.bft_validator_set()?;
        self.apply_finality_certificate_with_validators(height, certificate, &validators)
    }

    /// Verify a `methalox-bft` `CommitCertificate` against an explicit `ValidatorSet` and
    /// monotonically advance the finalized floor to `height`.
    pub fn apply_finality_certificate_with_validators(
        &mut self,
        height: u64,
        certificate: methalox_bft::CommitCertificate,
        validators: &methalox_bft::ValidatorSet,
    ) -> Result<&FinalizedCheckpoint, FinalityError> {
        let before = self.finality.clone();
        let checkpoint =
            self.finality
                .apply_certificate(height, certificate, &self.store.blocks, validators)?;
        let finalized_height = checkpoint.height;
        self.prune_side_blocks();
        // Durably record the new floor beside the state file before reporting success, so a
        // restart cannot forget it. On failure, roll the in-memory floor back.
        if let Err(reason) = self.save_finality_sidecar() {
            self.finality = before;
            return Err(FinalityError::PersistenceFailed(reason));
        }
        Ok(self
            .finality
            .checkpoint_at(finalized_height)
            .expect("checkpoint was just stored"))
    }

    pub fn hash_block(block: &Block) -> String {
        let mut temp = block.clone();
        temp.hash = String::new();
        temp.validator_signature = Vec::new();
        let serialized = bincode::serialize(&temp).expect("block serialization cannot fail");
        let mut hasher = Sha256::new();
        hasher.update(BLOCK_HASH_DOMAIN);
        hasher.update((CHAIN_ID.len() as u64).to_le_bytes());
        hasher.update(CHAIN_ID.as_bytes());
        hasher.update(&serialized);
        hex::encode(hasher.finalize())
    }

    pub fn block_signing_bytes(hash: &str) -> Vec<u8> {
        let mut out = BLOCK_SIGNING_DOMAIN.to_vec();
        out.extend_from_slice(&(CHAIN_ID.len() as u64).to_le_bytes());
        out.extend_from_slice(CHAIN_ID.as_bytes());
        out.extend_from_slice(hash.as_bytes());
        out
    }

    pub fn verify_block_signature(&self, block: &Block) -> bool {
        if block.validator_signature.is_empty() || block.hash.is_empty() {
            return false;
        }
        let Some(pk_hex) = self.ledger.validator_keys.get(&block.validator) else {
            return false;
        };
        let Ok(pk_bytes) = hex::decode(pk_hex) else {
            return false;
        };
        let Ok(public_key) = mldsa44::PublicKey::from_bytes(&pk_bytes) else {
            return false;
        };
        let Ok(signature) = mldsa44::DetachedSignature::from_bytes(&block.validator_signature)
        else {
            return false;
        };
        methalox_crypto::verify_detached_signature(
            &signature,
            &Self::block_signing_bytes(&block.hash),
            &public_key,
        )
        .is_ok()
    }

    pub fn sign_block_hash(hash: &str, sk: &MlDsaSigner) -> Vec<u8> {
        sk.sign(&Self::block_signing_bytes(hash))
    }

    pub fn is_reward_eligible(
        prev_hash: &str,
        validator: &str,
        stake: u64,
        total_stake: u64,
        round: u64,
    ) -> bool {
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

    pub fn validate_block(&self, block: &Block) -> bool {
        let last_block = match self.store.blocks.last() {
            Some(b) => b,
            None => return false,
        };

        let Some(expected_index) = last_block.index.checked_add(1) else {
            return false;
        };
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

        if !self.ledger.validators.contains(&block.validator) {
            return false;
        }

        let Some(total_stake) = self.ledger.checked_total_stake() else {
            return false;
        };
        let stake = self
            .ledger
            .staked
            .get(&block.validator)
            .copied()
            .unwrap_or(0);
        let round = round_for(last_block.timestamp, block.timestamp);
        if !Self::is_reward_eligible(
            &block.prev_hash,
            &block.validator,
            stake,
            total_stake,
            round,
        ) {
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
    pub fn validate_block_post_state_effects(&self, block: &Block) -> bool {
        let mut balances = self.ledger.balances.clone();
        let mut staked = self.ledger.staked.clone();
        let mut validator_keys = self.ledger.validator_keys.clone();
        for tx in &block.transactions {
            let Some(fee) = tx_fee(tx) else {
                return false;
            };
            let Some(total_debit) = tx.amount.checked_add(fee) else {
                return false;
            };
            let sender = balances
                .entry(tx.from.clone())
                .or_default()
                .entry(tx.asset.clone())
                .or_insert((0, 0));
            let Some(next_sender) = sender.0.checked_sub(total_debit) else {
                return false;
            };
            let Some(next_nonce) = sender.1.checked_add(1) else {
                return false;
            };
            sender.0 = next_sender;
            sender.1 = next_nonce;
            match &tx.kind {
                TransactionKind::Transfer => {
                    let recipient = balances
                        .entry(tx.to.clone())
                        .or_default()
                        .entry(tx.asset.clone())
                        .or_insert((0, 0));
                    let Some(next) = recipient.0.checked_add(tx.amount) else {
                        return false;
                    };
                    recipient.0 = next;
                }
                TransactionKind::Stake { amount, .. } => {
                    let Some((vid, key_hex)) = stake_registration(tx) else {
                        return false;
                    };
                    let value = staked.entry(vid.clone()).or_insert(0);
                    let Some(next) = value.checked_add(*amount) else {
                        return false;
                    };
                    *value = next;
                    validator_keys.insert(vid, key_hex);
                }
                TransactionKind::AnchorPrivate { .. } => {}
            }
        }
        // Validator IDs are ML-DSA-44 account addresses, so fees and rewards are paid to them directly.
        let validator_account = block.validator.clone();
        let founder_account = self.ledger.founder_account();
        let mut circulating_supply = self.ledger.xsx_circulating;
        for (asset, total_fee) in &block.fees_collected {
            let validator_share = *total_fee / 2;
            let founder_rake = *total_fee - validator_share;
            let validator = balances
                .entry(validator_account.clone())
                .or_default()
                .entry(asset.clone())
                .or_insert((0, 0));
            let Some(next_validator) = validator.0.checked_add(validator_share) else {
                return false;
            };
            validator.0 = next_validator;
            if asset == "XSX" {
                let burn = founder_rake / 100;
                let Some(after_burn) = circulating_supply.checked_sub(burn) else {
                    return false;
                };
                circulating_supply = after_burn;
                let founder_keep = founder_rake - burn;
                let founder = balances
                    .entry(founder_account.clone())
                    .or_default()
                    .entry(asset.clone())
                    .or_insert((0, 0));
                let Some(next_founder) = founder.0.checked_add(founder_keep) else {
                    return false;
                };
                founder.0 = next_founder;
            } else {
                let founder = balances
                    .entry(founder_account.clone())
                    .or_default()
                    .entry(asset.clone())
                    .or_insert((0, 0));
                let Some(next_founder) = founder.0.checked_add(founder_rake) else {
                    return false;
                };
                founder.0 = next_founder;
            }
        }
        let total_stake = match staked
            .values()
            .try_fold(0u64, |sum, value| sum.checked_add(*value))
        {
            Some(total) if total > 0 => total,
            _ => return false,
        };
        let shortfall = SUPPLY_CAP.saturating_sub(circulating_supply);
        let dynamic = shortfall / CAP_TO_MINT_RATIO;
        let reward = BASE_TAIL_REWARD.saturating_add(dynamic).min(shortfall);
        if circulating_supply.checked_add(reward).is_none() {
            return false;
        }
        if reward > 0 {
            for (account, stake) in &staked {
                let share = (reward as u128 * *stake as u128 / total_stake as u128) as u64;
                let balance = balances
                    .entry(account.clone())
                    .or_default()
                    .entry("XSX".to_string())
                    .or_insert((0, 0));
                let Some(next) = balance.0.checked_add(share) else {
                    return false;
                };
                balance.0 = next;
            }
        }
        true
    }

    /// Validate txs as if applied in order on current tip state (parent of the candidate block).
    /// Does not mutate self. Used by tip extension and by scratch-chain reorg replay.
    pub fn validate_block_txs_on_tip(&self, txs: &[Transaction]) -> bool {
        let mut seen_sender_asset = HashSet::new();
        let mut seen_private_anchors = HashSet::new();
        let mut running = self.ledger.balances.clone();
        let mut running_staked = self.ledger.staked.clone();
        for tx in txs {
            if !seen_sender_asset.insert((tx.from.clone(), tx.asset.clone())) {
                return false;
            }
            // Crypto, address binding and kind shape are stateless; balances/nonces are checked
            // below against the running parent state (validate_tx would use the live tip).
            if verify_tx_stateless(tx).is_err() {
                return false;
            }
            if let TransactionKind::AnchorPrivate { anchor } = &tx.kind {
                let anchor_key = (anchor.domain_id.clone(), anchor.transaction_id.clone());
                if self.ledger.anchored_private_txs.contains(&anchor_key)
                    || !seen_private_anchors.insert(anchor_key)
                {
                    return false;
                }
            }
            let (bal, nonce) = running
                .get(&tx.from)
                .and_then(|m| m.get(&tx.asset))
                .copied()
                .unwrap_or((0, 0));
            let Some(expected_nonce) = nonce.checked_add(1) else {
                return false;
            };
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
            // apply to running only
            let entry = running
                .entry(tx.from.clone())
                .or_default()
                .entry(tx.asset.clone())
                .or_insert((0, 0));
            let Some(next_balance) = entry.0.checked_sub(total) else {
                return false;
            };
            let Some(next_nonce) = entry.1.checked_add(1) else {
                return false;
            };
            entry.0 = next_balance;
            entry.1 = next_nonce;
            if let TransactionKind::Stake { amount, .. } = &tx.kind {
                let validator_id = tx.from.clone();
                let current_stake = running_staked.get(&validator_id).copied().unwrap_or(0);
                let Some(next_stake) = current_stake.checked_add(*amount) else {
                    return false;
                };
                running_staked.insert(validator_id, next_stake);
                if running_staked
                    .values()
                    .try_fold(0u64, |sum, value| sum.checked_add(*value))
                    .is_none()
                {
                    return false;
                }
            }
            if matches!(tx.kind, TransactionKind::Transfer) {
                let to_e = running
                    .entry(tx.to.clone())
                    .or_default()
                    .entry(tx.asset.clone())
                    .or_insert((0, 0));
                let Some(next_recipient_balance) = to_e.0.checked_add(tx.amount) else {
                    return false;
                };
                to_e.0 = next_recipient_balance;
            }
        }
        true
    }

    pub fn validate_tx(&self, tx: &Transaction) -> Result<(), String> {
        verify_tx_stateless(tx)?;
        self.check_anchor_not_recorded_or_pending(tx)?;

        let (balance, expected_nonce) = self
            .ledger
            .balances
            .get(&tx.from)
            .and_then(|m| m.get(&tx.asset))
            .copied()
            .unwrap_or((0, 0));

        let next_nonce = expected_nonce
            .checked_add(1)
            .ok_or_else(|| "nonce overflow".to_string())?;
        if tx.nonce != next_nonce {
            return Err("Invalid nonce".to_string());
        }

        let fee = tx_fee(tx).ok_or_else(|| "fee overflow".to_string())?;
        let total = tx
            .amount
            .checked_add(fee)
            .ok_or_else(|| "amount overflow".to_string())?;
        if balance < total {
            return Err("Insufficient balance".to_string());
        }
        Ok(())
    }

    pub fn check_anchor_not_recorded_or_pending(&self, tx: &Transaction) -> Result<(), String> {
        if let TransactionKind::AnchorPrivate { anchor } = &tx.kind {
            if self
                .ledger
                .anchored_private_txs
                .contains(&(anchor.domain_id.clone(), anchor.transaction_id.clone()))
                || self.mempool.tx_pool.iter().any(|pending| {
                    matches!(&pending.kind,
                    TransactionKind::AnchorPrivate { anchor: pending_anchor }
                    if pending_anchor.domain_id == anchor.domain_id
                        && pending_anchor.transaction_id == anchor.transaction_id)
                })
            {
                return Err("private settlement anchor already recorded or pending".into());
            }
        }
        Ok(())
    }

    /// Choose the transactions for the next block from `pool` (arrival order).
    ///
    /// Consensus allows at most one transaction per (sender, asset) per block, and it must
    /// carry exactly the next account nonce. A sender's later-nonce transactions are therefore
    /// KEPT for later blocks, never dropped; only transactions that can no longer become valid
    /// (stale nonce, failed validation at their turn) leave the pool. Returns (block txs, pool).
    pub fn select_block_txs(&self, pool: Vec<Transaction>) -> (Vec<Transaction>, Vec<Transaction>) {
        let mut chosen = Vec::new();
        let mut remaining = Vec::with_capacity(pool.len());
        let mut running_balances = self.ledger.balances.clone();
        let mut seen_in_block: HashSet<(String, String)> = HashSet::new();
        for tx in pool {
            let (bal, n) = running_balances
                .get(&tx.from)
                .and_then(|m| m.get(&tx.asset))
                .copied()
                .unwrap_or((0, 0));
            if tx.nonce <= n {
                continue; // already consumed: can never become valid again
            }
            let sender = (tx.from.clone(), tx.asset.clone());
            if chosen.len() >= MAX_TXS_PER_BLOCK
                || seen_in_block.contains(&sender)
                || Some(tx.nonce) != n.checked_add(1)
            {
                remaining.push(tx); // block full, sender already served, or a future nonce
                continue;
            }
            let Some(total_debit) = tx_fee(&tx).and_then(|fee| tx.amount.checked_add(fee)) else {
                continue;
            };
            if bal < total_debit || self.validate_tx(&tx).is_err() {
                continue; // its turn came and it is invalid
            }
            let entry = running_balances
                .entry(tx.from.clone())
                .or_default()
                .entry(tx.asset.clone())
                .or_insert((0, 0));
            entry.0 = bal - total_debit;
            entry.1 = tx.nonce;
            seen_in_block.insert(sender);
            chosen.push(tx);
        }
        (chosen, remaining)
    }

    pub fn create_block_if_leader(&mut self) -> Option<Vec<u8>> {
        let sk = self.validator_sk.as_ref()?;
        let last_block = self.store.blocks.last()?.clone();

        // Empty-block throttle: only heartbeat every EMPTY_BLOCK_INTERVAL_SECS when mempool empty
        if self.mempool.tx_pool.is_empty()
            && now_secs().saturating_sub(last_block.timestamp) < empty_block_interval_secs()
        {
            return None;
        }

        let total_stake = self.ledger.checked_total_stake()?;
        if total_stake == 0 {
            return None;
        }

        let my_vid = if self.node_validator_id.is_empty() {
            validator_id_from_pubkey_hex(&self.node_address)
        } else {
            self.node_validator_id.clone()
        };
        // Ensure our key is registered for verification
        self.ledger
            .validator_keys
            .entry(my_vid.clone())
            .or_insert_with(|| self.node_address.clone());

        let my_stake = self.ledger.staked.get(&my_vid).copied().unwrap_or(0);
        let ts = now_secs();
        let round = round_for(last_block.timestamp, ts);
        if !Self::is_reward_eligible(&last_block.hash, &my_vid, my_stake, total_stake, round) {
            return None;
        }

        let pool = std::mem::take(&mut self.mempool.tx_pool);
        let (valid_txs, remaining) = self.select_block_txs(pool);
        self.mempool.tx_pool = remaining;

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
            warn!(
                "Local block failed validation — returning {} txs to mempool",
                valid_txs.len()
            );
            self.mempool.tx_pool.extend(valid_txs);
            return None;
        }

        for tx in &valid_txs {
            self.ledger.apply_tx_effects(tx);
        }
        info!(
            "BLOCK PRODUCED #{} by {}",
            new_block.index,
            short(&new_block.validator)
        );
        self.store.blocks.push(new_block.clone());
        self.ledger.apply_fees(&fees_this_block, &my_vid);
        self.ledger.distribute_tail_reward();
        self.prune_mempool();
        self.prune_side_blocks();
        self.save_to_disk().unwrap_or_else(|error| {
            panic!("FATAL: locally produced block could not be durably saved: {error}");
        });
        bincode::serialize(&new_block).ok()
    }

    pub fn apply_incoming_block(&mut self, block: Block) -> bool {
        if self.store.blocks.iter().any(|b| b.hash == block.hash) {
            return true;
        }
        // validate_block already checks every tx on running parent state (validate_block_txs_on_tip).
        // Do NOT add stricter checks here: tip extension and reorg replay must agree on validity,
        // otherwise a block can be accepted by some nodes and rejected by others.
        if self.validate_block(&block) && block.index as usize == self.store.blocks.len() {
            info!(
                "Accepted incoming block {} (validator: {})",
                block.index,
                short(&block.validator)
            );
            for tx in &block.transactions {
                self.ledger.apply_tx_effects(tx);
            }
            self.ledger
                .apply_fees(&block.fees_collected, &block.validator);
            self.store.blocks.push(block);
            self.ledger.distribute_tail_reward();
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

    /// Sidecar path holding verified BFT finality checkpoints: the state file path with a
    /// ".finality" suffix appended. The v13 state file format is unchanged.
    pub fn finality_sidecar_path() -> PathBuf {
        let mut path = state_file_path().into_os_string();
        path.push(".finality");
        PathBuf::from(path)
    }

    /// Atomically write the finality sidecar when finality is configured.
    fn save_finality_sidecar(&self) -> Result<(), String> {
        let Some(encoded) = self.finality.encode_sidecar() else {
            return Ok(());
        };
        let path = Self::finality_sidecar_path();
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        write_state_file_atomic(&path, &PathBuf::from(tmp), &encoded)
    }

    /// Load and re-verify the finality sidecar, if one exists, into this chain.
    ///
    /// A missing sidecar leaves finality unconfigured. A sidecar that is unreadable, malformed,
    /// fails certificate re-verification, or names a block that is not on the saved canonical
    /// chain is an error: the caller must refuse to start instead of running without the floor.
    pub fn restore_finality_sidecar(&mut self) -> Result<(), String> {
        let path = Self::finality_sidecar_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(format!(
                    "cannot read finality sidecar {}: {error}",
                    path.display()
                ))
            }
        };
        let tracker = FinalityTracker::decode_sidecar_verified(&bytes, &self.store.blocks)
            .map_err(|error| format!("finality sidecar {}: {error}", path.display()))?;
        self.finality = tracker;
        self.prune_side_blocks();
        Ok(())
    }

    pub fn save_to_disk(&self) -> Result<(), String> {
        let state = PersistedChainState {
            base: self.to_state(),
            format_version: STATE_FORMAT_VERSION,
            anchored_private_txs: self.ledger.anchored_private_txs.clone(),
        };
        let path = state_file_path();
        let tmp = path.with_extension("tmp");
        let encoded = encode_state_file(&state)?;
        write_state_file_atomic(&path, &tmp, &encoded)?;
        info!("Chain state atomically saved to {}", path.display());
        Ok(())
    }

    /// Drop mempool entries that are already included or stale relative to confirmed nonces.
    pub fn prune_mempool(&mut self) {
        let ledger = &self.ledger;
        // keep only next-or-future nonces; drop exact already-consumed nonces
        self.mempool.prune(|from, asset| {
            ledger
                .balances
                .get(from)
                .and_then(|m| m.get(asset))
                .map(|(_, n)| *n)
                .unwrap_or(0)
        });
    }

    /// Next nonce the mempool will accept for (from, asset): tip nonce+1, then continuous pending.
    pub fn next_mempool_nonce(&self, from: &str, asset: &str) -> u64 {
        let confirmed = self
            .ledger
            .balances
            .get(from)
            .and_then(|m| m.get(asset))
            .map(|(_, n)| *n)
            .unwrap_or(0);
        self.mempool.next_nonce(confirmed, from, asset)
    }

    pub fn push_mempool(&mut self, tx: Transaction) -> Result<(), String> {
        if self.mempool.is_full() {
            return Err("Mempool full".into());
        }
        // Crypto, address binding and kind shape without enforcing tip-only nonce
        verify_tx_stateless(&tx)?;
        self.check_anchor_not_recorded_or_pending(&tx)?;

        let already = self.mempool.has_pending(&tx.from, tx.nonce, &tx.asset);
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
            .ledger
            .balances
            .get(&tx.from)
            .and_then(|m| m.get(&tx.asset))
            .copied()
            .unwrap_or((0, 0));
        let reserved = self.mempool.reserved_debits(&tx.from, &tx.asset)?;
        let fee = tx_fee(&tx).ok_or_else(|| "fee overflow".to_string())?;
        let total = tx
            .amount
            .checked_add(fee)
            .ok_or_else(|| "amount overflow".to_string())?;
        let total_reserved = reserved
            .checked_add(total)
            .ok_or_else(|| "aggregate pending debit overflow".to_string())?;
        if balance < total_reserved {
            return Err(
                "Insufficient confirmed balance after reserving pending transactions".into(),
            );
        }
        self.mempool.push(tx);
        Ok(())
    }
}

pub fn rebuild_and_verify_saved_chain(
    snapshot_chain: MethaloxChain,
) -> Result<MethaloxChain, String> {
    let blocks = snapshot_chain.store.blocks.clone();
    let replayed = snapshot_chain
        .replay_from_blocks(blocks)
        .ok_or_else(|| "canonical block history failed deterministic replay".to_string())?;

    // Serialized balances and validator maps are caches, not authority. Reconstruct
    // them from genesis and compare every consensus-relevant derived field.
    if replayed.ledger.balances != snapshot_chain.ledger.balances {
        return Err("saved account balances/nonces do not match canonical block replay".into());
    }
    if replayed.ledger.treasury != snapshot_chain.ledger.treasury {
        return Err("saved treasury state does not match canonical block replay".into());
    }
    if replayed.ledger.xsx_circulating != snapshot_chain.ledger.xsx_circulating {
        return Err("saved circulating supply does not match canonical block replay".into());
    }
    if replayed.ledger.validators != snapshot_chain.ledger.validators {
        return Err("saved validator set does not match canonical block replay".into());
    }
    if replayed.ledger.staked != snapshot_chain.ledger.staked {
        return Err("saved stake ledger does not match canonical block replay".into());
    }
    if replayed.ledger.validator_keys != snapshot_chain.ledger.validator_keys {
        return Err("saved validator-key registry does not match canonical block replay".into());
    }
    if replayed.ledger.founder_pubkey != snapshot_chain.ledger.founder_pubkey {
        return Err("saved founder key does not match replay context".into());
    }
    if replayed.store.blocks.len() != snapshot_chain.store.blocks.len()
        || replayed.store.blocks.last().map(|b| &b.hash)
            != snapshot_chain.store.blocks.last().map(|b| &b.hash)
    {
        return Err("canonical chain tip changed during replay".into());
    }
    Ok(replayed)
}

pub fn founder_prefix(key: &str) -> &str {
    key.get(..key.len().min(16)).unwrap_or(key)
}

/// Decode and bind a saved state file to the configured founder.
///
/// A saved chain belongs to the founder it was written for: its genesis block (and therefore the
/// gossip topics) is derived from that founder key. A file whose recorded founder differs from the
/// configured `METHALOX_FOUNDER_ADDRESS` / built-in founder is refused, as is a file whose genesis
/// block is not the genesis of the configured founder (a tampered or missing founder field cannot
/// smuggle in another network's chain).
pub fn restore_saved_state(
    state: PersistedChainState,
    node_address: String,
    configured_founder: &str,
) -> Result<MethaloxChain, String> {
    if state.format_version != STATE_FORMAT_VERSION {
        return Err(format!(
            "Unsupported chain state format {} (want {STATE_FORMAT_VERSION})",
            state.format_version
        ));
    }
    let saved_founder = &state.base.founder_pubkey;
    if !saved_founder.is_empty() && saved_founder != configured_founder {
        return Err(format!(
            "saved founder key {}… does not match the configured founder {}… (different network); move the file aside or point METHALOX_STATE_FILE elsewhere",
            founder_prefix(saved_founder), founder_prefix(configured_founder)
        ));
    }
    let saved_genesis = state.base.blocks.first().map(|b| b.hash.clone());
    let snapshot_chain = MethaloxChain::from_state(state.base, node_address.clone())?;
    let configured_genesis =
        MethaloxChain::new_with_founder(node_address, configured_founder.to_string())
            .store
            .blocks
            .first()
            .map(|b| b.hash.clone());
    if saved_genesis.is_none() || saved_genesis != configured_genesis {
        return Err(
            "saved genesis block does not match the configured founder/genesis (different network)"
                .into(),
        );
    }
    Ok(snapshot_chain)
}

pub fn load_chain(node_address: String) -> MethaloxChain {
    let path = state_file_path();
    let data = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            info!("No saved state found — starting fresh genesis ({CHAIN_ID})");
            return MethaloxChain::new(node_address);
        }
        Err(error) => panic!(
            "Cannot read existing chain state {}: {error}; refusing to start a new genesis",
            path.display()
        ),
    };

    let state = match decode_state_file(&data) {
        Ok(state) => state,
        Err(StateFileError::Foreign) => panic!(
            "{} is not a {CHAIN_ID} state file (no {} header). State from v11.5 / v13.4 (methalox-v11) \
             cannot be used on this network; move the file aside or point METHALOX_STATE_FILE elsewhere.",
            path.display(), String::from_utf8_lossy(STATE_MAGIC).trim_end_matches('\0')
        ),
        Err(StateFileError::Corrupt(error)) => {
            let corrupt = path.with_extension("corrupt");
            let quarantine = fs::rename(&path, &corrupt)
                .map(|_| format!("corrupt file quarantined at {}", corrupt.display()))
                .unwrap_or_else(|rename_error| format!("could not quarantine corrupt state: {rename_error}"));
            panic!("Existing chain state is unreadable ({error}); {quarantine}. Refusing to start a fresh genesis because that could hide loss of existing funds.");
        }
    };
    // 13.5.1: bind the file to the configured founder and genesis; a refused file is left untouched.
    let saved_anchors = state.anchored_private_txs.clone();
    let snapshot_chain = restore_saved_state(state, node_address, &founder_address())
        .unwrap_or_else(|error| {
            panic!(
                "Refusing to start with chain state {}: {error}",
                path.display()
            )
        });
    let mut chain = rebuild_and_verify_saved_chain(snapshot_chain)
        .unwrap_or_else(|error| panic!("Refusing to start with inconsistent chain state: {error}"));
    let mut derived_anchors = HashSet::new();
    for block in &chain.store.blocks {
        for tx in &block.transactions {
            if let TransactionKind::AnchorPrivate { anchor } = &tx.kind {
                let key = (anchor.domain_id.clone(), anchor.transaction_id.clone());
                if !valid_public_anchor(anchor) || !derived_anchors.insert(key) {
                    panic!("Refusing to load chain with invalid or duplicate private anchors");
                }
            }
        }
    }
    if derived_anchors != saved_anchors {
        panic!("Private-anchor index does not match canonical block history; refusing startup");
    }
    chain.ledger.anchored_private_txs = derived_anchors;
    chain
        .restore_finality_sidecar()
        .unwrap_or_else(|error| panic!("Refusing to start without verified BFT finality: {error}"));
    info!(
        "{CHAIN_ID} chain state loaded and replay-verified from {}",
        path.display()
    );
    chain
}

pub fn lock_chain(chain: &Arc<Mutex<MethaloxChain>>) -> std::sync::MutexGuard<'_, MethaloxChain> {
    match chain.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            error!("Chain mutex poisoned — recovering guard");
            poisoned.into_inner()
        }
    }
}

// יְהֹוָה יִרְאֶה
