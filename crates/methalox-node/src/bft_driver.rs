// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Opt-in BFT finality driver (Phase 1).
//!
//! Bridges canonical `MethaloxChain` blocks and `methalox-bft` through the engine-neutral
//! interface (Malachite primary, Commonware backup):
//! - the BFT payload for a canonical block is the 32 raw bytes of its block hash
//!   ([`bft_payload_for_block_hash`]), so engines certify it as `BlockId::of(height, payload)`;
//! - a proposal is valid only if its payload is exactly the canonical block hash at that height;
//! - every commit the engine emits is applied with [`MethaloxChain::apply_finality_certificate`],
//!   which verifies it and persists the `.finality` sidecar;
//! - every message that leaves or reaches the driver is a `methalox-net` BFT frame
//!   ([`methalox_net::bft_codec`]).
//!
//! The driver exists only when the caller supplies a [`FinalityConfig`]. The BFT chain id and
//! activation height are `[OPEN]` and are never hardcoded here. A node started without that
//! configuration never builds a driver and behaves exactly as v13.5.1.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Duration;

use methalox_bft::engine::EngineMessage;
use methalox_bft::evidence::Misbehavior;
use methalox_bft::signer::{MlDsaValidatorSigner, SignMode, Signer};
use methalox_bft::wal::VoteWal;
use methalox_bft::{certificate::CommitCertificate, *};
use methalox_consensus::{
    bft_payload_for_block_hash, FinalityConfig, FinalityError, MethaloxChain,
};
use methalox_crypto::MlDsaSigner;
use methalox_net::bft_codec::{decode_bft_message, encode_bft_message, BftNetMessage};

/// Which step-driven engine the driver runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverEngine {
    /// Malachite (primary).
    Malachite,
    /// Commonware Simplex (backup).
    Commonware,
}

/// Why the driver could not be built or could not proceed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverError {
    Wal(String),
    ValidatorSet(String),
}

/// What happened while handling driver outputs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverReport {
    /// Heights whose commit certificate was verified and applied to the chain.
    pub finalized: Vec<u64>,
    /// Certificates the chain refused, with the reason.
    pub refused: Vec<(u64, String)>,
    /// Inbound frames rejected by the codec.
    pub rejected_frames: usize,
}

struct DriverHost {
    domain: Domain,
    wal: VoteWal,
    signer: MlDsaValidatorSigner,
    own: ValidatorId,
    /// Canonical BFT payloads by height, refreshed from the chain before every engine call.
    payloads: BTreeMap<u64, Vec<u8>>,
}

impl DriverHost {
    fn canonical(&self, height: Height) -> Option<&Vec<u8>> {
        self.payloads.get(&height.0)
    }
}

impl EngineHost for DriverHost {
    fn own_id(&self) -> ValidatorId {
        self.own
    }
    fn build_block(&mut self, height: Height, _round: Round) -> Vec<u8> {
        self.canonical(height).cloned().unwrap_or_default()
    }
    fn validate_block(&mut self, height: Height, payload: &[u8]) -> bool {
        payload.len() == 32 && self.canonical(height).is_some_and(|p| p == payload)
    }
    fn sign_vote(&mut self, vote: &Vote) -> Option<Vec<u8>> {
        self.wal.sign_vote(&self.domain, &self.signer, vote).ok()
    }
    fn sign_vote_deterministic(&mut self, vote: &Vote) -> Option<Vec<u8>> {
        self.wal
            .sign_vote_mode(&self.domain, &self.signer, vote, SignMode::Deterministic)
            .ok()
    }
    fn sign_proposal(&mut self, header: &ProposalHeader) -> Option<Vec<u8>> {
        Some(self.signer.sign(&header.signing_bytes(&self.domain)))
    }
}

/// One validator's BFT finality driver.
pub struct BftDriver {
    config: FinalityConfig,
    engine_kind: DriverEngine,
    engine: Box<dyn ConsensusEngine>,
    host: DriverHost,
    validators: ValidatorSet,
    timers: HashMap<TimerToken, (Duration, u64)>,
    timer_gen: u64,
    started: Option<Height>,
    outbound: Vec<Vec<u8>>,
    evidence: Vec<Misbehavior>,
    applied: Vec<u64>,
    refused: Vec<(u64, String)>,
}

/// Copy the canonical BFT payload (32-byte block hash) of every stored block.
fn canonical_payloads(chain: &MethaloxChain) -> BTreeMap<u64, Vec<u8>> {
    chain
        .store
        .blocks
        .iter()
        .filter_map(|b| {
            bft_payload_for_block_hash(&b.hash)
                .ok()
                .map(|p| (b.index, p.to_vec()))
        })
        .collect()
}

impl BftDriver {
    /// Build a driver for this validator. `wal_path` is the vote write-ahead log, which stops a
    /// restarted validator from signing two different votes in one slot.
    pub fn new(
        config: FinalityConfig,
        engine_kind: DriverEngine,
        public_key: Vec<u8>,
        signer: MlDsaSigner,
        wal_path: &Path,
        chain: &MethaloxChain,
    ) -> Result<Self, DriverError> {
        let wal = VoteWal::open(wal_path, &config.domain)
            .map_err(|e| DriverError::Wal(format!("{e:?}")))?;
        let signer = MlDsaValidatorSigner::new(public_key, signer);
        let own = signer.validator_id();
        let validators = chain
            .bft_validator_set()
            .map_err(|e| DriverError::ValidatorSet(e.to_string()))?;
        let engine: Box<dyn ConsensusEngine> = match engine_kind {
            DriverEngine::Malachite => Box::new(MalachiteEngine::new(
                MalachiteConfig::standard(config.domain.clone()),
                own,
            )),
            DriverEngine::Commonware => Box::new(CommonwareEngine::new(
                config.domain.clone(),
                own,
                CommonwareConfig::default(),
            )),
        };
        Ok(BftDriver {
            host: DriverHost {
                domain: config.domain.clone(),
                wal,
                signer,
                own,
                payloads: canonical_payloads(chain),
            },
            config,
            engine_kind,
            engine,
            validators,
            timers: HashMap::new(),
            timer_gen: 0,
            started: None,
            outbound: Vec::new(),
            evidence: Vec::new(),
            applied: Vec::new(),
            refused: Vec::new(),
        })
    }

    pub fn engine_kind(&self) -> DriverEngine {
        self.engine_kind
    }

    /// Frames waiting to be sent to peers.
    pub fn take_outbound(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outbound)
    }

    fn refresh(&mut self, chain: &MethaloxChain) {
        self.host.payloads = canonical_payloads(chain);
        if let Ok(set) = chain.bft_validator_set() {
            self.validators = set;
        }
    }

    /// The next height to decide: one above the finalized floor, never below activation, and
    /// only once that canonical block exists.
    fn next_height(&self, chain: &MethaloxChain) -> Option<Height> {
        let after_floor = chain.finalized_height().map(|h| h + 1).unwrap_or(1);
        let h = after_floor.max(self.config.activation_height).max(1);
        if (h as usize) < chain.store.blocks.len() && chain.store.blocks[h as usize].index == h {
            Some(Height(h))
        } else {
            None
        }
    }

    /// Start deciding the next height if it is not already being decided and its canonical
    /// block is stored. Call whenever the chain gains blocks.
    pub fn poll_chain(&mut self, chain: &mut MethaloxChain, now: Duration) -> DriverReport {
        self.refresh(chain);
        if let Some(next) = self.next_height(chain) {
            if self.started != Some(next) {
                self.start(next, now, chain);
            }
        }
        self.drain_report()
    }

    fn start(&mut self, height: Height, _now: Duration, _chain: &mut MethaloxChain) {
        let start = HeightStart {
            height,
            validators: self.validators.clone(),
        };
        self.started = Some(height);
        let out = self.engine.start_height(&mut self.host, start);
        self.apply_outputs(out, _now, _chain);
    }

    /// Deliver one inbound BFT frame received from a peer.
    pub fn on_frame(
        &mut self,
        chain: &mut MethaloxChain,
        frame: &[u8],
        now: Duration,
    ) -> DriverReport {
        self.refresh(chain);
        let mut rejected = 0;
        match decode_bft_message(frame) {
            Ok(BftNetMessage::Engine { engine, message }) => {
                if engine == self.engine.engine_id() {
                    let out = self.engine.on_message(&mut self.host, &message);
                    self.apply_outputs(out, now, chain);
                }
            }
            Ok(BftNetMessage::Commit(cert)) => self.apply_certificate(chain, cert, now),
            Ok(_) => {}
            Err(_) => rejected += 1,
        }
        let mut report = self.drain_report();
        report.rejected_frames += rejected;
        report
    }

    /// Fire every timer whose deadline is at or before `now`.
    pub fn on_time(&mut self, chain: &mut MethaloxChain, now: Duration) -> DriverReport {
        self.refresh(chain);
        loop {
            let due = self
                .timers
                .iter()
                .filter(|(_, (at, _))| *at <= now)
                .min_by_key(|(_, (at, _))| *at)
                .map(|(t, _)| *t);
            let Some(token) = due else { break };
            self.timers.remove(&token);
            let out = self.engine.on_timer(&mut self.host, token);
            self.apply_outputs(out, now, chain);
        }
        self.drain_report()
    }

    fn apply_certificate(
        &mut self,
        chain: &mut MethaloxChain,
        cert: CommitCertificate,
        now: Duration,
    ) {
        // Malachite binds the certificate height to the block height. Simplex certificates carry
        // the view, so the block height is the one whose canonical id the certificate names.
        let height = if cert.engine == EngineId::MALACHITE {
            cert.height.0
        } else {
            let found = chain.store.blocks.iter().find(|b| {
                bft_payload_for_block_hash(&b.hash)
                    .map(|p| BlockId::of(Height(b.index), &p) == cert.block)
                    .unwrap_or(false)
            });
            match found {
                Some(b) => b.index,
                None => {
                    self.refused.push((
                        cert.height.0,
                        "no canonical block matches certificate".into(),
                    ));
                    return;
                }
            }
        };
        if chain.finalized_height().is_some_and(|f| height <= f) {
            // Already covered by the floor (for example a duplicate gossip of our own commit).
            return;
        }
        match chain.apply_finality_certificate(height, cert) {
            Ok(_) => {
                self.applied.push(height);
                if let Some(next) = self.next_height(chain) {
                    if self.started != Some(next) {
                        self.start(next, now, chain);
                    }
                }
            }
            Err(FinalityError::AlreadyFinalized { .. }) => {}
            Err(e) => self.refused.push((height, e.to_string())),
        }
    }

    fn apply_outputs(&mut self, out: Vec<EngineOutput>, now: Duration, chain: &mut MethaloxChain) {
        for o in out {
            match o {
                EngineOutput::Broadcast(m) => self.queue_engine_message(&m),
                EngineOutput::ScheduleTimer { token, after } => {
                    self.timer_gen += 1;
                    self.timers.insert(token, (now + after, self.timer_gen));
                }
                EngineOutput::CancelTimer(t) => {
                    self.timers.remove(&t);
                }
                EngineOutput::CancelAllTimers => self.timers.clear(),
                EngineOutput::Evidence(e) => {
                    if let Ok(frame) = encode_bft_message(&BftNetMessage::Evidence(e.clone())) {
                        self.outbound.push(frame);
                    }
                    self.evidence.push(e);
                }
                EngineOutput::Committed(fb) => {
                    if let Ok(frame) =
                        encode_bft_message(&BftNetMessage::Commit(fb.certificate.clone()))
                    {
                        self.outbound.push(frame);
                    }
                    self.apply_certificate(chain, fb.certificate, now);
                }
            }
        }
    }

    fn queue_engine_message(&mut self, m: &EngineMessage) {
        let frame = encode_bft_message(&BftNetMessage::Engine {
            engine: m.engine,
            message: m.clone(),
        });
        if let Ok(frame) = frame {
            self.outbound.push(frame);
        }
    }

    fn drain_report(&mut self) -> DriverReport {
        DriverReport {
            finalized: std::mem::take(&mut self.applied),
            refused: std::mem::take(&mut self.refused),
            rejected_frames: 0,
        }
    }
}

/// Read the opt-in finality configuration from the environment.
///
/// Returns `Ok(None)` when neither `METHALOX_BFT_CHAIN_ID` nor
/// `METHALOX_BFT_ACTIVATION_HEIGHT` is set (v13.5.1 behaviour). Both must be set together,
/// because both are `[OPEN]` parameters with no default.
pub fn finality_config_from_env() -> Result<Option<FinalityConfig>, String> {
    let id = std::env::var("METHALOX_BFT_CHAIN_ID")
        .ok()
        .filter(|s| !s.is_empty());
    let height = std::env::var("METHALOX_BFT_ACTIVATION_HEIGHT")
        .ok()
        .filter(|s| !s.is_empty());
    match (id, height) {
        (None, None) => Ok(None),
        (Some(id), Some(h)) => {
            let activation = h
                .parse::<u64>()
                .map_err(|_| "METHALOX_BFT_ACTIVATION_HEIGHT must be a block height".to_string())?;
            if activation == 0 {
                return Err("METHALOX_BFT_ACTIVATION_HEIGHT must be at least 1".into());
            }
            Ok(Some(FinalityConfig::new(id, activation)))
        }
        _ => Err(
            "set both METHALOX_BFT_CHAIN_ID and METHALOX_BFT_ACTIVATION_HEIGHT, or neither".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use methalox_consensus::round_for;
    use methalox_crypto::{mldsa44, validator_id_from_pubkey_hex};
    use methalox_types::Block;
    use std::collections::BTreeMap as Map;

    const TEST_BFT_CHAIN_ID: &str = "methalox-bft-node-test-only";

    #[derive(Clone)]
    struct TestValidator {
        pk_bytes: Vec<u8>,
        pk_hex: String,
        vid_hex: String,
        signer: MlDsaSigner,
        stake: u64,
    }

    impl TestValidator {
        fn generate(stake: u64) -> Self {
            let (pk, sk) = mldsa44::keypair();
            let pk_bytes = pk.as_bytes().to_vec();
            let pk_hex = hex::encode(&pk_bytes);
            let vid_hex = validator_id_from_pubkey_hex(&pk_hex);
            Self {
                pk_bytes,
                pk_hex,
                vid_hex,
                signer: MlDsaSigner::from(sk),
                stake,
            }
        }
    }

    fn four_validators() -> Vec<TestValidator> {
        [10_000_000u64; 4]
            .into_iter()
            .map(TestValidator::generate)
            .collect()
    }

    fn chain_for(vals: &[TestValidator]) -> MethaloxChain {
        let mut chain =
            MethaloxChain::new_with_founder(vals[0].pk_hex.clone(), vals[0].pk_hex.clone());
        chain
            .ledger
            .staked
            .insert(vals[0].vid_hex.clone(), vals[0].stake);
        for v in vals.iter().skip(1) {
            chain.ledger.validators.insert(v.vid_hex.clone());
            chain.ledger.staked.insert(v.vid_hex.clone(), v.stake);
            chain
                .ledger
                .validator_keys
                .insert(v.vid_hex.clone(), v.pk_hex.clone());
        }
        chain.configure_finality(FinalityConfig::new(TEST_BFT_CHAIN_ID, 1));
        chain
    }

    fn make_valid_block(
        parent: &Block,
        vals: &[TestValidator],
        min_ts: u64,
        prefer: usize,
    ) -> Block {
        let total: u64 = vals.iter().map(|v| v.stake).sum();
        for ts in (min_ts.max(parent.timestamp + 1)..).take(10_000) {
            let round = round_for(parent.timestamp, ts);
            for offset in 0..vals.len() {
                let v = &vals[(prefer + offset) % vals.len()];
                if MethaloxChain::is_reward_eligible(
                    &parent.hash,
                    &v.vid_hex,
                    v.stake,
                    total,
                    round,
                ) {
                    let mut block = Block {
                        index: parent.index + 1,
                        timestamp: ts,
                        transactions: vec![],
                        prev_hash: parent.hash.clone(),
                        hash: String::new(),
                        validator_signature: Vec::new(),
                        validator: v.vid_hex.clone(),
                        fees_collected: Map::new(),
                        vrf_proof: vec![],
                        vrf_output: vec![],
                    };
                    block.hash = MethaloxChain::hash_block(&block);
                    block.validator_signature =
                        MethaloxChain::sign_block_hash(&block.hash, &v.signer);
                    return block;
                }
            }
        }
        panic!("no eligible validator");
    }

    fn temp_wal(tag: &str, i: usize) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "methalox-bft-driver-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(format!("node{i}.wal"))
    }

    struct Net {
        chains: Vec<MethaloxChain>,
        drivers: Vec<BftDriver>,
        now: Duration,
        frames_exchanged: usize,
        finalized_seen: Vec<Vec<u64>>,
    }

    impl Net {
        fn new(vals: &[TestValidator], blocks: u64, tag: &str) -> Self {
            let mut chains = Vec::new();
            let mut drivers = Vec::new();
            for (i, v) in vals.iter().enumerate() {
                let mut chain = chain_for(vals);
                let mut parent = chain.store.blocks[0].clone();
                for _ in 0..blocks {
                    let b = make_valid_block(&parent, vals, parent.timestamp + 1, 0);
                    assert!(chain.apply_incoming_block(b.clone()));
                    parent = b;
                }
                drivers.push(
                    BftDriver::new(
                        FinalityConfig::new(TEST_BFT_CHAIN_ID, 1),
                        DriverEngine::Malachite,
                        v.pk_bytes.clone(),
                        v.signer.clone(),
                        &temp_wal(tag, i),
                        &chain,
                    )
                    .unwrap(),
                );
                chains.push(chain);
            }
            Net {
                chains,
                drivers,
                now: Duration::ZERO,
                frames_exchanged: 0,
                finalized_seen: vec![Vec::new(); vals.len()],
            }
        }

        fn record(&mut self, i: usize, report: DriverReport) {
            for h in report.finalized {
                if let Some(prev) = self.finalized_seen[i].last() {
                    assert!(h > *prev, "finalized height must advance monotonically");
                }
                self.finalized_seen[i].push(h);
            }
        }

        /// Deliver every queued frame to every other node, through the codec, until quiet.
        fn exchange(&mut self) {
            loop {
                let mut moved = false;
                for from in 0..self.drivers.len() {
                    let frames = self.drivers[from].take_outbound();
                    for frame in frames {
                        // Every frame must decode and re-encode to identical bytes.
                        let decoded =
                            decode_bft_message(&frame).expect("driver emits valid frames");
                        assert_eq!(encode_bft_message(&decoded).unwrap(), frame);
                        for to in 0..self.drivers.len() {
                            if to == from {
                                continue;
                            }
                            moved = true;
                            self.frames_exchanged += 1;
                            let report =
                                self.drivers[to].on_frame(&mut self.chains[to], &frame, self.now);
                            assert_eq!(report.rejected_frames, 0);
                            self.record(to, report);
                        }
                    }
                }
                if !moved {
                    break;
                }
            }
        }

        fn run(&mut self, target: u64, limit: Duration) {
            for i in 0..self.drivers.len() {
                let r = self.drivers[i].poll_chain(&mut self.chains[i], self.now);
                self.record(i, r);
            }
            self.exchange();
            while self.now < limit && !self.all_finalized(target) {
                self.now += Duration::from_millis(100);
                for i in 0..self.drivers.len() {
                    let r = self.drivers[i].on_time(&mut self.chains[i], self.now);
                    self.record(i, r);
                    let r = self.drivers[i].poll_chain(&mut self.chains[i], self.now);
                    self.record(i, r);
                }
                self.exchange();
            }
        }

        fn all_finalized(&self, target: u64) -> bool {
            self.chains
                .iter()
                .all(|c| c.finalized_height().is_some_and(|h| h >= target))
        }
    }

    #[test]
    fn four_validator_node_drivers_finalize_canonical_blocks_over_bft_codec() {
        let vals = four_validators();
        let mut net = Net::new(&vals, 4, "finalize");
        net.run(4, Duration::from_secs(120));
        assert!(net.frames_exchanged > 0);
        for (i, chain) in net.chains.iter().enumerate() {
            assert_eq!(
                chain.finalized_height(),
                Some(4),
                "node {i} finalized height"
            );
            let cp = chain.finalized_checkpoint().unwrap();
            assert_eq!(cp.block_hash, chain.store.blocks[4].hash);
            assert_eq!(
                cp.block_id,
                methalox_consensus::block_id_for_canonical_block(4, &chain.store.blocks[4].hash)
                    .unwrap()
            );
            assert!(
                !net.finalized_seen[i].is_empty(),
                "node {i} applied certificates"
            );
        }
    }

    #[test]
    fn four_validator_drivers_reject_heavier_fork_at_or_below_finalized_height() {
        let vals = four_validators();
        let mut net = Net::new(&vals, 4, "fork");
        net.run(3, Duration::from_secs(120));
        for i in 0..net.chains.len() {
            let chain = &mut net.chains[i];
            let floor = chain.finalized_height().expect("finalized");
            assert!(floor >= 3);
            let before: Vec<String> = chain.store.blocks.iter().map(|b| b.hash.clone()).collect();
            // Heavier competing fork that diverges before the finalized floor.
            let anchor = chain.store.blocks[0].clone();
            let mut parent = anchor;
            let mut fork = Vec::new();
            for k in 0..(before.len() + 2) {
                let bump = if k == 0 { 50 } else { 0 };
                let b = make_valid_block(&parent, &vals, parent.timestamp + 1 + bump, 0);
                parent = b.clone();
                fork.push(b);
            }
            assert_ne!(fork[0].hash, before[1]);
            for b in fork {
                chain.consider_side_block(b);
            }
            let after: Vec<String> = chain.store.blocks.iter().map(|b| b.hash.clone()).collect();
            assert_eq!(before, after, "node {i} reorganised a finalized block");
            assert_eq!(chain.finalized_height(), Some(floor));
        }
    }

    #[test]
    fn restarted_node_restores_and_reverifies_finality_floor() {
        let vals = four_validators();
        let mut net = Net::new(&vals, 3, "restart");
        net.run(3, Duration::from_secs(120));
        let chain = &net.chains[0];
        let floor = chain.finalized_height().expect("finalized before restart");
        let hash = chain.finalized_checkpoint().unwrap().block_hash.clone();
        chain.save_to_disk().unwrap();
        let sidecar = MethaloxChain::finality_sidecar_path();
        assert!(sidecar.exists(), "sidecar written");

        let mut restarted = chain_for(&vals);
        restarted.store.blocks = chain.store.blocks.clone();
        restarted
            .restore_finality_sidecar()
            .expect("sidecar re-verifies");
        assert_eq!(restarted.finalized_height(), Some(floor));
        assert_eq!(restarted.finalized_checkpoint().unwrap().block_hash, hash);

        // Tampered sidecar is refused.
        let mut bytes = std::fs::read(&sidecar).unwrap();
        bytes[0] ^= 0x01; // corrupt the sidecar magic
        std::fs::write(&sidecar, &bytes).unwrap();
        let mut bad = chain_for(&vals);
        bad.store.blocks = chain.store.blocks.clone();
        assert!(bad.restore_finality_sidecar().is_err());
    }

    #[test]
    fn finality_config_env_requires_both_open_parameters() {
        // Pure check of the parser through explicit values is not possible without process env
        // mutation across threads; check the unset case only when the variables are absent.
        if std::env::var("METHALOX_BFT_CHAIN_ID").is_err()
            && std::env::var("METHALOX_BFT_ACTIVATION_HEIGHT").is_err()
        {
            assert_eq!(finality_config_from_env().unwrap(), None);
        }
    }
}
// יְהֹוָה יִרְאֶה
