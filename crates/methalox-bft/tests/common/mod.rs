// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Shared TEST-ONLY harness: an in-process validator network over the engine-neutral interface,
//! a test-only mock second engine, and helpers. All keys are TEST-ONLY, generated at run time
//! and never written anywhere (the write-ahead logs live in a temp directory and hold only
//! public votes and signatures).
#![allow(dead_code)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use methalox_bft::certificate::CommitSignature;
use methalox_bft::evidence::Misbehavior;
use methalox_bft::signer::{MlDsaValidatorSigner, Signer};
use methalox_bft::switch::*;
use methalox_bft::wal::VoteWal;
use methalox_bft::*;

pub const TEST_CHAIN: &str = "methalox-bft-test-not-a-chain";

pub fn domain() -> Domain {
    Domain::new(TEST_CHAIN)
}

/// TEST-ONLY signer, generated now, kept in memory.
pub fn test_signer() -> MlDsaValidatorSigner {
    let (pk, inner) = methalox_crypto::MlDsaSigner::generate();
    MlDsaValidatorSigner::new(pk.as_bytes().to_vec(), inner)
}

pub fn temp_dir(tag: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let d = std::env::temp_dir().join(format!(
        "methalox-bft-test-{tag}-{}-{n}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behavior {
    Honest,
    /// Signs every vote twice: the real one through the WAL and a conflicting one around it.
    Equivocator,
    /// Proposes invalid blocks (rejected by validate_block).
    BadProposer,
}

pub struct TestHost {
    pub domain: Domain,
    pub signer: MlDsaValidatorSigner,
    pub wal: VoteWal,
    pub behavior: Behavior,
    pub conflicting: Vec<SignedVote>,
    pub refused: usize,
}

impl TestHost {
    pub fn signer_id(&self) -> ValidatorId {
        self.signer.validator_id()
    }
}

impl EngineHost for TestHost {
    fn own_id(&self) -> ValidatorId {
        self.signer.validator_id()
    }
    fn build_block(&mut self, height: Height, round: Round) -> Vec<u8> {
        let tag = if self.behavior == Behavior::BadProposer {
            "INVALID"
        } else {
            "block"
        };
        format!("{tag} h{} r{} by {}", height.0, round.0, self.own_id()).into_bytes()
    }
    fn validate_block(&mut self, _height: Height, payload: &[u8]) -> bool {
        !payload.starts_with(b"INVALID")
    }
    fn sign_vote(&mut self, vote: &Vote) -> Option<Vec<u8>> {
        let sig = match self.wal.sign_vote(&self.domain, &self.signer, vote) {
            Ok(s) => s,
            Err(_) => {
                self.refused += 1;
                return None;
            }
        };
        if self.behavior == Behavior::Equivocator {
            let mut other = vote.clone();
            other.block = match other.block {
                None => Some(BlockId([0xEE; 32])),
                Some(_) => None,
            };
            // Byzantine on purpose: bypasses the write-ahead log.
            let s = self.signer.sign(&other.signing_bytes(&self.domain));
            self.conflicting.push(SignedVote {
                vote: other,
                signature: s,
            });
        }
        Some(sig)
    }
    fn sign_proposal(&mut self, header: &ProposalHeader) -> Option<Vec<u8>> {
        Some(self.signer.sign(&header.signing_bytes(&self.domain)))
    }
}

// ------------------------------------------------------------------ TEST-ONLY mock engine

/// TEST-ONLY second engine: one round per height, fixed proposer, commit on precommits from
/// more than 2/3 of stake. It has no rounds or timeouts, so it is not fault tolerant; it exists
/// to exercise the switch path end to end through the same interface a real engine uses.
pub struct MockEngine {
    domain: Domain,
    own: ValidatorId,
    set: Option<ValidatorSet>,
    height: Option<Height>,
    proposal: Option<SignedProposal>,
    precommits: BTreeMap<BlockId, BTreeMap<ValidatorId, Vec<u8>>>,
    committed: bool,
    pending: Vec<EngineMessage>,
    halted: bool,
}

const MOCK: EngineId = EngineId::TEST_MOCK;

impl MockEngine {
    pub fn new(domain: Domain, own: ValidatorId) -> Self {
        MockEngine {
            domain,
            own,
            set: None,
            height: None,
            proposal: None,
            precommits: BTreeMap::new(),
            committed: false,
            pending: vec![],
            halted: false,
        }
    }

    fn try_commit(&mut self) -> Vec<EngineOutput> {
        let (Some(set), Some(p)) = (self.set.as_ref(), self.proposal.as_ref()) else {
            return vec![];
        };
        if self.committed {
            return vec![];
        }
        let Some(sigs) = self.precommits.get(&p.header.block) else {
            return vec![];
        };
        let power: u64 = sigs
            .keys()
            .filter_map(|id| set.get(id))
            .map(|v| v.power)
            .sum();
        if !set.is_quorum(power) {
            return vec![];
        }
        self.committed = true;
        let certificate = CommitCertificate {
            engine: MOCK,
            height: p.header.height,
            round: Round(0),
            block: p.header.block,
            signatures: sigs
                .iter()
                .map(|(k, s)| CommitSignature {
                    validator: *k,
                    signature: s.clone(),
                })
                .collect(),
        };
        vec![EngineOutput::Committed(FinalizedBlock {
            height: p.header.height,
            block: p.header.block,
            payload: p.payload.clone(),
            certificate,
        })]
    }

    fn handle(&mut self, host: &mut dyn EngineHost, msg: &EngineMessage) -> Vec<EngineOutput> {
        let (Some(h), Some(set)) = (self.height, self.set.clone()) else {
            return vec![];
        };
        let mut out = vec![];
        if let Some(sp) = msg.payload::<SignedProposal>(MOCK) {
            if sp.header.height > h {
                self.pending.push(msg.clone());
                return out;
            }
            if sp.header.height < h || self.proposal.is_some() || !sp.verify(&self.domain, &set) {
                return out;
            }
            let expected = set.validators()[(h.0 % set.len() as u64) as usize].id;
            if sp.header.proposer != expected {
                return out;
            }
            self.proposal = Some(sp.clone());
            if host.validate_block(h, &sp.payload) {
                let vote = Vote {
                    engine: MOCK,
                    kind: VoteKind::Precommit,
                    height: h,
                    round: Round(0),
                    block: Some(sp.header.block),
                    validator: self.own,
                };
                if let Some(sig) = host.sign_vote(&vote) {
                    self.precommits
                        .entry(sp.header.block)
                        .or_default()
                        .insert(self.own, sig.clone());
                    out.push(EngineOutput::Broadcast(EngineMessage::new(
                        MOCK,
                        SignedVote {
                            vote,
                            signature: sig,
                        },
                    )));
                }
            }
            out.extend(self.try_commit());
        } else if let Some(sv) = msg.payload::<SignedVote>(MOCK) {
            if sv.vote.height > h {
                self.pending.push(msg.clone());
                return out;
            }
            if sv.vote.height == h
                && sv.vote.engine == MOCK
                && sv.vote.kind == VoteKind::Precommit
                && sv.verify(&self.domain, &set)
            {
                if let Some(b) = sv.vote.block {
                    self.precommits
                        .entry(b)
                        .or_default()
                        .insert(sv.vote.validator, sv.signature.clone());
                }
                out.extend(self.try_commit());
            }
        }
        out
    }
}

impl ConsensusEngine for MockEngine {
    fn engine_id(&self) -> EngineId {
        MOCK
    }
    fn start_height(&mut self, host: &mut dyn EngineHost, start: HeightStart) -> Vec<EngineOutput> {
        if self.halted {
            return vec![];
        }
        let h = start.height;
        self.height = Some(h);
        self.proposal = None;
        self.precommits.clear();
        self.committed = false;
        let set = start.validators.clone();
        self.set = Some(start.validators);
        let mut out = vec![];
        if set.validators()[(h.0 % set.len() as u64) as usize].id == self.own {
            let payload = host.build_block(h, Round(0));
            let header = ProposalHeader {
                engine: MOCK,
                height: h,
                round: Round(0),
                block: BlockId::of(h, &payload),
                pol_round: None,
                proposer: self.own,
            };
            if let Some(signature) = host.sign_proposal(&header) {
                let msg = EngineMessage::new(
                    MOCK,
                    SignedProposal {
                        header,
                        signature,
                        payload,
                    },
                );
                out.push(EngineOutput::Broadcast(msg.clone()));
                out.extend(self.handle(host, &msg));
            }
        }
        for m in std::mem::take(&mut self.pending) {
            out.extend(self.handle(host, &m));
        }
        out
    }
    fn on_message(&mut self, host: &mut dyn EngineHost, msg: &EngineMessage) -> Vec<EngineOutput> {
        if self.halted {
            return vec![];
        }
        self.handle(host, msg)
    }
    fn on_timer(&mut self, _host: &mut dyn EngineHost, _token: TimerToken) -> Vec<EngineOutput> {
        vec![]
    }
    fn current_height(&self) -> Option<Height> {
        if self.halted {
            None
        } else {
            self.height
        }
    }
    fn halt(&mut self) {
        self.halted = true;
    }
}

// ------------------------------------------------------------------ network

pub fn fast_malachite(domain: Domain) -> MalachiteConfig {
    MalachiteConfig {
        domain,
        propose: Duration::from_millis(1000),
        prevote: Duration::from_millis(500),
        precommit: Duration::from_millis(500),
        delta: Duration::from_millis(250),
        rebroadcast: Duration::from_millis(2000),
        max_timeout: Duration::from_secs(10),
    }
}

pub fn make_engine(engine: EngineId, own: ValidatorId) -> Box<dyn ConsensusEngine> {
    match engine {
        EngineId::MALACHITE => Box::new(MalachiteEngine::new(fast_malachite(domain()), own)),
        EngineId::TEST_MOCK => Box::new(MockEngine::new(domain(), own)),
        other => panic!("no engine {other} in tests"),
    }
}

#[derive(Clone, Debug)]
pub enum Control {
    SignRequest(SwitchProposal),
    SwitchSig(SwitchProposal, SwitchSignature),
}

enum Event {
    Engine {
        to: usize,
        msg: EngineMessage,
    },
    Timer {
        node: usize,
        token: TimerToken,
        gen: u64,
    },
    Control {
        to: usize,
        msg: Control,
    },
    Tick,
}

pub struct Node {
    pub index: usize,
    pub host: TestHost,
    pub engine: Box<dyn ConsensusEngine>,
    pub online: bool,
    timers: HashMap<TimerToken, u64>,
    pub finalized: BTreeMap<u64, FinalizedBlock>,
    pub final_time: BTreeMap<u64, Duration>,
    pub height_started: BTreeMap<u64, Duration>,
    pub evidence: Vec<Misbehavior>,
    pub switch: SwitchState,
    pub switch_bytes: Vec<u8>,
    collectors: BTreeMap<[u8; 32], SwitchCollector>,
    pub wal_path: PathBuf,
    pub switches_done: Vec<(Height, EngineId)>,
}

impl Node {
    pub fn last_finalized(&self) -> (Height, u64) {
        match self.finalized.iter().next_back() {
            Some((h, _)) => (Height(*h), self.final_time[h].as_secs()),
            None => (Height(0), 0),
        }
    }
    pub fn chain(&self) -> ChainView {
        let (h, t) = self.last_finalized();
        ChainView {
            last_finalized_height: h,
            last_finalized_time_secs: t,
        }
    }
}

pub struct Net {
    pub nodes: Vec<Node>,
    pub set: ValidatorSet,
    pub domain: Domain,
    pub rules: SwitchRules,
    pub target_height: u64,
    pub delay: Duration,
    pub jitter_ms: u64,
    pub drop_percent: u64,
    /// Group of each node; messages cross groups only when None.
    pub partition: Option<Vec<u8>>,
    /// Drop every message of this engine (simulates an engine that stops making progress).
    pub frozen_engine: Option<EngineId>,
    pub switching: bool,
    queue: BinaryHeap<Reverse<(Duration, u64)>>,
    events: HashMap<u64, Event>,
    seq: u64,
    start: Instant,
    skipped: Duration,
    rng: u64,
    /// Stop processing as soon as every online node reached the target (default true).
    pub stop_when_done: bool,
    /// Run the stall monitor on every tick (default true). A test that holds block production
    /// on purpose turns it off, because a held chain is indistinguishable from a stalled one.
    pub stall_checks: bool,
    /// Use only simulated time (no real elapsed time), so a run does not depend on machine speed.
    /// Latency measurements keep this off; switch tests turn it on.
    pub virtual_only: bool,
}

impl Net {
    pub fn new(behaviors: &[Behavior], rules: SwitchRules, tag: &str) -> Net {
        let dir = temp_dir(tag);
        let signers: Vec<MlDsaValidatorSigner> = behaviors.iter().map(|_| test_signer()).collect();
        let set = ValidatorSet::new(
            signers
                .iter()
                .map(|s| Validator::new(s.public_key().to_vec(), 1))
                .collect(),
        )
        .unwrap();
        let domain = domain();
        let nodes = signers
            .into_iter()
            .zip(behaviors)
            .enumerate()
            .map(|(index, (signer, b))| {
                let wal_path = dir.join(format!("node{index}.wal"));
                let wal = VoteWal::open(&wal_path, &domain).unwrap();
                let id = signer.validator_id();
                let switch = SwitchState::genesis(&rules);
                Node {
                    index,
                    engine: make_engine(switch.current, id),
                    host: TestHost {
                        domain: domain.clone(),
                        signer,
                        wal,
                        behavior: *b,
                        conflicting: vec![],
                        refused: 0,
                    },
                    online: true,
                    timers: HashMap::new(),
                    finalized: BTreeMap::new(),
                    final_time: BTreeMap::new(),
                    height_started: BTreeMap::new(),
                    evidence: vec![],
                    switch_bytes: switch.encode(),
                    switch,
                    collectors: BTreeMap::new(),
                    wal_path,
                    switches_done: vec![],
                }
            })
            .collect();
        Net {
            nodes,
            set,
            domain,
            rules,
            target_height: 5,
            delay: Duration::ZERO,
            jitter_ms: 0,
            drop_percent: 0,
            partition: None,
            frozen_engine: None,
            switching: false,
            queue: BinaryHeap::new(),
            events: HashMap::new(),
            seq: 0,
            start: Instant::now(),
            skipped: Duration::ZERO,
            rng: 0x9E37_79B9_7F4A_7C15,
            stop_when_done: true,
            stall_checks: true,
            virtual_only: false,
        }
    }

    pub fn seed(&mut self, s: u64) {
        self.rng = s | 1;
    }

    fn next_rand(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    pub fn now(&self) -> Duration {
        if self.virtual_only {
            self.skipped
        } else {
            self.start.elapsed() + self.skipped
        }
    }

    fn push(&mut self, at: Duration, ev: Event) {
        self.seq += 1;
        self.events.insert(self.seq, ev);
        self.queue.push(Reverse((at, self.seq)));
    }

    pub fn start_all(&mut self) {
        self.start = Instant::now();
        for i in 0..self.nodes.len() {
            if self.nodes[i].online {
                self.start_height(i, Height(1));
            }
        }
        if self.switching {
            let t = self.now() + Duration::from_secs(10);
            self.push(t, Event::Tick);
        }
    }

    fn start_height(&mut self, i: usize, h: Height) {
        if h.0 > self.target_height {
            return;
        }
        let now = self.now();
        self.nodes[i].height_started.entry(h.0).or_insert(now);
        let start = HeightStart {
            height: h,
            validators: self.set.clone(),
        };
        let node = &mut self.nodes[i];
        let out = node.engine.start_height(&mut node.host, start);
        self.apply(i, out);
    }

    /// Run until every online node finalized target_height or the clock passes `until`.
    pub fn run_until(&mut self, until: Duration) {
        while let Some(Reverse((at, id))) = self.queue.peek().copied() {
            if at > until || (self.stop_when_done && self.done()) {
                break;
            }
            self.queue.pop();
            let now = self.now();
            if at > now {
                self.skipped += at - now;
            }
            let Some(ev) = self.events.remove(&id) else {
                continue;
            };
            match ev {
                Event::Engine { to, msg } => {
                    let node = &mut self.nodes[to];
                    if !node.online || node.engine.engine_id() != msg.engine {
                        continue;
                    }
                    let out = node.engine.on_message(&mut node.host, &msg);
                    self.apply(to, out);
                }
                Event::Timer { node, token, gen } => {
                    let n = &mut self.nodes[node];
                    if n.online && n.timers.get(&token) == Some(&gen) {
                        n.timers.remove(&token);
                        let out = n.engine.on_timer(&mut n.host, token);
                        self.apply(node, out);
                    }
                }
                Event::Control { to, msg } => self.on_control(to, msg),
                Event::Tick => {
                    for i in 0..self.nodes.len() {
                        if !self.stall_checks {
                            continue;
                        }
                        self.stall_check(i);
                    }
                    let t = self.now() + Duration::from_secs(10);
                    self.push(t, Event::Tick);
                }
            }
        }
        let now = self.now();
        if until > now && !self.done() {
            self.skipped += until - now;
        }
    }

    /// Let virtual time pass while the chain is held at its target (nothing to process).
    pub fn idle_until(&mut self, until: Duration) {
        let now = self.now();
        if until > now {
            self.skipped += until - now;
        }
    }

    pub fn done(&self) -> bool {
        self.nodes
            .iter()
            .filter(|n| n.online)
            .all(|n| n.finalized.contains_key(&self.target_height))
    }

    fn delivers(&mut self, from: usize, to: usize, engine: Option<EngineId>) -> Option<Duration> {
        if to == from || !self.nodes[to].online {
            return None;
        }
        if let Some(p) = &self.partition {
            if p[from] != p[to] {
                return None;
            }
        }
        if engine.is_some() && engine == self.frozen_engine {
            return None;
        }
        if self.drop_percent > 0 && self.next_rand() % 100 < self.drop_percent {
            return None;
        }
        let jitter = if self.jitter_ms > 0 {
            Duration::from_millis(self.next_rand() % self.jitter_ms)
        } else {
            Duration::ZERO
        };
        Some(self.delay + jitter)
    }

    fn broadcast(&mut self, from: usize, msg: EngineMessage) {
        let now = self.now();
        for to in 0..self.nodes.len() {
            if let Some(d) = self.delivers(from, to, Some(msg.engine)) {
                self.push(
                    now + d,
                    Event::Engine {
                        to,
                        msg: msg.clone(),
                    },
                );
            }
        }
    }

    fn control_all(&mut self, from: usize, msg: Control) {
        let now = self.now();
        self.push(
            now,
            Event::Control {
                to: from,
                msg: msg.clone(),
            },
        );
        for to in 0..self.nodes.len() {
            if let Some(d) = self.delivers(from, to, None) {
                self.push(
                    now + d,
                    Event::Control {
                        to,
                        msg: msg.clone(),
                    },
                );
            }
        }
    }

    fn apply(&mut self, i: usize, out: Vec<EngineOutput>) {
        let engine = self.nodes[i].engine.engine_id();
        for sv in std::mem::take(&mut self.nodes[i].host.conflicting) {
            self.broadcast(i, EngineMessage::new(engine, sv));
        }
        let now = self.now();
        for o in out {
            match o {
                EngineOutput::Broadcast(m) => self.broadcast(i, m),
                EngineOutput::ScheduleTimer { token, after } => {
                    self.seq += 1;
                    let gen = self.seq;
                    self.nodes[i].timers.insert(token, gen);
                    self.push(
                        now + after,
                        Event::Timer {
                            node: i,
                            token,
                            gen,
                        },
                    );
                }
                EngineOutput::CancelTimer(t) => {
                    self.nodes[i].timers.remove(&t);
                }
                EngineOutput::CancelAllTimers => self.nodes[i].timers.clear(),
                EngineOutput::Evidence(e) => self.nodes[i].evidence.push(e),
                EngineOutput::Committed(fb) => self.on_commit(i, fb),
            }
        }
    }

    fn on_commit(&mut self, i: usize, fb: FinalizedBlock) {
        fb.certificate
            .verify(&self.domain, &self.set)
            .expect("committed block must carry a valid certificate");
        let h = fb.height.0;
        let now = self.now();
        let node = &mut self.nodes[i];
        if node.finalized.contains_key(&h) {
            assert_eq!(
                node.finalized[&h].block, fb.block,
                "node {i} finalized two blocks at {h}"
            );
            return;
        }
        node.finalized.insert(h, fb);
        node.final_time.insert(h, now);
        self.next_height(i, Height(h + 1));
    }

    fn next_height(&mut self, i: usize, next: Height) {
        let node = &mut self.nodes[i];
        if let Some(to) = node.switch.activate_if_due(next) {
            node.engine.halt();
            node.timers.clear();
            node.engine = make_engine(to, node.host.own_id());
            node.switches_done.push((next, to));
            node.switch_bytes = node.switch.encode();
        }
        self.start_height(i, next);
    }

    fn stall_check(&mut self, i: usize) {
        if !self.nodes[i].online {
            return;
        }
        let now = self.now().as_secs();
        let node = &self.nodes[i];
        let mon = StallMonitor {
            rules: self.rules.clone(),
        };
        if let Some(p) = mon.poll(&node.switch, &node.chain(), now) {
            self.sign_and_send(i, p);
        }
    }

    fn sign_and_send(&mut self, i: usize, p: SwitchProposal) {
        let now = self.now().as_secs();
        let node = &mut self.nodes[i];
        if node
            .switch
            .should_sign(&p, &self.rules, &node.chain(), now)
            .is_err()
        {
            return;
        }
        let Ok(sig) = node
            .host
            .wal
            .sign_switch(&self.domain, &node.host.signer, &p)
        else {
            return;
        };
        let s = SwitchSignature {
            validator: node.host.own_id(),
            signature: sig,
        };
        self.control_all(i, Control::SwitchSig(p, s));
    }

    /// A node proposes a planned return to the primary engine; peers sign if the rules allow.
    pub fn propose_return(&mut self, from: usize, notice: u64) -> SwitchProposal {
        let node = &self.nodes[from];
        let (h, t) = node.last_finalized();
        let p = SwitchProposal {
            sequence: node.switch.sequence,
            from: node.switch.current,
            to: self.rules.primary,
            reason: SwitchReason::ReturnToPrimary,
            activation_height: Height(h.0 + 1 + notice),
            last_finalized_height: h,
            last_finalized_time_secs: t,
            proposed_at_secs: self.now().as_secs(),
        };
        self.control_all(from, Control::SignRequest(p.clone()));
        p
    }

    fn on_control(&mut self, to: usize, msg: Control) {
        if !self.nodes[to].online {
            return;
        }
        match msg {
            Control::SignRequest(p) => self.sign_and_send(to, p),
            Control::SwitchSig(p, s) => {
                let domain = self.domain.clone();
                let set = self.set.clone();
                let node = &mut self.nodes[to];
                let key = p.hash(&domain);
                let col = node
                    .collectors
                    .entry(key)
                    .or_insert_with(|| SwitchCollector::new(p.clone()));
                if let Some(cert) = col.add(&domain, &set, s) {
                    let chain = node.chain();
                    if node.switch.pending.is_none()
                        && node
                            .switch
                            .accept(cert, &domain, &set, &self.rules, &chain)
                            .is_ok()
                    {
                        node.switch_bytes = node.switch.encode();
                        // A stall switch activates at the height being decided now.
                        if p.activation_height.0 == chain.last_finalized_height.0 + 1 {
                            self.next_height(to, p.activation_height);
                        }
                    }
                }
            }
        }
    }

    /// Start the next height again after the target was raised (no-op if already running).
    pub fn restart_height(&mut self, i: usize) {
        let next = Height(self.nodes[i].last_finalized().0 .0 + 1);
        if self.nodes[i].online && self.nodes[i].engine.current_height() != Some(next) {
            self.next_height(i, next);
        }
    }

    /// Crash a node: its engine, timers and in-memory state are lost.
    pub fn crash(&mut self, i: usize) {
        let n = &mut self.nodes[i];
        n.online = false;
        n.engine.halt();
        n.timers.clear();
        n.collectors.clear();
    }

    /// Restart from disk: reopen the write-ahead log and the persisted switch state; the block
    /// store (finalized blocks) is kept, as a real node keeps it on disk.
    pub fn restart(&mut self, i: usize) {
        let n = &mut self.nodes[i];
        n.host.wal = VoteWal::open(&n.wal_path, &self.domain).unwrap();
        n.switch = SwitchState::decode(&n.switch_bytes).unwrap();
        n.online = true;
        let next = Height(n.last_finalized().0 .0 + 1);
        n.engine = make_engine(n.switch.engine_for(next), n.host.own_id());
        self.next_height(i, next);
    }

    pub fn honest(&self) -> impl Iterator<Item = &Node> {
        self.nodes
            .iter()
            .filter(|n| n.host.behavior == Behavior::Honest)
    }

    /// No two nodes finalized different blocks at the same height.
    pub fn assert_no_conflicting_commits(&self) {
        let mut seen: BTreeMap<u64, BlockId> = BTreeMap::new();
        for n in &self.nodes {
            for (h, fb) in &n.finalized {
                if let Some(b) = seen.insert(*h, fb.block) {
                    assert_eq!(b, fb.block, "conflicting commits at height {h}");
                }
            }
        }
    }
}
// יְהֹוָה יִרְאֶה
