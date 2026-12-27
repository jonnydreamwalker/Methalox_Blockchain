// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Methalox / XSX hybrid research node — v13.5.1: selectable per-account signing modes
// (ML-DSA-44 default / secp256k1 hardware card / dual), restored transaction field order with the
// chain ID bound into the signing domain, and the new chain ID methalox-v13.
// Replay-verified chain recovery and complete private-transfer client lifecycle.
// Experimental only. No real value. See LEGAL_DISCLAIMER.md.

use futures::stream::StreamExt;
use jsonrpsee::server::ServerBuilder;
use libp2p::gossipsub;
use libp2p::mdns;
use libp2p::request_response;
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::dial_opts::PeerCondition;
use libp2p::swarm::SwarmEvent;
use libp2p::Multiaddr;
use libp2p::PeerId;
use methalox_cli::*;
use methalox_consensus::*;
use methalox_crypto::mldsa44;
use methalox_crypto::*;
#[cfg(test)]
use methalox_ledger::*;
use methalox_net::*;
use methalox_private::*;
use methalox_rpc::*;
#[cfg(test)]
use methalox_store::*;
use methalox_types::Block;
#[cfg(test)]
use methalox_types::EscrowPhase;
use methalox_types::PrivateRelayResponse;
#[cfg(test)]
use methalox_types::PublicSettlementAnchor;
use methalox_types::SyncMessage;
use methalox_types::Transaction;
#[cfg(test)]
use methalox_types::TransactionKind;
use methalox_types::CHAIN_ID;
#[cfg(test)]
use ml_kem::MlKem768;
#[cfg(test)]
#[cfg(test)]
use redb::Database;
#[cfg(test)]
use serde::Deserialize;
#[cfg(test)]
use sha2::Digest;
#[cfg(test)]
use sha2::Sha256;
#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::HashMap;
#[cfg(test)]
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use tokio::signal;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::time;
use tracing::error;
use tracing::info;
use tracing::warn;

fn load_validator_secret(expected_address: &str) -> Option<MlDsaSigner> {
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
                error!(
                    "Validator secret file permissions are too broad ({:o}); run chmod 600 {}",
                    metadata.permissions().mode() & 0o777,
                    path.display()
                );
                return None;
            }
            Err(error) => {
                error!(
                    "Cannot inspect validator secret file {}: {error}",
                    path.display()
                );
                return None;
            }
        }
    }
    let sk = match MlDsaSigner::from_secret_file(&path) {
        Ok(sk) => sk,
        Err(SecretFileError::Read(e)) => {
            warn!(
                "Cannot read validator secret {}: {e} — follower mode",
                path.display()
            );
            return None;
        }
        Err(SecretFileError::Parse(e)) => {
            error!("Invalid validator secret file {}: {e}", path.display());
            return None;
        }
    };
    // Probe: sign fixed message and check address matches node address
    let probe = sk.sign_detached(b"METHALOX_VALIDATOR_PROBE_V1");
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
    if methalox_crypto::verify_detached_signature(&probe, b"METHALOX_VALIDATOR_PROBE_V1", &pk)
        .is_err()
    {
        error!(
            "Validator secret does not match METHALOX_NODE_ADDRESS {} — refusing to load",
            short(expected_address)
        );
        return None;
    }
    info!(
        "Loaded validator ML-DSA secret for {}",
        short(expected_address)
    );
    Some(sk)
}

// ───────────────────────── Account files and client subcommands ─────────────────────────
//
// An account directory holds:
//   account.pub   hex of the tagged public key (public; safe to share)
//   mldsa44.sk    ML-DSA-44 secret (modes mldsa44 and dual)
//   secp256k1.sk  32-byte secp256k1 secret — SOFTWARE TEST ACCOUNTS ONLY. With a hardware card
//                 this file does not exist: the card holds the key and signs the digest.

fn exit_with(message: String) -> ! {
    eprintln!("{message}");
    std::process::exit(1);
}

/// Engine for the opt-in BFT driver: Malachite unless METHALOX_BFT_ENGINE=commonware.
fn bft_engine_from_env() -> bft_driver::DriverEngine {
    match std::env::var("METHALOX_BFT_ENGINE").as_deref() {
        Ok("commonware") => bft_driver::DriverEngine::Commonware,
        _ => bft_driver::DriverEngine::Malachite,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if let Some(command) = args.first().map(|s| s.as_str()) {
        if let Some(result) = run_client_command(command, &args[1..]) {
            if let Err(error) = result {
                exit_with(error);
            }
            return Ok(());
        }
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
        if chain.ledger.staked.get(&vid).copied().unwrap_or(0) > 0 {
            warn!("Node is staked but has no valid validator key — will not produce blocks");
        }
    }
    // Opt-in BFT finality (Phase 1). Without METHALOX_BFT_CHAIN_ID and
    // METHALOX_BFT_ACTIVATION_HEIGHT the node starts exactly as v13.5.1.
    let bft_driver = match bft_driver::finality_config_from_env() {
        Ok(None) => None,
        Err(reason) => {
            error!("BFT finality configuration refused: {reason}");
            exit_with(format!("BFT finality configuration refused: {reason}"));
        }
        Ok(Some(config)) => {
            chain.configure_finality(config.clone());
            match (chain.validator_sk.clone(), hex::decode(&node_address)) {
                (Some(sk), Ok(pk)) if pk.len() == methalox_crypto::MLDSA44_PUBLIC_KEY_BYTES => {
                    let mut wal = MethaloxChain::finality_sidecar_path().into_os_string();
                    wal.push(".bft-wal");
                    match bft_driver::BftDriver::new(
                        config,
                        bft_engine_from_env(),
                        pk,
                        sk,
                        std::path::Path::new(&wal),
                        &chain,
                    ) {
                        Ok(driver) => {
                            info!(
                                "BFT finality configured; driver ready on {:?} (finalized height {:?})",
                                driver.engine_kind(),
                                chain.finalized_height()
                            );
                            Some(driver)
                        }
                        Err(e) => {
                            exit_with(format!("BFT finality driver could not start: {e:?}"));
                        }
                    }
                }
                _ => {
                    info!("BFT finality configured; no validator key, so this node verifies finality but does not vote");
                    None
                }
            }
        }
    };
    let _bft_driver = bft_driver;
    let chain = Arc::new(Mutex::new(chain));

    info!(
        "Methalox v{NODE_VERSION} | chain_id={CHAIN_ID} | node={}",
        short(&node_address)
    );
    info!("JSON-RPC defaults to loopback only; private participant envelopes use ML-KEM-768 plus XChaCha20-Poly1305; libp2p peer links use Noise transport encryption");
    let enable_experimental_pos = matches!(
        std::env::var("METHALOX_ENABLE_EXPERIMENTAL_POS").as_deref(),
        Ok("1")
    );
    if enable_experimental_pos {
        warn!("EXPERIMENTAL PoS block production enabled: this is not BFT finality and must not secure real value.");
    } else {
        warn!("Follower-only mode: block production is disabled; set METHALOX_ENABLE_EXPERIMENTAL_POS=1 only for isolated testing. Current validator selection is not a verified VRF/BFT protocol.");
    }

    let (tx_gossip_sender, mut tx_gossip_receiver) = mpsc::unbounded_channel::<Vec<u8>>();
    let (private_relay_sender, mut private_relay_receiver) =
        mpsc::unbounded_channel::<PrivateRelayCommand>();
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
            Err(e) => {
                error!("Invalid RPC port {rpc_port}: {e}");
                return;
            }
        };
        let ip = match rpc_host.parse::<std::net::IpAddr>() {
            Ok(ip) => ip,
            Err(e) => {
                error!("Invalid RPC host {rpc_host}: {e}");
                return;
            }
        };
        let bind_addr = SocketAddr::new(ip, port);
        let bind = bind_addr.to_string();
        let bind_addr = match bind.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(e) => {
                error!("Invalid RPC bind address {bind}: {e}");
                return;
            }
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
        let module = build_rpc_module(
            &rpc_chain,
            &tx_sender_rpc,
            &rpc_private_domains,
            &private_relay_sender,
        );

        info!("JSON-RPC listening on {bind}");
        let handle = server.start(module);
        // Keep RPC server alive for process lifetime
        handle.stopped().await;
    });

    // libp2p
    let local_key = load_or_create_peer_key();
    let local_peer_id = PeerId::from(local_key.public());
    info!(
        "Local Peer ID: {local_peer_id} | Node Address: {}",
        short(&node_address)
    );

    let gfp = lock_chain(&chain).genesis_fingerprint();
    let (mut swarm, block_topic, tx_topic, sync_topic) =
        build_swarm(&local_key, local_peer_id, &gfp, NODE_VERSION)?;

    // BFT frames travel on their own gossip topic, subscribed only when this node runs a driver.
    let bft_topic = gossipsub::IdentTopic::new(format!("methalox-bft-v1-{gfp}"));
    let mut bft_driver = _bft_driver;
    if bft_driver.is_some() {
        swarm.behaviour_mut().gossipsub.subscribe(&bft_topic)?;
        info!("BFT finality driver subscribed to {}", bft_topic);
    }
    let bft_started = std::time::Instant::now();
    let mut bft_tick = time::interval(Duration::from_millis(100));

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
    let mut pending_private_relays: HashMap<
        request_response::OutboundRequestId,
        oneshot::Sender<Result<PrivateRelayResponse, String>>,
    > = HashMap::new();

    let save_chain = chain.clone();
    tokio::spawn(async move {
        signal::ctrl_c().await.expect("ctrl_c");
        info!("Shutting down — saving chain state...");
        lock_chain(&save_chain)
            .save_to_disk()
            .unwrap_or_else(|error| {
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
            _ = bft_tick.tick(), if bft_driver.is_some() => {
                if let Some(driver) = bft_driver.as_mut() {
                    let now = bft_started.elapsed();
                    let mut c = lock_chain(&chain_clone);
                    driver.poll_chain(&mut c, now);
                    driver.on_time(&mut c, now);
                    drop(c);
                    for frame in driver.take_outbound() {
                        if let Err(e) = swarm.behaviour_mut().gossipsub.publish(bft_topic.clone(), frame) {
                            tracing::debug!("BFT frame not sent: {e}");
                        }
                    }
                }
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
                                let need_sync = block.index as usize > chain.store.blocks.len();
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
                        } else if bft_driver.is_some() && message.topic == bft_topic.hash() {
                            if let Some(driver) = bft_driver.as_mut() {
                                let now = bft_started.elapsed();
                                let mut c = lock_chain(&chain_clone);
                                driver.on_frame(&mut c, &message.data, now);
                                drop(c);
                                for frame in driver.take_outbound() {
                                    if let Err(e) = swarm.behaviour_mut().gossipsub.publish(bft_topic.clone(), frame) {
                                        tracing::debug!("BFT frame not sent: {e}");
                                    }
                                }
                            }
                        } else if message.topic == sync_topic.hash() {
                            if let Ok(msg) = bincode::deserialize::<SyncMessage>(&message.data) {
                                match msg {
                                    SyncMessage::RequestBlocks { from_index } => {
                                        let chain = lock_chain(&chain_clone);
                                        if (from_index as usize) < chain.store.blocks.len() {
                                            let mut blocks = Vec::new();
                                            let mut bytes_est = 0usize;
                                            for b in chain.store.blocks.iter().skip(from_index as usize) {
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
                                        let before = lock_chain(&chain_clone).store.blocks.len();
                                        let before_tip = lock_chain(&chain_clone)
                                            .store.blocks
                                            .last()
                                            .map(|b| b.hash.clone())
                                            .unwrap_or_default();
                                        {
                                            let mut chain = lock_chain(&chain_clone);
                                            for b in blocks {
                                                chain.apply_incoming_block(b);
                                            }
                                        }
                                        let after = lock_chain(&chain_clone).store.blocks.len();
                                        let after_tip = lock_chain(&chain_clone)
                                            .store.blocks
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
                            request_response::Event::Message { peer, message, .. } => match message {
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

// -----------------------------------------------------------------------------
// METHALOX HYBRID PRIVATE-DOMAIN IMPLEMENTATION (v13 research prototype)
// -----------------------------------------------------------------------------
// This module provides ML-KEM-768 recipient key encapsulation, authenticated
// envelopes, Bulletproof range/balance-conservation proofs, signed cross-domain
// escrow receipts, selective disclosure and redb persistence. It remains a
// research prototype: domain authority governance, distributed consensus/finality,
// network-wide recovery and independent audits are not complete. Do not use real funds.

#[cfg(test)]
mod hybrid_private_tests {
    use super::*;
    use ml_kem::{kem::Kem, KeyExport};
    use redb::ReadableTable;

    fn test_keypair() -> (String, mldsa44::SecretKey) {
        let (pk, sk) = mldsa44::keypair();
        (hex::encode(pk.as_bytes()), sk)
    }

    fn chain_with_founder(founder: &str, sk: mldsa44::SecretKey) -> MethaloxChain {
        let mut chain = MethaloxChain::new_with_founder(founder.to_string(), founder.to_string());
        chain.validator_sk = Some(MlDsaSigner::from(sk));
        chain
    }

    fn make_request_with_readers(
        domain: &str,
        from: &str,
        to: &str,
        amount: u64,
        nonce: u64,
        disclosure_readers: Vec<String>,
        sk: &mldsa44::SecretKey,
    ) -> PrivateTransferRequest {
        let mut request = PrivateTransferRequest {
            domain_id: domain.to_string(),
            from: from.to_string(),
            to: to.to_string(),
            asset: "XSX".to_string(),
            amount,
            nonce,
            timestamp: now_secs(),
            memo: "private test transfer".to_string(),
            disclosure_readers,
            signature: Vec::new(),
        };
        request.signature = mldsa44::detached_sign(&request.signing_bytes().unwrap(), sk)
            .as_bytes()
            .to_vec();
        request
    }

    fn make_request(
        domain: &str,
        from: &str,
        to: &str,
        amount: u64,
        nonce: u64,
        sk: &mldsa44::SecretKey,
    ) -> PrivateTransferRequest {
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
        domain
            .register_participant(
                "admin",
                hex::encode(admin_pk.as_bytes()),
                [PrivatePermission::AdministerDomain].into_iter().collect(),
            )
            .unwrap();
        domain
            .register_participant_with_kem(
                "alice",
                hex::encode(sender_pk.as_bytes()),
                hex::encode(alice_kem_pk.to_bytes().as_slice()),
                [
                    PrivatePermission::InitiateTransfer,
                    PrivatePermission::ViewTransaction,
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        domain
            .register_participant_with_kem(
                "bob",
                hex::encode(recipient_pk.as_bytes()),
                hex::encode(bob_kem_pk.to_bytes().as_slice()),
                [
                    PrivatePermission::ReceiveTransfer,
                    PrivatePermission::ViewTransaction,
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        domain
            .register_participant_with_kem(
                "auditor",
                hex::encode(auditor_pk.as_bytes()),
                hex::encode(auditor_kem_pk.to_bytes().as_slice()),
                [PrivatePermission::AuditTransaction].into_iter().collect(),
            )
            .unwrap();
        domain
            .register_participant_with_kem(
                "outsider",
                hex::encode(outsider_pk.as_bytes()),
                hex::encode(outsider_kem_pk.to_bytes().as_slice()),
                HashSet::new(),
            )
            .unwrap();
        domain
            .set_initial_balance("admin", "alice", "XSX", 1_000)
            .unwrap();
        let mut keys = HashMap::new();
        keys.insert(
            "alice".to_string(),
            alice_kem_sk.to_bytes().as_slice().to_vec(),
        );
        keys.insert("bob".to_string(), bob_kem_sk.to_bytes().as_slice().to_vec());
        keys.insert(
            "auditor".to_string(),
            auditor_kem_sk.to_bytes().as_slice().to_vec(),
        );
        keys.insert(
            "outsider".to_string(),
            outsider_kem_sk.to_bytes().as_slice().to_vec(),
        );
        (domain, sender_sk, keys)
    }

    #[test]
    fn persistent_private_domain_survives_reload_and_detects_corruption() {
        let (mut domain, sender_sk, _) = fixture();
        let path = std::env::temp_dir().join(format!(
            "methalox-private-{}-{}.redb",
            std::process::id(),
            now_secs()
        ));
        domain.storage_path = Some(path.clone());
        domain.persist_if_configured().unwrap();
        let request = make_request_with_readers(
            "bank-domain-a",
            "alice",
            "bob",
            125,
            1,
            vec!["auditor".to_string()],
            &sender_sk,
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
            assert!(!corrupt
                .windows(b"alice".len())
                .any(|window| window == b"alice"));
            assert!(!corrupt
                .windows(b"bank-domain-a".len())
                .any(|window| window == b"bank-domain-a"));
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
        let mut chain = chain_with_founder(&founder, sk.clone());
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
        let tx = sign_private_anchor_transaction(
            anchor.clone(),
            &founder,
            1,
            &MlDsaSigner::from(sk.clone()),
        )
        .unwrap();
        assert!(chain.validate_tx(&tx).is_ok());
        assert!(chain.validate_block_txs_on_tip(std::slice::from_ref(&tx)));
        chain.ledger.apply_tx_effects(&tx);
        assert!(chain
            .ledger
            .anchored_private_txs
            .contains(&(anchor.domain_id.clone(), anchor.transaction_id.clone())));
        let duplicate =
            sign_private_anchor_transaction(anchor, &founder, 2, &MlDsaSigner::from(sk)).unwrap();
        assert!(chain.validate_tx(&duplicate).is_err());
        assert!(!chain.validate_block_txs_on_tip(&[duplicate]));

        assert_eq!(tx.from, chain.node_account());
        assert_eq!(tx.public_key[0], SigningScheme::MlDsa44.tag());
        let snapshot = PersistedChainState {
            base: chain.to_state(),
            format_version: STATE_FORMAT_VERSION,
            anchored_private_txs: chain.ledger.anchored_private_txs.clone(),
        };
        let encoded = encode_state_file(&snapshot).unwrap();
        let decoded = decode_state_file(&encoded).unwrap();
        assert_eq!(decoded.format_version, STATE_FORMAT_VERSION);
        assert!(decoded
            .anchored_private_txs
            .contains(&("bank-domain-a".into(), "11".repeat(32))));
    }

    #[test]
    fn initial_balance_cannot_be_overwritten() {
        let (mut domain, _sender_sk, _keys) = fixture();
        assert!(domain
            .set_initial_balance("admin", "alice", "XSX", 2_000)
            .is_err());
        assert_eq!(domain.balance_of("alice", "XSX"), 1_000);
    }

    #[test]
    fn confidential_transfer_selectively_discloses_to_parties_and_auditor() {
        let (mut domain, sender_sk, keys) = fixture();
        let request = make_request_with_readers(
            "bank-domain-a",
            "alice",
            "bob",
            250,
            1,
            vec!["auditor".to_string()],
            &sender_sk,
        );
        let txid = domain.transfer(request, &["auditor".to_string()]).unwrap();
        assert_eq!(domain.balance_of("alice", "XSX"), 750);
        assert_eq!(domain.balance_of("bob", "XSX"), 250);
        assert_eq!(
            domain
                .open_for(
                    &txid,
                    "alice",
                    &MlKemSecret::from_bytes(keys.get("alice").unwrap().clone())
                )
                .unwrap()
                .amount,
            250
        );
        assert_eq!(
            domain
                .open_for(
                    &txid,
                    "bob",
                    &MlKemSecret::from_bytes(keys.get("bob").unwrap().clone())
                )
                .unwrap()
                .amount,
            250
        );
        assert_eq!(
            domain
                .open_for_auditor(
                    &txid,
                    "auditor",
                    &MlKemSecret::from_bytes(keys.get("auditor").unwrap().clone())
                )
                .unwrap()
                .amount,
            250
        );
        assert!(domain
            .open_for(
                &txid,
                "outsider",
                &MlKemSecret::from_bytes(keys.get("outsider").unwrap().clone())
            )
            .is_err());
        let auditor_package = domain.disclosure_package_for(&txid, "auditor").unwrap();
        assert_eq!(auditor_package.transaction_id, txid);
        assert_eq!(auditor_package.reader_id, "auditor");
        assert_eq!(auditor_package.envelope.recipient_id, "auditor");
        assert!(verify_zk_balance_transfer(
            &auditor_package.zk_balance_proof
        ));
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
        assert!(domain
            .open_for(
                &txid,
                "alice",
                &MlKemSecret::from_bytes([9u8; 2400].to_vec())
            )
            .is_err());
    }

    #[test]
    fn auditor_without_envelope_cannot_disclose_old_transaction() {
        let (mut domain, sender_sk, keys) = fixture();
        let request = make_request("bank-domain-a", "alice", "bob", 25, 1, &sender_sk);
        let txid = domain.transfer(request, &[]).unwrap();
        assert!(domain
            .open_for_auditor(
                &txid,
                "auditor",
                &MlKemSecret::from_bytes(keys.get("auditor").unwrap().clone())
            )
            .is_err());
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
        let first = domain
            .transfer(
                make_request("bank-domain-a", "alice", "bob", 1, 1, &sender_sk),
                &[],
            )
            .unwrap();
        assert_eq!(
            domain
                .open_for(
                    &first,
                    "alice",
                    &MlKemSecret::from_bytes(old_secret.to_vec())
                )
                .unwrap()
                .amount,
            1
        );

        let (new_secret, new_public) = MlKem768::generate_keypair();
        let new_secret_bytes = new_secret.to_bytes().as_slice().to_vec();
        let version = domain
            .rotate_encryption_key("alice", &hex::encode(new_public.to_bytes().as_slice()))
            .unwrap();
        assert_eq!(version, 2);
        let second = domain
            .transfer(
                make_request("bank-domain-a", "alice", "bob", 1, 2, &sender_sk),
                &[],
            )
            .unwrap();
        assert_eq!(
            domain
                .open_for(
                    &second,
                    "alice",
                    &MlKemSecret::from_bytes(new_secret_bytes.to_vec())
                )
                .unwrap()
                .amount,
            1
        );
        assert_eq!(
            domain
                .open_for(
                    &first,
                    "alice",
                    &MlKemSecret::from_bytes(old_secret.to_vec())
                )
                .unwrap()
                .amount,
            1
        );

        domain.revoke_encryption_key("alice").unwrap();
        assert!(domain
            .transfer(
                make_request("bank-domain-a", "alice", "bob", 1, 3, &sender_sk),
                &[],
            )
            .is_err());
        assert_eq!(domain.balance_of("alice", "XSX"), 998);
        assert_eq!(new_secret_bytes.len(), 64);
    }

    fn escrow_domain_pair() -> (
        PrivateDomain,
        PrivateDomain,
        String,
        mldsa44::SecretKey,
        String,
        mldsa44::SecretKey,
        mldsa44::SecretKey,
    ) {
        let (source_authority_pk, source_authority_sk) = mldsa44::keypair();
        let (destination_authority_pk, destination_authority_sk) = mldsa44::keypair();
        let (alice_pk, alice_sk) = mldsa44::keypair();
        let (bob_pk, _) = mldsa44::keypair();
        let source_public = hex::encode(source_authority_pk.as_bytes());
        let destination_public = hex::encode(destination_authority_pk.as_bytes());
        let mut source = PrivateDomain::new("domain-a").unwrap();
        let mut destination = PrivateDomain::new("domain-b").unwrap();
        source
            .register_participant(
                "alice",
                hex::encode(alice_pk.as_bytes()),
                [PrivatePermission::InitiateTransfer].into_iter().collect(),
            )
            .unwrap();
        source
            .register_participant(
                "source-admin",
                source_public.clone(),
                [PrivatePermission::AdministerDomain].into_iter().collect(),
            )
            .unwrap();
        source
            .set_initial_balance("source-admin", "alice", "XSX", 1_000)
            .unwrap();
        destination
            .register_participant(
                "bob",
                hex::encode(bob_pk.as_bytes()),
                [PrivatePermission::ReceiveTransfer].into_iter().collect(),
            )
            .unwrap();
        source
            .trust_domain("domain-b", &destination_public)
            .unwrap();
        destination
            .trust_domain("domain-a", &source_public)
            .unwrap();
        (
            source,
            destination,
            source_public,
            source_authority_sk,
            destination_public,
            destination_authority_sk,
            alice_sk,
        )
    }

    fn sign_test_escrow_authorization(
        sender_sk: &mldsa44::SecretKey,
        workflow: &str,
        destination: &str,
        amount: u64,
        expiry: u64,
    ) -> Vec<u8> {
        let bytes = escrow_authorization_signing_bytes(&EscrowAuthorization {
            source_domain: "domain-a",
            workflow_id: workflow,
            destination_domain: destination,
            sender_id: "alice",
            recipient_id: "bob",
            asset: "XSX",
            amount,
            expires_at: expiry,
        })
        .unwrap();
        mldsa44::detached_sign(&bytes, sender_sk)
            .as_bytes()
            .to_vec()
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
        let old_public = domain
            .participants
            .get("alice")
            .unwrap()
            .signing_public_key_hex
            .clone();
        let (new_public, new_secret) = test_keypair();
        let rotation =
            private_signing_key_rotation_bytes("bank-domain-a", "alice", &old_public, &new_public)
                .unwrap();
        let authorization = mldsa44::detached_sign(&rotation, &old_secret);
        domain
            .rotate_signing_key("alice", &new_public, authorization.as_bytes())
            .unwrap();
        assert_eq!(
            domain
                .participants
                .get("alice")
                .unwrap()
                .signing_public_key_hex,
            new_public
        );
        let old_signed_request = make_request("bank-domain-a", "alice", "bob", 1, 1, &old_secret);
        assert!(domain.transfer(old_signed_request, &[]).is_err());
        let new_signed_request = make_request("bank-domain-a", "alice", "bob", 1, 1, &new_secret);
        assert!(domain.transfer(new_signed_request, &[]).is_ok());
        let (third_public, _third_secret) = test_keypair();
        assert!(domain
            .rotate_signing_key("alice", &third_public, authorization.as_bytes())
            .is_err());
    }

    #[test]
    fn disclosure_recipients_must_be_in_sender_signed_payload() {
        let (mut domain, sender_sk, _keys) = fixture();
        let request = make_request("bank-domain-a", "alice", "bob", 1, 1, &sender_sk);
        assert!(domain.transfer(request, &["auditor".to_string()]).is_err());
    }

    #[test]
    fn cross_domain_escrow_commits_once_and_replay_is_idempotent() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) =
            escrow_domain_pair();
        let expiry = now_secs() + 300;
        let sender_authorization =
            sign_test_escrow_authorization(&alice_sk, "escrow-commit-1", "domain-b", 125, expiry);
        let lock = source
            .prepare_outgoing_escrow(
                OutgoingEscrowRequest {
                    workflow_id: "escrow-commit-1",
                    destination_domain: "domain-b",
                    sender_id: "alice",
                    recipient_id: "bob",
                    asset: "XSX",
                    amount: 125,
                    expires_at: expiry,
                    sender_authorization_signature: &sender_authorization,
                },
                &source_pub,
                &MlDsaSigner::from(source_sk.clone()),
            )
            .unwrap();
        assert_eq!(source.balance_of("alice", "XSX"), 875);
        let reservation = destination
            .prepare_incoming_escrow(&lock, &dest_pub, &MlDsaSigner::from(dest_sk.clone()))
            .unwrap();
        assert_eq!(destination.balance_of("bob", "XSX"), 0);
        let source_commit = source
            .commit_outgoing_escrow(
                &reservation,
                &source_pub,
                &MlDsaSigner::from(source_sk.clone()),
            )
            .unwrap();
        assert!(source
            .begin_escrow_abort(
                "escrow-commit-1",
                &source_pub,
                &MlDsaSigner::from(source_sk)
            )
            .is_err());
        let destination_commit = destination
            .finalize_incoming_escrow(
                &source_commit,
                &dest_pub,
                &MlDsaSigner::from(dest_sk.clone()),
            )
            .unwrap();
        let replayed_destination_commit = destination
            .finalize_incoming_escrow(&source_commit, &dest_pub, &MlDsaSigner::from(dest_sk))
            .unwrap();
        assert_eq!(
            destination_commit.signature,
            replayed_destination_commit.signature
        );
        assert_eq!(destination_commit.phase, EscrowPhase::DestinationCommitted);
        source
            .acknowledge_destination_commit(&destination_commit)
            .unwrap();
        source
            .acknowledge_destination_commit(&destination_commit)
            .unwrap();
        assert_eq!(
            source
                .outgoing_escrows
                .get("escrow-commit-1")
                .unwrap()
                .phase,
            EscrowPhase::DestinationCommitted
        );
        assert_eq!(destination.balance_of("bob", "XSX"), 125);
        assert_eq!(source.balance_of("alice", "XSX"), 875);
    }

    #[test]
    fn signed_relay_receipts_complete_both_domain_state_machines() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) =
            escrow_domain_pair();
        let expiry = now_secs() + 300;
        let auth = sign_test_escrow_authorization(
            &alice_sk,
            "escrow-relay-flow-1",
            "domain-b",
            90,
            expiry,
        );
        let lock = source
            .prepare_outgoing_escrow(
                OutgoingEscrowRequest {
                    workflow_id: "escrow-relay-flow-1",
                    destination_domain: "domain-b",
                    sender_id: "alice",
                    recipient_id: "bob",
                    asset: "XSX",
                    amount: 90,
                    expires_at: expiry,
                    sender_authorization_signature: &auth,
                },
                &source_pub,
                &MlDsaSigner::from(source_sk.clone()),
            )
            .unwrap();

        let (reservation, phase, _) = apply_private_relay_receipt(
            &mut destination,
            "domain-b",
            &lock,
            Some((&dest_pub, &MlDsaSigner::from(dest_sk.clone()))),
        )
        .unwrap();
        assert_eq!(phase, Some(EscrowPhase::DestinationReserved));
        let reservation = reservation.unwrap();

        let (source_commit, phase, _) = apply_private_relay_receipt(
            &mut source,
            "domain-a",
            &reservation,
            Some((&source_pub, &MlDsaSigner::from(source_sk))),
        )
        .unwrap();
        assert_eq!(phase, Some(EscrowPhase::SourceCommitted));
        let source_commit = source_commit.unwrap();

        let (destination_commit, phase, _) = apply_private_relay_receipt(
            &mut destination,
            "domain-b",
            &source_commit,
            Some((&dest_pub, &MlDsaSigner::from(dest_sk))),
        )
        .unwrap();
        assert_eq!(phase, Some(EscrowPhase::DestinationCommitted));
        let destination_commit = destination_commit.unwrap();

        let (_, phase, _) =
            apply_private_relay_receipt(&mut source, "domain-a", &destination_commit, None)
                .unwrap();
        assert_eq!(phase, Some(EscrowPhase::DestinationCommitted));
        assert_eq!(
            source
                .outgoing_escrows
                .get("escrow-relay-flow-1")
                .unwrap()
                .phase,
            EscrowPhase::DestinationCommitted
        );
        assert_eq!(destination.balance_of("bob", "XSX"), 90);
        assert_eq!(source.balance_of("alice", "XSX"), 910);
    }

    #[test]
    fn cross_domain_escrow_abort_requires_destination_ack_before_unlock() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) =
            escrow_domain_pair();
        let expiry = now_secs() + 300;
        let sender_authorization =
            sign_test_escrow_authorization(&alice_sk, "escrow-abort-1", "domain-b", 200, expiry);
        let lock = source
            .prepare_outgoing_escrow(
                OutgoingEscrowRequest {
                    workflow_id: "escrow-abort-1",
                    destination_domain: "domain-b",
                    sender_id: "alice",
                    recipient_id: "bob",
                    asset: "XSX",
                    amount: 200,
                    expires_at: expiry,
                    sender_authorization_signature: &sender_authorization,
                },
                &source_pub,
                &MlDsaSigner::from(source_sk.clone()),
            )
            .unwrap();
        let reservation = destination
            .prepare_incoming_escrow(&lock, &dest_pub, &MlDsaSigner::from(dest_sk.clone()))
            .unwrap();
        assert_eq!(reservation.phase, EscrowPhase::DestinationReserved);
        let abort_intent = source
            .begin_escrow_abort(
                "escrow-abort-1",
                &source_pub,
                &MlDsaSigner::from(source_sk.clone()),
            )
            .unwrap();
        assert!(source
            .commit_outgoing_escrow(&reservation, &source_pub, &MlDsaSigner::from(source_sk))
            .is_err());
        // Source remains debited until the destination's signed cancellation acknowledgement arrives.
        assert_eq!(source.balance_of("alice", "XSX"), 800);
        let cancelled = destination
            .cancel_incoming_escrow(&abort_intent, &dest_pub, &MlDsaSigner::from(dest_sk))
            .unwrap();
        source.release_outgoing_escrow(&cancelled).unwrap();
        source.release_outgoing_escrow(&cancelled).unwrap();
        assert_eq!(source.balance_of("alice", "XSX"), 1_000);
        assert_eq!(destination.balance_of("bob", "XSX"), 0);
    }

    #[test]
    fn cross_domain_escrow_requires_sender_authorization() {
        let (mut source, _destination, source_pub, source_sk, _dest_pub, _dest_sk, _alice_sk) =
            escrow_domain_pair();
        let expiry = now_secs() + 300;
        let invalid_signature = vec![0u8; 64];
        assert!(source
            .prepare_outgoing_escrow(
                OutgoingEscrowRequest {
                    workflow_id: "escrow-unauthorized-1",
                    destination_domain: "domain-b",
                    sender_id: "alice",
                    recipient_id: "bob",
                    asset: "XSX",
                    amount: 10,
                    expires_at: expiry,
                    sender_authorization_signature: &invalid_signature
                },
                &source_pub,
                &MlDsaSigner::from(source_sk)
            )
            .is_err());
        assert_eq!(source.balance_of("alice", "XSX"), 1_000);
    }

    #[test]
    fn cross_domain_escrow_rejects_tampered_receipt_terms() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) =
            escrow_domain_pair();
        let expiry = now_secs() + 300;
        let sender_authorization =
            sign_test_escrow_authorization(&alice_sk, "escrow-trust-1", "domain-b", 10, expiry);
        let lock = source
            .prepare_outgoing_escrow(
                OutgoingEscrowRequest {
                    workflow_id: "escrow-trust-1",
                    destination_domain: "domain-b",
                    sender_id: "alice",
                    recipient_id: "bob",
                    asset: "XSX",
                    amount: 10,
                    expires_at: expiry,
                    sender_authorization_signature: &sender_authorization,
                },
                &source_pub,
                &MlDsaSigner::from(source_sk),
            )
            .unwrap();
        let mut forged = lock.clone();
        forged.amount = 11;
        assert!(destination
            .prepare_incoming_escrow(&forged, &dest_pub, &MlDsaSigner::from(dest_sk))
            .is_err());
    }

    #[test]
    fn escrow_abort_recovers_when_destination_never_received_lock() {
        let (mut source, mut destination, source_pub, source_sk, dest_pub, dest_sk, alice_sk) =
            escrow_domain_pair();
        let expiry = now_secs() + 300;
        let sender_authorization =
            sign_test_escrow_authorization(&alice_sk, "escrow-no-lock-1", "domain-b", 75, expiry);
        let lock = source
            .prepare_outgoing_escrow(
                OutgoingEscrowRequest {
                    workflow_id: "escrow-no-lock-1",
                    destination_domain: "domain-b",
                    sender_id: "alice",
                    recipient_id: "bob",
                    asset: "XSX",
                    amount: 75,
                    expires_at: expiry,
                    sender_authorization_signature: &sender_authorization,
                },
                &source_pub,
                &MlDsaSigner::from(source_sk.clone()),
            )
            .unwrap();
        let abort_intent = source
            .begin_escrow_abort(
                "escrow-no-lock-1",
                &source_pub,
                &MlDsaSigner::from(source_sk),
            )
            .unwrap();
        let cancelled = destination
            .cancel_incoming_escrow(
                &abort_intent,
                &dest_pub,
                &MlDsaSigner::from(dest_sk.clone()),
            )
            .unwrap();
        source.release_outgoing_escrow(&cancelled).unwrap();
        assert_eq!(source.balance_of("alice", "XSX"), 1_000);
        assert!(destination
            .prepare_incoming_escrow(&lock, &dest_pub, &MlDsaSigner::from(dest_sk))
            .is_err());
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
        c.validator_sk = Some(MlDsaSigner::from(sk));
        c
    }

    /// ML-DSA-44 (mode 0x01) signature over the v13 signing bytes, without the client self-check.
    fn sign_tx(sk: &mldsa44::SecretKey, mut tx: Transaction) -> Transaction {
        tx.signature.clear();
        let bytes = tx_signing_bytes(CHAIN_ID, &tx).unwrap();
        tx.signature = raw_signature(SigningScheme::MlDsa44, Some(sk), None, &bytes);
        tx
    }

    /// Account address and tagged public key of an ML-DSA-44 key given as hex.
    fn mldsa_account(pk_hex: &str) -> (String, Vec<u8>) {
        let pk = mldsa44::PublicKey::from_bytes(&hex::decode(pk_hex).unwrap()).unwrap();
        let key = AccountKey::mldsa44(pk);
        (key.address(), key.encode())
    }

    #[test]
    fn state_loader_rejects_balances_that_do_not_match_canonical_replay() {
        let (founder, sk) = test_keypair();
        let chain = chain_with_founder(&founder, sk);
        let good_state = chain.to_state();
        assert!(MethaloxChain::from_state(good_state.clone(), founder.clone()).is_ok());

        let mut tampered = good_state;
        let entry = tampered
            .balances
            .get_mut(&validator_id_from_pubkey_hex(&founder))
            .unwrap()
            .get_mut("XSX")
            .unwrap();
        entry.0 = entry.0.checked_add(1).unwrap();
        assert!(MethaloxChain::from_state(tampered, founder).is_err());
    }

    #[test]
    fn forged_block_rejected() {
        let (founder, sk) = test_keypair();
        let (attacker, ask) = test_keypair();
        let mut c = chain_with_founder(&founder, sk);
        // craft a block claiming founder eligibility but signed by attacker
        let last = c.store.blocks.last().unwrap().clone();
        let total: u64 = c.ledger.staked.values().sum();
        let vid = validator_id_from_pubkey_hex(&founder);
        let stake = *c.ledger.staked.get(&vid).unwrap();
        // force produce only if eligible — use real create path with wrong key
        c.ledger.validator_keys.insert(vid.clone(), founder.clone());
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
        if !MethaloxChain::is_reward_eligible(
            &block.prev_hash,
            &block.validator,
            stake,
            total,
            round_for(last.timestamp, block.timestamp),
        ) {
            // still check signature path: sign with attacker and assert verify fails
            block.hash = MethaloxChain::hash_block(&block);
            block.validator_signature =
                MethaloxChain::sign_block_hash(&block.hash, &MlDsaSigner::from(ask));
            assert!(!c.verify_block_signature(&block));
            return;
        }
        block.hash = MethaloxChain::hash_block(&block);
        block.validator_signature =
            MethaloxChain::sign_block_hash(&block.hash, &MlDsaSigner::from(ask));
        assert!(!c.verify_block_signature(&block));
        assert!(!c.validate_block(&block));
        let _ = attacker;
    }

    #[test]
    fn unsigned_block_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let last = c.store.blocks.last().unwrap().clone();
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
            block.validator_signature =
                MethaloxChain::sign_block_hash(&block.hash, &MlDsaSigner::from(sk.clone()));
            // A correctly signed block whose fee map does not match its transactions must fail.
            // (The producing chain already holds this height, so validate on a fresh peer.)
            let peer = MethaloxChain::new_with_founder("follower".into(), founder.clone());
            assert!(!peer.validate_block(&block));
            // Direct check on a fresh chain: empty block that claims a 1 XSX fee.
            let mut c2 = chain_with_founder(&founder, sk);
            let _ = c2.create_block_if_leader();
            let last = c2.store.blocks.last().unwrap().clone();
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
            bad.validator_signature =
                MethaloxChain::sign_block_hash(&bad.hash, c2.validator_sk.as_ref().unwrap());
            // empty txs => expected fees empty map; mismatch
            assert!(!c2.validate_block(&bad));
        }
    }

    #[test]
    fn saved_chain_balances_are_rebuilt_from_canonical_blocks() {
        let (founder, sk) = test_keypair();
        let mut chain = chain_with_founder(&founder, sk.clone());
        let parent = chain.store.blocks.last().unwrap().clone();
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
        block.validator_signature =
            MethaloxChain::sign_block_hash(&block.hash, &MlDsaSigner::from(sk.clone()));
        assert!(chain.validate_block(&block));
        chain.store.blocks.push(block.clone());
        chain
            .ledger
            .apply_fees(&block.fees_collected, &block.validator);
        chain.ledger.distribute_tail_reward();

        let expected_height = chain.height();
        let rebuilt = rebuild_and_verify_saved_chain(chain).unwrap();
        assert_eq!(rebuilt.height(), expected_height);
        assert!(rebuilt.ledger.xsx_circulating >= 21_000_000_000);

        let mut tampered_snapshot = chain_with_founder(&founder, sk);
        let founder_account = validator_id_from_pubkey_hex(&founder);
        let (balance, nonce) = tampered_snapshot.ledger.balance_of(&founder_account, "XSX");
        LedgerState::get_balance_mut(
            &mut tampered_snapshot.ledger.balances,
            &founder_account,
            "XSX",
        )
        .0 = balance - 1;
        LedgerState::get_balance_mut(
            &mut tampered_snapshot.ledger.balances,
            &founder_account,
            "XSX",
        )
        .1 = nonce;
        assert!(rebuild_and_verify_saved_chain(tampered_snapshot).is_err());
    }

    #[test]
    fn wrong_chain_tx_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk.clone());
        let mut tx = Transaction {
            from: mldsa_account(&founder).0,
            public_key: mldsa_account(&founder).1,
            to: founder.clone(),
            amount: 1,
            kind: TransactionKind::Transfer,
            signature: vec![],
            timestamp: now_secs(),
            nonce: 1,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
        };
        // signed for the methalox-v11 network: the chain id lives in the signing domain
        let foreign = tx_signing_bytes("methalox-v11", &tx).unwrap();
        tx.signature = raw_signature(SigningScheme::MlDsa44, Some(&sk), None, &foreign);
        assert!(c.validate_tx(&tx).is_err());
        tx = sign_tx(&sk, tx);
        assert!(c.validate_tx(&tx).is_ok());
    }

    #[test]
    fn stake_amount_must_equal_debit_to_prevent_burning_remainder() {
        let (founder, sk) = test_keypair();
        let chain = chain_with_founder(&founder, sk.clone());
        let tx = Transaction {
            from: mldsa_account(&founder).0,
            public_key: mldsa_account(&founder).1,
            to: founder.clone(),
            amount: 10,
            kind: TransactionKind::Stake {
                amount: 9,
                vrf_pubkey: vec![],
            },
            signature: Vec::new(),
            timestamp: now_secs(),
            nonce: 1,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
        };
        let tx = sign_tx(&sk, tx);
        assert!(chain.validate_tx(&tx).is_err());
    }

    #[test]
    fn oversized_block_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk);
        let last = c.store.blocks.last().unwrap().clone();
        let vid = validator_id_from_pubkey_hex(&founder);
        let mut txs = Vec::new();
        for i in 0..70 {
            txs.push(Transaction {
                from: format!("x{i}"),
                public_key: Vec::new(),
                to: format!("y{i}"),
                amount: 1,
                kind: TransactionKind::Transfer,
                signature: vec![1; 32],
                timestamp: now_secs(),
                nonce: 1,
                commitment: String::new(),
                blinding_factor: 0,
                asset: "XSX".into(),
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
        let c = chain_with_founder(&founder, sk.clone());
        let mut tx1 = Transaction {
            from: mldsa_account(&founder).0,
            public_key: mldsa_account(&founder).1,
            to: founder.clone(),
            amount: 1,
            kind: TransactionKind::Transfer,
            signature: vec![],
            timestamp: now_secs(),
            nonce: 1,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
        };
        tx1 = sign_tx(&sk, tx1);
        let mut tx2 = tx1.clone();
        tx2.nonce = 2;
        tx2.signature.clear();
        tx2 = sign_tx(&sk, tx2);
        let last = c.store.blocks.last().unwrap().clone();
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
        block.validator_signature =
            MethaloxChain::sign_block_hash(&block.hash, &MlDsaSigner::from(sk));
        assert!(!c.validate_block(&block));
    }

    #[test]
    fn same_nonce_double_spend_not_both_in_block() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk.clone());
        let mut tx_a = Transaction {
            from: mldsa_account(&founder).0,
            public_key: mldsa_account(&founder).1,
            to: founder.clone(),
            amount: 10,
            kind: TransactionKind::Transfer,
            signature: vec![],
            timestamp: now_secs(),
            nonce: 1,
            commitment: String::new(),
            blinding_factor: 0,
            asset: "XSX".into(),
        };
        tx_a = sign_tx(&sk, tx_a);
        let mut tx_b = tx_a.clone();
        tx_b.amount = 11;
        tx_b.signature.clear();
        tx_b = sign_tx(&sk, tx_b);
        assert!(c.validate_tx(&tx_a).is_ok());
        assert!(c.validate_tx(&tx_b).is_ok());
        let last = c.store.blocks.last().unwrap().clone();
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
        block.validator_signature =
            MethaloxChain::sign_block_hash(&block.hash, &MlDsaSigner::from(sk));
        assert!(!c.validate_block(&block));
    }

    #[test]
    fn sole_staker_block_is_valid_positive_control() {
        // The "rejected" tests above only mean something if a good block IS accepted.
        let (founder, sk) = test_keypair();
        let mut c = MethaloxChain::new_with_founder(founder.clone(), founder.clone());
        c.validator_sk = Some(MlDsaSigner::from(sk));
        let bytes = c
            .create_block_if_leader()
            .expect("sole staker should produce");
        let block: Block = bincode::deserialize(&bytes).unwrap();
        assert_eq!(block.index, 1);
        assert_eq!(c.store.blocks.len(), 2);
        let peer = MethaloxChain::new_with_founder("follower".into(), founder);
        assert!(peer.validate_block(&block));
    }

    #[test]
    fn stake_balance_lookup_uses_validator_id_key() {
        let (address, sk) = test_keypair();
        let mut chain = chain_with_founder(&address, sk);
        let validator_id = validator_id_from_pubkey_hex(&address);
        chain.ledger.staked.insert(validator_id.clone(), 42_000);
        assert_eq!(chain.ledger.stake_of_address(&validator_id), 42_000);
        assert_eq!(
            chain.ledger.stake_of_address(&address),
            0,
            "raw public key hex is not an address"
        );
        assert_eq!(chain.ledger.stake_of_address("not-hex"), 0);
    }

    #[test]
    fn tail_reward_is_paid_to_spendable_address() {
        let (founder, sk) = test_keypair();
        let mut c = MethaloxChain::new_with_founder(founder.clone(), founder.clone());
        c.validator_sk = Some(MlDsaSigner::from(sk));
        c.create_block_if_leader()
            .expect("sole staker should produce");
        // validator id == ML-DSA-44 account address, so the reward is directly spendable
        let vid = validator_id_from_pubkey_hex(&founder);
        assert_eq!(vid, c.ledger.founder_account());
        assert!(c.ledger.balance_of(&vid, "XSX").0 > 21_000_000_000u64);
        assert_eq!(c.ledger.balance_of(&founder, "XSX").0, 0);
    }

    // ───────────── v13.5 signing modes, field order, chain ID ─────────────

    fn signer_for(scheme: SigningScheme) -> AccountSigner {
        let (mldsa_pk, mldsa_sk) = if scheme.has_mldsa() {
            let (pk, sk) = mldsa44::keypair();
            (Some(pk), Some(sk))
        } else {
            (None, None)
        };
        let (secp_pk, secp_sk) = if scheme.has_secp256k1() {
            let sk = generate_secp256k1_secret();
            (
                Some(secp256k1::PublicKey::from_secret_key(
                    secp256k1::SECP256K1,
                    &sk,
                )),
                Some(sk),
            )
        } else {
            (None, None)
        };
        AccountSigner {
            key: AccountKey::from_parts(scheme, mldsa_pk, secp_pk).unwrap(),
            mldsa_secret: mldsa_sk,
            secp_secret: secp_sk,
        }
    }

    /// Founder-led chain in which `address` holds 1,000,000 XSX (test-only direct credit).
    fn funded_chain(address: &str) -> MethaloxChain {
        let (founder, sk) = test_keypair();
        let mut c = chain_with_founder(&founder, sk);
        LedgerState::get_balance_mut(&mut c.ledger.balances, address, "XSX").0 = 1_000_000;
        c
    }

    fn signed_transfer(signer: &AccountSigner, amount: u64, nonce: u64) -> Transaction {
        let mut tx = new_xsx_transaction(
            &signer.key,
            "recipient",
            amount,
            TransactionKind::Transfer,
            nonce,
        );
        sign_transaction(&mut tx, signer, None).unwrap();
        tx
    }

    /// Build a tagged signature from arbitrary secrets WITHOUT the signer's self-check, so tests
    /// can present wrong-key signatures to the node.
    fn raw_signature(
        scheme: SigningScheme,
        mldsa: Option<&mldsa44::SecretKey>,
        secp: Option<&secp256k1::SecretKey>,
        signing_bytes: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![scheme.tag()];
        if let Some(sk) = mldsa {
            out.extend_from_slice(mldsa44::detached_sign(signing_bytes, sk).as_bytes());
        }
        if let Some(sk) = secp {
            let msg = secp256k1::Message::from_digest(secp256k1_tx_digest(signing_bytes));
            out.extend_from_slice(
                &secp256k1::SECP256K1
                    .sign_ecdsa(&msg, sk)
                    .serialize_compact(),
            );
        }
        out
    }

    /// s' = n − s : the high-S twin of a (low-S) compact secp256k1 signature.
    fn high_s_twin(compact: &[u8]) -> Vec<u8> {
        let n = secp256k1::constants::CURVE_ORDER;
        let mut out = compact.to_vec();
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let v = n[i] as i16 - compact[32 + i] as i16 - borrow;
            borrow = if v < 0 { 1 } else { 0 };
            out[32 + i] = (v + 256 * borrow) as u8;
        }
        out
    }

    fn check_accept(scheme: SigningScheme) {
        let signer = signer_for(scheme);
        let mut c = funded_chain(&signer.key.address());
        let tx = signed_transfer(&signer, 1_000, 1);
        assert_eq!(tx.public_key.len(), scheme.public_key_len());
        assert_eq!(tx.signature.len(), scheme.signature_len());
        assert_eq!(tx.public_key[0], scheme.tag());
        assert_eq!(tx.signature[0], scheme.tag());
        assert_eq!(c.validate_tx(&tx), Ok(()));
        assert!(c.validate_block_txs_on_tip(std::slice::from_ref(&tx)));
        assert_eq!(c.push_mempool(tx), Ok(()));
    }

    fn check_wrong_key(scheme: SigningScheme) {
        let signer = signer_for(scheme);
        let other = signer_for(scheme);
        let c = funded_chain(&signer.key.address());
        let mut tx = new_xsx_transaction(
            &signer.key,
            "recipient",
            1_000,
            TransactionKind::Transfer,
            1,
        );
        let bytes = tx_signing_bytes(CHAIN_ID, &tx).unwrap();
        // every part signed by the wrong key
        tx.signature = raw_signature(
            scheme,
            other.mldsa_secret.as_ref(),
            other.secp_secret.as_ref(),
            &bytes,
        );
        assert!(
            c.validate_tx(&tx).unwrap_err().contains("invalid"),
            "{scheme:?}"
        );
        assert!(!c.validate_block_txs_on_tip(std::slice::from_ref(&tx)));
        if scheme == SigningScheme::Dual {
            // one correct half is not enough: wrong ML-DSA half, then wrong secp256k1 half
            tx.signature = raw_signature(
                scheme,
                other.mldsa_secret.as_ref(),
                signer.secp_secret.as_ref(),
                &bytes,
            );
            assert_eq!(
                c.validate_tx(&tx),
                Err("invalid ML-DSA-44 signature".to_string())
            );
            tx.signature = raw_signature(
                scheme,
                signer.mldsa_secret.as_ref(),
                other.secp_secret.as_ref(),
                &bytes,
            );
            assert_eq!(
                c.validate_tx(&tx),
                Err("invalid secp256k1 signature".to_string())
            );
        }
    }

    fn check_tampered_field(scheme: SigningScheme) {
        let signer = signer_for(scheme);
        let c = funded_chain(&signer.key.address());
        let tx = signed_transfer(&signer, 1_000, 1);
        let mut amount = tx.clone();
        amount.amount = 999;
        let mut to = tx.clone();
        to.to = "attacker".into();
        let mut ts = tx.clone();
        ts.timestamp += 1;
        let mut asset = tx.clone();
        asset.asset = "PRIVATE_ANCHOR".into();
        for t in [amount, to, ts, asset] {
            assert!(
                c.validate_tx(&t).unwrap_err().starts_with("invalid"),
                "{scheme:?}"
            );
        }
    }

    fn check_cross_chain_replay(scheme: SigningScheme) {
        let signer = signer_for(scheme);
        let c = funded_chain(&signer.key.address());
        let mut tx = new_xsx_transaction(
            &signer.key,
            "recipient",
            1_000,
            TransactionKind::Transfer,
            1,
        );
        // signed for the old methalox-v11 network
        let foreign = tx_signing_bytes("methalox-v11", &tx).unwrap();
        tx.signature = signer.sign(&foreign, None).unwrap();
        assert!(
            c.validate_tx(&tx).unwrap_err().starts_with("invalid"),
            "{scheme:?}"
        );
        // 13.4-style payload (bare bincode, no domain / chain id)
        tx.signature.clear();
        let legacy = bincode::serialize(&tx).unwrap();
        tx.signature = raw_signature(
            scheme,
            signer.mldsa_secret.as_ref(),
            signer.secp_secret.as_ref(),
            &legacy,
        );
        assert!(
            c.validate_tx(&tx).unwrap_err().starts_with("invalid"),
            "{scheme:?}"
        );
    }

    fn check_address_mismatch(scheme: SigningScheme) {
        let signer = signer_for(scheme);
        let other = signer_for(scheme);
        let c = funded_chain(&other.key.address());
        // validly signed by `signer`, but claims to spend from `other`'s funded address
        let mut tx = new_xsx_transaction(
            &signer.key,
            "recipient",
            1_000,
            TransactionKind::Transfer,
            1,
        );
        tx.from = other.key.address();
        tx.signature = raw_signature(
            scheme,
            signer.mldsa_secret.as_ref(),
            signer.secp_secret.as_ref(),
            &tx_signing_bytes(CHAIN_ID, &tx).unwrap(),
        );
        assert!(
            c.validate_tx(&tx)
                .unwrap_err()
                .contains("does not match public_key"),
            "{scheme:?}"
        );
    }

    fn check_scheme_tag_confusion(scheme: SigningScheme) {
        let signer = signer_for(scheme);
        let c = funded_chain(&signer.key.address());
        let tx = signed_transfer(&signer, 1_000, 1);
        for bad_tag in [0x00u8, 0x01, 0x02, 0x03, 0x04, 0xff]
            .into_iter()
            .filter(|t| *t != scheme.tag())
        {
            let mut wrong_sig_tag = tx.clone();
            wrong_sig_tag.signature[0] = bad_tag;
            assert!(
                c.validate_tx(&wrong_sig_tag).is_err(),
                "{scheme:?} sig tag {bad_tag:#x}"
            );
            let mut wrong_key_tag = tx.clone();
            wrong_key_tag.public_key[0] = bad_tag;
            assert!(
                c.validate_tx(&wrong_key_tag).is_err(),
                "{scheme:?} key tag {bad_tag:#x}"
            );
        }
        let mut trailing_sig = tx.clone();
        trailing_sig.signature.push(0);
        assert!(c
            .validate_tx(&trailing_sig)
            .unwrap_err()
            .contains("exactly"));
        let mut trailing_key = tx.clone();
        trailing_key.public_key.push(0);
        assert!(c
            .validate_tx(&trailing_key)
            .unwrap_err()
            .contains("exactly"));
        let mut untagged = tx.clone();
        untagged.public_key.remove(0);
        assert!(c.validate_tx(&untagged).is_err());
        let mut empty = tx;
        empty.signature.clear();
        assert!(c.validate_tx(&empty).is_err());
    }

    macro_rules! signing_mode_suite {
        ($name:ident, $scheme:expr) => {
            mod $name {
                use super::*;
                #[test]
                fn accepts_valid_transfer() {
                    check_accept($scheme)
                }
                #[test]
                fn rejects_wrong_key() {
                    check_wrong_key($scheme)
                }
                #[test]
                fn rejects_tampered_field() {
                    check_tampered_field($scheme)
                }
                #[test]
                fn rejects_cross_chain_replay() {
                    check_cross_chain_replay($scheme)
                }
                #[test]
                fn rejects_address_mismatch() {
                    check_address_mismatch($scheme)
                }
                #[test]
                fn rejects_scheme_tag_confusion() {
                    check_scheme_tag_confusion($scheme)
                }
            }
        };
    }
    signing_mode_suite!(mode_mldsa44, SigningScheme::MlDsa44);
    signing_mode_suite!(mode_secp256k1, SigningScheme::Secp256k1);
    signing_mode_suite!(mode_dual, SigningScheme::Dual);

    #[test]
    fn dual_signature_missing_either_half_is_rejected() {
        let signer = signer_for(SigningScheme::Dual);
        let c = funded_chain(&signer.key.address());
        let tx = signed_transfer(&signer, 1_000, 1);
        let (mldsa_half, secp_half) = tx.signature[1..].split_at(MLDSA44_SIGNATURE_BYTES);
        let mut only_mldsa = tx.clone();
        only_mldsa.signature = [&[0x03u8][..], mldsa_half].concat();
        let mut only_secp = tx.clone();
        only_secp.signature = [&[0x03u8][..], secp_half].concat();
        let mut mldsa_as_mode_a = tx.clone();
        mldsa_as_mode_a.signature = [&[0x01u8][..], mldsa_half].concat();
        let mut secp_as_mode_b = tx.clone();
        secp_as_mode_b.signature = [&[0x02u8][..], secp_half].concat();
        let mut zeroed_secp = tx.clone();
        zeroed_secp.signature = [&[0x03u8][..], mldsa_half, &[0u8; 64][..]].concat();
        for bad in [
            only_mldsa,
            only_secp,
            mldsa_as_mode_a,
            secp_as_mode_b,
            zeroed_secp,
        ] {
            assert!(c.validate_tx(&bad).is_err());
            assert!(!c.validate_block_txs_on_tip(std::slice::from_ref(&bad)));
        }
        assert_eq!(c.validate_tx(&tx), Ok(()));
    }

    #[test]
    fn high_s_secp256k1_signatures_are_rejected() {
        for scheme in [SigningScheme::Secp256k1, SigningScheme::Dual] {
            let signer = signer_for(scheme);
            let c = funded_chain(&signer.key.address());
            let tx = signed_transfer(&signer, 1_000, 1);
            let split = tx.signature.len() - SECP256K1_SIGNATURE_BYTES;
            let twin = high_s_twin(&tx.signature[split..]);
            // the twin really is the same ECDSA signature in high-S form
            let mut normalized = secp256k1::ecdsa::Signature::from_compact(&twin).unwrap();
            normalized.normalize_s();
            assert_eq!(&normalized.serialize_compact()[..], &tx.signature[split..]);
            let mut high = tx.clone();
            high.signature.truncate(split);
            high.signature.extend_from_slice(&twin);
            assert_eq!(
                c.validate_tx(&high),
                Err("high-S secp256k1 signature rejected (low-S required)".to_string()),
                "{scheme:?}"
            );
            // and an externally supplied high-S card signature is refused client-side too
            let bytes = tx_signing_bytes(CHAIN_ID, &tx).unwrap();
            let hw = AccountSigner {
                key: signer.key,
                mldsa_secret: signer.mldsa_secret,
                secp_secret: None,
            };
            assert!(hw.sign(&bytes, Some(&twin)).is_err());
        }
    }

    #[test]
    fn same_keys_under_another_mode_give_another_address() {
        let dual = signer_for(SigningScheme::Dual);
        let mldsa_only = AccountKey::mldsa44(dual.key.mldsa.unwrap());
        let secp_only =
            AccountKey::from_parts(SigningScheme::Secp256k1, None, dual.key.secp).unwrap();
        let addresses: HashSet<String> = [
            dual.key.address(),
            mldsa_only.address(),
            secp_only.address(),
        ]
        .into_iter()
        .collect();
        assert_eq!(addresses.len(), 3);
        // a valid ML-DSA-only signature cannot spend the dual account's address
        let c = funded_chain(&dual.key.address());
        let mut tx = new_xsx_transaction(
            &mldsa_only,
            "recipient",
            1_000,
            TransactionKind::Transfer,
            1,
        );
        tx.from = dual.key.address();
        tx.signature = raw_signature(
            SigningScheme::MlDsa44,
            dual.mldsa_secret.as_ref(),
            None,
            &tx_signing_bytes(CHAIN_ID, &tx).unwrap(),
        );
        assert!(c
            .validate_tx(&tx)
            .unwrap_err()
            .contains("does not match public_key"));
    }

    #[test]
    fn only_mldsa44_accounts_can_stake() {
        for scheme in [
            SigningScheme::MlDsa44,
            SigningScheme::Secp256k1,
            SigningScheme::Dual,
        ] {
            let signer = signer_for(scheme);
            let c = funded_chain(&signer.key.address());
            let mut tx = new_xsx_transaction(
                &signer.key,
                &signer.key.address(),
                5_000,
                TransactionKind::Stake {
                    amount: 5_000,
                    vrf_pubkey: Vec::new(),
                },
                1,
            );
            sign_transaction(&mut tx, &signer, None).unwrap();
            let result = c.validate_tx(&tx);
            if scheme == SigningScheme::MlDsa44 {
                assert_eq!(result, Ok(()));
                assert_eq!(
                    stake_registration(&tx).map(|(vid, _)| vid),
                    Some(signer.key.address())
                );
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .contains("only ML-DSA-44 accounts can stake"),
                    "{scheme:?}"
                );
            }
        }
    }

    #[test]
    fn transaction_field_order_is_frozen() {
        // bincode signs fields in declaration order, so reordering fields is a silent hard fork.
        let signer = signer_for(SigningScheme::Secp256k1);
        let tx = new_xsx_transaction(&signer.key, "B", 7, TransactionKind::Transfer, 1);
        let json = serde_json::to_string(&tx).unwrap();
        let order = [
            "\"from\"",
            "\"public_key\"",
            "\"to\"",
            "\"amount\"",
            "\"kind\"",
            "\"signature\"",
            "\"timestamp\"",
            "\"nonce\"",
            "\"commitment\"",
            "\"blinding_factor\"",
            "\"asset\"",
        ];
        let positions: Vec<usize> = order.iter().map(|k| json.find(k).expect(k)).collect();
        assert!(
            positions.windows(2).all(|w| w[0] < w[1]),
            "field order changed: {json}"
        );
        assert!(
            !json.contains("chain_id"),
            "chain_id must live in the signing domain, not the struct"
        );
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value.as_object().unwrap().len(),
            11,
            "unexpected field count: {json}"
        );
        // bincode layout: from (u64 len + 64 hex chars), then public_key (u64 len + 34 bytes), then to.
        let bytes = bincode::serialize(&tx).unwrap();
        assert_eq!(&bytes[0..8], &64u64.to_le_bytes());
        assert_eq!(&bytes[8..72], tx.from.as_bytes());
        assert_eq!(&bytes[72..80], &34u64.to_le_bytes());
        assert_eq!(&bytes[80..114], &tx.public_key[..]);
        assert_eq!(&bytes[114..122], &1u64.to_le_bytes());
        assert_eq!(bytes[122], b'B');
    }

    #[test]
    fn signing_bytes_bind_domain_and_length_prefixed_chain_id() {
        let signer = signer_for(SigningScheme::MlDsa44);
        let mut tx = signed_transfer(&signer, 5, 1);
        let bytes = tx_signing_bytes(CHAIN_ID, &tx).unwrap();
        assert!(bytes.starts_with(b"METHALOX-TX-V13\0"));
        let rest = &bytes[TX_SIGNING_DOMAIN.len()..];
        assert_eq!(&rest[..8], &(CHAIN_ID.len() as u64).to_le_bytes());
        assert_eq!(&rest[8..8 + CHAIN_ID.len()], CHAIN_ID.as_bytes());
        tx.signature.clear();
        assert_eq!(
            &rest[8 + CHAIN_ID.len()..],
            &bincode::serialize(&tx).unwrap()[..]
        );
        // the signature field itself is excluded from what is signed
        let mut resigned = tx.clone();
        resigned.signature = vec![9; 10];
        assert_eq!(tx_signing_bytes(CHAIN_ID, &resigned).unwrap(), bytes);
    }

    #[test]
    fn chain_id_and_version_labels() {
        assert_eq!(CHAIN_ID, "methalox-v13");
        assert_eq!(NODE_VERSION, "13.5.1");
        assert_eq!(NODE_VERSION, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn legacy_and_foreign_state_files_are_rejected() {
        let (founder, sk) = test_keypair();
        let chain = chain_with_founder(&founder, sk);
        let state = PersistedChainState {
            base: chain.to_state(),
            format_version: STATE_FORMAT_VERSION,
            anchored_private_txs: HashSet::new(),
        };
        let encoded = encode_state_file(&state).unwrap();
        assert!(encoded.starts_with(b"METHALOX-STATE-V13\0"));
        assert!(decode_state_file(&encoded).is_ok());
        // a 13.4-style file: bare bincode with no magic
        assert!(matches!(
            decode_state_file(&bincode::serialize(&state).unwrap()),
            Err(StateFileError::Foreign)
        ));
        // magic but truncated body
        assert!(matches!(
            decode_state_file(&encoded[..encoded.len() / 2]),
            Err(StateFileError::Corrupt(_))
        ));
        // snapshot labelled with the old chain id or format version
        let mut old_chain = chain.to_state();
        old_chain.chain_id = "methalox-v11".into();
        assert!(MethaloxChain::from_state(old_chain, founder.clone())
            .err()
            .expect("old chain id accepted")
            .contains("chain_id mismatch"));
        let mut old_format = chain.to_state();
        old_format.format_version = 12;
        assert!(MethaloxChain::from_state(old_format, founder)
            .err()
            .expect("old format accepted")
            .contains("format_version"));
    }

    /// The owner's real founder key (generated offline on December 6, 2026; used by v9/v10).
    const REAL_FOUNDER_V13_ADDRESS: &str =
        "a36b07140ea2f0c4ba51a38f7857cdc15f9babea4f54dd8a6610eea0756cf782";
    /// Legacy short address sha256(pubkey) of that founder key.
    const REAL_FOUNDER_LEGACY_ADDRESS: &str =
        "13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93";
    /// Prefix of the wrong built-in founder key shipped in 13.4.1 / 13.5.0, stored in two halves so
    /// the retired key does not appear as a contiguous string anywhere in the sources.
    const WRONG_FOUNDER_PREFIX_HALVES: [&str; 2] = ["cf78", "099b17aff30d"];
    /// Prefix of the v13.5 address derived from that wrong key, likewise stored in two halves.
    const WRONG_FOUNDER_ADDRESS_PREFIX_HALVES: [&str; 2] = ["4418", "ae14ff7ea98f"];

    fn wrong_founder_prefix() -> String {
        WRONG_FOUNDER_PREFIX_HALVES.concat()
    }

    fn built_in_founder_key() -> mldsa44::PublicKey {
        assert!(
            methalox_types::is_fixed_hex(FOUNDER_ADDRESS, MLDSA44_PUBLIC_KEY_BYTES),
            "built-in founder key must be 1312-byte hex"
        );
        mldsa44::PublicKey::from_bytes(&hex::decode(FOUNDER_ADDRESS).unwrap())
            .expect("built-in founder key is a valid ML-DSA-44 public key")
    }

    #[test]
    fn builtin_founder_key_has_the_owners_v13_address() {
        built_in_founder_key();
        assert!(FOUNDER_ADDRESS.starts_with("f37c28bf3e3f4343"));
        assert_eq!(
            validator_id_from_pubkey_hex(FOUNDER_ADDRESS),
            REAL_FOUNDER_V13_ADDRESS
        );
        let tagged = [
            &[SigningScheme::MlDsa44.tag()][..],
            &hex::decode(FOUNDER_ADDRESS).unwrap()[..],
        ]
        .concat();
        assert_eq!(
            hex::encode(Sha256::digest([ADDRESS_DOMAIN, &tagged[..]].concat())),
            REAL_FOUNDER_V13_ADDRESS
        );
        assert_eq!(
            hex::encode(Sha256::digest(hex::decode(FOUNDER_ADDRESS).unwrap())),
            REAL_FOUNDER_LEGACY_ADDRESS
        );
    }

    #[test]
    fn builtin_founder_is_not_the_wrong_key_from_13_4_1_and_13_5_0() {
        assert!(!FOUNDER_ADDRESS.starts_with(&wrong_founder_prefix()));
        assert!(!validator_id_from_pubkey_hex(FOUNDER_ADDRESS)
            .starts_with(&WRONG_FOUNDER_ADDRESS_PREFIX_HALVES.concat()));
        let mut other = FOUNDER_ADDRESS.to_string();
        other.replace_range(..wrong_founder_prefix().len(), &wrong_founder_prefix());
        assert_ne!(
            validator_id_from_pubkey_hex(&other),
            REAL_FOUNDER_V13_ADDRESS
        );
    }

    #[test]
    fn builtin_founder_genesis_balance_stake_and_state_binding() {
        let c =
            MethaloxChain::new_with_founder("follower".to_string(), FOUNDER_ADDRESS.to_string());
        let founder_vid = REAL_FOUNDER_V13_ADDRESS.to_string();
        assert_eq!(c.ledger.founder_account(), founder_vid);
        assert_eq!(c.store.blocks[0].validator, founder_vid);
        assert_eq!(c.ledger.balance_of(&founder_vid, "XSX").0, 21_000_000_000);
        assert_eq!(c.ledger.staked.get(&founder_vid).copied(), Some(10_000_000));
        assert!(c.ledger.validators.contains(&founder_vid));
        assert_eq!(
            c.ledger
                .validator_keys
                .get(&founder_vid)
                .map(String::as_str),
            Some(FOUNDER_ADDRESS)
        );
        // a state written for another founder (e.g. the wrong 13.5.0 key) is refused
        let mut other = FOUNDER_ADDRESS.to_string();
        other.replace_range(..wrong_founder_prefix().len(), &wrong_founder_prefix());
        let state = c.to_state();
        assert!(MethaloxChain::from_state(state.clone(), FOUNDER_ADDRESS.to_string()).is_ok());
        // The saved founder is bound to the configured founder when the state file is restored.
        // (`from_state`'s second argument is the node address, not the founder, so it cannot
        // express this check; `restore_saved_state` is the path `load_chain` uses.)
        assert_eq!(state.founder_pubkey, FOUNDER_ADDRESS);
        let persisted = |base: MethaloxChainState| PersistedChainState {
            format_version: STATE_FORMAT_VERSION,
            anchored_private_txs: HashSet::new(),
            base,
        };
        let restored = restore_saved_state(
            persisted(state.clone()),
            "follower".to_string(),
            FOUNDER_ADDRESS,
        )
        .unwrap_or_else(|e| panic!("own state refused: {e}"));
        assert_eq!(restored.store.blocks[0].hash, c.store.blocks[0].hash);
        // a state written for another founder (e.g. the wrong 13.5.0 key) is refused both ways
        let other_state =
            MethaloxChain::new_with_founder("follower".to_string(), other.clone()).to_state();
        assert_ne!(other_state.blocks[0].hash, state.blocks[0].hash);
        let err = restore_saved_state(
            persisted(other_state.clone()),
            "follower".to_string(),
            FOUNDER_ADDRESS,
        )
        .err()
        .expect("state of another founder accepted");
        assert!(
            err.contains("does not match the configured founder"),
            "{err}"
        );
        assert!(
            restore_saved_state(persisted(state.clone()), "follower".to_string(), &other).is_err()
        );
        // a missing or rewritten founder field cannot hide a foreign genesis
        let mut blank = other_state.clone();
        blank.founder_pubkey = String::new();
        assert!(
            restore_saved_state(persisted(blank), "follower".to_string(), FOUNDER_ADDRESS)
                .err()
                .expect("foreign genesis with blank founder accepted")
                .contains("genesis")
        );
        let mut relabelled = other_state;
        relabelled.founder_pubkey = FOUNDER_ADDRESS.to_string();
        assert!(restore_saved_state(
            persisted(relabelled),
            "follower".to_string(),
            FOUNDER_ADDRESS
        )
        .is_err());
        // legacy files without a founder field but with the configured genesis still load
        let mut legacy = state;
        legacy.founder_pubkey = String::new();
        assert!(
            restore_saved_state(persisted(legacy), "follower".to_string(), FOUNDER_ADDRESS).is_ok()
        );
    }

    #[test]
    fn blocks_hashed_or_signed_for_the_old_network_are_rejected() {
        let (founder, sk) = test_keypair();
        let c = chain_with_founder(&founder, sk.clone());
        let last = c.store.blocks.last().unwrap().clone();
        let mut block = Block {
            index: last.index + 1,
            timestamp: now_secs(),
            transactions: vec![],
            prev_hash: last.hash.clone(),
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: validator_id_from_pubkey_hex(&founder),
            fees_collected: BTreeMap::new(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        // 13.4 hash: SHA-256(bincode(header)) without the v13 domain / chain id
        let mut temp = block.clone();
        temp.hash = String::new();
        let legacy_hash = hex::encode(Sha256::digest(bincode::serialize(&temp).unwrap()));
        assert_ne!(legacy_hash, MethaloxChain::hash_block(&block));
        block.hash = legacy_hash;
        block.validator_signature =
            MethaloxChain::sign_block_hash(&block.hash, &MlDsaSigner::from(sk.clone()));
        assert!(!c.validate_block(&block));
        // correct hash but 13.4-style signature over the bare hash
        block.hash = MethaloxChain::hash_block(&block);
        block.validator_signature = mldsa44::detached_sign(block.hash.as_bytes(), &sk)
            .as_bytes()
            .to_vec();
        assert!(!c.verify_block_signature(&block));
        block.validator_signature =
            MethaloxChain::sign_block_hash(&block.hash, &MlDsaSigner::from(sk));
        assert!(c.verify_block_signature(&block));
        // genesis differs from the 13.4 genesis for the same founder
        let g = &c.store.blocks[0];
        let mut gt = g.clone();
        gt.hash = String::new();
        assert_ne!(
            hex::encode(Sha256::digest(bincode::serialize(&gt).unwrap())),
            g.hash
        );
    }

    #[test]
    fn account_dirs_for_every_mode_and_hardware_card_flow() {
        let root = std::env::temp_dir().join(format!(
            "methalox-acct-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        for mode in ["mldsa44", "secp256k1", "dual"] {
            let dir = root.join(mode);
            cmd_keygen(mode, dir.to_str().unwrap(), None).unwrap();
            assert!(
                cmd_keygen(mode, dir.to_str().unwrap(), None).is_err(),
                "must not overwrite"
            );
            let signer = load_account_dir(&dir).unwrap();
            assert_eq!(signer.key.scheme.name(), mode);
            let c = funded_chain(&signer.key.address());
            assert_eq!(c.validate_tx(&signed_transfer(&signer, 10, 1)), Ok(()));
        }
        // a secret that does not match account.pub is refused
        fs::copy(
            root.join("dual/secp256k1.sk"),
            root.join("secp256k1/secp256k1.sk.other"),
        )
        .unwrap();
        fs::remove_file(root.join("secp256k1/secp256k1.sk")).unwrap();
        fs::rename(
            root.join("secp256k1/secp256k1.sk.other"),
            root.join("secp256k1/secp256k1.sk"),
        )
        .unwrap();
        assert!(load_account_dir(&root.join("secp256k1"))
            .err()
            .expect("mismatched secret accepted")
            .contains("does not match"));
        // hardware card: only the card's public key is imported; the signature comes from outside
        let card_sk = generate_secp256k1_secret();
        let card_pk = secp256k1::PublicKey::from_secret_key(secp256k1::SECP256K1, &card_sk);
        let card_dir = root.join("dual-card");
        cmd_keygen(
            "dual",
            card_dir.to_str().unwrap(),
            Some(&hex::encode(card_pk.serialize())),
        )
        .unwrap();
        assert!(!card_dir.join(ACCOUNT_SECP256K1_SECRET_FILE).exists());
        let signer = load_account_dir(&card_dir).unwrap();
        let c = funded_chain(&signer.key.address());
        let mut tx =
            new_xsx_transaction(&signer.key, "recipient", 10, TransactionKind::Transfer, 1);
        assert!(sign_transaction(&mut tx, &signer, None)
            .unwrap_err()
            .contains("hardware card"));
        let digest = secp256k1_tx_digest(&tx_signing_bytes(CHAIN_ID, &tx).unwrap());
        let card_sig = secp256k1::SECP256K1
            .sign_ecdsa(&secp256k1::Message::from_digest(digest), &card_sk)
            .serialize_compact();
        sign_transaction(&mut tx, &signer, Some(&card_sig)).unwrap();
        assert_eq!(c.validate_tx(&tx), Ok(()));
        assert!(cmd_keygen(
            "mldsa44",
            root.join("x").to_str().unwrap(),
            Some(&hex::encode(card_pk.serialize()))
        )
        .is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn private_sign_only_signs_private_transfer_payloads() {
        let (pk, sk) = mldsa44::keypair();
        let mut request = PrivateTransferRequest {
            domain_id: "bank-a".into(),
            from: "alice".into(),
            to: "bob".into(),
            asset: "USD".into(),
            amount: 250,
            nonce: 1,
            timestamp: now_secs(),
            memo: String::new(),
            disclosure_readers: vec![],
            signature: vec![],
        };
        let payload = request.signing_bytes().unwrap();
        let (decoded, sig) =
            private_request_signature(&MlDsaSigner::from(sk.clone()), &payload).unwrap();
        assert_eq!((decoded.2.as_str(), decoded.5), ("alice", 250));
        request.signature = sig;
        let detached = mldsa44::DetachedSignature::from_bytes(&request.signature).unwrap();
        assert!(methalox_crypto::verify_detached_signature(&detached, &payload, &pk).is_ok());
        // public tx signing bytes, block bytes, trailing bytes and foreign versions are refused
        let signer = signer_for(SigningScheme::MlDsa44);
        let tx = signed_transfer(&signer, 5, 1);
        assert!(private_request_signature(
            &MlDsaSigner::from(sk.clone()),
            &tx_signing_bytes(CHAIN_ID, &tx).unwrap()
        )
        .is_err());
        assert!(private_request_signature(
            &MlDsaSigner::from(sk.clone()),
            &[payload.clone(), vec![0]].concat()
        )
        .is_err());
        let mut tuple: PrivateRequestSigningTuple = bincode::deserialize(&payload).unwrap();
        tuple.0 = "other-protocol".into();
        assert!(private_request_signature(
            &MlDsaSigner::from(sk),
            &bincode::serialize(&tuple).unwrap()
        )
        .is_err());
    }

    /// Single-core verification speed. Run with
    /// `cargo test --release -- --ignored bench_ --nocapture --test-threads=1`.
    #[test]
    #[ignore]
    fn bench_signature_verification_single_core() {
        const N: u32 = 2_000;
        let (pk, sk) = mldsa44::keypair();
        let msg = vec![7u8; 4_000];
        let sig = mldsa44::detached_sign(&msg, &sk);
        let t = std::time::Instant::now();
        for _ in 0..N {
            assert!(methalox_crypto::verify_detached_signature(
                &sig,
                std::hint::black_box(&msg),
                &pk
            )
            .is_ok());
        }
        let mldsa = N as f64 / t.elapsed().as_secs_f64();
        let t = std::time::Instant::now();
        for _ in 0..N {
            std::hint::black_box(mldsa44::detached_sign(&msg, &sk));
        }
        let mldsa_sign = N as f64 / t.elapsed().as_secs_f64();
        let mut rows = vec![format!(
            "BENCH raw ML-DSA-44 verify: {mldsa:.0}/s, sign: {mldsa_sign:.0}/s ({N} iterations)"
        )];
        for scheme in [
            SigningScheme::MlDsa44,
            SigningScheme::Secp256k1,
            SigningScheme::Dual,
        ] {
            let signer = signer_for(scheme);
            let tx = signed_transfer(&signer, 1, 1);
            let t = std::time::Instant::now();
            for _ in 0..N {
                assert!(verify_tx_stateless(std::hint::black_box(&tx)).is_ok());
            }
            let rate = N as f64 / t.elapsed().as_secs_f64();
            rows.push(format!(
                "BENCH full tx stateless verify {}: {rate:.0}/s, tx {} bytes",
                scheme.name(),
                bincode::serialized_size(&tx).unwrap()
            ));
        }
        for r in rows {
            println!("{r}");
        }
    }

    #[test]
    fn block_assembly_keeps_future_nonces_and_serves_one_tx_per_sender() {
        // Regression (v13.4.x): when a sender's later-nonce tx sat ahead of its next-nonce tx in
        // the pool, block assembly silently dropped it, leaving a nonce gap that stalled the
        // account's whole pending queue ("mempool expects N").
        let (founder, sk) = test_keypair();
        let mut c = chain_with_founder(&founder, sk.clone());
        let signer = AccountSigner {
            key: AccountKey::mldsa44(
                mldsa44::PublicKey::from_bytes(&hex::decode(&founder).unwrap()).unwrap(),
            ),
            mldsa_secret: Some(sk),
            secp_secret: None,
        };
        let other = signer_for(SigningScheme::Secp256k1);
        LedgerState::get_balance_mut(&mut c.ledger.balances, &other.key.address(), "XSX").0 =
            1_000_000;
        let txs: Vec<Transaction> = (1..=5).map(|n| signed_transfer(&signer, 1, n)).collect();
        for tx in &txs {
            c.push_mempool(tx.clone()).unwrap();
        }
        c.push_mempool(signed_transfer(&other, 1, 1)).unwrap();
        // scramble arrival order: future nonces first
        c.mempool.tx_pool.reverse();
        let (chosen, remaining) = c.select_block_txs(c.mempool.tx_pool.clone());
        let mut picked: Vec<(String, u64)> =
            chosen.iter().map(|t| (t.from.clone(), t.nonce)).collect();
        picked.sort();
        let mut expected = vec![(signer.key.address(), 1), (other.key.address(), 1)];
        expected.sort();
        assert_eq!(picked, expected);
        assert_eq!(remaining.len(), 4, "nonces 2..=5 must stay pending");
        // all five confirm over five consecutive blocks
        for _ in 0..5 {
            c.create_block_if_leader()
                .expect("sole staker should produce");
        }
        assert_eq!(c.ledger.balance_of(&signer.key.address(), "XSX").1, 5);
        assert!(c.mempool.tx_pool.is_empty());
    }

    #[test]
    fn known_block_tracks_canonical_blocks() {
        let (founder, sk) = test_keypair();
        let mut c = chain_with_founder(&founder, sk);
        let genesis = c.store.blocks[0].hash.clone();
        assert!(c.known_block(&genesis));
        c.create_block_if_leader()
            .expect("sole staker should produce");
        let tip = c.store.blocks.last().unwrap().hash.clone();
        assert!(c.known_block(&tip));
        assert!(!c.known_block(&"00".repeat(32)));
    }
}

/// Golden vectors captured from v13.5.1 (byte-identical encodings across refactors).
mod bft_driver;
#[cfg(test)]
mod golden_vectors;
/// Ledger invariant property tests (supply conservation, nonces).
#[cfg(test)]
mod ledger_props;
/// RustCrypto ml-dsa compatibility probe (test only).
#[cfg(test)]
mod mldsa_compat;

// יְהֹוָה יִרְאֶה
