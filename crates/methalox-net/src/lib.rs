// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Networking: libp2p behaviour, swarm assembly, persistent peer identity, sync requests and the
//! escrow-relay command type. Moved from the v13.5.1 node; behavior, logs and panics unchanged.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libp2p::{
    core::upgrade,
    gossipsub::{self, IdentTopic, IdentityTransform, MessageAuthenticity},
    identify, identity, mdns, noise, ping,
    request_response::{self, ProtocolSupport},
    swarm::StreamProtocol,
    tcp, yamux, PeerId, Swarm, Transport,
};
use tokio::sync::oneshot;
use tracing::{info, warn};

use methalox_consensus::{lock_chain, MethaloxChain};
pub mod bft_codec;

use methalox_types::{PrivateRelayRequest, PrivateRelayResponse, SyncMessage, CHAIN_ID};

pub fn peer_key_path() -> PathBuf {
    PathBuf::from(
        std::env::var("METHALOX_PEER_KEY_FILE").unwrap_or_else(|_| "peer_identity.ed25519".into()),
    )
}

pub fn load_or_create_peer_key() -> identity::Keypair {
    let path = peer_key_path();
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::metadata(&path)
                .unwrap_or_else(|e| panic!("cannot inspect peer identity {}: {e}", path.display()));
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                panic!(
                    "peer identity file permissions are too broad ({mode:o}); run chmod 600 {}",
                    path.display()
                );
            }
        }
        let bytes = fs::read(&path)
            .unwrap_or_else(|e| panic!("cannot read peer identity {}: {e}", path.display()));
        return identity::Keypair::from_protobuf_encoding(&bytes)
            .unwrap_or_else(|e| panic!("peer identity {} is corrupt or invalid: {e}; refusing to silently rotate node identity", path.display()));
    }
    let kp = identity::Keypair::generate_ed25519();
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).unwrap_or_else(|e| {
            panic!(
                "cannot create peer identity directory {}: {e}",
                parent.display()
            )
        });
    }
    let enc = kp
        .to_protobuf_encoding()
        .unwrap_or_else(|e| panic!("cannot encode new peer identity: {e}"));
    fs::write(&path, enc)
        .unwrap_or_else(|e| panic!("cannot persist new peer identity {}: {e}", path.display()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("cannot secure peer identity file {}: {e}", path.display()));
    }
    info!("Created persistent peer identity at {}", path.display());
    kp
}

/// libp2p behaviour, isolated in its own module: libp2p-swarm-derive 0.36 expands to a call on
/// an uninhabited (Infallible) handler event for sub-behaviours without handler events, which
/// rustc reports as unreachable. The allow below covers only this macro-generated code.
mod behaviour {
    #![allow(unreachable_code)]
    use libp2p::swarm::NetworkBehaviour;
    use libp2p::{gossipsub, identify, mdns, ping, request_response};
    use methalox_types::{PrivateRelayRequest, PrivateRelayResponse};

    #[derive(NetworkBehaviour)]
    pub struct MethaloxBehaviour {
        pub gossipsub: gossipsub::Behaviour,
        pub mdns: mdns::tokio::Behaviour,
        pub ping: ping::Behaviour,
        pub identify: identify::Behaviour,
        /// Point-to-point receipt exchange. The receipt itself is independently ML-DSA signed;
        /// Noise protects the network hop but currently uses classical Ed25519 peer identities.
        pub private_relay:
            request_response::cbor::Behaviour<PrivateRelayRequest, PrivateRelayResponse>,
    }
}
pub use behaviour::{MethaloxBehaviour, MethaloxBehaviourEvent};

pub struct PrivateRelayCommand {
    pub peer: PeerId,
    pub request: PrivateRelayRequest,
    pub reply: oneshot::Sender<Result<PrivateRelayResponse, String>>,
}

pub fn request_blocks(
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
        if let Err(e) = swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic.clone(), bytes)
        {
            warn!("sync request not sent: {e}");
        } else {
            tracing::debug!("sync locator request");
        }
    }
}

/// The swarm plus the block, transaction and sync gossip topics.
pub type SwarmAndTopics = (Swarm<MethaloxBehaviour>, IdentTopic, IdentTopic, IdentTopic);

/// Transport (TCP + Noise + Yamux), gossipsub with the three genesis-bound topics, mDNS, ping,
/// identify (agent /methalox/<node_version>/<chain_id>/<gfp>) and the escrow relay, assembled into a swarm. Logs the genesis fingerprint line.
pub fn build_swarm(
    local_key: &identity::Keypair,
    local_peer_id: PeerId,
    gfp: &str,
    node_version: &str,
) -> Result<SwarmAndTopics, Box<dyn std::error::Error>> {
    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(local_key)?)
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

    info!("genesis_fp={gfp} (mismatched founders will not share gossip topics)");
    let block_topic = IdentTopic::new(format!("methalox-blocks-v13-{gfp}"));
    let tx_topic = IdentTopic::new(format!("methalox-txs-v13-{gfp}"));
    let sync_topic = IdentTopic::new(format!("methalox-sync-v13-{gfp}"));
    gossipsub.subscribe(&block_topic)?;
    gossipsub.subscribe(&tx_topic)?;
    gossipsub.subscribe(&sync_topic)?;

    let mdns = mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id)?;
    let ping = ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(15)));
    let identify = identify::Behaviour::new(identify::Config::new(
        format!("/methalox/{node_version}/{CHAIN_ID}/{gfp}"),
        local_key.public(),
    ));
    let private_relay =
        request_response::cbor::Behaviour::<PrivateRelayRequest, PrivateRelayResponse>::new(
            [(
                StreamProtocol::new("/methalox/escrow-relay/1"),
                ProtocolSupport::Full,
            )],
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

    let swarm = libp2p::Swarm::new(
        transport,
        behaviour,
        local_peer_id,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(600)),
    );
    Ok((swarm, block_topic, tx_topic, sync_topic))
}

// יְהֹוָה יִרְאֶה
