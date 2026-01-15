use libp2p::{
    gossipsub::{self, IdentTopic, MessageAuthenticity},
    identity,
    kad::{Kademlia, KademliaConfig, store::MemoryStore},
    noise,
    swarm::{SwarmBuilder, SwarmEvent},
    tcp,
    yamux,
    PeerId,
    Transport,
};
use libp2p::core::upgrade;
use futures::stream::StreamExt;
use tokio::time::{self, Duration};

use bincode;

use crate::chain::{Block, MethaloxChain};

pub async fn run_swarm(chain: std::sync::Arc<std::sync::Mutex<MethaloxChain>>) -> Result<(), Box<dyn std::error::Error>> {
    let local_key = identity::Keypair::generate_ed25519();
    let local_peer_id = PeerId::from(local_key.public());
    println!("Local Peer ID: {}", local_peer_id);

    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(&local_key)?)
        .multiplex(yamux::Config::default())
        .boxed();

    let store = MemoryStore::new(local_peer_id);
    let mut kad_config = KademliaConfig::default();
    kad_config.set_query_timeout(Duration::from_secs(30));
    let kad = Kademlia::with_config(local_peer_id, store, kad_config);

    let gossipsub_config = gossipsub::ConfigBuilder::default()
        .heartbeat_interval(Duration::from_secs(10))
        .build()?;

    let gossipsub = gossipsub::Behaviour::new(
        MessageAuthenticity::Signed(local_key.clone()),
        gossipsub_config,
    )?;

    let topic = IdentTopic::new("methalox-blocks");
    let mut gossipsub = gossipsub;
    gossipsub.subscribe(&topic)?;

    type MyBehaviour = (gossipsub::Behaviour<gossipsub::IdentityTransform>, Kademlia<MemoryStore>);
    let behaviour: MyBehaviour = (gossipsub, kad);

    let executor = |fut| {
        tokio::spawn(fut);
    };

    let mut swarm = SwarmBuilder::with_executor(transport, behaviour, local_peer_id, executor).build();

    swarm.listen_on("/ip4/0.0.0.0/tcp/4001".parse()?)?;

    let chain_clone = chain.clone();
    let topic_clone = topic.clone();

    let mut interval = time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            _ = interval.tick() => {
                let mut chain = chain_clone.lock().unwrap();
                if let Some(data) = chain.create_block_if_leader() {
                    let _ = swarm.behaviour_mut().0.publish(topic_clone.clone(), data);
                }
            }
            event = swarm.next() => {
                if let Some(event) = event {
                    match event {
                        SwarmEvent::NewListenAddr { address, .. } => {
                            println!("Listening on {}", address);
                        }
                        SwarmEvent::Behaviour(event) => {
                            let (gossip_event, kad_event) = event;
                            if let gossipsub::Event::Message { message, .. } = gossip_event {
                                if let Ok(block) = bincode::deserialize::<Block>(&message.data) {
                                    let mut chain = chain_clone.lock().unwrap();
                                    chain.apply_incoming_block(block);
                                }
                            }
                            if let libp2p::kad::KademliaEvent::RoutingUpdated { peer, .. } = kad_event {
                                println!("DHT routing updated with peer: {}", peer);
                            }
                        }
                        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                            println!("Connected to peer: {}", peer_id);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}
