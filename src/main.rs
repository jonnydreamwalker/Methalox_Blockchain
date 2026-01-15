mod chain;
mod networking;

use chain::load_chain;
use networking::run_swarm;
use std::sync::{Arc, Mutex};

use jsonrpsee::server::{ServerBuilder, RpcModule};

use tokio::spawn;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let node_address = "node_001".to_string();
    let node_secret_seed = [42u8; 32];

    let chain = Arc::new(Mutex::new(load_chain(node_address.clone(), node_secret_seed)));

    let rpc_chain = chain.clone();

    spawn(async move {
        let server = ServerBuilder::default().build("0.0.0.0:9933").await.unwrap();
        let mut module = RpcModule::new(());
        let _ = module.register_async_method("submit_tx", move |params, _| {
            let rpc_chain = rpc_chain.clone();
            async move {
                let tx_bytes: Vec<u8> = params.one()?;
                let mut chain_guard = rpc_chain.lock().unwrap();
                let tx: chain::Transaction = bincode::deserialize(&tx_bytes)
                    .map_err(|_| jsonrpsee::core::Error::Custom("Invalid transaction format".to_string()))?;
                if let Err(e) = chain_guard.validate_tx(&tx) {
                    return Err(jsonrpsee::core::Error::Custom(e));
                }
                chain_guard.tx_pool.push(tx);
                Ok("Transaction submitted successfully".to_string())
            }
        });
        server.start(module).unwrap();
    });

    run_swarm(chain).await
}
