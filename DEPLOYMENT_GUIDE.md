# MethaloxChain Node Deployment Guide (v6)

Experimental research node. No real value.

## Requirements

- Ubuntu 22.04 or similar Linux
- Rust (rustup)
- Open ports: P2P (default 4001) and RPC (default 9933)

## Quick Start

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env
git clone https://github.com/jonnydreamwalker/Methalox_Blockchain.git
cd Methalox_Blockchain
cargo build --release
```

## Environment Variables

```bash
export METHALOX_NODE_ADDRESS=<your_ml_dsa_hex_or_founder_hex>
export METHALOX_STATE_FILE=chain_state.bin
export METHALOX_PORT=4001
export METHALOX_RPC_PORT=9933
# optional
export METHALOX_BOOTNODE=/ip4/x.x.x.x/tcp/4001/p2p/<peer_id>
```

To produce blocks the node address must have stake (the founder address is staked at genesis).

## Run

```bash
./target/release/methalox_end_game
```

Or background:

```bash
nohup ./target/release/methalox_end_game > methalox.log 2>&1 &
```

## Multiple Nodes on One Machine

Use different `METHALOX_PORT`, `METHALOX_RPC_PORT`, and `METHALOX_STATE_FILE` for each process.

## Notes

- Genesis is deterministic.
- State saves to the configured file.
- This is research software. See LEGAL_DISCLAIMER.md.

**Last updated**: December 6, 2026
