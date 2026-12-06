# MethaloxChain Node Deployment Guide (v9)

Experimental research node. No real value. This guide is for running a v9 node (`methalox-testnet-v9`).
For moving off an older chain, follow **[SWITCHOVER.md](SWITCHOVER.md)** first.

## Requirements

- Linux (tested on Ubuntu 22.04 and similar)
- Rust 1.85 or newer via rustup
- Open ports: P2P (default 4001) and, only if you want a reachable RPC, JSON-RPC (default 9933)

The deployment examples below may mention a cloud provider for illustration. A Methalox node can run on any compatible Linux host that allows this use in its terms of service. Review that policy yourself.

## Before the first start

The live founder constants are already set in `src/main.rs`.

**Founder address:** `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`

The founder private key stays offline with the owner. Recheck a public pair if you need to:

```bash
cargo build --release
./target/release/methalox_end_game check-founder "<PUBLIC_KEY_HEX>" "13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93"   # must print OK
```

The node refuses to start if the constants are reverted to placeholders, if the key is invalid, or if a retired earlier founder is used. A state file from another chain (for example a v8 `chain_state.bin`) is refused; remove it after you have a backup.

## Quick start

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
git clone https://github.com/jonnydreamwalker/Methalox_Blockchain.git
cd Methalox_Blockchain
git checkout methalox-v9    # until this branch is merged
cargo build --release
cargo test
```

## Environment variables

```bash
export METHALOX_NODE_ADDRESS=13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93          # 64-hex short address, hex(SHA-256(public key))
export METHALOX_STATE_FILE=chain_state.bin
export METHALOX_PORT=4001
export METHALOX_RPC_PORT=9933
# optional
export METHALOX_BOOTNODE=/ip4/x.x.x.x/tcp/4001/p2p/<peer_id>
```

- `METHALOX_NODE_ADDRESS`: this node's validator address. Default `node_001`, which cannot be a validator. **To produce blocks the address must have stake.** The founder address is staked at genesis.
- `METHALOX_STATE_FILE`: path to the state file (default `chain_state.bin`). Use a different file for each process on the same machine. A file written by another chain is refused and is not overwritten.
- `METHALOX_PORT`: P2P listen port (default 4001). Open it between nodes.
- `METHALOX_RPC_PORT`: JSON-RPC port (default 9933). The server listens on all interfaces; firewall it unless you intend a public RPC.
- `METHALOX_BOOTNODE`: optional bootstrap multiaddr.
- `METHALOX_DEV_FOUNDER_PUBKEY_HEX`: **testing only.** Uses the given public key as founder on a separate `-dev` chain id. Never set it on a real node.

Genesis is deterministic for a given chain id and founder.

## Run

```bash
./target/release/methalox_end_game
```

Or in the background:

```bash
nohup ./target/release/methalox_end_game > methalox.log 2>&1 &
```

Expected first lines include `MethaloxChain node v9 | chain id: methalox-testnet-v9`, the founder address, a genesis hash of `f14c06aa3d182bedde9fe244509fe51f93c25d9e733e975a4c6b1505917a48c1` on a fresh start, and `JSON-RPC server listening`.

Verify:

```bash
curl -s -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_stats","params":[]}' http://127.0.0.1:9933
```

`chain_id` must be `methalox-testnet-v9`. `get_balance` of the founder address must be at least 21,000,000,000 XSX.

## Multiple nodes on one machine

Use a different `METHALOX_PORT`, `METHALOX_RPC_PORT` and `METHALOX_STATE_FILE` for each process. Point later nodes at the first with `METHALOX_BOOTNODE`.

## Notes

- State is saved to the configured file on shutdown, periodically, and after accepted incoming blocks.
- This is research software. See LEGAL_DISCLAIMER.md.
- Known protocol limitations (unsigned blocks, no chain id in the signing message) are described in the white paper and in SWITCHOVER.md. They are not solved by deployment settings.

**Last updated**: December 6, 2026
