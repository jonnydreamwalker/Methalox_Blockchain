# MethaloxChain Node Deployment Guide (v10)

Experimental research node. No real value. This guide is for running a v10 node (`methalox-testnet-v10`).
v9 (`methalox-testnet-v9`) is the previous version. For moving off v9, follow **[SWITCHOVER.md](SWITCHOVER.md)** first.

## Requirements

- Linux (tested on Ubuntu 22.04 and similar)
- Rust 1.85 via rustup (tested with rustc 1.85.1)
- Open ports: P2P (default 4001) and, only if you want a reachable RPC, JSON-RPC (default 9933)

The deployment examples may mention a cloud provider for illustration. A Methalox node can run on any compatible Linux host that allows this use in its terms of service. Review that policy yourself.

## Before the first start

- The live founder constants are set in `src/main.rs` (founder `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`). The founder private key stays offline; no node needs it.
- **The genesis validator constant `GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX` must be set** to the public block key of the first validator (`methalox_end_game validator-keygen`, then `check-genesis-validator`). The node refuses to start while it is a placeholder. All nodes of the network must be built with the same value. Steps: SWITCHOVER.md, sections 2 and 3.
- A state file of another chain or version (for example a v9 `chain_state.bin`) is refused; move it away after you have a backup.

## Build

```bash
git checkout methalox-v10
cargo build --release
cargo test --release
```

## Environment variables

```bash
export METHALOX_VALIDATOR_KEY=$HOME/.methalox/validator.key   # validators only; mode 0600, outside any git checkout
export METHALOX_STATE_FILE=chain_state.bin
export METHALOX_PORT=4001
export METHALOX_RPC_PORT=9933
# optional
export METHALOX_BOOTNODE=/ip4/x.x.x.x/tcp/4001/p2p/<peer_id>
```

- `METHALOX_VALIDATOR_KEY`: the ML-DSA-44 block key file. If unset, `$HOME/.methalox/validator.key` is used when it exists; otherwise the node is a follower. A key that is not registered on chain makes the node follow until a `Stake` transaction registers it.
- `METHALOX_STATE_FILE`: one file per process. A file of another chain is refused and not overwritten.
- `METHALOX_PORT`: P2P listen port. `METHALOX_RPC_PORT`: JSON-RPC port (listens on all interfaces; firewall it unless public RPC is intended). `METHALOX_BOOTNODE`: optional bootstrap multiaddr.
- `METHALOX_NODE_ADDRESS`: ignored since v10 (a node produces for the address its key is registered to).
- `METHALOX_DEV_FOUNDER_PUBKEY_HEX` + `METHALOX_DEV_GENESIS_VALIDATOR_PUBKEY_HEX`: **testing only**, both or neither; separate `methalox-testnet-v10-dev` chain. Never on a real node.

## Run

```bash
./target/release/methalox_end_game
# or: nohup ./target/release/methalox_end_game > methalox.log 2>&1 &
```

Expected first lines include `MethaloxChain node v10 | chain id: methalox-testnet-v10`, the founder address, the genesis validator key id, `Genesis hash: <64 hex>` and, on the validator, `Validator: block key registered to 13a3df12...` followed by `BLOCK PRODUCED` lines (one leader per 2-second slot).

Verify:

```bash
curl -s -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_stats","params":[]}' http://127.0.0.1:9933
curl -s -X POST -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_head","params":[]}' http://127.0.0.1:9933
```

`chain_id` must be `methalox-testnet-v10` and `genesis_hash` the same on every node.

## Multiple nodes on one machine

Use a different `METHALOX_PORT`, `METHALOX_RPC_PORT`, `METHALOX_STATE_FILE` and key file for each process. Point later nodes at the first with `METHALOX_BOOTNODE`. Never run two nodes with the same block key: each would sign its own block for the same slot, which is an equivocation (both blocks weigh nothing). The guard file `validator.key.last-slot` protects only one node per key file.

## Notes

- Logs show `REJECTED block ... : <reason>`, `PENALTY` and `BANNED peer` for invalid blocks and their senders, and `REORG` when a heavier branch replaces the tip.
- State is saved on shutdown (Ctrl-C or SIGTERM), every tenth produced block and after accepted incoming blocks.
- Open protocol limits (no slashing, no unstaking, predictable leaders, local finality checkpoint, plaintext key file) are in the white paper, section 11.
- This is research software. See LEGAL_DISCLAIMER.md.

**Last updated**: December 6, 2026
