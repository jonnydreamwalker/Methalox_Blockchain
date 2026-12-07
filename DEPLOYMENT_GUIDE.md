# MethaloxChain Node Deployment Guide (v13.4.1)

Experimental research node. No real value. See LEGAL_DISCLAIMER.md.

## Requirements

- Linux (Ubuntu 22.04 or similar) or macOS
- Rust via rustup, ≥ 1.87 (tested with 1.100.1)
- Open ports: P2P (default 4001/TCP). Keep JSON-RPC (default 9933) on loopback unless it sits behind your own access control.

## Build

```bash
git clone https://github.com/jonnydreamwalker/Methalox_Blockchain.git
cd Methalox_Blockchain
cargo build --release        # binary: target/release/methalox
```

## Keys

```bash
./target/release/methalox keygen ~/methalox/validator_mldsa44.sk   # prints address=<pubkey hex>
```

Generate a validator key on the machine that runs the validator and keep the secret there (mode 600).
Never copy secret files, peer identities or `chain_state*.bin` into the repository.

## Follower node (default)

```bash
export METHALOX_FOUNDER_ADDRESS=<network founder pubkey hex>   # identical on every peer
export METHALOX_NODE_ADDRESS=<any label or your pubkey hex>
export METHALOX_STATE_FILE=$HOME/methalox/chain_state_v11.bin
export METHALOX_PEER_KEY_FILE=$HOME/methalox/peer_identity.ed25519
export METHALOX_PORT=4001
export METHALOX_RPC_PORT=9933
export METHALOX_BOOTNODE=/ip4/<ip>/tcp/4001/p2p/<PeerId>        # optional; mDNS works on a LAN
./target/release/methalox
```

## Producing (validator) node

Production is **off by default**. All three are required:

```bash
export METHALOX_ENABLE_EXPERIMENTAL_POS=1
export METHALOX_VALIDATOR_SECRET_FILE=$HOME/methalox/validator_mldsa44.sk   # chmod 600
export METHALOX_NODE_ADDRESS=<address printed by keygen>
```

and the address must have stake. The founder is staked at genesis. Any other key needs XSX
and then a stake transaction:

```bash
./target/release/methalox stake http://127.0.0.1:9933 $METHALOX_VALIDATOR_SECRET_FILE <address> <amount>
```

## Private domains (optional)

Set `METHALOX_PRIVATE_RPC_TOKEN` (≥ 32 bytes), `METHALOX_PRIVATE_DB_MASTER_KEY_HEX` (64 hex chars),
optionally `METHALOX_PRIVATE_DATA_DIR`, and for each domain
`METHALOX_DOMAIN_HEX_<HEX(domain id)>_AUTHORITY_PUBLIC_KEY_HEX` / `..._SECRET_FILE`.

## Multiple nodes on one machine

Give each process its own `METHALOX_PORT`, `METHALOX_RPC_PORT`, `METHALOX_STATE_FILE` and
`METHALOX_PEER_KEY_FILE`. `scripts/multinode_test.sh` does this automatically with throwaway keys.

## Background run

```bash
nohup ./target/release/methalox > methalox.log 2>&1 &
```

## Notes

- Chain ID `methalox-v11`; genesis and gossip topics derive from `METHALOX_FOUNDER_ADDRESS`.
- 13.4.x accepts v11/v12 state files but uses `METHALOX_POS_V2` eligibility, so it does not
  interoperate with v11.5 producers.

**Last updated**: December 7, 2026
