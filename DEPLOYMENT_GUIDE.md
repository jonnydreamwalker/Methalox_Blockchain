# MethaloxChain Node Deployment Guide (v13.5.1)

Experimental research node. No real value. See LEGAL_DISCLAIMER.md in the repository.

## Requirements

- Linux (Ubuntu 22.04 or similar) or macOS
- Rust via rustup, ≥ 1.87 (tested with 1.100.1)
- Open ports: P2P (default 4001/TCP). Keep JSON-RPC (default 9933) on loopback unless it sits behind your own access control.

## Build

```bash
cargo build --release        # binary: target/release/methalox
cargo test                   # 70 unit tests
```

## Founder key (13.5.1)

The built-in founder is the owner's ML-DSA-44 public key (starts `f37c28bf3e3f4343`), whose v13.5 account address is `a36b07140ea2f0c4ba51a38f7857cdc15f9babea4f54dd8a6610eea0756cf782`. 13.5.1 replaces the wrong built-in key that 13.4.1 and 13.5.0 shipped. The default genesis hash is `1caf0800a4644a471f739aaddbbd7c3c298b2d60c6d58b6a1380af9480930ba5` (genesis fingerprint `1caf0800`). A state file written by a node with a different founder (including a 13.5.0 node on the default founder) is refused at startup with "saved founder key … does not match the configured founder" and is not modified. Start 13.5.1 with a fresh state file.

## This is a new network

13.5.1 runs chain `methalox-v13`. It will not load a v11 / v12 / 13.4 `chain_state*.bin`
(the node stops with an explicit error and does not modify the file) and it will not talk to
v11.5 or 13.4 nodes. Start 13.5 nodes with a fresh `METHALOX_STATE_FILE` (default
`chain_state_v13.bin`). Keep old state files for the old network; do not delete them for this.

## Accounts

```bash
./target/release/methalox keygen mldsa44   ~/methalox/acct        # default, quantum-safe
./target/release/methalox keygen dual      ~/methalox/card-acct <card_pubkey_hex>   # card + ML-DSA-44
./target/release/methalox keygen secp256k1 ~/methalox/card-only <card_pubkey_hex>   # NOT quantum-safe
./target/release/methalox account-info ~/methalox/acct
```

`keygen` writes `account.pub` and the ML-DSA-44 secret `mldsa44.sk` (mode 600, directory mode 700)
and prints the `address=` (64 hex chars) used for transfers and balances. Without a card public key,
the secp256k1 / dual modes create a software `secp256k1.sk` that is **for tests only**.
Never copy secret files, peer identities or `chain_state*.bin` into the repository.

## Follower node (default)

```bash
export METHALOX_FOUNDER_ADDRESS=<founder ML-DSA-44 public key hex>   # identical on every peer; default: the built-in owner founder key (f37c28bf3e3f4343…)
export METHALOX_STATE_FILE=$HOME/methalox/chain_state_v13.bin
export METHALOX_PEER_KEY_FILE=$HOME/methalox/peer_identity.ed25519
export METHALOX_PORT=4001
export METHALOX_RPC_PORT=9933
export METHALOX_BOOTNODE=/ip4/<ip>/tcp/4001/p2p/<PeerId>        # optional; mDNS works on a LAN
./target/release/methalox
```

## Producing (validator) node

Validators must be **ML-DSA-44** accounts. Production is off by default; all three are required:

```bash
export METHALOX_ENABLE_EXPERIMENTAL_POS=1
export METHALOX_VALIDATOR_SECRET_FILE=$HOME/methalox/acct/mldsa44.sk     # chmod 600
export METHALOX_NODE_ADDRESS=<mldsa44_public_key printed by keygen>
```

and the account must have stake. The founder is staked at genesis. Any other ML-DSA-44 account
needs XSX and then:

```bash
./target/release/methalox stake http://127.0.0.1:9933 $HOME/methalox/acct <amount>
```

## Sending from a hardware card account

```bash
methalox prepare-tx http://127.0.0.1:9933 ~/methalox/card-acct <to_address> <amount> tx.hex   # prints secp256k1_digest
# card: raw ECDSA over the 32-byte digest, low-S, compact r||s (64 bytes hex)
methalox submit-tx  http://127.0.0.1:9933 ~/methalox/card-acct tx.hex <signature_hex>
```

## Private domains (optional)

Set `METHALOX_PRIVATE_RPC_TOKEN` (≥ 32 bytes), `METHALOX_PRIVATE_DB_MASTER_KEY_HEX` (64 hex chars),
optionally `METHALOX_PRIVATE_DATA_DIR`, and for each domain
`METHALOX_DOMAIN_HEX_<HEX(domain id)>_AUTHORITY_PUBLIC_KEY_HEX` / `..._SECRET_FILE`.
Anchors are signed by the node's ML-DSA-44 validator key, so a node that should anchor needs
`METHALOX_VALIDATOR_SECRET_FILE`. Participants sign transfer payloads with
`methalox private-sign <participant mldsa44.sk> <payload_hex>`.

## Multiple nodes on one machine

Give each process its own `METHALOX_PORT`, `METHALOX_RPC_PORT`, `METHALOX_STATE_FILE`,
`METHALOX_PEER_KEY_FILE` and `METHALOX_PRIVATE_DATA_DIR`. `scripts/multinode_test.sh` does this
automatically with throwaway keys in `/tmp` that it deletes on exit.

## Background run

```bash
nohup ./target/release/methalox > methalox.log 2>&1 &
```

**Last updated**: December 12, 2026
