# Methalox / XSX — v13.5.1

Experimental hybrid Layer-1 **research** node in Rust: a public XSX chain with selectable
per-account signing modes (ML-DSA-44 by default) and ML-DSA-44 signed blocks, plus private
settlement domains (ML-KEM-768 envelopes, Bulletproofs balance proofs, cross-domain escrow)
anchored on the public chain. Research software only — no real value, not audited
(see `LEGAL_DISCLAIMER.md` in the repository).

**Consensus note:** Eligibility is a deterministic stake-weighted lottery (SHA-256), **not** a VRF.
There is no BFT finality or slashing in this release. Network transport is classical (Ed25519 + Noise).
See `WHITE_PAPER.md` for the exact status.

| | |
|---|---|
| Software version | `13.5.1` (`NODE_VERSION`, Cargo `version`) |
| Chain ID | `methalox-v13` (**new network** — v11.5 / v13.4 nodes and state files are rejected) |
| Binary | `methalox` (built from `src/main.rs`) |
| Account signing modes | `0x01` ML-DSA-44 (default) · `0x02` secp256k1 hardware card (**not quantum-safe**) · `0x03` dual (both required) |
| Validator / block signatures | ML-DSA-44 only |
| Toolchain | Rust ≥ 1.87 (`rust-version`); built and tested with rustc 1.100.1 |

## Signing modes at a glance

| Mode | `keygen` name | Quantum-safe? | Use |
|---|---|---|---|
| ML-DSA-44 | `mldsa44` | Yes (FIPS 204) | Default. Required for validators and staking. |
| secp256k1 | `secp256k1` | **No.** A large quantum computer can forge these signatures and spend the funds. | Hardware card only, for users who accept that risk. |
| Dual | `dual` | Yes, as long as ML-DSA-44 holds — **both** signatures are required, so forging one is not enough | Hardware card plus a post-quantum key. |

Details (tag bytes, lengths, address, signing bytes) are in `WHITE_PAPER.md` §2.

## Build

```bash
cargo build --release          # 0 errors / 0 warnings
cargo test                     # 70 unit tests (+1 ignored benchmark)
cargo test --release -- --ignored bench_ --nocapture --test-threads=1   # signature-verify benchmark
# binary: target/release/methalox   (or $CARGO_TARGET_DIR/release/methalox)
```

## Subcommands

| Command | What it does |
|---|---|
| `methalox keygen <mldsa44\|secp256k1\|dual> <account_dir> [card_pubkey_hex]` | New account. Writes `account.pub` (tagged public key hex), `mldsa44.sk` (ML-DSA modes) and — only without a card key — a software `secp256k1.sk` that is **for tests only**. Prints `address=`, `mldsa44_public_key=`, `secp256k1_public_key=`, `quantum_safe=`. Refuses to overwrite. |
| `methalox account-info <account_dir>` | Mode, address, public keys, which secrets are present |
| `methalox transfer <rpc> <account_dir> <to_address> <amount>` | Sign with the local keys and submit one XSX transfer |
| `methalox stake <rpc> <account_dir> <amount>` | Stake (ML-DSA-44 accounts only) |
| `methalox loadgen <rpc> <account_dir> [count] [amount] [max_secs]` | Back-to-back self-transfers; prints accepted TPS and average tx size |
| `methalox prepare-tx <rpc> <account_dir> <to> <amount> <tx_file>` | Hardware card flow step 1: write the unsigned tx and print `secp256k1_digest` |
| `methalox submit-tx <rpc> <account_dir> <tx_file> [secp_signature_hex]` | Step 2: add the card's 64-byte signature (and the local ML-DSA signature for dual), verify, submit |
| `methalox card-sign-test <secp256k1.sk> <digest_hex>` | **Test-only** stand-in for a card |
| `methalox private-sign <participant_mldsa44.sk> <payload_hex>` | Sign a private-domain transfer payload (refuses anything else) |
| `methalox kem-keygen [secret_file]` | New ML-KEM-768 participant keypair |
| `methalox` (no args) | Runs the node |

The node never accepts secret key bytes over RPC or P2P.

## Hardware card flow (secp256k1 / dual)

1. Read the card's 33-byte **compressed** secp256k1 public key (hex, starts `02`/`03`) and create
   the account with it: `methalox keygen dual ~/acct 02ab…` — no secp256k1 secret is written.
2. `methalox prepare-tx http://127.0.0.1:9933 ~/acct <to> <amount> tx.hex` prints `secp256k1_digest`.
3. Have the card sign that 32-byte digest as raw ECDSA (no further hashing), return compact
   `r‖s` (64 bytes) with low-S. A high-S signature is rejected, not normalized.
4. `methalox submit-tx http://127.0.0.1:9933 ~/acct tx.hex <64-byte signature hex>`.

## Environment variables (node)

| Variable | Default | Meaning |
|---|---|---|
| `METHALOX_FOUNDER_ADDRESS` | built-in founder pubkey | Founder's **ML-DSA-44 public key hex** (name kept for compatibility). The built-in founder is the owner's ML-DSA-44 public key (starts `f37c28bf3e3f4343`), whose v13.5 account address is `a36b07140ea2f0c4ba51a38f7857cdc15f9babea4f54dd8a6610eea0756cf782`. 13.5.1 replaces the wrong built-in key that 13.4.1 and 13.5.0 shipped. A saved state file written for a different founder is refused at startup and left untouched. Must be identical on every peer (genesis hash + gossip topics). |
| `METHALOX_NODE_ADDRESS` | `node_001` | This node's **ML-DSA-44 public key hex** for a producer (the `mldsa44_public_key=` line of `keygen`) |
| `METHALOX_VALIDATOR_SECRET_FILE` | unset → follower | `<account_dir>/mldsa44.sk`; mode 600; must match `METHALOX_NODE_ADDRESS` |
| `METHALOX_ENABLE_EXPERIMENTAL_POS` | unset → follower-only | Must be `1` to produce blocks |
| `METHALOX_PORT` | `4001` | libp2p TCP listen port |
| `METHALOX_RPC_PORT` / `METHALOX_RPC_BIND` | `9933` / `127.0.0.1` | JSON-RPC HTTP |
| `METHALOX_BOOTNODE` | unset | `/ip4/<ip>/tcp/<port>/p2p/<PeerId>` |
| `METHALOX_STATE_FILE` | `chain_state_v13.bin` | Chain state (never commit it) |
| `METHALOX_PEER_KEY_FILE` | `peer_identity.ed25519` | libp2p identity (mode 600) |
| `METHALOX_HEARTBEAT_SECS` | `20` | Empty-block interval |
| `METHALOX_PRIVATE_RPC_TOKEN` | unset → private RPC off | ≥ 32-byte token for `private_domain_*` |
| `METHALOX_PRIVATE_DB_MASTER_KEY_HEX` | required for private domains | 32-byte hex master key |
| `METHALOX_PRIVATE_DATA_DIR` | `private_domains` | Encrypted redb domain databases |
| `METHALOX_DOMAIN_HEX_<HEXID>_AUTHORITY_PUBLIC_KEY_HEX` / `..._SECRET_FILE` | — | Per-domain ML-DSA-44 authority key |

## 3-node local quickstart (throwaway keys)

```bash
BIN=./target/release/methalox
W=$(mktemp -d /tmp/methalox-demo.XXXX)
PK=$($BIN keygen mldsa44 $W/founder | sed -n 's/^mldsa44_public_key=//p')
common="METHALOX_FOUNDER_ADDRESS=$PK METHALOX_HEARTBEAT_SECS=1"
env $common METHALOX_ENABLE_EXPERIMENTAL_POS=1 METHALOX_VALIDATOR_SECRET_FILE=$W/founder/mldsa44.sk \
  METHALOX_NODE_ADDRESS=$PK METHALOX_PORT=5011 METHALOX_RPC_PORT=9951 \
  METHALOX_STATE_FILE=$W/A.bin METHALOX_PEER_KEY_FILE=$W/A.key $BIN > $W/A.log 2>&1 &
sleep 2; PEER=$(grep -m1 -o 'Local Peer ID: [A-Za-z0-9]*' $W/A.log | awk '{print $4}')
for n in 2 3; do
  env $common METHALOX_BOOTNODE=/ip4/127.0.0.1/tcp/5011/p2p/$PEER METHALOX_PORT=501$n \
    METHALOX_RPC_PORT=995$n METHALOX_STATE_FILE=$W/$n.bin METHALOX_PEER_KEY_FILE=$W/$n.key \
    $BIN > $W/$n.log 2>&1 &
done
# stop: kill %1 %2 %3 ; then rm -rf $W   (deletes the throwaway keys)
```

Full automated test (lockstep, all three signing modes incl. the card flow, throughput,
restart catch-up, invalid input, private-domain anchor, two producers): `scripts/multinode_test.sh`.
Results: `TEST_REPORT.md`.

## JSON-RPC

Public: `health`, `get_status`, `get_height`, `get_balance` (by **address**), `get_asset_balance`,
`get_block`, `get_block_size` (new), `get_private_anchor_status`, `submit_tx` (bincode tx bytes as a
JSON number array). Private (token-gated): `private_domain_*`.

## Documents

- `WHITE_PAPER.md` — design as implemented in 13.5.1, including the signing-mode security statements
- `CHANGELOG.md` — 13.5.0 → 13.5.1 (and earlier)
- `TEST_REPORT.md` — real build / unit / multi-node / throughput results
- `DEPLOYMENT_GUIDE.md` — running a node and creating accounts

## License

MethaloxChain is licensed under the Business Source License 1.1 (BUSL-1.1); see [LICENSE](LICENSE). Copyright (c) 2026 Jonathan B. Roberts. All rights reserved. Reading, review, security auditing, testing, research and non-production test networks are allowed; any production use, including running a node or validator on a live network or offering it as a service, needs a separate written agreement with the licensor. Four years after each version is first publicly released, that version becomes available under the Apache License, Version 2.0. Third-party crates keep their own licenses; see [NOTICE](NOTICE).
