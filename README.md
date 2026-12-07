# Methalox / XSX — v13.4.1

Experimental hybrid Layer-1 **research** node in Rust: a public XSX chain with ML-DSA-44
signed transactions and blocks, plus private settlement domains (ML-KEM-768 envelopes,
Bulletproofs balance proofs, cross-domain escrow) anchored on the public chain.
Research software only — no real value, not audited. See `LEGAL_DISCLAIMER.md`.

| | |
|---|---|
| Software version | `13.4.1` (`NODE_VERSION`, Cargo `version`) |
| Chain ID | `methalox-v11` (network/consensus identifier, unchanged — see CHANGELOG) |
| Binary | `methalox` (built from `src/main.rs`) |
| Transaction signatures | ML-DSA-44 (FIPS 204) only |
| Block signatures | ML-DSA-44 over the block hash |
| Toolchain | Rust ≥ 1.87 (`rust-version`); built and tested with rustc 1.100.1 |

## Build

```bash
cargo build --release          # 0 errors / 0 warnings
cargo test                     # 44 unit tests
# binary: target/release/methalox   (or $CARGO_TARGET_DIR/release/methalox)
```

`ml-kem` is pinned to `=0.3.4`; that version needs `use ml_kem::KeyExport` for
`to_bytes()`, which is now in the source (13.4.0 did not compile without a manual edit).

## Subcommands

| Command | What it does |
|---|---|
| `methalox keygen [secret_file]` | New ML-DSA-44 keypair; writes the secret (mode 600, default `validator_mldsa44.sk`), prints `address=<1312-byte pubkey hex>` |
| `methalox kem-keygen [secret_file]` | New ML-KEM-768 participant keypair (default `participant_mlkem768.sk`) |
| `methalox loadgen <rpc> <secret_file> <address> [count] [amount]` | Signs and submits `count` self-transfers |
| `methalox transfer <rpc> <secret_file> <from_address> <to_address> <amount>` | Signs and submits one XSX transfer (new in 13.4.1) |
| `methalox stake <rpc> <secret_file> <address> <amount>` | Signs and submits one Stake tx, registering the sender as a validator (new in 13.4.1) |
| `methalox` (no args) | Runs the node |

Keep every secret file on the machine that owns it. The node never accepts secret key bytes over RPC or P2P.

## Environment variables (node)

| Variable | Default | Meaning |
|---|---|---|
| `METHALOX_FOUNDER_ADDRESS` | built-in founder pubkey | Genesis founder. **Must be identical on every peer** (it determines the genesis hash and the gossip topics). |
| `METHALOX_NODE_ADDRESS` | `node_001` | This node's address (full ML-DSA-44 pubkey hex for a producer) |
| `METHALOX_VALIDATOR_SECRET_FILE` | unset → follower | ML-DSA-44 secret for `METHALOX_NODE_ADDRESS`; must be mode 600 and must match the address (probe-signature check) |
| `METHALOX_ENABLE_EXPERIMENTAL_POS` | unset → follower-only | Must be `1` for the node to produce blocks |
| `METHALOX_PORT` | `4001` | libp2p TCP listen port |
| `METHALOX_RPC_PORT` / `METHALOX_RPC_BIND` | `9933` / `127.0.0.1` | JSON-RPC HTTP |
| `METHALOX_BOOTNODE` | unset | `/ip4/<ip>/tcp/<port>/p2p/<PeerId>` (mDNS also discovers LAN peers) |
| `METHALOX_STATE_FILE` | `chain_state_v11.bin` | Chain state (never commit it) |
| `METHALOX_PEER_KEY_FILE` | `peer_identity.ed25519` | libp2p identity (mode 600) |
| `METHALOX_HEARTBEAT_SECS` | `20` | Empty-block interval when the mempool is empty |
| `METHALOX_PRIVATE_RPC_TOKEN` | unset → private RPC disabled | ≥ 32-byte token for `private_domain_*` RPCs |
| `METHALOX_PRIVATE_DB_MASTER_KEY_HEX` | required for private domains | 32-byte hex master key (encryption + MAC keys derived via HKDF) |
| `METHALOX_PRIVATE_DATA_DIR` | `private_domains` | redb private-domain databases |
| `METHALOX_DOMAIN_HEX_<HEXID>_AUTHORITY_PUBLIC_KEY_HEX` / `..._SECRET_FILE` | — | Per-domain ML-DSA-44 authority key |
| `METHALOX_DEFAULT_PRIVATE_DOMAIN` + `METHALOX_DOMAIN_AUTHORITY_PUBLIC_KEY_HEX` / `METHALOX_DOMAIN_AUTHORITY_SECRET_FILE` | — | Single-domain fallback |

A node produces blocks only when **all** of these hold: `METHALOX_ENABLE_EXPERIMENTAL_POS=1`,
a valid `METHALOX_VALIDATOR_SECRET_FILE` matching `METHALOX_NODE_ADDRESS`, and that address has stake.

## 3-node local quickstart (throwaway keys)

```bash
BIN=./target/release/methalox
W=$(mktemp -d /tmp/methalox-demo.XXXX)
ADDR=$($BIN keygen $W/founder.sk | sed -n 's/^address=//p')
common="METHALOX_FOUNDER_ADDRESS=$ADDR METHALOX_HEARTBEAT_SECS=1"

# A: producer
env $common METHALOX_ENABLE_EXPERIMENTAL_POS=1 METHALOX_VALIDATOR_SECRET_FILE=$W/founder.sk \
  METHALOX_NODE_ADDRESS=$ADDR METHALOX_PORT=5011 METHALOX_RPC_PORT=9951 \
  METHALOX_STATE_FILE=$W/A.bin METHALOX_PEER_KEY_FILE=$W/A.key $BIN > $W/A.log 2>&1 &
sleep 2; PEER=$(grep -m1 -o 'Local Peer ID: [A-Za-z0-9]*' $W/A.log | awk '{print $4}')

# B, C: followers
for n in 2 3; do
  env $common METHALOX_BOOTNODE=/ip4/127.0.0.1/tcp/5011/p2p/$PEER METHALOX_PORT=501$n \
    METHALOX_RPC_PORT=995$n METHALOX_STATE_FILE=$W/$n.bin METHALOX_PEER_KEY_FILE=$W/$n.key \
    $BIN > $W/$n.log 2>&1 &
done
sleep 20
for p in 9951 9952 9953; do curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_height","params":[]}' http://127.0.0.1:$p; echo; done
# stop: kill %1 %2 %3 ; then rm -rf $W   (deletes the throwaway keys)
```

Full automated test (3-node lockstep, follower restart, invalid input, 2 producers):
`scripts/multinode_test.sh` — results in `TEST_REPORT.md`.

## JSON-RPC

Public: `health`, `get_status`, `get_height`, `get_balance`, `get_asset_balance`, `get_block`,
`get_private_anchor_status`, `submit_tx` (bincode tx bytes as a JSON number array).
Private (token-gated): `private_domain_*` (open, register participant, transfer, disclosure,
key rotation, escrow prepare/commit/abort/relay, anchor).

## Documents

- `WHITE_PAPER.md` — design as implemented in 13.4.1
- `CHANGELOG.md` — 13.4.0 → 13.4.1
- `TEST_REPORT.md` — real build / unit / multi-node results
- `DEPLOYMENT_GUIDE.md` — running a node
- `LEGAL_DISCLAIMER.md`

`sim_2node.sh` / `sim_3node.sh` are the v11.5-era simulations: they expect the old
`methalox_end_game` binary and do not set `METHALOX_ENABLE_EXPERIMENTAL_POS`, so they do not drive
a 13.4.x node. Use `scripts/multinode_test.sh`.
