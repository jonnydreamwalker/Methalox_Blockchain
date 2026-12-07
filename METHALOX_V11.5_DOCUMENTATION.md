# Methalox / XSX — v11.5.0 Documentation

> **Superseded:** main now carries v13.4.1. See README.md, WHITE_PAPER.md, CHANGELOG.md and TEST_REPORT.md. This file documents v11.5.0 only and is kept for history.

**Status:** Experimental research node  
**Version:** `11.5.0`  
**Chain ID:** `methalox-v11`  
**Repository:** https://github.com/jonnydreamwalker/Methalox_Blockchain  
**Commit (main):** `c68fb84` (v11.5.0 handoff)

> **Disclaimer:** This software is experimental and for research only. It is **not** production-ready, not audited for mainnet use, and must not be used to hold real value without independent security review.

---

## 1. What v11.5 is

A single-binary Rust Layer-1 **research** node with:

| Area | Capability |
|------|------------|
| Consensus research | Stake-weighted eligibility (`METHALOX_POS_V1`), ML-DSA-44 block signatures |
| Networking | libp2p (TCP, Noise, Yamux, Gossipsub, mDNS, Identify, Ping) |
| Persistence | Bincode chain state on disk (`METHALOX_STATE_FILE`) |
| RPC | JSON-RPC HTTP (`health`, `get_status`, `get_height`, `get_balance`, `get_block`, `submit_tx`) |
| Sync | Locator / chain-segment requests, side-branch store, reorg path |
| Tooling | `keygen`, `loadgen`, `sim_2node.sh`, `sim_3node.sh` |

v11.5 focuses on **safer block validation**, **atomic reorg semantics**, and **tx load testing** — not a production mainnet.

---

## 2. Protocol constants

| Constant | Value | Notes |
|----------|-------|--------|
| `NODE_VERSION` | `11.5.0` | Reported in RPC / logs |
| `CHAIN_ID` | `methalox-v11` | Must match on every peer |
| Supply cap | `105_000_000_000` XSX | Fixed floating-cap research model |
| Fee | `10` bps (`TX_FEE_BPS`) | Differential fee / burn research path |
| Base tail reward | `50` | Emission research schedule |
| Max mempool | `5_000` | Drop when full |
| Max txs / block | `64` | One tx per `(from, asset)` per block |
| Max block bytes | `600 KiB` | Under gossip ~1 MiB transmit limit |
| Future time skew | `120 s` | Soft timestamp sanity |
| Empty-block heartbeat | `20 s` default | Override: `METHALOX_HEARTBEAT_SECS` |
| Max reorg depth | `64` | **Ancestor depth from local tip**, not download batch size |

---

## 3. What’s new in v11.5.0

### 3.1 Parent-state transaction validation
- Blocks are validated against the **parent tip state**, not an unrelated live tip.
- `validate_block_txs_on_tip` checks, in order, on a **running clone** of tip balances:
  - `chain_id`
  - ML-DSA signature
  - sequential nonces
  - fees and balances
  - stake amount shape
- Used for tip extension **and** for scratch-chain reorg replay.

### 3.2 Atomic reorg
- Candidate branch is rebuilt in a **scratch** chain via `replay_from_blocks`.
- Live balances, stakes, validators, and mempool are **unchanged** until replay fully succeeds.
- On failure: live state stays; reorg is refused.
- Depth limit applies to **how far back the common ancestor is**, not to how many blocks a fresh node may download during initial tip-extension sync.

### 3.3 Mempool sequential nonces
- Mempool accepts continuous pending nonces (`next_mempool_nonce`).
- Enables burst submission (loadgen) without waiting for every block confirmation.

### 3.4 Load generator
```bash
./target/release/methalox_end_game loadgen \
  <rpc_http> <secret_file> <address_hex> <count> [amount]
```
Example:
```bash
./target/release/methalox_end_game loadgen \
  http://127.0.0.1:9933 ./validator_mldsa44.sk "$ADDR" 20 1
```

### 3.5 Simulations
| Script | Purpose |
|--------|---------|
| `sim_2node.sh` | 1 producer + 1 follower; optional head-start / restart-B catch-up |
| `sim_3node.sh` | 1 producer + 2 followers; PASS if all heights > 0 and within 5 |

Verified lab result (3-node):
```
FINAL A=36 B=36 C=36
Accepted on B: 36   Accepted on C: 36
PASS: 3-node heights within 5 and all progressing
```

---

## 4. Architecture (research grade)

```
┌─────────────┐     gossipsub / locator      ┌─────────────┐
│  Node A     │ ◄──────────────────────────► │  Node B     │
│  producer   │                               │  follower  │
│  ML-DSA sk  │                               │  no sk      │
└──────┬──────┘                               └──────┬──────┘
       │ JSON-RPC                                    │
       ▼                                             ▼
  submit_tx / get_*                            get_height / get_status
```

**Block path (tip extension)**  
1. Receive block  
2. Structural checks (index, prev_hash, hash, signature, size, fees, eligibility)  
3. Full tx validation vs **current tip (parent)**  
4. Apply effects → push block → prune mempool → save state  

**Fork path**  
1. Store non-canonical block in side store  
2. If candidate path is better (height, then lower tip hash)  
3. Check ancestor depth ≤ 64  
4. Replay from genesis path on scratch state (parent-state per block)  
5. Atomic swap only on full success  

---

## 5. Environment variables

| Variable | Default | Meaning |
|----------|---------|---------|
| `METHALOX_NODE_ADDRESS` | `node_001` | ML-DSA public key hex (producer) or label (follower) |
| `METHALOX_FOUNDER_ADDRESS` | built-in hex | Must match across peers for shared genesis |
| `METHALOX_VALIDATOR_SECRET_FILE` | *(unset)* | ML-DSA secret; **required to produce blocks** |
| `METHALOX_STATE_FILE` | `chain_state_v11.bin` | Disk state path |
| `METHALOX_PEER_KEY_FILE` | `peer_identity.ed25519` | libp2p identity |
| `METHALOX_PORT` | `4001` | P2P TCP listen port |
| `METHALOX_RPC_PORT` | `9933` | JSON-RPC HTTP port |
| `METHALOX_BOOTNODE` | *(unset)* | Multiaddr, e.g. `/ip4/127.0.0.1/tcp/4001/p2p/<PeerId>` |
| `METHALOX_HEARTBEAT_SECS` | `20` | Empty-block interval (use `1` in sims) |
| `RUST_LOG` | `info` | Tracing filter |

**Important:** If `METHALOX_VALIDATOR_SECRET_FILE` is missing, the node is a **follower** (height can stay 0 forever if no one else produces).

---

## 6. Build & run

### 6.1 Build
```bash
git clone https://github.com/jonnydreamwalker/Methalox_Blockchain.git
cd Methalox_Blockchain
cargo build --release
```

Binary: `./target/release/methalox_end_game`

### 6.2 Keygen (research founder)
```bash
./target/release/methalox_end_game keygen ./validator_mldsa44.sk
# prints: address=<hex>
```

### 6.3 Single producer node
```bash
export METHALOX_NODE_ADDRESS=<address from keygen>
export METHALOX_FOUNDER_ADDRESS=$METHALOX_NODE_ADDRESS
export METHALOX_VALIDATOR_SECRET_FILE=./validator_mldsa44.sk
export METHALOX_STATE_FILE=./state.bin
export METHALOX_PEER_KEY_FILE=./peer.key
export METHALOX_PORT=4001
export METHALOX_RPC_PORT=9933
./target/release/methalox_end_game
```

### 6.4 Follower node (same founder genesis)
```bash
export METHALOX_FOUNDER_ADDRESS=<same founder address>
export METHALOX_NODE_ADDRESS=follower_1
# do NOT set METHALOX_VALIDATOR_SECRET_FILE
export METHALOX_STATE_FILE=./state_f.bin
export METHALOX_PEER_KEY_FILE=./peer_f.key
export METHALOX_PORT=4002
export METHALOX_RPC_PORT=9934
export METHALOX_BOOTNODE=/ip4/127.0.0.1/tcp/4001/p2p/<producer_peer_id>
./target/release/methalox_end_game
```

### 6.5 Sims
```bash
# 2-node
./sim_2node.sh
HEAD_START=15 RUN_SECS=40 ./sim_2node.sh

# 3-node (1 producer + 2 followers)
MODE=1prod HEAD_START=5 RUN_SECS=40 ./sim_3node.sh
```

---

## 7. JSON-RPC reference

Base URL: `http://127.0.0.1:<METHALOX_RPC_PORT>`  
Content-Type: `application/json`

### `health`
```json
{"jsonrpc":"2.0","id":1,"method":"health","params":[]}
```

### `get_status`
Returns `version`, `chain_id`, `height`, `xsx_circulating`, `supply_cap`, `mempool`, `validators`, `total_stake`.

### `get_height`
```json
{"jsonrpc":"2.0","id":1,"method":"get_height","params":[]}
```

### `get_balance`
```json
{"jsonrpc":"2.0","id":1,"method":"get_balance","params":["<address_hex>"]}
```
Result includes `balance`, `nonce`, `staked` for asset `XSX`.

### `get_block`
```json
{"jsonrpc":"2.0","id":1,"method":"get_block","params":[<index>]}
```

### `submit_tx`
Params: one positional argument — **bincode-serialized** `Transaction` as a JSON array of bytes (see `loadgen`).

---

## 8. Unit tests

```bash
cargo test --release
```

Expected (v11.5): **8 passed** — fee mismatch, forged / unsigned blocks, size gate, duplicate sender, same-nonce double-spend shape, wrong `chain_id`, short validator id.

---

## 9. Maturity assessment (honest)

| Layer | Approx. readiness | Notes |
|-------|-------------------|--------|
| Single-node block production | Research usable | Needs matching founder + secret |
| 2–3 node mesh + catch-up | Lab-proven | mDNS + bootnode; height lockstep in sims |
| Parent-state validation / atomic reorg | Improved in v11.5 | Still research-grade; historical validator sets / production safety incomplete |
| Multi-staker fork convergence | **Not fully automated** | Needs funded stake of second key + 2 producers |
| Security audit / mainnet | **No** | Do not put real funds on this build |

**Rough ladder (unchanged philosophy):**  
prototype node skeleton → solid testnet → production still requires substantial engineering, audits, and ops tooling.

---

## 10. Known gaps (next work)

1. **Automated 2-staker fork test** (3 nodes, 2 eligible producers, equal-height tie-break convergence).  
2. Historical stake / validator set at each height for deep reorgs.  
3. Stronger locator DoS limits and peer scoring.  
4. Equivocation evidence remains **log-only** (no ban yet — intentional under partition).  
5. Wallet UX, explorer, monitoring.  
6. Formal security audit before any real value.

---

## 11. File map

```
Methalox_Blockchain/
├── Cargo.toml              # package 11.5.0
├── Cargo.lock
├── src/main.rs             # full node (NODE_VERSION 11.5.0)
├── sim_2node.sh            # 2-node simulation
├── sim_3node.sh            # 3-node simulation
├── README.md
├── LEGAL_DISCLAIMER.md
├── LICENSE-AGPL.md / LICENSE-APACHE.md
├── WHITE_PAPER.md
└── DEPLOYMENT_GUIDE.md
```

Local artifact copies (sandbox):
- `/workspace/artifacts/Methalox_XSX_v11.5.zip`
- `/workspace/artifacts/methalox_v11.5_single_file.rs`
- `/workspace/artifacts/METHALOX_V11.5_DOCUMENTATION.md` *(this file)*

---

## 12. Version history (recent)

| Version | Highlights |
|---------|------------|
| **11.5.0** | Parent-state tx validation, atomic reorg clarity, sequential mempool nonces, `loadgen`, `sim_3node.sh` |
| 11.4.x | Heartbeat override, locator sync, side-branch store, expanded tests |
| 11.3.x | Short validator IDs, tx `chain_id`, genesis topics, empty-block throttle |
| 11.x line | ML-DSA signed blocks, disk state, gossip mesh, JSON-RPC |

---

*Document generated for Methalox / XSX v11.5.0 research handoff. Experimental only.*
