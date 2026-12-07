# MethaloxChain Technical White Paper

## Version 13.4.1 (Hybrid public chain + private settlement domains)
**Date**: December 7, 2026
**Author**: Jonny DreamWalker
**Node release**: `13.4.1` · **Chain ID**: `methalox-v11`

## Abstract

MethaloxChain is an experimental Layer-1 research node written in Rust, with XSX as the native
asset. Version 13.4.x is a *hybrid* design: a public chain whose transactions and blocks are
signed with ML-DSA-44 (NIST FIPS 204), plus private settlement domains in which balances are
hidden behind Pedersen commitments and Bulletproofs, transfer details are delivered to parties
through ML-KEM-768 (FIPS 203) key encapsulation with XChaCha20-Poly1305, and each private
settlement is recorded on the public chain as an amount-free anchor transaction.
This document describes what the 13.4.1 code actually implements. It is research software,
not audited, and carries no real value.

## 1. System architecture

One binary, `methalox` (single source file `src/main.rs`):

- Public chain: block production/validation, mempool, multi-asset balances, XSX stake.
- libp2p networking: TCP + Noise + Yamux, Gossipsub (blocks, transactions, sync), mDNS,
  Identify, Ping, and a request-response (CBOR) channel for private escrow receipts.
- JSON-RPC over HTTP (loopback by default).
- Persistence: bincode chain state (`METHALOX_STATE_FILE`, written atomically via a temp file);
  private domains in encrypted redb databases.
- Client subcommands: `keygen`, `kem-keygen`, `loadgen`, `transfer`, `stake`.

## 2. Cryptography

| Use | Algorithm |
|---|---|
| Transaction signatures | ML-DSA-44 detached signature over `bincode(tx)` with an empty `signature` field. The tx's `chain_id` is inside the signed bytes, so a tx signed for another chain fails verification. |
| Block signatures | ML-DSA-44 over the block hash (hex string bytes) by the producing validator |
| Addresses | Hex of the 1312-byte ML-DSA-44 public key; validator IDs are `sha256(pubkey)` hex |
| Hashing / eligibility | SHA-256 |
| Private envelopes | ML-KEM-768 encapsulation per recipient + HKDF-SHA256 + XChaCha20-Poly1305 |
| Private amounts | Pedersen commitments (Ristretto) + aggregated Bulletproofs range proofs (8-way) |
| Private DB at rest | XChaCha20-Poly1305 + HMAC; keys derived by HKDF from `METHALOX_PRIVATE_DB_MASTER_KEY_HEX`, which is never written to the DB |
| Peer identity / transport | Ed25519 libp2p identity, Noise transport (classical; not post-quantum) |

**secp256k1 is not present in 13.4.x.** The node accepts only ML-DSA-44 transaction
signatures; the dual-signature (secp256k1 hardware wallet) path described in white paper
v1.3 for the v11-era node is not part of this code line.

### Transaction format (consensus-critical field order)

`from, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset, chain_id`

`kind` is `Transfer`, `Stake { amount, vrf_pubkey }` or `AnchorPrivate { anchor }`.
The sender's public key is carried in `from` (there is no separate `public_key` field in this
line). A unit test (`transaction_field_order_is_frozen`) fails if the order changes, because
reordering fields changes the signed bytes.

## 3. Consensus (as implemented)

- **Validators** are registered by a `Stake` transaction (debit must equal the staked amount);
  the founder's validator ID is staked 10,000,000 XSX at genesis.
- **Eligibility**: for parent hash *p*, validator ID *v* and round *r*,
  `SHA-256("METHALOX_POS_V2" ‖ p ‖ v ‖ r)`; the first 16 bytes as a u128 must be below
  `u128::MAX · stake / total_stake`. Round `r = (block_ts − parent_ts) / 10 s`, so eligibility
  is re-drawn every 10 seconds after the parent for liveness. Several validators can be eligible
  in the same round. This is a deterministic stake-weighted lottery, **not** a VRF: the
  `vrf_proof` / `vrf_output` block fields exist but are empty and unchecked.
- **Production**: when the node is eligible and either the mempool has transactions or the
  empty-block heartbeat (`METHALOX_HEARTBEAT_SECS`, default 20 s) has elapsed. At most 64 txs
  and 600 KiB per block; one tx per (sender, asset) per block.
- **Block validity**: correct index and parent, recomputed hash, valid ML-DSA-44 signature by a
  registered validator, eligibility for its round, timestamp not more than 120 s ahead of local
  time nor more than 120 s behind the parent, fee map equal to the recomputed fees, every tx valid
  against the running parent state (chain ID, signature, sequential nonce, balance, stake shape),
  and no overflow in fees / rewards.
- **Fork choice**: the longer chain wins; on equal length, the lexicographically lower tip hash.
  Non-extending blocks are held in a side store (within ±64 heights, ≤ 64 per validator); a
  reorg is taken only if the common ancestor is at most 64 blocks below the local tip, and only
  after the whole candidate branch replays successfully on a scratch copy (atomic).
- **Equivocation**: two different blocks at the same height by the same validator are logged as
  evidence. There is no slashing and no finality gadget (no BFT finality).
- **Experimental PoS gate**: block production is off by default. A node produces only with
  `METHALOX_ENABLE_EXPERIMENTAL_POS=1`, a validator secret matching `METHALOX_NODE_ADDRESS`, and
  stake. Without the flag the node logs "Follower-only mode" and only validates and relays.

### Chain ID and compatibility

`CHAIN_ID = "methalox-v11"` is the network identifier, not the software version. It is bound into
every signed transaction, checked on state load, and the gossip topics are
`methalox-{blocks,txs,sync}-v11-<genesis_fp>`, where `genesis_fp` derives from the founder
address. 13.4.x reads v11 (format 11) and v12 (format 12, adds the private-anchor index) state
files. Note: 13.4.x uses the `METHALOX_POS_V2` eligibility domain (with rounds); v11.5 used
`METHALOX_POS_V1`, so 13.4.x and v11.5 nodes do not accept each other's blocks even though the
chain ID is the same.

## 4. Private settlement domains

- A domain keeps participant balances privately in an encrypted redb database, with an ML-DSA-44
  *domain authority* key loaded from local files (never over RPC/P2P).
- Participants register an ML-DSA-44 signing key and an ML-KEM-768 encapsulation key; both can
  be rotated (signing rotation needs the current key) and KEM keys can be revoked.
- A private transfer is signed by the sender; it carries Pedersen commitments with an aggregated
  Bulletproofs proof of non-negative balances, and per-recipient ML-KEM envelopes for the
  recipient and any disclosure recipients named in the signed payload (e.g. an auditor).
  Wrong keys cannot decrypt; failed transfers do not change balances or nonces.
- **Public anchor**: a zero-amount `AnchorPrivate` tx (asset `PRIVATE_ANCHOR`) records a
  domain's settlement on the public chain, once per (domain, transaction ID), with no public amount.
- **Cross-domain escrow**: sender-authorized lock → signed receipts relayed peer-to-peer
  (`/methalox/escrow-relay/1`) → commit/finalize, or abort/release with destination
  acknowledgment; replays are idempotent.
- Private RPCs require `METHALOX_PRIVATE_RPC_TOKEN` (≥ 32 bytes); without it they are disabled.

## 5. Tokenomics

- Supply cap 105,000,000,000 XSX; genesis allocation 21,000,000,000 XSX to the founder.
- Fee 10 bps of the amount (Stake and anchor txs pay 0). Per asset, half (rounded down) goes to
  the block producer and the rest is the founder rake; on XSX 1 % of the rake is burned (integer
  division) and removed from circulating supply.
- Tail emission per block: 50 XSX + (cap − circulating) / 10,000,000, capped at the remaining
  shortfall, paid pro-rata to stake to each validator's spendable address.

## 6. Networking and RPC

- Peers must share `METHALOX_FOUNDER_ADDRESS` (same genesis → same topics).
- `METHALOX_BOOTNODE` dials a known peer; mDNS discovers LAN peers. Sync uses locator requests.
- Public RPC: `health`, `get_status`, `get_height`, `get_balance`, `get_asset_balance`,
  `get_block`, `get_private_anchor_status`, `submit_tx`. Private: `private_domain_*`.

## 7. Status and test evidence (13.4.1, December 7, 2026)

- `cargo build --release` and `cargo test`: 0 errors, 0 warnings; 44/44 unit tests pass.
- Local multi-node run (`scripts/multinode_test.sh`): 3 nodes stayed in exact lockstep, a
  restarted follower caught up, malformed / unfunded / wrong-key transactions were rejected, and
  two staked validators produced on one chain with no permanent fork. Numbers in `TEST_REPORT.md`.

### Known limits

Not production consensus: no VRF, no BFT finality, no slashing; 10 s rounds give slow and
uneven liveness with few validators; libp2p transport is classical (Ed25519/Noise);
timestamps are only loosely checked; there has been no external audit and no adversarial
network test beyond the local checks above.

## IMPORTANT LEGAL DISCLAIMER

MethaloxChain is experimental software provided “as is” for research and education only. It is
not a security, investment product, or financial instrument. No returns, dividends, or economic
benefits are promised. Users are solely responsible for legal compliance. Full disclaimer is in
LEGAL_DISCLAIMER.md.

**Last updated**: December 7, 2026
