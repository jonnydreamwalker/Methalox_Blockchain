# MethaloxChain Technical White Paper

## Version 13.5.1 (Hybrid public chain + private settlement domains + selectable signing modes)
**Date**: December 13, 2026  
**Author**: Jonny DreamWalker  
**Node release**: `13.5.1` · **Chain ID**: `methalox-v13`

## Abstract

MethaloxChain is an experimental Layer-1 research node written in Rust, with XSX as the native asset. Version 13.5.1 implements a hybrid design: a public chain plus private settlement domains whose settlements are anchored on the public chain as amount-free transactions. It adds selectable signing modes per account (ML-DSA-44 by default, secp256k1 hardware-card, or dual). Validators and blocks remain ML-DSA-44 only. This is a new network (`methalox-v13`). The document describes exactly what the 13.5.1 code implements. It is research software, not audited, and carries no real value.

**Important status notes (as of 13.5.1):**
- Consensus is a deterministic stake-weighted lottery, **not** a VRF.
- There is no BFT finality and no slashing.
- Account and private-payload cryptography includes post-quantum components (ML-DSA-44, ML-KEM-768). Network transport remains classical (Ed25519 + Noise).
- Seven-lamp Spiritgraph, 6-of-7 distributed key generation, audio/image shards, Logos BFT, and Crown Lock are design goals not present in this release.

## 1. System architecture

One binary, `methalox` (single source file `src/main.rs`):

- Public chain: block production/validation, mempool, multi-asset balances, XSX stake.
- Accounts: tagged public keys for three signing modes; addresses are hashes of the tagged key.
- libp2p networking: TCP + Noise + Yamux, Gossipsub (blocks, transactions, sync), mDNS, Identify, Ping, and a request-response (CBOR) channel for private escrow receipts.
- JSON-RPC over HTTP (loopback by default).
- Persistence: chain state file with a magic header (`METHALOX-STATE-V13\0`, written atomically via a temp file); private domains in encrypted redb databases.
- Client subcommands: `keygen`, `account-info`, `transfer`, `stake`, `loadgen`, `prepare-tx`, `submit-tx`, `card-sign-test` (test only), `private-sign`, `kem-keygen`.

## 2. Cryptography

| Use | Algorithm |
|---|---|
| Account signatures | Per account mode: ML-DSA-44, secp256k1 ECDSA (low-S), or both (§2.1) |
| Block signatures | ML-DSA-44 over `"METHALOX-BLOCK-SIG-V13\0" ‖ u64le(len) ‖ chain_id ‖ block_hash` |
| Block hash | SHA-256 over `"METHALOX-BLOCK-HASH-V13\0" ‖ u64le(len) ‖ chain_id ‖ bincode(header without hash/signature)` |
| Addresses | `hex(SHA-256("METHALOX-ADDR-V13\0" ‖ tagged_public_key))` — 64 hex characters |
| Hashing / eligibility | SHA-256 |
| Private envelopes | ML-KEM-768 per recipient + HKDF-SHA256 + XChaCha20-Poly1305 |
| Private amounts | Pedersen commitments (Ristretto) + aggregated Bulletproofs range proofs |
| Private request signatures | ML-DSA-44 (participant keys) |
| Private DB at rest | XChaCha20-Poly1305 + HMAC; keys derived by HKDF from `METHALOX_PRIVATE_DB_MASTER_KEY_HEX` |
| Peer identity / transport | Ed25519 libp2p identity, Noise transport (**classical; not post-quantum**) |

### 2.1 Signing modes

Every transaction carries a **tagged** `public_key` and a **tagged** `signature`. The first byte selects the mode; the remaining length is fixed per mode.

| Tag | Mode | `public_key` | `signature` |
|---|---|---|---|
| `0x01` | ML-DSA-44 | `0x01 ‖ ML-DSA-44 pk (1312)` = **1313 B** | `0x01 ‖ ML-DSA-44 sig (2420)` = **2421 B** |
| `0x02` | secp256k1 | `0x02 ‖ compressed pk (33)` = **34 B** | `0x02 ‖ compact r‖s (64)` = **65 B** |
| `0x03` | Dual | `0x03 ‖ ML-DSA pk (1312) ‖ secp pk (33)` = **1346 B** | `0x03 ‖ ML-DSA sig (2420) ‖ secp sig (64)` = **2485 B** |

Strictness rules (each one has a unit test):

- Unknown tags, wrong lengths, trailing bytes and missing tags are rejected.
- The signature tag must equal the public-key tag (no mode confusion).
- secp256k1 public keys must be 33-byte compressed (`02`/`03` prefix) and on the curve.
- secp256k1 signatures must be 64-byte compact and **low-S**; a high-S signature is rejected rather than normalized, so a signature has exactly one valid encoding (no malleability).
- Dual: both parts are verified and **both** must be valid; a dual signature with only one part, or with one part replaced, is rejected.
- `from` must equal the address derived from the tagged `public_key`. The address commits to the mode and to every key in it, so the same keys in a different mode are a different account, and one half of a dual key cannot spend the dual account.

**Signing bytes** (what every signature covers):

```
signing_bytes = "METHALOX-TX-V13\0" ‖ u64le(len(chain_id)) ‖ chain_id ‖ bincode(tx with signature = [])
ML-DSA-44 part:  ML-DSA-44.Sign(sk, signing_bytes)
secp256k1 part:  ECDSA-secp256k1(sk, SHA-256("METHALOX-TX-SECP256K1-V13\0" ‖ signing_bytes)), low-S, compact r‖s
```

The chain ID is bound in the signing domain, not stored in the transaction, so a transaction signed for any other chain ID (or with the 13.4 encoding) fails verification on `methalox-v13`. In dual mode both parts sign the same signing bytes.

**Hardware cards.** A card supplies its 33-byte compressed public key once, at `keygen` (`methalox keygen secp256k1|dual <dir> <card_pubkey_hex>`); no secp256k1 secret is written to disk. For each transaction, `prepare-tx` prints the 32-byte `secp256k1_digest`; the card signs that digest directly (raw ECDSA, no further hashing) and returns compact `r‖s` with low-S, which `submit-tx` attaches (with the local ML-DSA-44 signature in dual mode), verifies, and submits. `keygen` without a card key generates the secp256k1 key in software — **for tests only**.

### 2.2 Security statement per mode

- **ML-DSA-44 (0x01, default).** Security rests on ML-DSA-44 (FIPS 204, NIST category 2), believed to resist attacks by classical and quantum computers. This is the recommended mode and the only mode allowed to stake or validate.
- **secp256k1 (0x02).** **Not quantum-safe.** Security rests on the elliptic-curve discrete logarithm problem, which Shor's algorithm breaks on a sufficiently large quantum computer. The account's public key is published with its first transaction, so from then on such a computer could derive the private key and spend the funds. This mode exists only so a secp256k1 hardware card can be used on its own by users who knowingly accept that risk.
- **Dual (0x03).** Both signatures are required, so an attacker must forge **both**. Against a quantum attacker the account is as strong as ML-DSA-44; against a flaw in ML-DSA-44 it is as strong as secp256k1; the card adds a hardware factor. It is never weaker than ML-DSA-44 alone, because the ML-DSA-44 signature is always required.

None of the modes weaken the post-quantum primitives: ML-DSA-44, ML-KEM-768 and the private-domain cryptography are unchanged from 13.4, and validator and block signing stay ML-DSA-44 only.

### 2.3 Transaction format (consensus-critical field order)

`from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset`

`from` is the 64-hex address; `public_key` is the tagged key; `kind` is `Transfer`, `Stake { amount, vrf_pubkey }` or `AnchorPrivate { anchor }`. There is no `chain_id` field. The unit test `transaction_field_order_is_frozen` checks the order, the field count, and the bincode layout, because reordering fields changes the signed bytes.

## 3. Consensus (as implemented)

- **Validators** must be ML-DSA-44 (0x01) accounts. A `Stake` from a secp256k1 or dual account is rejected. The validator ID equals the account address, so fees and tail rewards are paid to a spendable account. The founder is staked 10,000,000 XSX at genesis.
- **Eligibility**: `SHA-256("METHALOX_POS_V2" ‖ parent_hash ‖ validator_id ‖ round)`; the first 16 bytes as a u128 must be below `u128::MAX · stake / total_stake`; round = (block_ts − parent_ts) / 10 s. This is a **deterministic stake-weighted lottery, not a VRF**.
- **Production**: when eligible and either the mempool has transactions or the heartbeat (`METHALOX_HEARTBEAT_SECS`, default 20 seconds) elapsed. At most 64 txs and 600 KiB per block; one tx per (sender, asset) per block, carrying exactly the next nonce. 13.5 fixes block assembly so that a sender's later-nonce transactions stay in the mempool for later blocks instead of being dropped.
- **Block validity**: index and parent, recomputed domain-separated hash, ML-DSA-44 signature by a registered validator over the domain-separated hash, eligibility, timestamp bounds, recomputed fees, every tx valid against the running parent state.
- **Fork choice**: longer chain; tie → lower tip hash. Side store and atomic reorg up to 64 blocks.
- **Equivocation** is detected and logged; there is **no slashing and no BFT finality**.
- **Experimental PoS gate**: production needs `METHALOX_ENABLE_EXPERIMENTAL_POS=1`, a validator secret matching `METHALOX_NODE_ADDRESS`, and stake.

### 3.1 Chain ID and compatibility

`CHAIN_ID = "methalox-v13"`. It is bound into the transaction signing domain, the block-hash and block-signature domains, and the state file; gossip topics are `methalox-{blocks,txs,sync}-v13-<genesis_fp>`. A state file without the `METHALOX-STATE-V13\0` magic (all v11 / v12 / 13.4 files) is refused with an explicit error and left untouched; a file with the magic but a wrong chain ID or format version is refused too. v11.5 and 13.4 nodes cannot exchange blocks or transactions with 13.5 nodes. Moving balances from an older network would need an explicit, separately designed migration; 13.5 does not do one.

## 4. Private settlement domains

Unchanged in design from 13.4: encrypted per-domain ledgers, ML-DSA-44 participant signing keys, ML-KEM-768 envelopes, Bulletproofs balance proofs, cross-domain escrow, token-gated RPC. The **public anchor** is a zero-amount `AnchorPrivate` transaction (asset `PRIVATE_ANCHOR`) signed by the node's ML-DSA-44 account under the new signing domain and field order; it is recorded once per (domain, transaction ID), with no public amount. 13.5 adds `methalox private-sign`, which signs only canonical private-transfer payloads and refuses public transaction or block bytes.

## 5. Tokenomics

- Supply cap 105,000,000,000 XSX; genesis allocation 21,000,000,000 XSX to the founder account.
- Fee 10 bps of the amount (Stake and anchor txs pay 0); half to the producer, the rest is the founder rake, of which 1 % is burned on XSX.
- Tail emission per block: 50 XSX + (cap − circulating) / 10,000,000, paid pro-rata to stake.

## 6. Networking and RPC

- Peers must share `METHALOX_FOUNDER_ADDRESS` (the founder's ML-DSA-44 public key). The built-in founder is the owner's ML-DSA-44 public key (starts `f37c28bf3e3f4343`), whose v13.5 account address is `a36b07140ea2f0c4ba51a38f7857cdc15f9babea4f54dd8a6610eea0756cf782`. 13.5.1 replaces the wrong built-in key that 13.4.1 and 13.5.0 shipped.
- **Founder binding of saved state (13.5.1)**: on startup a state file whose recorded founder key, or whose genesis block, does not match the configured founder is refused and left untouched, so a chain written for another founder cannot be continued under this one.
- Public RPC: `health`, `get_status`, `get_height`, `get_balance`, `get_asset_balance`, `get_block`, `get_block_size`, `get_private_anchor_status`, `submit_tx`. Private: `private_domain_*`.

## 7. Status and test evidence (13.5.1, December 12, 2026)

`cargo build --release` and `cargo test`: 0 errors, 0 warnings; **70 unit tests pass** (plus one ignored benchmark). The local 3-node run covers all three signing modes, the hardware-card flow, throughput, restart catch-up, invalid input, a private-domain anchor seen by followers, and two producers. Numbers are in `TEST_REPORT.md`.

### Known limits

Not production consensus: no VRF, no BFT finality, no slashing; slow, uneven liveness with few validators; one tx per sender per block; classical libp2p transport; no external audit; the secp256k1-only mode is not quantum-safe by design.

### Design goals not in this release

The following are planned or under active development on other branches and are **not present** in the 13.5.1 public code:

- Seven-lamp Spiritgraph system
- Six-of-seven distributed key generation
- Audio and 3D image shards
- Logos BFT and Crown Lock
- Full post-quantum network transport

## IMPORTANT LEGAL DISCLAIMER

MethaloxChain is experimental software provided “as is” for research and education only. It is not a security, investment product, or financial instrument. No returns, dividends, or economic benefits are promised. Users are solely responsible for legal compliance. The full disclaimer is in LEGAL_DISCLAIMER.md in the repository.

**Last updated**: December 13, 2026
