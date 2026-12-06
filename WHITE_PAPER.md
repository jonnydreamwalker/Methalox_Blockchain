# MethaloxChain Technical White Paper

## Version 4.0 (v10)
**Date**: December 6, 2026
**Author**: Jonny Dreamwalker

## Abstract

MethaloxChain is an experimental Layer 1 blockchain written as a single Rust node. The native asset is XSX. Version 10 is a new chain (chain id `methalox-testnet-v10`, new genesis), not a continuation of v9. **v9 (`methalox-testnet-v9`, branch `methalox-v9`) is the previous version**; it stays available unchanged, but v10 nodes refuse v9 peers, v9 gossip and v9 state.

v10 is about **fork prevention**. Every block is signed with the proposer's ML-DSA-44 block key; validator keys are registered on chain by signed transactions; every slot has exactly one stake-weighted leader; fork choice is heaviest-chain with a deterministic tie-break, a finality checkpoint and equivocation detection; invalid blocks are rejected and their senders banned. Transaction signatures are bound to the chain id.

**ML-DSA-44 (NIST FIPS 204) is the primary, post-quantum signature scheme.** Validator and block keys are ML-DSA-44 only. secp256k1 ECDSA is accepted **only for transaction signatures from today's hardware wallets** (Ledger and Trezor via the Ethereum app's EIP-191, Tangem Ring / Wallet 2.0). Addresses are short: `hex(SHA-256(public_key))`.

The reference wallet is the **Event Horizon Wallet** (CLI `methalox`, GUI `methalox-gui`, both named Methalox): multi-account encrypted keystore, hot and cold air-gapped flows, watch-only accounts, hardware wallets, and from v10 the validator registration transactions.

This document describes what the v10 node and wallet implement. It is research software, not a production network and not an investment product. Open limits are stated in the security model.

## 1. System architecture

The node is one binary, `methalox_end_game`, built from `src/main.rs`:

- block production (only by the slot leader, signed with its block key) and full block verification
- fork choice over a bounded store of side branches, with per-block state snapshots
- a transaction pool de-duplicated by (sender, asset, nonce); transactions of replaced blocks return to it on a reorg
- state: balances per address and asset, a nonce per (address, asset), stake, and the registered validator block keys
- peer-to-peer networking: libp2p over TCP with Noise and Yamux, Gossipsub (message validation on, peer banning), mDNS discovery, batched sync
- JSON-RPC on port 9933 by default (`METHALOX_RPC_PORT`)
- crash-safe persistence to `chain_state.bin` (or `METHALOX_STATE_FILE`): versioned file, temporary file, fsync and atomic rename

libp2p peer identities are Ed25519. They are a transport identity only and never authorize blocks or transactions.

## 2. Consensus and fork prevention

### 2.1 Slots and leaders

Time is divided into **2-second slots**: `slot = (timestamp − GENESIS_TIMESTAMP) / 2`. Each slot has **exactly one leader**, drawn from the validators that are *eligible* in the parent block's state (stake > 0 **and** a registered block key):

```
seed   = SHA-256("METHALOX-PROPOSER-V10\0" ‖ len‖chain_id ‖ len‖genesis_hash ‖ u64le(slot))
ticket = first 16 bytes of seed as u128, mod total eligible stake
leader = the validator whose cumulative stake range (validators in address order) contains ticket
```

The seed depends only on the chain, the genesis and the slot, never on block contents, so a proposer cannot grind it. Weights come from the parent state, so every node computes the same leader for a given branch.

### 2.2 Signed block headers

A block header contains `index, slot, timestamp, prev_hash, tx_root, fees_collected, validator, proposer_key_id` plus the transactions, the hash and the signature.

```
header_hash = SHA-256("METHALOX-BLOCK-HEADER-V10\0" ‖ bincode(chain_id, index, slot, timestamp,
                      prev_hash, tx_root, fees_collected, validator, proposer_key_id))
signature   = ML-DSA-44(block key, header_hash)            (2420 bytes)
```

`tx_root` is an RFC 6962 style Merkle root of the transactions (leaf prefix `0x00`, node prefix `0x01`), so the signature commits to the body. `proposer_key_id = hex(SHA-256(block public key))`. `fees_collected` is an ordered map, so the hash is deterministic.

### 2.3 What a node checks for every block (gossip and sync alike)

1. It links to a known block (`prev_hash`, `index = parent + 1`), with `slot` strictly greater than the parent's and inside the genesis range.
2. Its `timestamp` lies inside its slot and is not more than 2 seconds in the future (a block from the future is ignored without penalty, not stored).
3. `hash` equals the recomputed header hash.
4. It is signed (an empty signature is `Unsigned`).
5. `validator` has a registered block key in the parent state and `proposer_key_id` names that key (`UnregisteredProposer` / `WrongProposerKey`).
6. The signature verifies with that key (`BadSignature`).
7. `validator` is the leader of that slot on that branch (`OutOfTurn`).
8. The body matches the header (`tx_root`, recomputed fees) and every transaction is valid in order (`InvalidBody`).

The genesis block is never accepted from the network; a block of another chain fails the hash check because the chain id is in the header hash.

### 2.4 Fork choice

- **Weight** of a block = weight of its parent + 1, or + 0 if the block is an equivocation. Each counted block is a won, stake-weighted slot, so weight measures stake-backed work.
- **Best head** = highest weight; ties go to the tip with the **lower slot**, then the **lower hash**. Every node with the same blocks picks the same head.
- **Finality checkpoint**: the canonical block 64 below the tip is final. A block at or below the finalized height, and any head that does not descend from the checkpoint, is refused, so no reorg deeper than 64 blocks can happen.
- On a reorg the transactions of the replaced blocks go back to the pool if still valid.
- Side branches are bounded (1024 blocks) and pruned below the checkpoint.

### 2.5 Equivocation

Two valid blocks signed by the same validator for the same slot are an equivocation. Both blocks then weigh 0, so neither can win a fork race, and the evidence (both headers, transactions stripped) is kept (up to 1024 entries), forwarded to peers and exposed over `get_equivocations`. **There is no slashing yet** (see the security model). A validator's own node never signs two blocks for one slot: a fsynced `.last-slot` file next to the key file remembers the last signed slot across restarts.

### 2.6 Peer handling

Gossip validation is on: nothing is forwarded before the node has checked it. New heads, stored forks and equivocation evidence are accepted (forwarded); duplicates, orphans, blocks from the future or below finality are ignored without penalty; invalid blocks, transactions and sync messages are rejected. A peer whose messages are rejected 3 times is banned (blacklisted and disconnected). An orphan block triggers a sync request from the finalized height.

## 3. Cryptography

### 3.1 Transaction signatures, selected by public-key length

The **signing message** of a transaction is

```
"METHALOX-TX-V10\0" ‖ u64le(len(chain_id)) ‖ chain_id ‖ bincode(transaction with signature = [])
```

so a signature is valid on exactly one chain: a v10 transaction cannot be replayed on v9, on the dev chain or on any other chain id, and vice versa.

| Public key | Scheme | Signature | What is signed | Used by |
|---|---|---|---|---|
| 1312 bytes (anything other than 33) | **ML-DSA-44** (primary) | 2420-byte detached signature | the signing message | default accounts and the founder |
| 33 bytes, compressed | secp256k1 ECDSA | 64 bytes `r‖s` (65 accepted; the last byte is ignored). S is normalised before verifying | SHA-256(signing message) | air-gapped signers, Tangem raw-hash import |
| 33 bytes, compressed | secp256k1 + EIP-191 | 66 bytes: `0x19 ‖ r ‖ s ‖ v` | keccak256("\x19Ethereum Signed Message:\n32" ‖ SHA-256(signing message)) | Ledger and Trezor Ethereum apps; the Tangem app over WalletConnect |

EIP-191 verification recovers the signer from `(r, s, v)` and requires it to equal the sender's key; `v` must be 0, 1, 27 or 28 with the correct parity. **secp256k1 is not quantum-resistant**; it exists so hardware wallets can sign transactions. It is never accepted for validator or block keys, and the founder must be an ML-DSA-44 key.

### 3.2 Addresses

`address = hex(SHA-256(public_key))`, 64 lowercase hex characters, for both schemes. The transaction carries its full `public_key`; the node checks that its hash equals `from`.

### 3.3 Transaction format

Field order is part of the wire and signing format (bincode) and is fixed:

`from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset`

`kind` (variant order is wire format):

| Variant | Meaning | Rules |
|---|---|---|
| `Transfer` | move `amount` of `asset` to `to` | fee 0.1% |
| `Stake { amount, registration: Option<ValidatorRegistration> }` | lock XSX as stake; optionally register a block key | `to = from`, XSX, `amount` equal and > 0, no fee. **An address's first stake must register a key.** |
| `RotateValidatorKey { registration }` | replace the sender's block key | `to = from`, amount 0, no fee; the sender must have a registered key |
| `UnregisterValidator` | remove the sender's block key (it stops producing) | `to = from`, amount 0, no fee; the last eligible validator cannot unregister. A later stake with a registration re-registers. |

`ValidatorRegistration { public_key, proof_of_possession }`: an ML-DSA-44 block public key (1312 bytes, valid, unique on chain, not a retired key) and its signature over `"METHALOX-VALIDATOR-POP-V10\0" ‖ len‖chain_id ‖ len‖staker_address`. The proof of possession stops anyone from registering a key they do not hold and binds the key to one address on one chain. The registration sits inside `kind`, so the **account key's transaction signature covers it**: the staker's account (ML-DSA, or secp256k1 on a Ledger, Trezor or Tangem) authorizes which block key may produce for it, while the block key itself stays on the validator machine.

`commitment` and `blinding_factor` are reserved for confidential transactions; they are carried and signed but have no effect yet.

### 3.4 Replay protection and malleability

A transaction is valid only with `nonce = last_nonce(from, asset) + 1`, and only on the chain id it was signed for. A transaction is identified by **(from, asset, nonce)**, never by its bytes or signature, so secp256k1 signature twins cannot execute twice.

## 4. Chain id, genesis and isolation from earlier chains

`CHAIN_ID = "methalox-testnet-v10"`. Retired chain ids (`methalox-testnet-v9`, `methalox-testnet-v8`) are refused. The chain id separates this chain at six layers:

1. **Gossip protocol id** `/methalox-testnet-v10/1.1.0`: v9 peers (`/methalox-testnet-v9/...`) cannot negotiate gossip.
2. **Topic names** `methalox-testnet-v10/blocks`, `/txs`, `/sync`.
3. **Block header hash** includes the chain id (section 2.2).
4. **Genesis**: its `prev_hash` is the chain id; its hash commits to the chain id, the founder address and the genesis validator key. Sync messages carry the genesis hash and are ignored when it differs.
5. **Transaction signing message** includes the chain id (section 3.1).
6. **Saved state**: v10 state files begin with `METHALOX-STATE-V10`. A v9 or v8 `chain_state.bin`, or a v10 file of another chain, is **refused** with an `rm` instruction and left untouched.

Because the genesis validator key is a source constant set by the operator (section 5), the v10 genesis hash is known only once that constant is set; the node prints it at startup and in `get_stats`.

## 5. Founder, genesis validator and genesis allocation

Genesis credits **21,000,000,000 XSX** and a stake of **10,000,000** to the founder address.

**Live founder address:** `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93` (unchanged from v9)

The founder key is an ML-DSA-44 key generated offline by the owner; its private key never enters this repository, any node or any shared machine. **No node needs it.** Instead, genesis registers a separate **genesis validator block key** for the founder address:

- `GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX` in `src/main.rs` holds the ML-DSA-44 *public* block key of the first validator node. It ships as a placeholder; **the node refuses to start until it is set**, and refuses it if it is not a valid 1312-byte ML-DSA-44 key, if it equals the founder key, or if it is a retired key.
- The key is created on the validator machine with `methalox_end_game validator-keygen` and checked with `check-genesis-validator`.
- The founder can later replace it with a `RotateValidatorKey` transaction signed on the Mac (cold flow), without touching any node.

The node also refuses to start if the founder constants are placeholders, if the founder key is invalid or does not hash to the address, or if the retired v8 founder is used (it can never mint or receive genesis).

**Dev override (testing only):** `METHALOX_DEV_FOUNDER_PUBKEY_HEX` and `METHALOX_DEV_GENESIS_VALIDATOR_PUBKEY_HEX`, both or neither, select throwaway keys on the separate chain id `methalox-testnet-v10-dev`. Never set them on a real node.

## 6. Tokenomics and fees

- **Cap**: 105,000,000,000 XSX.
- **Genesis**: 21,000,000,000 XSX to the founder address.
- **Transaction fee**: 0.1% (10 basis points) of a `Transfer`, in the transferred asset, debited from the sender on top of the amount. Validator transactions (stake, rotate, unregister) pay no fee.
  - 50% to the block's proposer.
  - 50% founder share, credited to the founder constant. For XSX, 1% of that share is burned.
- **Tail emission** per block: `50 + shortfall / 10,000,000` XSX (never more than the shortfall), shared pro rata among the **eligible** validators (stake and a registered key). Circulating supply grows by exactly the amount credited.
- **Staking**: only XSX can be staked. There is no unstaking yet: stake stays locked after unregistering.

## 7. Networking and RPC

P2P is libp2p over TCP with Noise, Yamux, Gossipsub (validated, namespaced by the chain id), mDNS discovery, sync in batches of 50 blocks, and idle connections kept for 120 s. `METHALOX_BOOTNODE` is an optional multiaddr such as `/ip4/<ip>/tcp/4001/p2p/<peer_id>`.

JSON-RPC listens on `0.0.0.0:9933` by default (`METHALOX_RPC_PORT`). Firewall it unless a public RPC is intended.

| Method | Parameters | Result |
|---|---|---|
| `submit_tx` | bincode transaction bytes | accepted, or an error (invalid signature for this chain id, bad nonce, duplicate, ...) |
| `get_balance` | `(address, asset)` | balance, or 0 |
| `get_nonce` | `(address, asset)` | last used nonce |
| `get_block` | `index` | the canonical block, or null |
| `get_stats` | none | `height, circulating, validators, total_stake, chain_id, genesis_hash, finalized_height` |
| `get_head` | none | `height, hash, slot, finalized_height, finalized_hash, fork_candidates` |
| `get_validators` | none | per validator: `address, stake, key_id, eligible` |
| `get_equivocations` | none | stored equivocation evidence |

## 8. Persistence

State (canonical chain, side branches, equivocation evidence) is saved on shutdown (Ctrl-C or SIGTERM), every tenth produced block and after accepted incoming blocks, atomically. The ledger snapshots of the blocks above the finality checkpoint are saved with it, so fork choice continues after a restart. A file of another chain or version is refused and never overwritten.

## 9. Validator keys on the node

- `methalox_end_game validator-keygen [PATH]` creates an ML-DSA-44 block key: file mode **0600**, parent directory 0700, never overwritten, refused inside a git checkout. Default path `$HOME/.methalox/validator.key`, or `METHALOX_VALIDATOR_KEY`. A `validator.key.pub` file holds the public key in hex; `validator.key.last-slot` is the double-signing guard.
- The node refuses to load a key file that is group- or world-readable or lies inside a git repository.
- `validator-pubkey` prints the public key; `validator-pop <STAKER_ADDRESS>` prints the proof of possession for a registration.
- A node whose key is not registered on chain follows only. `METHALOX_NODE_ADDRESS` is ignored since v10: a node produces for the address its key is registered to.

## 10. Event Horizon Wallet (Methalox)

The wallet lives in its own repository, `Methalox_Wallet` (branch `v10`). It signs for `methalox-testnet-v10` by default (`--chain-id` / `METHALOX_CHAIN_ID` for the dev chain), writes the chain id into air-gap files (format `/2`), checks that the node reports the same chain id before submitting, and verifies a validator registration's proof of possession before signing. Commands: `methalox send --stake --validator-pubkey-file ... --validator-pop ...`, `methalox validator rotate`, `methalox validator unregister` (each also as an unsigned file for the cold flow). The GUI's send form has the same validator fields.

The keystore is real encryption (Argon2id, XChaCha20-Poly1305) but unaudited. Hardware paths were tested against simulators and a fake Tangem app, not real devices.

## 11. Security model and open limits

What v10 guarantees, given honest majority of stake online and the checks above:

- Nobody can produce a block that honest nodes accept without the registered block key of that slot's leader. Unsigned, forged, unregistered and out-of-turn blocks are rejected and their senders banned (tested in unit tests and in a live four-node test with two adversarial nodes).
- A validator that signs two blocks for one slot cannot win a fork with them, and the evidence is public.
- Reorgs deeper than 64 blocks are impossible; equal-weight forks resolve the same way on every node.
- v9 peers, gossip, state and signatures are refused; transaction signatures do not replay across chains.
- Spending still needs the account key; the founder key is never on a node.

Open limits (current behaviour, not hidden):

- **No slashing.** Equivocation is detected, neutralised in fork choice and published, but the stake is not burned.
- **No unstaking.** Stake stays locked after `UnregisterValidator`.
- **Predictable leader schedule.** Leaders are known in advance, so a known leader can be targeted with denial of service. A VRF-based private schedule is future work.
- **Long-range attacks.** Old keys of validators that have left could sign an alternative history from before a node's checkpoint. Nodes that are online keep their checkpoint; a fresh node trusts whichever valid chain it syncs first. Weak-subjectivity checkpoints are future work.
- **Finality is a local checkpoint, not BFT finality.** A network partition longer than 64 blocks leaves the minority side unable to reorg back; it needs a manual resync (stop, move the state file aside, restart).
- **Validator key file is plaintext** (0600, outside the repo), not encrypted, because no new dependencies were added. Protect the machine and its backups.
- **Sync is broadcast over gossip**, not request/response; it is adequate for a small testnet.
- Hardware wallets are tested only against simulators; JSON-RPC listens on all interfaces; the wallet keystore is unaudited; libp2p identities are classical Ed25519.

## 12. Deployment and environment

See `DEPLOYMENT_GUIDE.md` and `SWITCHOVER.md` (v9 → v10 steps and rollback). Environment variables:

- `METHALOX_VALIDATOR_KEY` — block key path (default `$HOME/.methalox/validator.key` if it exists; none = follower).
- `METHALOX_STATE_FILE` — default `chain_state.bin`.
- `METHALOX_PORT` (4001), `METHALOX_RPC_PORT` (9933), `METHALOX_BOOTNODE` (optional).
- `METHALOX_DEV_FOUNDER_PUBKEY_HEX` + `METHALOX_DEV_GENESIS_VALIDATOR_PUBKEY_HEX` — test only, dev chain.
- `METHALOX_DEV_ADVERSARY` — only in a build with the `dev-adversary` feature, only on the dev chain; used by `scripts/live_fork_test.sh`.

## 13. Roadmap

1. Slashing of equivocation evidence and an unstaking queue.
2. A private leader schedule (VRF) and weak-subjectivity checkpoints.
3. Encrypted validator key files.
4. Request/response sync.
5. Real-device testing of Ledger, Trezor and Tangem, then dedicated Methalox device apps.
6. Confidential transactions using `commitment` and `blinding_factor`.
7. Wallet hardening (audit, zeroization, QR camera in the GUI, verified macOS build).

## 14. Conclusion

MethaloxChain v10 closes the main gap of v9: blocks are now signed with registered post-quantum keys, one leader per slot is enforced on every path, and fork choice is deterministic with a finality checkpoint and equivocation detection. Signatures are bound to the chain id. The remaining limits are listed above.

## IMPORTANT LEGAL DISCLAIMER – READ CAREFULLY

MethaloxChain is experimental software and a technological research project. All materials, including this document, the repository and associated code, are provided "as is" for informational and educational purposes only.

- **Not financial advice or an investment offer.** MethaloxChain and XSX are not securities, commodities or investment products. Nothing here is financial, investment, legal, tax or other advice. Participation does not entitle anyone to profits, dividends, returns or any economic benefit.
- **High risk and no guarantees.** Blockchain technologies involve substantial risk, including complete loss of value or functionality. There are no representations or warranties, express or implied, about performance, security, availability or future development. The project may be modified, discontinued or rendered inoperable at any time without notice.
- **Regulatory compliance.** MethaloxChain is not registered with any financial or securities authority. Users are solely responsible for the laws of their jurisdiction. Use may be prohibited in some places.
- **Liability limitation.** To the maximum extent permitted by law, the developers, contributors, founders and associated parties disclaim all liability for any damages arising from use of MethaloxChain, XSX or related materials, including loss of funds, data or opportunity.
- **No reliance.** Users must conduct their own due diligence and not rely on any statement, omission or implication in project materials.
- **Governing law.** This disclaimer is governed by the laws of Wyoming, United States of America, without regard to conflict-of-law principles.

The full text is also in `LEGAL_DISCLAIMER.md`. By accessing, downloading, using or participating in MethaloxChain, you acknowledge that you have read, understood and agree to this disclaimer.

**Last updated**: December 6, 2026
