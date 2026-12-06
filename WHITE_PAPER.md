# MethaloxChain Technical White Paper

## Version 3.0 (v9)
**Date**: December 6, 2026
**Author**: Jonny Dreamwalker

## Abstract

MethaloxChain is an experimental Layer 1 blockchain written as a single Rust node. The native asset is XSX. Version 9 is a new chain (new chain id, new genesis, new founder), not a continuation of earlier testnets.

**ML-DSA-44 (NIST FIPS 204) is the primary, post-quantum signature scheme.** secp256k1 ECDSA is accepted **only so today's hardware wallets can sign**: Ledger and Trezor (Ethereum app, EIP-191), and Tangem Ring / Wallet 2.0 (official Tangem app over WalletConnect, or a raw 64-byte hash signature). The node selects the scheme from the length of the sender public key. Addresses are short: `hex(SHA-256(public_key))`. Every network is bound to a chain id and a genesis hash, so a v8 node, v8 state file or v8 peer cannot join a v9 chain.

The reference wallet is the **Event Horizon Wallet**. Its CLI (`methalox`) and desktop GUI (`methalox-gui`) are both named **Methalox**. It is a multi-account wallet with an encrypted keystore, hot and cold air-gapped flows, watch-only accounts, and the hardware paths above.

This document describes what the v9 node and wallet implement. It is research software, not a production network and not an investment product. Known limitations, including unsigned blocks, are stated honestly in the security model.

## 1. System architecture

The node is one binary, `methalox_end_game`, built from `src/main.rs`:

- block production and validation
- a transaction pool de-duplicated by (sender, asset, nonce)
- state: balances per address and asset, a nonce per (address, asset), stake and the validator set
- peer-to-peer networking: libp2p over TCP with Noise and Yamux, Gossipsub, mDNS discovery, batched sync
- JSON-RPC on port 9933 by default (`METHALOX_RPC_PORT`)
- crash-safe persistence: bincode to `chain_state.bin` (or `METHALOX_STATE_FILE`), written through a temporary file, fsync and atomic rename

libp2p peer identities are Ed25519. That is a transport identity only; it is not used to authorize chain signatures or blocks.

## 2. Consensus

Leader selection is a deterministic SHA-256 stake lottery. A validator with stake `s` of total stake `S` may produce the block after `prev_hash` when `SHA-256("METHALOX_POS_V1" || prev_hash || validator)` interpreted as a 128-bit number is below a threshold proportional to `s / S`. The target interval is about one second.

A candidate block is accepted only if it extends the local tip (`index` and `prev_hash`), its hash is correct, its validator is in the validator set and is eligible for that slot, every transaction is valid, there is at most one transaction per (sender, asset), and `fees_collected` equals the fees recomputed from the transactions. Consensus itself uses no classical elliptic curve.

This is an eligibility primitive, not a complete production fork-choice or VRF. Competing blocks at the same height are not scored; a peer keeps the first valid block that extends its tip. **Block headers are not signed.** See the security model.

## 3. Cryptography

### 3.1 Dual signatures, selected by public-key length

| Public key | Scheme | Signature | What is signed | Used by |
|---|---|---|---|---|
| 1312 bytes (anything other than 33) | **ML-DSA-44** (primary) | 2420-byte detached signature | the serialized transaction | default accounts and the founder |
| 33 bytes, compressed | secp256k1 ECDSA | 64 bytes `r‖s` (65 accepted; the last byte is ignored). **S is normalised before verifying**, so a high-S signature is accepted | SHA-256(serialized transaction) | air-gapped signers and Tangem raw-hash import |
| 33 bytes, compressed | secp256k1 + EIP-191 | 66 bytes: `0x19 ‖ r ‖ s ‖ v` | keccak256("\x19Ethereum Signed Message:\n32" ‖ SHA-256(serialized transaction)) | Ledger and Trezor Ethereum apps; the Tangem app over WalletConnect |

The serialized transaction is the bincode encoding of the transaction with the `signature` field emptied. That message covers every field, including `public_key`.

EIP-191 verification recovers the signer from `(r, s, v)` and requires it to equal the sender's public key. `v` must be 0, 1, 27 or 28 and must have the correct parity, so `v` is not malleable. A high-S EIP-191 signature is accepted with its flipped `v`.

The Ethereum apps cannot sign a caller-chosen raw digest, only a personal message, which is why the wallet uses EIP-191. A dedicated Methalox device app that shows XSX fields and signs the digest directly is a future option, not what ships today.

**secp256k1 is not quantum-resistant.** It exists so that hardware wallets work. Funds that must remain safe against a future quantum adversary belong in ML-DSA-44 accounts. The wallet marks secp256k1 as advanced and hardware-only. **The founder must be an ML-DSA-44 key.**

Malformed keys, signatures, lengths and overflowing amounts are rejected with an error and never panic.

### 3.2 Addresses

`address = hex(SHA-256(public_key))`, 64 lowercase hex characters, for both schemes. The transaction carries its full `public_key`. The node checks that the hash of that key equals `from`, then verifies the signature with that key. Addresses are not the hex encoding of the public key.

### 3.3 Transaction format

Field order is part of the wire and signing format (bincode) and is fixed:

`from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset`

`kind` is `Transfer` or `Stake { amount, vrf_pubkey }`. `commitment` and `blinding_factor` are reserved for confidential transactions. They are carried and signed but have no effect yet.

### 3.4 Replay protection and malleability

A transaction is valid only with `nonce = last_nonce(from, asset) + 1`. Committing a block advances that nonce, so a given pair can execute at most once.

A transaction is identified by **(from, asset, nonce)**, never by its bytes or its signature. secp256k1 signatures are malleable (high-S and low-S twins, more than one valid `v`). The pool therefore keeps one entry per key and drops entries that a committed block made stale. A signature twin of an already-executed transaction fails with "Invalid nonce".

The chain id is **not** part of the signing message. See the security model.

## 4. Chain id, genesis and isolation from earlier chains

`CHAIN_ID = "methalox-testnet-v9"`. It separates this chain from every other chain at four layers:

1. **Gossip protocol id** `/methalox-testnet-v9/1.1.0` (earlier nodes speak `/meshsub/1.1.0`). Peers of another chain cannot negotiate gossip.
2. **Topic names** `methalox-testnet-v9/blocks`, `/txs` and `/sync` (earlier nodes used `methalox-blocks`, `methalox-txs`, `methalox-sync`).
3. **Genesis block**: its `prev_hash` is the chain id, so the genesis hash commits to the chain id and, through the genesis validator, to the founder address. Sync messages carry the sender's genesis hash and are ignored when it differs.
4. **Saved state**: a state file whose genesis differs from this node's (for example any v8 `chain_state.bin`) is **refused**. The node exits with an instruction to remove the file and never overwrites it.

A block can be accepted only when it extends the local tip, so it must descend from this genesis. Code cannot stop someone from running an old binary with old state as a separate chain; it makes the new network ignore that chain.

The genesis hash of this chain, with the live founder constants below, is:

`f14c06aa3d182bedde9fe244509fe51f93c25d9e733e975a4c6b1505917a48c1`

## 5. Founder and genesis allocation

Genesis credits **21,000,000,000 XSX** and a stake of **10,000,000** to the founder address, which is the only genesis validator.

**Live founder address:** `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`

That address is `hex(SHA-256(FOUNDER_MLDSA_PUBLIC_HEX))`. The public key is an ML-DSA-44 key generated offline by the owner. The private key never enters this repository, the node, or any shared machine. The node refuses to start if the two constants are placeholders, if the key is not a valid 1312-byte ML-DSA-44 public key, if the address does not match the hash, or if a retired earlier founder key is used. `check-founder` verifies a public pair with the node's own rules. The operational switchover is in `SWITCHOVER.md`.

A test-only environment variable, `METHALOX_DEV_FOUNDER_PUBKEY_HEX`, can supply a throwaway founder on the separate chain id `methalox-testnet-v9-dev`. It must never be set on a real node.

## 6. Tokenomics and fees

- **Cap**: 105,000,000,000 XSX.
- **Genesis**: 21,000,000,000 XSX to the founder address above.
- **Transaction fee**: 0.1% of the amount (10 basis points), in the transferred asset, debited from the sender on top of the amount. **Stake transactions pay no fee.**
  - 50% goes to the block's validator.
  - 50% is the founder's share. For XSX, 1% of that share is burned (integer division) and subtracted from circulating supply.
- **Tail emission** per block: `50 + shortfall / 10,000,000` XSX, where `shortfall = cap − circulating`, never more than the shortfall, distributed pro rata to stakers.

## 7. Networking and RPC

P2P is libp2p over TCP, with Noise, Yamux, Gossipsub namespaced by the chain id, mDNS discovery, and sync in batches of 50 blocks. `METHALOX_BOOTNODE` is an optional multiaddr, for example `/ip4/<ip>/tcp/4001/p2p/<peer_id>`.

JSON-RPC listens on `0.0.0.0:9933` by default (`METHALOX_RPC_PORT`). Firewall it unless a public RPC is intended. Methods:

| Method | Parameters | Result |
|---|---|---|
| `submit_tx` | bincode transaction bytes | `"Transaction submitted successfully"` or an error. Duplicates (same sender, asset and nonce) are rejected. |
| `get_balance` | `(address, asset)` | balance, or 0 if unknown |
| `get_nonce` | `(address, asset)` | last used nonce (the next transaction uses this value plus one) |
| `get_block` | `index` | the block, or null |
| `get_stats` | none | `height`, `circulating`, `validators`, `total_stake`, `chain_id`, `genesis_hash` |

There is no `get_account` method.

## 8. Persistence

State is serialized with bincode and saved on graceful shutdown, every tenth produced block, and after every accepted incoming block. Writes are atomic. A state file from another chain, or one that cannot be decoded, is refused with a `rm` instruction and is left unmodified.

## 9. Event Horizon Wallet (Methalox)

The reference wallet lives in its own repository, `Methalox_Wallet`. The product name is Event Horizon Wallet; the app, the CLI and the GUI window are called Methalox.

- **Accounts**: many accounts in one encrypted keystore (Argon2id and XChaCha20-Poly1305): hot, cold, watch-only, Ledger, Trezor and Tangem. ML-DSA-44 is the default.
- **Hot mode**: build, sign and submit in one step, on this machine, for a hot account (or a connected Ledger / Trezor).
- **Cold (air-gapped) mode**: an online machine exports an unsigned transaction as a file or multi-part QR codes; an offline machine signs it; the signed file is verified with the node's rules and broadcast. The secret never touches the online machine. Watch-only accounts on the online machine hold only the public key.
- **Ledger and Trezor**: USB, BIP-44 path `m/44'/60'/0'/0/i`, EIP-191 66-byte signatures.
- **Tangem Ring / Wallet 2.0**: the official Tangem app signs over WalletConnect v2 through a local loopback bridge; pairing recovers the key from a challenge signature. A raw 64-byte hash signature can still be imported.
- **Founder tooling**: `methalox account export-founder` prints only the two public founder constants. It does not read the secret.

The keystore is real encryption, not audited, and secrets are not wiped from memory after use. Treat it as development-grade. Hardware paths and the Tangem bridge have been tested against simulators and a fake Tangem app, not yet against real devices. Full commands, build flags and security notes are in the wallet README.

## 10. Security model

The following limitations are current behaviour, not future work disguised as features.

**Blocks are not signed.** `Block.signature` is empty and is not verified (a non-empty signature is only checked for size). A block's validator is a string in the header. Any process started with `METHALOX_NODE_ADDRESS` set to a current validator address can produce blocks for that validator **without any private key**, and honest peers will accept those blocks if they extend the tip and pass eligibility and transaction checks. At genesis the only validator is the founder, so a rogue v9 node started with the founder address can produce founder blocks.

That does **not** let the attacker spend the founder's 21 billion XSX, or anyone else's balance: spending still requires a valid transaction signature. Tail rewards and the validator's fee share are credited to the address in the block (the founder, if the rogue node impersonates the founder). The founder rake is always credited to the founder constant, not to an arbitrary address. An attacker therefore cannot redirect the genesis allocation or the founder rake to themselves. They can race or fork with another node that uses the same validator address (there is no fork choice beyond "first valid next block"). Once other accounts stake, a rogue node started with a staker's address can collect that staker's block rewards and fee share without that staker's key.

The recommended fix is validator-signed blocks: register a public key at stake time (bound to the address by `hex(SHA-256(key))`), require `Block.signature` over the block hash (which already excludes the signature), and reject unsigned headers. The founder public key is already a chain constant, so founder blocks can be verified from genesis. That change is a later version; it is not implemented in v9.

**The signing message does not include the chain id.** A transaction signed for v9 can be replayed on another chain where the same sender has the same nonce. Gossip, topics, genesis and sync already isolate networks from one another. Adding the chain id to the signed bytes would change the wallet and the wire format together; that decision is still open.

**Hardware has not been tested on real devices.** Ledger, Trezor and the Tangem path have been tested against simulated devices and a fake Tangem app that signs the way the official app's source does. A first real-device run should use a small amount.

Other points: JSON-RPC listens on all interfaces; ML-DSA public keys are checked for length, not for a deeper structure (the address hash is the guard); libp2p identities are classical Ed25519; the wallet keystore is unaudited.

## 11. Deployment and environment

See `DEPLOYMENT_GUIDE.md` for running a node and `SWITCHOVER.md` for stopping an older node, wiping its state, starting v9 and rolling back. Environment variables:

- `METHALOX_NODE_ADDRESS` — this node's 64-hex short address. Default `node_001`, which cannot be a validator. To produce blocks the address must be staked; the founder address is staked at genesis.
- `METHALOX_STATE_FILE` — default `chain_state.bin`. A file from another chain is refused.
- `METHALOX_PORT` — P2P port, default 4001.
- `METHALOX_RPC_PORT` — JSON-RPC port, default 9933.
- `METHALOX_BOOTNODE` — optional bootstrap multiaddr.
- `METHALOX_DEV_FOUNDER_PUBKEY_HEX` — test only; never on a real node.

Several nodes on one machine need different `METHALOX_PORT`, `METHALOX_RPC_PORT` and `METHALOX_STATE_FILE` values.

## 12. Roadmap

Intended next work, in rough priority:

1. **Validator-signed blocks**, as sketched in the security model, so a node cannot produce for a validator it does not hold the key for.
2. **Chain id in the signing message**, if the owner decides to change the wire format, with a matching wallet release.
3. **Real-device testing** of Ledger, Trezor and a Tangem Ring, then a dedicated Methalox signing app for those devices (clear signing, no EIP-191 wrapper).
4. **Fork choice and tighter consensus** (competing blocks at the same height, a real VRF if needed).
5. **Confidential transactions** using the reserved `commitment` and `blinding_factor` fields.
6. Wallet hardening: audited keystore, memory zeroization, QR camera support in the GUI, a verified macOS build of the CLI.

Open research items from earlier versions that still apply: broader multi-node adversarial testing.

## 13. Conclusion

MethaloxChain v9 is post-quantum by default, accepts hardware-wallet signatures on a narrowly specified secp256k1 path, binds every network to a chain id and genesis, and ships with a live founder public key whose private key stays offline. The Event Horizon Wallet covers hot, cold and hardware use. The protocol is under active development. Unsigned blocks and the missing chain id in signatures are the two most important security gaps and are called out as such.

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
