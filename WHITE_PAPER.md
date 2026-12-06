# MethaloxChain Technical White Paper

## Version 2.0 (v9: post-quantum primary, hardware-wallet signatures, chain id, new founder)
**Date**: December 6, 2026  
**Author**: Jonny Dreamwalker  

## Abstract

MethaloxChain is a Layer 1 blockchain protocol with a single-file Rust node. The native coin, XSX, is the unit of account, the fee asset and the staking asset. The node uses a hash-based stake lottery for leader selection, targets a block roughly every second, has a fixed supply cap of 105 billion XSX with a dynamic tail emission, a 0.1% transaction fee with a founder share and a burn, and native multi-asset balances.

Version 9 settles the signature model. **ML-DSA-44 (NIST FIPS 204, post-quantum) is the primary scheme.** secp256k1 ECDSA is accepted **only for hardware-wallet convenience** (Ledger, Trezor, Tangem). The node picks the scheme from the length of the sender public key. Addresses are short: the hex SHA-256 of the public key. Every network is bound to a chain id and a genesis hash, so a v8 node, v8 state or a v8 peer cannot join a v9 chain. The reference wallet is Methalox (Event Horizon Wallet).

This document describes what the v9 node implements. Open items are listed explicitly in the last section.

## System Architecture

The node is one binary (`methalox_end_game`, source in `src/main.rs`):

- block production and validation
- transaction pool (de-duplicated by sender, asset and nonce)
- state: balances per address and asset with a per-(address, asset) nonce, stake, validators
- peer-to-peer propagation: libp2p TCP + Noise + Yamux, Gossipsub, mDNS discovery
- JSON-RPC on port 9933 (`METHALOX_RPC_PORT`)
- bincode state file (`chain_state.bin`, `METHALOX_STATE_FILE`), written atomically (temporary file, fsync, rename)

## Consensus

A hash-based stake lottery: a validator with stake `s` of total stake `S` may produce the block after `prev_hash` when `SHA-256("METHALOX_POS_V1" || prev_hash || validator)` read as a 128-bit number is below a threshold proportional to `s / S`. Leaders include valid pool transactions (at most one per sender and asset per block). Incoming blocks must continue the chain (`index`, `prev_hash`), have a correct hash, come from a registered, eligible validator, contain only valid transactions, and carry fees equal to the fees recomputed from the transactions. Consensus itself uses no classical elliptic curve.

## Cryptography

### Signatures: dual by public-key length

| Public key | Scheme | Signature | What is signed | Used by |
|---|---|---|---|---|
| any length except 33 (1312 bytes) | **ML-DSA-44** (primary) | 2420-byte detached signature | the serialized transaction | default accounts, the founder |
| 33 bytes (compressed) | secp256k1 ECDSA | 64 bytes `r‖s` (65 accepted, last byte ignored); **high-S is normalised before verifying** | SHA-256(serialized transaction) | air-gapped signers, Tangem raw hash |
| 33 bytes (compressed) | secp256k1 + EIP-191 | 66 bytes: `0x19 ‖ r ‖ s ‖ v` | keccak256("\x19Ethereum Signed Message:\n32" ‖ SHA-256(serialized transaction)) | Ledger and Trezor Ethereum apps, the Tangem app over WalletConnect |

- **Serialized transaction** = bincode of the transaction with the `signature` field emptied. It covers every field, including `public_key`.
- **EIP-191 verification** recovers the signer key from `(r, s, v)` and requires it to equal the sender's public key. `v` must be 0/1 or 27/28 and of the right parity, so `v` is not malleable; high-S signatures (with the flipped `v`) are accepted as well.
- **Why EIP-191**: the Ledger and Trezor Ethereum apps cannot sign a caller-chosen raw digest, only a personal message. The wallet therefore has the device sign the 32-byte SHA-256 of the transaction as a personal message. A dedicated Methalox device app that signs the digest directly is a possible future step.
- **secp256k1 is not quantum-resistant.** It exists so that today's hardware wallets work. Funds that must stay safe against a future quantum adversary belong in ML-DSA-44 accounts. The wallet marks secp256k1 as advanced and hardware-only. **The founder must be an ML-DSA-44 key.**
- Malformed keys, signatures, lengths and overflowing amounts are rejected with an error and never panic (unit tests).

### Addresses

`address = hex(SHA-256(public_key))`, 64 lowercase hex characters, for both schemes. The transaction carries its full `public_key`; the node checks that its hash equals `from` and then verifies the signature with that key.

### Transaction format and field order

Field order is part of the wire and signing format (bincode) and is fixed:

`from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset`

`kind` is `Transfer` or `Stake { amount, vrf_pubkey }`. `commitment` and `blinding_factor` are reserved fields for confidential transactions; they are carried and signed but have no effect yet.

### Replay protection and malleability

- A transaction is valid only with `nonce = last_nonce(from, asset) + 1`; the nonce advances when a block commits it. A transaction therefore executes at most once.
- A transaction is identified by **(from, asset, nonce)**, never by its bytes or signature. secp256k1 signatures are malleable (high-S/low-S twins, EIP-191 `v` forms), so the pool keeps one entry per key and prunes entries that a committed block made stale. A signature twin of an executed transaction fails with "Invalid nonce".
- The chain id is **not** part of the signing message (see open items).

## Chain id, genesis and network isolation

`CHAIN_ID = "methalox-testnet-v9"`. It separates a v9 chain from every other chain at four levels:

1. **Gossip protocol id** `/<chain id>/1.1.0` (v8 speaks `/meshsub/1.1.0`): peers of another chain cannot negotiate gossip.
2. **Topic names** `<chain id>/blocks`, `/txs`, `/sync`.
3. **Genesis block**: its `prev_hash` is the chain id, so the genesis hash commits to the chain id and, through its validator, to the founder address. Sync messages carry the sender's genesis hash and are ignored when it differs.
4. **Saved state**: a state file whose genesis differs from the node's (for example any v8 `chain_state.bin`) is **refused**: the node exits with an instruction to remove the file and never overwrites it.

A block can only be accepted when it extends the node's own tip, so it must descend from the node's genesis. Code cannot prevent someone from running an old binary with old state as a separate chain; it makes the new network ignore it.

## Founder

Genesis allocates 21,000,000,000 XSX and a stake of 10,000,000 to the founder address, which is also the only genesis validator. The founder is defined by two constants, `FOUNDER_MLDSA_PUBLIC_HEX` (an ML-DSA-44 public key) and `FOUNDER_ADDRESS` (its SHA-256). **The live founder address is `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`.** The public key was generated offline by the owner; the private key never enters the repository or the node. The node still refuses to start if the constants are reverted to placeholders, if the key is not a valid 1312-byte ML-DSA-44 public key, if the address is not hex(SHA-256(public key)), or if the retired v8 founder is used. `SWITCHOVER.md` has the operational procedure (wipe old state, start, verify, rollback). A test-only environment variable can supply a throwaway founder on a separate `-dev` chain id.

## Tokenomics

- **Cap**: 105,000,000,000 XSX. **Genesis**: 21,000,000,000 XSX to the founder.
- **Transaction fee**: 0.1% of the amount (10 basis points), in the transferred asset; stake transactions pay none. The fee is debited from the sender on top of the amount.
  - 50% goes to the block's validator.
  - 50% is the founder's share; for XSX, 1% of that share is permanently burned (it reduces circulating supply).
- **Tail emission** per block: `50 + shortfall / 10,000,000` XSX, where `shortfall = cap - circulating`, never more than the shortfall, distributed pro rata to stakers.

## Networking and RPC

- **P2P**: libp2p over TCP with Noise and Yamux, Gossipsub (chain-id namespaced), mDNS discovery, sync messages for catching up in batches of 50 blocks.
- **JSON-RPC** (default `0.0.0.0:9933`, `METHALOX_RPC_PORT`; firewall it if the node is public):
  - `submit_tx(bytes)`: a bincode transaction; validated, pooled and gossiped. Rejects duplicates (same sender, asset and nonce).
  - `get_balance(address, asset)` → balance (0 if unknown)
  - `get_nonce(address, asset)` → last used nonce (the next transaction uses +1)
  - `get_block(index)` → block or null
  - `get_stats()` → `height`, `circulating`, `validators`, `total_stake`, `chain_id`, `genesis_hash`

## Persistence

State is serialized with bincode and saved on graceful shutdown, every tenth produced block and after every accepted incoming block. A state file from another chain is refused (see above).

## Methalox Wallet (Event Horizon Wallet)

The reference wallet lives in its own repository (`Methalox_Wallet`): CLI `methalox` and desktop GUI `methalox-gui`, both named **Methalox**.

- **Accounts**: many accounts in one encrypted keystore (Argon2id, XChaCha20-Poly1305): hot, cold, watch-only, Ledger, Trezor and Tangem. ML-DSA-44 is the default.
- **Hot mode**: build, sign and submit in one step.
- **Cold (air-gapped) mode**: an online machine exports an unsigned transaction (file or multi-part QR), the offline machine signs it, and the signed file is verified with the node's rules and broadcast.
- **Ledger / Trezor**: USB, BIP-44 paths `m/44'/60'/0'/0/i`, EIP-191 signatures (tested against simulated devices; real-device testing is open).
- **Tangem Ring / Wallet 2.0**: the official Tangem app signs over WalletConnect v2 through a local bridge page; the wallet recovers the key from a challenge signature to pair, and stores the EIP-191 form (tested against a fake Tangem app; a real Ring is open).
- **Founder tooling**: `methalox account export-founder` prints only the two public founder constants.

## Deployment

See `DEPLOYMENT_GUIDE.md` (running a node) and `SWITCHOVER.md` (creating the founder key and moving to v9). Environment variables: `METHALOX_NODE_ADDRESS`, `METHALOX_STATE_FILE`, `METHALOX_PORT` (default 4001), `METHALOX_BOOTNODE`, `METHALOX_RPC_PORT` (default 9933). `METHALOX_DEV_FOUNDER_PUBKEY_HEX` is a test-only override.

## Open items and known limitations

- **Chain id is not in the signing message**: a transaction signed for one chain could be replayed on another chain where the same sender has the same nonce. Fixing it changes the signing format and needs a matching wallet change; this is a pending decision.
- **Blocks are not signed.** A block's validator is an address inside the block, so any node started with a validator's address can produce blocks for it. Real security needs validator public keys on chain and block signatures.
- ML-DSA public keys are only checked for length; the address hash is the guard.
- No real-hardware test yet for Ledger, Trezor or a Tangem Ring.
- Privacy (`commitment`, `blinding_factor`) is reserved, not implemented.

## Conclusion

MethaloxChain v9 is post-quantum by default, accepts hardware-wallet signatures through a narrowly specified secp256k1 path, binds every network to a chain id and genesis, and ships without a founder key until its owner creates one. The protocol is under active development.

## IMPORTANT LEGAL DISCLAIMER – READ CAREFULLY

MethaloxChain is experimental software and a technological research project. All materials, including this document, the repository, and associated code, are provided "as is" for informational and educational purposes only.

- **Not Financial Advice or Investment Offer**: MethaloxChain and XSX are not securities, commodities, or investment products. No information herein constitutes financial, investment, legal, tax, or other advice. Participation in the network does not entitle any person to profits, dividends, returns, or any economic benefit.

- **High Risk and No Guarantees**: Blockchain technologies involve substantial risk, including complete loss of value or functionality. There are no representations or warranties (express or implied) regarding performance, security, availability, or future development. The project may be modified, discontinued, or rendered inoperable at any time without notice.

- **Regulatory Compliance**: MethaloxChain is not registered with any financial or securities regulatory authority worldwide. Users are solely responsible for determining and complying with all applicable laws, regulations, and restrictions in their jurisdiction. Use may be prohibited in certain jurisdictions.

- **Liability Limitation**: To the maximum extent permitted by law, the developers, contributors, founders, and associated parties disclaim all liability for any direct, indirect, incidental, consequential, or punitive damages arising from use of MethaloxChain, XSX, or related materials, including but not limited to loss of funds, data, or opportunity.

- **No Reliance**: Users must conduct independent due diligence and not rely on any statement, omission, or implication in project materials.

- **Governing Law**: This disclaimer shall be governed by the laws of Wyoming, United States of America, without regard to conflict of law principles.

By accessing, downloading, using, or participating in MethaloxChain, you acknowledge that you have read, understood, and agree to this disclaimer in its entirety.

**Last updated**: December 6, 2026
