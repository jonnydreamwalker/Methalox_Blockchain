# MethaloxChain Technical White Paper

## Version 1.2 (Dual-Signature + Methalox Wallet Update)
**Date**: December 6, 2026  
**Author**: Jonny Dreamwalker  

## Abstract

MethaloxChain is a high-performance Layer 1 blockchain protocol designed for efficiency, security, and long-term economic sustainability. The native cryptocurrency, XSX, serves as the primary unit of account, medium of exchange, and staking asset within the network. The core node implementation features a hash-based stake lottery for leader selection (replacing classical VRF), configurable block intervals targeting approximately one second, a fixed supply cap of 105 billion XSX coins, controlled dynamic tail emission, differential transaction fee structures with targeted burn, and native multi-asset support. Transactions use dual signatures: ML-DSA-44 (NIST post-quantum) or secp256k1 for hardware-wallet and air-gap compatibility. The node picks the scheme from the public key length. The reference wallet, Methalox (Event Horizon Wallet), supports multiple accounts in hot and cold air-gapped modes. The system employs libp2p for peer-to-peer networking and provides a public JSON-RPC interface for transaction submission. State persistence is achieved through bincode serialization.

This document describes the current implementation: post-quantum by default, with opt-in secp256k1 for hardware wallets.

## Introduction

MethaloxChain is an independent blockchain protocol developed as a research and technological demonstration project. The node software is written in Rust for performance and safety. The protocol prioritizes fast finality, fair leader selection, and a balanced emission schedule to support sustained network participation. It uses post-quantum ML-DSA-44 signatures by default, accepts secp256k1 signatures so Ledger and Tangem hardware wallets work, and runs a SHA-256 based stake lottery for leader election.

XSX is the native coin of MethaloxChain, used for transaction fees, staking to secure the network, and as the reference asset for economic mechanisms.

## System Architecture

The node is a single binary (`methalox_end_game`) that handles all core functions:

- Block production and validation
- Transaction mempool management
- State maintenance (balances in XSX and other assets, stake in XSX)
- Peer-to-peer block and transaction propagation via libp2p Gossipsub + mDNS
- Public JSON-RPC server on port 9933 (configurable with `METHALOX_RPC_PORT`) for transaction submission and account queries
- Persistent state storage via bincode serialization to `chain_state.bin` (configurable)

## Consensus Mechanism

MethaloxChain employs a hash-based Proof-of-Stake lottery:

- Stake-weighted random leader selection using SHA-256 over previous block hash + validator address.
- Leaders produce blocks containing validated transactions from the mempool.
- Incoming blocks are validated for chain continuity, hash integrity, and lottery winner correctness before application.
- Block interval is configurable; the reference implementation targets approximately one second.

## Cryptography

### Dual-signature transactions

| Scheme | Public key | Signature | Signed message | Purpose |
|---|---|---|---|---|
| ML-DSA-44 (NIST FIPS 204) | 1312 bytes | 2420-byte detached | serialized transaction | Post-quantum default |
| secp256k1 ECDSA | 33 bytes (compressed) | 64-byte r‖s (65 accepted) | SHA-256(serialized transaction) | Tangem, air-gapped signers, software |
| secp256k1 + EIP-191 (Ledger) | 33 bytes (compressed) | 66 bytes: 0x19 ‖ r ‖ s ‖ v | keccak256("\x19Ethereum Signed Message:\n32" ‖ SHA-256(serialized transaction)) | Ledger Ethereum app |

- **Picking the scheme by key length**: the node decodes the sender public key. Exactly 33 bytes means a compressed secp256k1 key. Anything else is parsed as an ML-DSA-44 key and rejected if it isn't valid.
- **Serialized transaction**: the bincode encoding of the transaction with the `signature` field empty. The wallet signs exactly these bytes.
- **Addresses**: in this release, an address is the hex encoding of the sender public key. The v8 node line moves to short addresses, hex(SHA-256(public key)), and the transaction carries the full key in its own `public_key` field. The Methalox wallet targets the v8 format.
- **Robustness**: malformed keys, malformed signatures, unknown lengths and overflowing amounts are rejected with an error and never panic (covered by unit tests).
- **Ledger**: the Ledger Ethereum app cannot sign a raw SHA-256 digest, so Ledger accounts use the EIP-191 form above. The long-term plan is a dedicated Methalox Ledger app that shows XSX transaction fields and signs SHA-256(tx) directly.
- **Leader election**: SHA-256 hash lottery (a quantum-resistant hash function).
- **Security trade-off**: secp256k1 accounts are not quantum-resistant. They exist so today's hardware wallets work. Holders who want long-term post-quantum security should keep funds in ML-DSA-44 accounts.

## Methalox Wallet (Event Horizon Wallet)

The reference wallet product is the **Event Horizon Wallet**. Its app and desktop GUI are named **Methalox**.

- **Multiple accounts**: any number of ML-DSA-44 and secp256k1 accounts in one encrypted keystore (Argon2id key derivation, XChaCha20-Poly1305 per secret), plus watch-only, Ledger and Tangem accounts.
- **Hot mode (Tangem-style everyday wallet)**: build, sign and submit to the node RPC in one step.
- **Cold, air-gapped mode**: the signing key lives on a machine or device that never connects to the internet.
  1. The online machine creates an **unsigned transaction** and exports it as a file (USB) or as multi-part QR codes.
  2. The offline machine shows a summary and signs it.
  3. The **signed transaction** goes back to the online machine by QR / USB / file, is checked with the same verification logic the node uses, and is **broadcast**.
- **Trezor**: USB through Ethereum message signing on the same BIP-44 paths. Trezor firmware also wraps messages (EIP-191), so Trezor accounts use the same 66-byte EIP-191 signature form as Ledger.
- **Ledger**: USB-HID through the Ethereum app on BIP-44 paths m/44'/60'/0'/0/i (XSX has no registered SLIP-44 coin type). Accounts are paired as watch-only and signed on demand. Bluetooth isn't supported on desktop.
- **Tangem**: cards are reached through NFC on a phone. A desktop exports the 32-byte transaction hash, the card signs it with a Tangem SDK companion app, and the 64-byte signature is imported back and verified. This uses the plain secp256k1 path.

## Tokenomics

XSX is the native cryptocurrency of MethaloxChain, with a maximum supply cap of 105,000,000,000 coins.

- **Initial Allocation**: 21,000,000,000 XSX coins pre-mined to the founder address at genesis.
- **Transaction Fees**: 0.1% of transferred amount, denominated in the respective asset.
  - 50% awarded to the block-producing validator.
  - 50% allocated to founder rake, of which 1% of the XSX portion is permanently burned (deflationary mechanism).
- **Tail Emission**:
  - Base reward: 50 XSX coins per block.
  - Dynamic component: Additional XSX minted scaled to supply shortfall from cap (one XSX minted for every 10,000,000 below cap).
  - Total reward distributed pro-rata to all stakers based on their XSX stake proportion.

## Networking and RPC Interface

- **P2P Layer**: libp2p with TCP transport, Noise authentication, Yamux multiplexing, Gossipsub (topics: methalox-blocks, methalox-txs, methalox-sync), and mDNS for local discovery.
- **RPC**: JSON-RPC server bound to 0.0.0.0:9933 (configurable with `METHALOX_RPC_PORT`). It supports `submit_tx` for bincode-serialized transactions, which are gossiped to the network, and `get_account(address, asset)`, which returns balance, nonce and next nonce for wallets. The server handle is kept alive for the life of the node.

## Persistence and State Management

Full chain state is serialized using bincode and saved to the configured state file (default `chain_state.bin`) on graceful shutdown and periodically. On startup, the node attempts to load this file.

## Deployment and Operation

See DEPLOYMENT_GUIDE.md for full instructions.

Environment variables:
- METHALOX_NODE_ADDRESS
- METHALOX_STATE_FILE
- METHALOX_PORT
- METHALOX_BOOTNODE
- METHALOX_RPC_PORT (default 9933)

## Conclusion

MethaloxChain provides a complete, efficient blockchain node implementation that is post-quantum by default and works with hardware wallets through dual signatures, with modern consensus, balanced tokenomics centered on the XSX native coin, and robust persistence. The protocol is designed for ongoing development and community contribution.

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
