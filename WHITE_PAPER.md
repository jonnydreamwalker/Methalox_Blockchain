# MethaloxChain Technical White Paper

## Version 1.1 (Quantum-Proof Update)
**Date**: December 5, 2026  
**Author**: Jonny Dreamwalker  

## Abstract

MethaloxChain is a high-performance Layer 1 blockchain protocol designed for efficiency, security, and long-term economic sustainability. The native cryptocurrency, XSX, serves as the primary unit of account, medium of exchange, and staking asset within the network. The core node implementation features a hash-based stake lottery for leader selection (replacing classical VRF), configurable block intervals targeting approximately one second, a fixed supply cap of 105 billion XSX coins, controlled dynamic tail emission, differential transaction fee structures with targeted burn, and native multi-asset support. Signatures use ML-DSA-44 (NIST post-quantum). The system employs libp2p for peer-to-peer networking and provides a public JSON-RPC interface for transaction submission. State persistence is achieved through bincode serialization.

This document describes the current quantum-resistant implementation.

## Introduction

MethaloxChain is an independent blockchain protocol developed as a research and technological demonstration project. The node software is written in Rust for performance and safety. The protocol prioritizes fast finality, fair leader selection, and a balanced emission schedule to support sustained network participation. It has been upgraded to post-quantum cryptography using ML-DSA-44 for signatures and a SHA-256 based stake lottery for leader election.

XSX is the native coin of MethaloxChain, used for transaction fees, staking to secure the network, and as the reference asset for economic mechanisms.

## System Architecture

The node is a single binary (`methalox_end_game`) that handles all core functions:

- Block production and validation
- Transaction mempool management
- State maintenance (balances in XSX and other assets, stake in XSX)
- Peer-to-peer block and transaction propagation via libp2p Gossipsub + mDNS
- Public RPC server on port 9933 for transaction submission
- Persistent state storage via bincode serialization to `chain_state.bin` (configurable)

## Consensus Mechanism

MethaloxChain employs a hash-based Proof-of-Stake lottery:

- Stake-weighted random leader selection using SHA-256 over previous block hash + validator address.
- Leaders produce blocks containing validated transactions from the mempool.
- Incoming blocks are validated for chain continuity, hash integrity, and lottery winner correctness before application.
- Block interval is configurable; the reference implementation targets approximately one second.

## Cryptography

- **Signatures**: ML-DSA-44 (NIST FIPS 204) for all transaction signatures. Addresses are the hex encoding of the ML-DSA public key.
- **Leader Election**: SHA-256 hash lottery (quantum-resistant hash function).
- No classical curves (ed25519/schnorrkel) are used for chain logic.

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
- **RPC**: JSON-RPC server bound to 0.0.0.0:9933, supporting `submit_tx` for bincode-serialized transactions. Submitted transactions are gossiped to the network.

## Persistence and State Management

Full chain state is serialized using bincode and saved to the configured state file (default `chain_state.bin`) on graceful shutdown and periodically. On startup, the node attempts to load this file.

## Deployment and Operation

See DEPLOYMENT_GUIDE.md for full instructions.

Environment variables:
- METHALOX_NODE_ADDRESS
- METHALOX_STATE_FILE
- METHALOX_PORT
- METHALOX_BOOTNODE

## Conclusion

MethaloxChain provides a complete, efficient, and now quantum-resistant blockchain node implementation with modern consensus, balanced tokenomics centered on the XSX native coin, and robust persistence. The protocol is designed for ongoing development and community contribution.

## IMPORTANT LEGAL DISCLAIMER – READ CAREFULLY

MethaloxChain is experimental software and a technological research project. All materials, including this document, the repository, and associated code, are provided "as is" for informational and educational purposes only.

- **Not Financial Advice or Investment Offer**: MethaloxChain and XSX are not securities, commodities, or investment products. No information herein constitutes financial, investment, legal, tax, or other advice. Participation in the network does not entitle any person to profits, dividends, returns, or any economic benefit.

- **High Risk and No Guarantees**: Blockchain technologies involve substantial risk, including complete loss of value or functionality. There are no representations or warranties (express or implied) regarding performance, security, availability, or future development. The project may be modified, discontinued, or rendered inoperable at any time without notice.

- **Regulatory Compliance**: MethaloxChain is not registered with any financial or securities regulatory authority worldwide. Users are solely responsible for determining and complying with all applicable laws, regulations, and restrictions in their jurisdiction. Use may be prohibited in certain jurisdictions.

- **Liability Limitation**: To the maximum extent permitted by law, the developers, contributors, founders, and associated parties disclaim all liability for any direct, indirect, incidental, consequential, or punitive damages arising from use of MethaloxChain, XSX, or related materials, including but not limited to loss of funds, data, or opportunity.

- **No Reliance**: Users must conduct independent due diligence and not rely on any statement, omission, or implication in project materials.

- **Governing Law**: This disclaimer shall be governed by the laws of Wyoming, United States of America, without regard to conflict of law principles.

By accessing, downloading, using, or participating in MethaloxChain, you acknowledge that you have read, understood, and agree to this disclaimer in its entirety.

**Last updated**: December 5, 2026
