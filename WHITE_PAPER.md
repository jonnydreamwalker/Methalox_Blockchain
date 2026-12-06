# MethaloxChain Technical White Paper

## Version 1.3 (Dual-Signature + Methalox Wallet)
**Date**: December 6, 2026  
**Author**: Jonny Dreamwalker  

## Abstract

MethaloxChain is an experimental Layer 1 blockchain node written in Rust. The native asset is XSX. The implementation supports dual transaction signatures: ML-DSA-44 (NIST FIPS 204, quantum-resistant) and secp256k1 ECDSA (for hardware wallet and air-gapped compatibility). Consensus uses SHA-256 stake-weighted reward eligibility, a 105 billion XSX supply cap with controlled tail emission, differential fees with a 1% burn on the founder rake, and native multi-asset balances. Networking is libp2p (gossipsub + mDNS). State is persisted with bincode.

The companion Methalox wallet (GUI named Methalox) supports multiple accounts, hot wallet operation, and cold air-gapped signing (QR/file transfer so private keys never touch online devices).

This document describes the current research node and wallet design. It is not production software and carries no real value.

## Introduction

MethaloxChain is an independent research project. The single-file node prioritizes simplicity, post-quantum signatures, and practical hardware/air-gap compatibility via dual signatures. Leader selection uses a deterministic SHA-256 stake-weighted eligibility check. Genesis is deterministic.

XSX is the native unit used for fees and staking.

The Methalox wallet provides a Tangem-like experience: multi-account management, hot mode for online use, and cold mode with full air gap for high-security storage.

## System Architecture

Single binary (`methalox_end_game`):

- Block production and validation
- Transaction pool
- Multi-asset balances and XSX stake
- libp2p gossipsub (blocks, transactions, sync) + mDNS
- JSON-RPC for transaction submission (port configurable)
- Bincode state file (path configurable)

## Consensus

Stake-weighted reward eligibility:

- SHA-256 over previous block hash + validator address + domain separator.
- Higher stake increases eligibility probability.
- Incoming blocks must pass continuity, hash, and eligibility checks.
- Target block interval is approximately one second.

This is a deterministic eligibility primitive, not a full production VRF or fork-choice protocol.

## Cryptography

- Transaction signatures: Dual support.
  - ML-DSA-44 (quantum-resistant) for long public keys.
  - secp256k1 ECDSA (33-byte compressed public keys) for Ledger, Tangem, and air-gapped cold wallets. Signatures over SHA-256 of the serialized transaction (64 or 65-byte signatures supported).
- Detection is by public key length (33 bytes = secp256k1, otherwise ML-DSA-44).
- Addresses are the hex encoding of the public key.
- Block hashing and eligibility: SHA-256.
- libp2p peer identities currently use Ed25519 (classical). This is separate from chain signatures.

## Wallet: Methalox

The Methalox application (GUI name: Methalox) is designed for multi-account support with clear hot/cold separation:

- **Multi-account**: Create and manage multiple addresses/accounts in one interface.
- **Hot wallet mode**: Online key management for frequent, smaller-value transactions. Keys can be stored encrypted on the device.
- **Cold wallet / air-gap mode**: Private keys are generated and kept exclusively on an offline device. Transaction construction happens on the online side; the unsigned transaction is transferred (QR code, USB, or file) to the offline device for signing. The signed transaction is transferred back and broadcast. Private keys never leave the air-gapped environment.
- Supports both ML-DSA-44 and secp256k1 key types for maximum flexibility (including hardware wallets).

This provides a practical path from hot daily use to cold long-term storage, similar in spirit to Tangem cards + app workflows.

## Tokenomics

- Supply cap: 105,000,000,000 XSX.
- Genesis allocation: 21,000,000,000 XSX to the founder address.
- Fees: 0.1% of amount (asset-specific).
  - 50% to the block producer.
  - 50% founder rake; on XSX, 1% of the rake is burned (integer division) and subtracted from circulating supply.
- Tail emission: base 50 XSX + dynamic amount scaled to shortfall from cap, distributed pro-rata to stake. Capped so it cannot exceed remaining supply.

## Networking and RPC

- libp2p TCP + Noise + Yamux + Gossipsub + mDNS.
- Topics: methalox-blocks, methalox-txs, methalox-sync.
- RPC: `submit_tx` (bincode). Port set by `METHALOX_RPC_PORT` (default 9933).

## Persistence

State is saved to the file given by `METHALOX_STATE_FILE` (default `chain_state.bin`) on shutdown and periodically.

## Environment Variables

- `METHALOX_NODE_ADDRESS` (default node_001)
- `METHALOX_STATE_FILE` (default chain_state.bin)
- `METHALOX_PORT` (default 4001)
- `METHALOX_RPC_PORT` (default 9933)
- `METHALOX_BOOTNODE` (optional)

## Status

Dual-signature support compiles cleanly. The node produces blocks in local testing. The Methalox wallet skeleton supports the hot/cold air-gap multi-account model. It remains experimental research software. Multi-node adversarial testing, sequential candidate-state execution, independent fee verification, and a real VRF are still open items.

## IMPORTANT LEGAL DISCLAIMER

MethaloxChain is experimental software provided “as is” for research and education only. It is not a security, investment product, or financial instrument. No returns, dividends, or economic benefits are promised. Users are solely responsible for legal compliance. Full disclaimer is in LEGAL_DISCLAIMER.md.

**Last updated**: December 6, 2026
