# MethaloxChain Technical White Paper

## Version 1.2 (v6 Update)
**Date**: December 6, 2026  
**Author**: Jonny Dreamwalker  

## Abstract

MethaloxChain is an experimental Layer 1 blockchain node written in Rust. The native asset is XSX. The current implementation uses ML-DSA-44 (NIST FIPS 204) for transaction signatures, SHA-256 for block hashing and stake-weighted reward eligibility, a 105 billion XSX supply cap with controlled tail emission, differential fees with a 1% burn on the founder rake, and native multi-asset balances. Networking is libp2p (gossipsub + mDNS). State is persisted with bincode.

This document describes the v6 research node. It is not production software and carries no real value.

## Introduction

MethaloxChain is an independent research project. The single-file node prioritizes simplicity and post-quantum signatures for transactions. Leader selection uses a deterministic SHA-256 stake-weighted eligibility check. Genesis is deterministic.

XSX is the native unit used for fees and staking in the current code.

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

- Transaction signatures: ML-DSA-44. Addresses are the hex encoding of the public key.
- Block hashing and eligibility: SHA-256.
- libp2p peer identities currently use Ed25519 (classical). This is separate from chain signatures.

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

v6 compiles and produces blocks in local testing. It remains an experimental research node. Multi-node adversarial testing, sequential candidate-state execution, independent fee verification, and a real VRF are still open items.

## IMPORTANT LEGAL DISCLAIMER

MethaloxChain is experimental software provided “as is” for research and education only. It is not a security, investment product, or financial instrument. No returns, dividends, or economic benefits are promised. Users are solely responsible for legal compliance. Full disclaimer is in LEGAL_DISCLAIMER.md.

**Last updated**: December 6, 2026
