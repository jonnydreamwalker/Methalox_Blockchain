# Methalox Blockchain (XSX)
### *The World's Most Efficient Private Settlement Layer*

**v9 — post-quantum primary.** Transactions are signed with **ML-DSA-44** (NIST FIPS 204, post-quantum), the primary and default scheme. **secp256k1** is accepted **only for hardware-wallet convenience** (Ledger, Trezor, Tangem). The node picks the scheme from the public key length: a 33-byte compressed key means secp256k1, anything else is ML-DSA-44. Addresses are short: `hex(SHA-256(public_key))`. Leader election is a SHA-256 stake lottery; consensus itself uses no classical curve.

Confidentiality without Complexity: blinding factors and commitments are reserved in the transaction struct for native privacy (not active yet).

Deflationary Rake: the founder's share of fees is partly burned, so founder success reduces circulating supply.

![Methalox Logo](https://github.com/user-attachments/assets/f615e50d-d061-45bc-b555-38bc87c3be9b)

Optimized for AI Agents. Our codebase is structured for immediate context-loading by Cursor, Windsurf, and GitHub Copilot.

Engineered for the Wyoming Digital Asset Framework.

Zero Bloat Architecture. Single-file Rust core targeting ~1s block time.

## Status

> **The founder constants ship as placeholders.** The node refuses to start until
> `FOUNDER_MLDSA_PUBLIC_HEX` and `FOUNDER_ADDRESS` in `src/main.rs` are replaced with the owner's
> ML-DSA-44 public key and its short address. The founder private key is generated offline by the
> owner with the wallet and never enters this repository. See **[SWITCHOVER.md](SWITCHOVER.md)**.

## Key Features

- **Signatures (dual, by public key length)**
  - **ML-DSA-44** over the serialized transaction — primary, default, post-quantum.
  - **secp256k1** ECDSA over SHA-256(tx) (64/65-byte, **high-S normalised** before verifying) — for air-gapped and Tangem raw-hash signers.
  - **secp256k1 + EIP-191** (66-byte `0x19 ‖ r ‖ s ‖ v`) — what the Ledger and Trezor Ethereum apps and the Tangem app produce; verified by recovering the signer key.
- **Short addresses**: `hex(SHA-256(public_key))`; the transaction carries its own `public_key`.
- **Transaction field order** (fixed, part of the signing format): `from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset`.
- **Chain id** `methalox-testnet-v9`: gossip protocol id, topic names and the genesis hash are bound to it; sync messages carry the genesis hash; a state file of another chain (e.g. v8) is refused with a `rm` instruction. v8 peers cannot join.
- **Consensus**: hash-based stake lottery, ~1 second block interval.
- **Supply**: 105 billion XSX cap, 21 billion pre-allocated to the founder at genesis, dynamic tail emission.
- **Fees**: 0.1% of the amount; 50% to the block's validator, 50% founder share of which 1% (XSX) is burned.
- **Multi-asset** balances with per-(address, asset) nonces.
- **P2P**: libp2p Gossipsub + mDNS + batch sync.
- **JSON-RPC** (port 9933, `METHALOX_RPC_PORT`): `submit_tx`, `get_balance`, `get_nonce`, `get_block`, `get_stats` (includes `chain_id` and `genesis_hash`).
- **Methalox wallet (Event Horizon Wallet)**: separate repository `Methalox_Wallet` — multiple accounts, hot and cold air-gapped modes (QR / USB / file), Ledger, Trezor and Tangem, CLI `methalox` and a desktop GUI named **Methalox**.

## Build and test

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust >= 1.85
git clone https://github.com/jonnydreamwalker/Methalox_Blockchain.git
cd Methalox_Blockchain
cargo build --release      # 0 warnings
cargo test                 # 29 unit tests
```

## Run a node

1. Set the founder constants (once, see [SWITCHOVER.md](SWITCHOVER.md)); `./target/release/methalox_end_game check-founder <PUBKEY_HEX> <ADDRESS>` verifies a pair.
2. Start:

```bash
export METHALOX_NODE_ADDRESS=<64-hex short address of this validator>   # the founder address for the founder node
export METHALOX_STATE_FILE=chain_state.bin
export METHALOX_PORT=4001
nohup ./target/release/methalox_end_game > methalox.log 2>&1 &
```

Environment variables: `METHALOX_NODE_ADDRESS`, `METHALOX_STATE_FILE`, `METHALOX_PORT` (4001), `METHALOX_BOOTNODE`, `METHALOX_RPC_PORT` (9933). `METHALOX_DEV_FOUNDER_PUBKEY_HEX` is a **test-only** override (separate `-dev` chain id); never set it on a real node.

## Known limitations (see the white paper for details)

- The chain id is not part of the transaction signing message (cross-chain replay is possible between chains where a sender has the same nonce). Pending decision.
- Blocks are not signed yet; a block's validator is an address, not a verified key.
- Ledger, Trezor and Tangem are tested against simulated devices only.

## Documentation

- [Switchover guide (new founder, new chain)](SWITCHOVER.md)
- [White Paper](WHITE_PAPER.md)
- [Deployment Guide](DEPLOYMENT_GUIDE.md)
- [Legal Disclaimer](LEGAL_DISCLAIMER.md)

## IMPORTANT LEGAL DISCLAIMER

MethaloxChain is experimental software. See LEGAL_DISCLAIMER.md for the full disclaimer.

**Last updated**: December 6, 2026
