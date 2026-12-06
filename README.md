# Methalox Blockchain (XSX)
### *The World's Most Efficient Private Settlement Layer*

**Dual-Signature Core**: Transactions can be signed with **ML-DSA-44** (NIST FIPS 204, post-quantum) or **secp256k1** (for Ledger and Tangem hardware wallets and air-gapped signers). The node picks the scheme from the public key length: a 33-byte compressed key means secp256k1, and anything else means ML-DSA-44. Leader election uses a SHA-256 stake lottery. Consensus itself uses no classical curves. secp256k1 is an opt-in, per-account choice for hardware compatibility.

Confidentiality without Complexity: Built for Native Privacy. Blinding factors and commitments are already in the transaction struct—native privacy is coming fast.

Deflationary Rake: The only chain where the Founder’s success actively burns the supply.

![Methalox Logo](https://github.com/user-attachments/assets/f615e50d-d061-45bc-b555-38bc87c3be9b)

Unlike VC-backed chains, Methalox aligns founder success with token scarcity. Every transaction fee collected by the founder permanently reduces the total circulating supply.

Optimized for AI Agents. Our codebase is structured for immediate context-loading by Cursor, Windsurf, and GitHub Copilot.

Engineered for the Wyoming Digital Asset Framework.

Beyond XSX: Native support for Tokenized Treasuries, Private Credit, and Stablecoins.

Zero Bloat Architecture. Single-file Rust core targeting ~1s finality.

## Key Features

- **Consensus**: Hash-based stake lottery for fair block production.
- **Cryptography**: Dual signatures, ML-DSA-44 (post-quantum) or secp256k1 (hardware wallets), picked by public key length. SHA-256 lottery.
- **Hardware wallets**: secp256k1 ECDSA over SHA-256(tx) (Tangem, air-gapped signers). The Ledger Ethereum app signs EIP-191 `personal_sign` messages, which this node accepts as a 66-byte signature.
- **Methalox wallet (Event Horizon Wallet)**: multiple accounts, Tangem-style hot mode, and a cold air-gapped mode (QR / USB / file), with a desktop GUI named **Methalox**.
- **Block Time**: ~1 second.
- **Supply Model**: 105 billion XSX cap with dynamic tail emission.
- **Transaction Fees**: 0.1% fee with 50/50 split and 1% burn on founder XSX rake.
- **Multi-Asset Native Support**.
- **P2P Networking**: libp2p gossipsub + mDNS + basic sync.
- **JSON-RPC** (port 9933, `METHALOX_RPC_PORT`): `submit_tx`, `get_account(address, asset)`.

## Quick Start (Node Operators)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env
git clone https://github.com/jonnydreamwalker/Methalox_Blockchain.git
cd Methalox_Blockchain
cargo build --release
```

Run with environment variables for multi-node:

```bash
export METHALOX_NODE_ADDRESS=my_node_01
export METHALOX_STATE_FILE=chain_state.bin
export METHALOX_PORT=4001
nohup ./target/release/methalox_end_game > methalox.log 2>&1 &
```

## Methalox Wallet (Event Horizon Wallet)

**Methalox** is the wallet app (CLI `methalox`, desktop GUI `methalox-gui`). It is set up like a Tangem-style wallet:

- **Multiple accounts.** Each account is ML-DSA-44 or secp256k1, kept in an encrypted local keystore (Argon2id + XChaCha20-Poly1305).
- **Hot mode.** Build, sign and submit to the node RPC in one step.
- **Cold (air-gapped) mode.** Keys never touch the internet:
  1. The online machine exports an **unsigned transaction** as a file or multi-part QR (`create-unsigned`).
  2. The offline machine checks and **signs** it (`sign-offline`).
  3. The **signed transaction** comes back over QR / USB / file, gets verified with the node's own rules (`import-signed`), and is **broadcast**.
- **Hardware.** Ledger and Trezor over USB (Ledger through the Ethereum app, Trezor through Ethereum message signing; `m/44'/60'/0'/0/i`, paired as watch-only accounts, both signing the EIP-191 form this node accepts). Tangem cards act as air-gapped signers through a phone, signing the raw SHA-256 transaction hash. Bluetooth Ledger isn't supported on desktop.

The wallet project lives next to the node in `Methalox_Wallet/`. See its README for commands.

See **DEPLOYMENT_GUIDE.md** for full instructions and **WHITE_PAPER.md** for the technical overview.

## Documentation

- [White Paper](WHITE_PAPER.md)
- [Deployment Guide](DEPLOYMENT_GUIDE.md)
- [Legal Disclaimer](LEGAL_DISCLAIMER.md)

## IMPORTANT LEGAL DISCLAIMER

MethaloxChain is experimental software. See LEGAL_DISCLAIMER.md for the full disclaimer.

**Last updated**: December 6, 2026
