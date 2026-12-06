# Methalox Blockchain (XSX)
### *The World's Most Efficient Private Settlement Layer*

**Quantum-Proof Core**: Signatures use ML-DSA-44 (NIST post-quantum). Leader election uses a SHA-256 stake lottery. No classical curves remain in the consensus or signature path.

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
- **Cryptography**: ML-DSA-44 signatures + SHA-256 lottery.
- **Block Time**: ~1 second.
- **Supply Model**: 105 billion XSX cap with dynamic tail emission.
- **Transaction Fees**: 0.1% fee with 50/50 split and 1% burn on founder XSX rake.
- **Multi-Asset Native Support**.
- **P2P Networking**: libp2p gossipsub + mDNS + basic sync.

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

See **DEPLOYMENT_GUIDE.md** for full instructions and **WHITE_PAPER.md** for the technical overview.

## Documentation

- [White Paper](WHITE_PAPER.md)
- [Deployment Guide](DEPLOYMENT_GUIDE.md)
- [Legal Disclaimer](LEGAL_DISCLAIMER.md)

## IMPORTANT LEGAL DISCLAIMER

MethaloxChain is experimental software. See LEGAL_DISCLAIMER.md for the full disclaimer.

**Last updated**: December 5, 2026
