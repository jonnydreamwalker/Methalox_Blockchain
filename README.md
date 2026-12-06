# Methalox Blockchain (XSX)

Experimental Layer 1 research node (v6).

**Current status**: Compiles and produces blocks locally. ML-DSA-44 transaction signatures, SHA-256 stake-weighted reward eligibility, 105B cap, fee/burn mechanics, multi-asset balances, libp2p networking.

Not production software. No real value.

## Key Points (v6)

- Signatures: ML-DSA-44
- Eligibility: SHA-256 stake-weighted (higher stake → higher chance)
- Block time: ~1 s
- Supply: 105 billion XSX cap + controlled tail emission
- Fees: 0.1% with 50/50 split; 1% integer burn on founder XSX rake (reduces circulating supply)
- Networking: libp2p gossipsub + mDNS + basic sync
- Persistence: bincode state file

## Quick Start

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env
git clone https://github.com/jonnydreamwalker/Methalox_Blockchain.git
cd Methalox_Blockchain
cargo build --release
```

Run:

```bash
export METHALOX_NODE_ADDRESS=<founder_or_staked_hex>
./target/release/methalox_end_game
```

## Documentation

- [White Paper](WHITE_PAPER.md)
- [Deployment Guide](DEPLOYMENT_GUIDE.md)
- [Legal Disclaimer](LEGAL_DISCLAIMER.md)

## Disclaimer

Experimental research software only. See LEGAL_DISCLAIMER.md. Not an investment, security, or financial product.

**Last updated**: December 6, 2026
