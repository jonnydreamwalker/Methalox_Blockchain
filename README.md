# Methalox / XSX — v11.5.0

Experimental Layer-1 research node (signed blocks, locator sync, loadgen, 2/3-node sims).

## Quick start
```bash
cargo build --release
./target/release/methalox_end_game keygen ./validator_mldsa44.sk
# set METHALOX_NODE_ADDRESS + METHALOX_FOUNDER_ADDRESS to printed address
# set METHALOX_VALIDATOR_SECRET_FILE=./validator_mldsa44.sk
./target/release/methalox_end_game
```

## Sims
```bash
# 2-node lockstep / catch-up
./sim_2node.sh
# 3-node (1 producer + 2 followers) — requires validator secret on A
MODE=1prod HEAD_START=5 RUN_SECS=40 ./sim_3node.sh
```

## Load generator
```bash
./target/release/methalox_end_game loadgen http://127.0.0.1:9933 ./validator_mldsa44.sk <address> 20 1
```

Research / experimental only. Not production-ready.

---

# Methalox Blockchain (XSX)

Experimental Layer 1 research node with dual-signature support and companion Methalox wallet.

**Current status**: Compiles and produces blocks locally. Dual signatures (ML-DSA-44 quantum + secp256k1 ECDSA for hardware/air-gap), SHA-256 stake-weighted reward eligibility, 105B cap, fee/burn mechanics, multi-asset balances, libp2p networking.

Not production software. No real value.

## Key Points

- Signatures: Dual — ML-DSA-44 (quantum-resistant) + secp256k1 (Ledger/Tangem/air-gap compatible). Detected by public key length.
- Eligibility: SHA-256 stake-weighted (higher stake → higher chance)
- Block time: ~1 s
- Supply: 105 billion XSX cap + controlled tail emission
- Fees: 0.1% with 50/50 split; 1% integer burn on founder XSX rake (reduces circulating supply)
- Networking: libp2p gossipsub + mDNS + basic sync
- Persistence: bincode state file
- Wallet: Methalox GUI — multi-account, hot mode + cold air-gapped signing (QR/file transfer)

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
