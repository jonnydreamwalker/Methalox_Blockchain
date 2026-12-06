# Methalox Blockchain (XSX)

Experimental Layer 1 research node and companion **Event Horizon Wallet** (the Methalox CLI and GUI).

Version 9 is a **new chain**: chain id `methalox-testnet-v9`, a new genesis and a new founder. It is not a continuation of earlier testnets. This is research software, not a production network and not an investment product. No real value.

**ML-DSA-44 (NIST FIPS 204) is the primary, post-quantum signature scheme.** secp256k1 is accepted only so hardware wallets can sign (Ledger, Trezor, Tangem). Addresses are short: `hex(SHA-256(public_key))`.

**Live founder address:** `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93`

The founder ML-DSA-44 key was generated offline by the owner. Only the public key and this address are in `src/main.rs`. The private key is not in this repository. Genesis allocates 21,000,000,000 XSX and 10,000,000 stake to that address. The genesis hash is `f14c06aa3d182bedde9fe244509fe51f93c25d9e733e975a4c6b1505917a48c1`.

Operational switchover (stop an older node, back up and remove its state, start v9, verify, roll back): **[SWITCHOVER.md](SWITCHOVER.md)**. The node still refuses to start if the founder constants are reverted to placeholders, if the key is invalid, or if a retired earlier founder is used.

## What v9 implements

- **Dual signatures, selected by public key length.** 33-byte compressed key = secp256k1; anything else = ML-DSA-44.
  - ML-DSA-44 over the serialized transaction — default accounts and the founder.
  - secp256k1 ECDSA over SHA-256(tx), 64- or 65-byte, with **S normalised** before verifying (high-S accepted) — air-gap and Tangem raw-hash import.
  - secp256k1 EIP-191, 66-byte `0x19 ‖ r ‖ s ‖ v`, verified by recovering the signer — Ledger and Trezor Ethereum apps, and the Tangem app over WalletConnect.
- **Short addresses**: `hex(SHA-256(public_key))`. The transaction carries `public_key`.
- **Fixed field order** (part of the signing format): `from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset`.
- **Malleability**: a transaction is identified by (from, asset, nonce), never by signature bytes. The pool keeps one entry per key and prunes stale entries.
- **Chain id** `methalox-testnet-v9`: gossip protocol id, topic names and the genesis hash are bound to it; sync messages carry the genesis hash; a state file from another chain (for example v8) is refused with a `rm` instruction and is not overwritten. Earlier peers can connect over TCP or mDNS; they cannot exchange blocks or transactions.
- **Consensus**: SHA-256 stake lottery, about one second per block. This is eligibility, not a full fork-choice or VRF.
- **Supply and fees**: 105 billion XSX cap; 21 billion to the founder at genesis; 0.1% fee (stake transactions pay 0); 50% to the validator, 50% founder share of which 1% of the XSX share is burned; dynamic tail emission.
- **JSON-RPC** (port 9933, `METHALOX_RPC_PORT`): `submit_tx`, `get_balance`, `get_nonce`, `get_block`, `get_stats` (includes `chain_id` and `genesis_hash`). There is no `get_account`.
- **Event Horizon Wallet** (separate repository, `Methalox_Wallet`): multi-account encrypted keystore, hot and cold air-gapped flows, watch-only accounts, Ledger, Trezor and Tangem, CLI `methalox` and desktop GUI `methalox-gui`.

`commitment` and `blinding_factor` are reserved for privacy and have no effect yet.

## Security model (read this)

Two limitations are current behaviour and matter operationally:

1. **Blocks are not signed.** Any process started with `METHALOX_NODE_ADDRESS` set to a validator address can produce blocks for that validator without a private key, and peers will accept them if they extend the tip. At genesis that address is the founder. An attacker **cannot** spend the founder allocation or redirect the founder rake without the founder private key. They **can** race or fork with another founder-addressed node, and they **can**, once others stake, collect a staker's block rewards by impersonating that address. The fix is validator-signed blocks; it is not in v9. Details and a design sketch are in the [white paper](WHITE_PAPER.md#10-security-model).
2. **The transaction signing message does not include the chain id.** A signature could be replayed on another chain where the same sender has the same nonce. Isolating networks (gossip, topics, genesis, sync) already prevents v8 and v9 from sharing transactions automatically; adding the chain id to the signed bytes is a pending decision because it changes the wallet and the wire format together.

Ledger, Trezor and Tangem have been tested against simulators and a fake Tangem app, not yet on real hardware. JSON-RPC listens on all interfaces; firewall it if the node is public.

## Build and test

Rust 1.85 or newer.

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
git clone https://github.com/jonnydreamwalker/Methalox_Blockchain.git
cd Methalox_Blockchain
git checkout methalox-v9    # until this branch is merged
cargo build --release       # 0 warnings
cargo test                  # 29 unit tests (they use an in-memory throwaway founder)
./target/release/methalox_end_game check-founder "<PUBLIC_KEY_HEX>" "13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93"
```

## Run a node

Follow [SWITCHOVER.md](SWITCHOVER.md) if you are moving off an older chain. Then:

```bash
export METHALOX_NODE_ADDRESS=13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93   # founder node; any other validator must already be staked
export METHALOX_STATE_FILE=chain_state.bin
export METHALOX_PORT=4001
export METHALOX_RPC_PORT=9933
# optional: export METHALOX_BOOTNODE=/ip4/<ip>/tcp/4001/p2p/<peer_id>
./target/release/methalox_end_game
```

Several nodes on one machine need different `METHALOX_PORT`, `METHALOX_RPC_PORT` and `METHALOX_STATE_FILE` values. `METHALOX_DEV_FOUNDER_PUBKEY_HEX` is a test-only override on a separate `-dev` chain id; never set it on a real node.

## Wallet

The Event Horizon Wallet is a separate project (`Methalox_Wallet`):

```bash
cd Methalox_Wallet
cargo build --release                         # CLI
cargo build --release --features ledger,trezor,gui
cargo test --features ledger,trezor,gui
```

See that repository's README for commands, the cold flow, hardware pairing and the Tangem guide (`docs/TANGEM.md`).

## Documentation

- [Switchover guide](SWITCHOVER.md) — founder key record, wipe old state, start v9, verify, roll back
- [White paper](WHITE_PAPER.md) — protocol, security model and roadmap
- [Deployment guide](DEPLOYMENT_GUIDE.md)
- [Legal disclaimer](LEGAL_DISCLAIMER.md)

## Roadmap

Validator-signed blocks; optional chain id in the signing message; real-device hardware testing and dedicated device apps; tighter consensus; confidential transactions; wallet hardening. See the white paper.

## Disclaimer

Experimental research software only. See [LEGAL_DISCLAIMER.md](LEGAL_DISCLAIMER.md). Not an investment, security or financial product.

**Last updated**: December 6, 2026
