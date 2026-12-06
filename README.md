# Methalox Blockchain (XSX)

Experimental Layer 1 research node and companion **Event Horizon Wallet** (the Methalox CLI and GUI).

**Version 10** is a **new chain**: chain id `methalox-testnet-v10`, a new genesis, **signed blocks and strong fork prevention**. **v9** (`methalox-testnet-v9`, branch `methalox-v9`) is the previous version and stays available unchanged; v10 refuses v9 peers, gossip, state files and signatures. This is research software, not a production network and not an investment product. No real value.

**ML-DSA-44 (NIST FIPS 204) is the primary, post-quantum signature scheme.** Validator and block keys are ML-DSA-44 only. secp256k1 is accepted only for transaction signatures from hardware wallets (Ledger, Trezor, Tangem). Addresses are short: `hex(SHA-256(public_key))`.

**Live founder address:** `13a3df128e41477d3096419c217211dedff9b711e40308d5dca924e47e082a93` (unchanged from v9)

The founder key was generated offline by the owner; only its public key and address are in `src/main.rs`, and **no node needs the founder private key**. Genesis allocates 21,000,000,000 XSX and 10,000,000 stake to the founder address and registers a separate **genesis validator block key** for it (`GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX`). That constant ships as a placeholder: **the node refuses to start until you set it** (see [SWITCHOVER.md](SWITCHOVER.md)). The genesis hash depends on it and is printed at startup.

## What v10 adds (fork prevention)

- **Signed block headers.** Every block is signed with the proposer's ML-DSA-44 block key over a domain-separated SHA-256 header hash that covers chain id, height, slot, timestamp, previous hash, Merkle transaction root, fees, proposer address and proposer key id.
- **Validator keys registered on chain by signed transactions.** An address's first `Stake` must register a block key with a proof of possession; `RotateValidatorKey` and `UnregisterValidator` change it. The account key (ML-DSA, or secp256k1 on a hardware wallet) signs these transactions; the block key stays on the validator machine.
- **One leader per 2-second slot**, chosen by stake among validators with a registered key, from a seed that block contents cannot influence.
- **Every gossip and sync block is verified**: link, slot and timestamp (max 2 s in the future), header hash, signature present and valid, proposer registered with stake and the key it names, proposer is the slot leader, body matches the header. Invalid blocks are rejected; a peer is banned after 3 invalid messages.
- **Fork choice**: heaviest chain (one point per non-equivocating block), ties to the lower tip slot then the lower hash, a **64-block finality checkpoint** (no deeper reorgs), replaced transactions return to the pool.
- **Equivocation detection**: two blocks by one validator for one slot both weigh 0; evidence is kept and served by `get_equivocations` (no slashing yet). A node never signs twice for a slot (persistent guard file).
- **Chain id in the transaction signing message**: `"METHALOX-TX-V10\0" ‖ len ‖ chain_id ‖ bincode(tx without signature)`. Signatures never replay across chains.
- **Old chain refused hard**: new chain id, gossip protocol id and topics, genesis bound to the chain id, versioned state file (a v9/v8 `chain_state.bin` is refused with an `rm` instruction and not touched). The retired v8 founder stays locked out.

Unchanged from v9: dual transaction signatures (ML-DSA-44; secp256k1 raw with S normalised; secp256k1 EIP-191 for Ledger/Trezor/Tangem app), fixed transaction field order `from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset`, (from, asset, nonce) replay identity, 105 billion cap, 0.1% transfer fee (50% proposer, 50% founder share with 1% of the XSX share burned). Tail emission now goes only to eligible validators (stake and a registered key).

JSON-RPC (port 9933): `submit_tx`, `get_balance`, `get_nonce`, `get_block`, `get_stats` (with `chain_id`, `genesis_hash`, `finalized_height`), and new `get_head`, `get_validators`, `get_equivocations`.

## Security model (read this)

v10 removes the v9 limitation that blocks were unsigned. What remains open (details in the [white paper](WHITE_PAPER.md#11-security-model-and-open-limits)):

- **No slashing** of equivocating validators, and **no unstaking** (stake stays locked after unregistering).
- **Predictable leader schedule**, so a known leader could be targeted by denial of service.
- **Long-range attacks** with old keys against a node that syncs from scratch; finality is a **local 64-block checkpoint**, not BFT, so a partition longer than that needs a manual resync.
- The **validator key file is plaintext** (mode 0600, outside the repository), not encrypted.
- Sync is broadcast over gossip; hardware wallets are tested only against simulators; JSON-RPC listens on all interfaces.

## Build and test

Rust 1.85 (tested with rustc 1.85.1).

```bash
git checkout methalox-v10
cargo build --release                 # 0 warnings
cargo test --release                  # 50 unit and integration tests
cargo test --release --features dev-adversary --target-dir target/dev-adversary
```

Live fork test (four nodes on localhost, dev chain, throwaway keys in a temp dir; needs the wallet CLI built next to this checkout, `curl` and `jq`):

```bash
cargo build --release --features dev-adversary --target-dir target/dev-adversary
./scripts/live_fork_test.sh           # two honest validators + two adversarial nodes; prints PASS/FAIL lines
```

The `dev-adversary` feature builds test-only attack code (unsigned, forged-proposer, unregistered and out-of-turn blocks). It works only on the dev chain id and is never part of a normal build.

## Run a validator node

Follow [SWITCHOVER.md](SWITCHOVER.md) for the v9 → v10 steps. In short:

```bash
./target/release/methalox_end_game validator-keygen          # ~/.methalox/validator.key (0600), prints the public key
# put the public key in GENESIS_VALIDATOR_MLDSA_PUBLIC_HEX (src/main.rs), rebuild, then:
./target/release/methalox_end_game check-genesis-validator "$(cat ~/.methalox/validator.key.pub)"
export METHALOX_VALIDATOR_KEY=$HOME/.methalox/validator.key
export METHALOX_STATE_FILE=chain_state.bin METHALOX_PORT=4001 METHALOX_RPC_PORT=9933
# optional: export METHALOX_BOOTNODE=/ip4/<ip>/tcp/4001/p2p/<peer_id>
./target/release/methalox_end_game
```

A node without a key (or with a key not registered on chain) follows the chain. `METHALOX_NODE_ADDRESS` is ignored since v10. To add another validator: run `validator-keygen` on its machine, `validator-pop <STAKER_ADDRESS>`, then send `methalox send --from <staker> --stake --amount N --validator-pubkey-file validator.key.pub --validator-pop <POP>` from the wallet.

`METHALOX_DEV_FOUNDER_PUBKEY_HEX` + `METHALOX_DEV_GENESIS_VALIDATOR_PUBKEY_HEX` (both or neither) select throwaway keys on the separate `methalox-testnet-v10-dev` chain; never set them on a real node.

## Wallet

The Event Horizon Wallet is a separate project (`Methalox_Wallet`, branch `v10`). It signs for `methalox-testnet-v10` by default (`--chain-id` / `METHALOX_CHAIN_ID`), refuses to submit to a node of another chain, and has the validator commands (`send --stake --validator-pubkey... --validator-pop ...`, `validator rotate`, `validator unregister`).

```bash
cd Methalox_Wallet
cargo build --release
cargo test --all-features
```

## Documentation

- [Switchover guide](SWITCHOVER.md) — v9 → v10: validator key, genesis constant, wipe v9 state, start, verify, roll back
- [White paper](WHITE_PAPER.md) — protocol, fork rules, security model and roadmap
- [Deployment guide](DEPLOYMENT_GUIDE.md)
- [Legal disclaimer](LEGAL_DISCLAIMER.md)

## Disclaimer

Experimental research software only. See [LEGAL_DISCLAIMER.md](LEGAL_DISCLAIMER.md). Not an investment, security or financial product.

**Last updated**: December 6, 2026
