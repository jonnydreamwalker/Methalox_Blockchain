# Neshamah Chain: work in progress (branch `neshamah-dev`)

**This is not the live Methalox node.** The running chain is Methalox v13.5.1 on the `main` branch (tag `v13.5.1`).
This branch holds ongoing work toward Neshamah Chain, the whole system of Methalox plus seven lamp chains
(BTC, ETH, XRP, NEAR, Hedera, Algorand, IOTA). Methalox stays the core chain and XSX stays the coin; the live chain ID
`methalox-v13` is unchanged.

**Nothing here is activated.** None of this code runs on the live chain, and no new rule on this branch is switched on.
Several pieces are tested building blocks that are not yet wired into consensus, the state file or RPC (for example the
founder coin lock, the lamp retirement and DOWN rules, and the SLH-DSA second-signature check). Work happens on this
branch and is merged to `main` only after review.

## Read these first

| File | What it is |
|---|---|
| [`docs/WHITE_PAPER_DRAFT.md`](docs/WHITE_PAPER_DRAFT.md) | White paper draft. Marks what is LIVE (v13.5.1), what is IN DEVELOPMENT, and what is only DESIGNED. A draft, not published. |
| [`docs/ARCHITECTURE_AND_SECURITY_SPEC.md`](docs/ARCHITECTURE_AND_SECURITY_SPEC.md) | Architecture and security specification, with decisions labelled DECIDED, PROPOSED or OPEN. |
| [`docs/PHASED_PLAN.md`](docs/PHASED_PLAN.md) | Phased plan with a pass/fail gate for each phase. |
| [`WORKSPACE_STATUS.md`](WORKSPACE_STATUS.md) | What is built, what is not, the last test results and the security-advisory table. |
| [`docs/MIXED_VERSION_TEST_PLAN.md`](docs/MIXED_VERSION_TEST_PLAN.md), [`docs/MLDSA_KEY_MIGRATION_PLAN.md`](docs/MLDSA_KEY_MIGRATION_PLAN.md) | Supporting test and key-migration plans. |

## What is in the code

The v13.5.1 single-file node was split into a Rust workspace of crates (`crates/`), with the live node's behaviour kept
byte-identical and checked against recorded vectors from v13.5.1 and a recorded 3-node chain replay. On top of that:

- ML-DSA-44 signing on the RustCrypto `ml-dsa` library (the old `pqcrypto` library is removed).
- An experimental scroll module (threshold secret sharing with witness halves) and `methalox-spiritgraph`
  (integer-only sound and image carriers, with the lamp voices and the Methalox 8th voice). Simulated ceremonies only.
- Tested building blocks, not yet wired in: founder genesis-share lock, lamp retirement and DOWN rules, SLH-DSA-SHA2-192s
  verification for major actions, scroll re-deal for 5-of-6, and the quantum-canary key derivation.
- A `cargo xtask prove` gate: format, a secret-key fence, a guardian shard fence, clippy, build, tests, dependency
  checks, a multi-node run and fuzz targets.

Not built: BFT finality, the Demiurge record and Altar, the lamp stamping itself, the key ceremony with real operators,
the wallet, and the exchange features. See `docs/PHASED_PLAN.md`.

## Honest limits

- Not audited. No independent security review has been done.
- Some dependencies still carry documented advisories with no fix available (see `WORKSPACE_STATUS.md` and `deny.toml`).
- The classical parts of the node (libp2p transport, secp256k1 account mode) are not post-quantum.
- SLH-DSA and ML-DSA implementations are recent RustCrypto releases without a known independent audit.
- No private keys, keystores or chain state are in this repository, and none should ever be committed.

## Build and test

```
cargo build --workspace
cargo test --workspace
cargo xtask prove      # all gates; takes several minutes
```

Needs a stable Rust toolchain (1.100.1 was used) and, for the fuzz step only, a nightly toolchain with `cargo-fuzz`.

## License

MethaloxChain is licensed under the **Business Source License 1.1** (BUSL-1.1). See [`LICENSE`](LICENSE) for the full terms.
Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.

In plain words:

- You may read the code, review it, audit it for security, test it, research it, and run it on non-production test networks.
- Any production use, including running a node or validator on a live network, or offering it as a service, needs a separate written agreement with the licensor, Jonathan B. Roberts.
- Four years after each version is first publicly released, that version becomes available under the Apache License, Version 2.0.
- BUSL-1.1 is not an open-source license during those four years.

Third-party crates keep their own licenses; see [`NOTICE`](NOTICE).

Experimental software, no real value. See `LEGAL_DISCLAIMER.md`.
