# Methalox v13.5.1 — Test Report

**Date**: December 12, 2026 · **Host**: 8 vCPU Intel Xeon, Linux · **Toolchain**: rustc / cargo 1.100.1 ·
All numbers below are measured, not estimated.

## 0. Founder-key fix (13.5.1)

| Check | Result |
|---|---|
| `cargo build --release` | 0 errors, **0 warnings** |
| `cargo test` | 0 errors, **0 warnings**; **70 passed, 0 failed, 1 ignored** (benchmark), 67.2 s |
| `cargo clippy --all-targets` | 2 warnings, both pre-existing `too_many_arguments` (8/7, 11/7) in private-domain escrow code; the new `redundant_slicing` lint was fixed |
| Founder regressions | `builtin_founder_key_has_the_owners_v13_address` ok · `builtin_founder_is_not_the_wrong_key_from_13_4_1_and_13_5_0` ok · `builtin_founder_genesis_balance_stake_and_state_binding` ok |
| Built-in founder → v13.5 address | `a36b07140ea2f0c4ba51a38f7857cdc15f9babea4f54dd8a6610eea0756cf782` (also recomputed independently with Python hashlib from `/workspace/founder_public/pubkey.hex`) |
| Default genesis hash | `1caf0800a4644a471f739aaddbbd7c3c298b2d60c6d58b6a1380af9480930ba5` (fingerprint `1caf0800`), genesis validator = the address above; `health` reports version `13.5.1`, chain `methalox-v13` |
| Live state binding | A state written by a 13.5.1 producer configured with a throwaway founder key, then opened by a 13.5.1 node on the built-in founder: node aborted (exit 134) with "saved founder key 99d411cf742de7d7… does not match the configured founder f37c28bf3e3f4343… (different network)"; file hash unchanged. Reopened with the same throwaway founder: "chain state loaded and replay-verified" |
| Retired key strings | the retired founder key prefix and its derived address prefix occur 0 times in this folder (the regression test stores those prefixes in two halves) |
| Multinode | 32 checks passed, 0 failed (below) |
| Release binary | sha256 `cd9174c76652f17b0e13ad1a32361364da9d4b45ddcc654ff15a2d96f20add5b` |

Multinode 13.5.1 run: phase 1 heights A=B=C=76, spread 0; all three signing modes confirmed and
replicated; throughput 6,920 accepted in 31 s (223.2 tx/s), 1,984 confirmed in the 30 s window
(64.0 tx/s), average tx 3,949 bytes, full 64-tx block 255,428 bytes; follower restart caught up in
4 s; invalid inputs rejected; private-domain anchor seen on A, B and C within 1 s (block 255);
two producers: blocks 258–288, 31/31 identical, founder 8 / validator2 23, spread 0.

The sections below are the 13.5.0 report, kept for reference.

### 13.5.0 report

**Date**: December 7, 2026 (runs finished 4:46 PM CST) · **Host**: 8 vCPU Intel Xeon, Linux ·
**Toolchain**: rustc / cargo 1.100.1 · All numbers below are measured, not estimated.

## 1. Build

| Check | Result |
|---|---|
| `cargo build --release` | 0 errors, **0 warnings** |
| `cargo test` (build + run) | 0 errors, **0 warnings** |
| `cargo clippy --all-targets` | 2 warnings, both `too_many_arguments` (8/7 and 11/7) in the private-domain code carried over from 13.4.1; a new `manual_checked_ops` lint in `loadgen` was fixed. No `#[allow]` added. |
| Final release binary | sha256 `5ef0b7d8a68bb9c64a5993520c0dfddddc3fb9e2758318c5b9703c68983388b0` |

## 2. Unit tests — 67 passed, 0 failed (+1 ignored benchmark), 44.5 s

**Per signing mode** (macro-generated, run for `mode_mldsa44`, `mode_secp256k1`, `mode_dual` — 18 tests):
`accepts_valid_transfer` (exact tagged lengths; accepted by `validate_tx`, block validation and mempool),
`rejects_wrong_key` (dual also with only the ML-DSA half wrong and with only the secp half wrong),
`rejects_tampered_field` (amount, to, timestamp, asset), `rejects_cross_chain_replay` (signed for
`methalox-v11`, and the 13.4 encoding), `rejects_address_mismatch`, `rejects_scheme_tag_confusion`
(sig tag and key tag set to 0x00–0x04/0xff, trailing bytes, missing tag, empty signature).

**Mode-specific and format tests**: `dual_signature_missing_either_half_is_rejected` (only ML-DSA
part, only secp part, each re-tagged as a single mode, zeroed secp part);
`high_s_secp256k1_signatures_are_rejected` (n − s twin proven equal after normalization, rejected
by the node and by the client card path); `same_keys_under_another_mode_give_another_address`;
`only_mldsa44_accounts_can_stake`; `transaction_field_order_is_frozen` (11 fields in the required
order, no `chain_id`, bincode layout); `signing_bytes_bind_domain_and_length_prefixed_chain_id`;
`chain_id_and_version_labels`; `legacy_and_foreign_state_files_are_rejected` (no magic → Foreign,
truncated → Corrupt, old chain ID / format 12 refused); `blocks_hashed_or_signed_for_the_old_network_are_rejected`;
`account_dirs_for_every_mode_and_hardware_card_flow` (keygen of all modes, no overwrite,
mismatched secret refused, card account has no secp secret, external card signature accepted);
`private_sign_only_signs_private_transfer_payloads`; `block_assembly_keeps_future_nonces_and_serves_one_tx_per_sender`
(regression test for the bug in §4); `wrong_chain_tx_rejected`.

**Carried over and adapted**: 21 `hybrid_private_tests` (encrypted ledgers, disclosure, ML-KEM
rotation, escrow, persistence, Bulletproofs, anchors — the anchor test now checks the v13 field
order, node account, tag and the v13 state file) and the 13.4.1 consensus tests (forged / unsigned /
oversized blocks, fee mismatch, duplicate sender, double spend, canonical-replay state check,
tail reward to the spendable account, stake rules).

## 3. Signature benchmark (single core, `--release`, 2,000 iterations each)

| Operation | Rate |
|---|---|
| Raw ML-DSA-44 verify (4,000-byte message) | **25,589 verifies/s** |
| Raw ML-DSA-44 sign | 11,902 signs/s |
| Full stateless tx check, ML-DSA-44 mode (decode, address, verify; 3,894 B tx) | 31,274 /s |
| Full stateless tx check, secp256k1 mode (259 B tx) | 32,681 /s |
| Full stateless tx check, dual mode (3,991 B tx) | 15,506 /s |

Run: `cargo test --release -- --ignored bench_ --nocapture --test-threads=1`. (An earlier run during
a multinode test gave 23,727 verifies/s; the table shows the run on an otherwise idle box.)

## 4. Multi-node run — `scripts/multinode_test.sh`, 32 checks passed, 0 failed

Three nodes on loopback (A producer, B and C followers), heartbeat 1 s, throwaway keys in `/tmp`
deleted on exit. The final run used the final binary.

| Phase | Result |
|---|---|
| 1. Mesh, 75 s | Heights A=B=C=76, max spread **0** over 15 samples, identical tip hash; 20 ML-DSA-44 loadgen txs confirmed on all three nodes |
| 1b. All three modes | Founder funded a secp256k1, a dual and a dual **card** account (1,000,000 each, equal on A/B/C). Each sent one transfer: secp256k1 1,000, dual 2,000, card 3,000 via `prepare-tx` → `card-sign-test` → `submit-tx`. Balances after fees 998,999 / 997,998 / 996,997 on A, B and C; recipient +6,000 on C |
| 1c. Throughput (below) | 6,920 txs accepted and all confirmed on C; tip hash identical |
| 2. Restart | C stopped at 259, A reached 279 in 20 s; C caught up in **2 s**; mode-account balances identical |
| 3. Invalid input | Malformed bytes → `Invalid transaction format`; unfunded signer → `Insufficient confirmed balance…`; dual card tx with another key's secp signature → `invalid secp256k1 signature`; replayed confirmed card tx → `Invalid nonce (mempool expects 2)`; stake from a secp256k1 account → `only ML-DSA-44 accounts can stake…` |
| 3b. Private domain | Domain `bank-a` on A, alice → bob 250 USD (ML-DSA-44 signed via `private-sign`, Bulletproofs proof valid). The anchor was in the mempool and gossiped at once, recorded as anchored on **A, B and C within 1 s**, and is a zero-amount `PRIVATE_ANCHOR` tx from the node's ML-DSA-44 account (tags 0x01, 2,421-byte signature) in block 283. Private balances on A: alice 750, bob 250; follower B has no private ledger (`private domain is not open`) |
| 4. Two producers, 120 s | validator2 (ML-DSA-44) staked 10,000,000; blocks 286–309: **24/24 identical on A, B, C**, founder 8 / validator2 16, max spread 0, 0 reorg lines; mean block interval 5.2 s, max 20 s |

### Throughput (phase 1c)

Consensus allows one tx per sender per block, so the load came from 64 parallel ML-DSA-44 senders
(64 = the per-block cap), each running `loadgen … 30` against node A for 30 s.

| Metric | Value |
|---|---|
| Accepted into the mempool | 6,920 txs in 30 s = **230.7 tx/s** (rejections were all `Mempool full`, cap 5,000) |
| Confirmed in blocks during the 30 s window | 1,984 txs in 31 blocks = **66.1 tx/s** (64 tx/block × 1 block/s) |
| Sustained confirmed, whole backlog | 6,920 txs over 161 s = 43.0 tx/s (the drain tail has a mean of 43.0 txs per block) |
| Average transaction size | **3,949 bytes** (ML-DSA-44 transfer, bincode) |
| Block size | full 64-tx block **255,428 bytes**; mean of the loaded blocks 172,425 bytes; cap 614,400 bytes / 64 txs |
| Drain after the load stopped | 130 s; all 6,920 confirmed and replicated to C |

Previous runs of the same phase on the same build: 230.7 / 223.2 tx/s accepted, 66.1 / 64.0 tx/s
confirmed in the window, 48.1 / 48.7 tx/s sustained. **Ceiling**: confirmed throughput is set
by the 64-tx block cap and the ~1 s block interval on this setup, not by signature
verification (~25,000 verifies/s on one core).

**Bug found and fixed by this test**: in the first throughput attempt one sender's queue stalled after
about 230 txs (`Invalid nonce (mempool expects 88)`). Block assembly in 13.4.x dropped a
sender's later-nonce tx whenever it came before the next-nonce tx in the pool. 13.5.0 keeps those
txs (`select_block_txs`); a regression unit test covers it. `loadgen` also no longer re-submits
pending nonces after a rejection.

## 5. Hygiene

- The deliverable folder contains no private keys, keystores, peer identities, `chain_state*.bin`
  or private-domain databases (checked before SHA256SUMS was written).
- All test keys, state and private-domain DBs were in `/tmp/methalox-v1350-test.*`, removed by the
  script's trap. The unit-test temp directories were deleted after each run.
