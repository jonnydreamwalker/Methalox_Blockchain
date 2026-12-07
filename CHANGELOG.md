# Changelog

## 13.5.0 — December 7, 2026 (from 13.4.1)

**New network.** Chain ID `methalox-v11` → `methalox-v13`. 13.5 nodes reject v11.5 / 13.4
transactions, blocks, gossip and state files. There is no automatic migration of balances.

### Selectable signing modes per account
- New tagged account keys and signatures: `0x01` ML-DSA-44 (default), `0x02` secp256k1 hardware
  card (**not quantum-safe**), `0x03` dual (ML-DSA-44 **and** secp256k1, both required).
  Exact lengths 1313 / 34 / 1346-byte keys and 2421 / 65 / 2485-byte signatures; unknown tags,
  trailing bytes, tag mismatch, uncompressed or off-curve secp keys and high-S ECDSA are rejected.
- secp256k1 signs `SHA-256("METHALOX-TX-SECP256K1-V13\0" ‖ signing_bytes)` with low-S ECDSA
  (crate `secp256k1` 0.29, compressed 33-byte keys).
- Addresses are now `hex(SHA-256("METHALOX-ADDR-V13\0" ‖ tagged_public_key))` (64 hex chars),
  committing to the mode and every key. **This replaces the 2624-hex pubkey addresses of 13.4.**
- One verification path (`verify_tx_stateless`) for mempool, tx validation and block validation,
  replacing three duplicated copies of the signature checks.
- Validator and block signing stay ML-DSA-44 only: `Stake` from secp256k1 or dual accounts is
  rejected; the validator ID is the ML-DSA-44 account address, so fees and rewards land in a
  spendable account.

### Transaction format and signing domain
- Field order restored to `from, public_key, to, amount, kind, signature, timestamp, nonce,
  commitment, blinding_factor, asset`; the `chain_id` field is removed from the struct.
- Signing bytes: `"METHALOX-TX-V13\0" ‖ u64le(len) ‖ chain_id ‖ bincode(tx without signature)`.
- Blocks: hash and signature are domain-separated (`METHALOX-BLOCK-HASH-V13\0`,
  `METHALOX-BLOCK-SIG-V13\0`) and bind the chain ID.
- State file: `METHALOX-STATE-V13\0` magic + format 13; foreign files are refused without being
  touched; default file `chain_state_v13.bin`. Gossip topics `methalox-*-v13-<genesis_fp>`.

### CLI
- `keygen <mldsa44|secp256k1|dual> <dir> [card_pubkey_hex]`, `account-info`, `prepare-tx`,
  `submit-tx` (hardware card flow), `card-sign-test` (test-only card stand-in), `private-sign`
  (private-domain payloads only). `transfer`, `stake` and `loadgen` take an account directory.
- `loadgen` gained `[max_secs]`, reports accepted TPS and average tx size, and no longer
  re-submits pending nonces after a rejection (it backs off on the same nonce and stops after 20
  consecutive rejections).

### Fixes
- **Block assembly dropped valid pending transactions** (present in 13.4.x): when a sender's
  later-nonce transaction came before its next-nonce transaction in the pool, it was silently
  removed, leaving a nonce gap that stalled every later transaction of that account
  ("mempool expects N"). Found by the new throughput test. `select_block_txs` now keeps future
  nonces for later blocks and only drops stale or invalid transactions; regression test added.
- Removed the built-in default validator secret path and the unused founder-key constant hack.
- `src/main.rs`: the closing line `// יְהֹוָה יִרְאֶה` is the last line of the file again
  (code had been appended after it); the opening blessing stays on line 1.

### RPC
- New `get_block_size` (bincode size, tx count, timestamp and the block caps).
- `get_balance` is keyed by the 64-hex address.

### Tests
- 44 → 67 unit tests (+1 ignored benchmark): every mode × accept / wrong key / tampered field /
  cross-chain replay / address mismatch / scheme-tag confusion; dual missing either half; high-S;
  same keys in another mode; stake mode rule; field order; signing bytes; chain ID; state magic;
  old-domain blocks; account directories and the card flow; `private-sign` scope; block assembly.
- `scripts/multinode_test.sh`: transfers from all three modes incl. the card flow, throughput
  phase, private-domain anchor seen by followers, plus the 13.4.1 phases.

## 13.4.1 — December 7, 2026

See the 13.4.1 release (compile fix for `ml-kem` 0.3.4, warning cleanup, `transfer` / `stake`
subcommands, multinode harness).
