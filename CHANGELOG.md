# Changelog

## 13.4.1 — 2026-12-07 (maintenance release of 13.4.0)

No consensus, wire-format, state-format or cryptography changes. A 13.4.1 node uses the same
chain ID, genesis, gossip topics, transaction/block encoding and signing payloads as 13.4.0.

### Build fixes
- **`use ml_kem::KeyExport` added to the source.** `ml-kem = "=0.3.4"` moved `to_bytes()` onto the
  `KeyExport` trait; 13.4.0 (`main-7.rs`) did not compile without a manual edit.
- **Cargo `[[bin]] path` is `src/main.rs`** (13.4.0's `Cargo-3.toml` pointed at `main.rs` in the
  crate root, which did not match the standard layout).

### Warning cleanup (13.4.0: 6 release / 11 test warnings → 13.4.1: 0 / 0), no `#[allow]` added
- `validator_secret_path()` — removed. It defaulted to `validator_mldsa44.sk`, but the node
  deliberately loads a validator secret only when `METHALOX_VALIDATOR_SECRET_FILE` is set (follower
  otherwise). Wiring it in would have silently changed that behaviour. The default filename is
  now one constant, `DEFAULT_VALIDATOR_SECRET_FILE`, used by `keygen` and `loadgen`.
- `known_block()` — wired in. `consider_side_block` duplicated its exact logic inline; it now calls
  `known_block()` (same behaviour, single definition) and a unit test covers it.
- `load_private_domain_authority_from_env()` — removed. It was described as a "legacy CLI entry
  point", but no CLI command or RPC called it; the per-domain loader plus the explicit
  `METHALOX_DEFAULT_PRIVATE_DOMAIN` fallback inside `load_private_domain_authority_for()` covers it.
- `sign_private_anchor_transaction` was `pub` while `Transaction` is private (`private_interfaces`);
  in a binary crate `pub` has no meaning, so it is now private like the rest of the API.
- Unused `ReadableTable` import moved into the test module that uses it; needless `mut` removed;
  unused test bindings replaced by `_`.

### Clippy (`cargo clippy --all-targets`): 29 warnings (after the compiler-warning cleanup) → 2
- Fixed: redundant imports, `Copy` types cloned (`SecretKey`, `PeerId`, `Option<SecretKey>`),
  `or_insert_with(HashMap::new)` → `or_default()`, eager `cloned()` before `filter`, collapsible
  `if`, `let…else` → `?`, needless borrow / `as_bytes().len()`, `&[x.clone()]` → `slice::from_ref`,
  and the complex tuple return type of `encrypt_private_state` now has a named alias.
- Left (reported, not silenced): `too_many_arguments` on `escrow_authorization_signing_bytes`
  (8) and `PrivateDomain::prepare_outgoing_escrow` (11). Folding these into a parameter struct
  changes the private-domain API and its tests; that is a design change for a later release, not
  a patch.

### Labels
- `NODE_VERSION` `13.4.0-hybrid-integrated-prototype` → `13.4.1`; Cargo `version` → `13.4.1`;
  header comment updated. A unit test checks `NODE_VERSION == CARGO_PKG_VERSION`.
  `NODE_VERSION` is only reported over RPC/logs and in the libp2p identify string (which no peer
  checks), so the change does not partition 13.4.0 and 13.4.1 nodes.
- **`CHAIN_ID` stays `methalox-v11`** (decision for Jonny). It is the network identifier, not the
  software version: it is inside every signed transaction, checked on state load, matches v11.5 on
  main, and the gossip topics / state formats are the v11 family. Renaming it is a hard fork that
  invalidates existing state files and signed transactions. A doc comment now says this in the code.
- **Experimental PoS gate unchanged** (decision for Jonny): production still requires
  `METHALOX_ENABLE_EXPERIMENTAL_POS=1`; the default stays follower-only.

### Tests
- Unit tests now write chain state under the system temp dir (one file per test thread).
  13.4.0's tests wrote `chain_state_v11.bin` into the package directory from parallel threads.
- `fee_mismatch_rejected` had a tautological assertion (`!valid || fee == 999`, always true) and an
  unused variable; it now checks the tampered block against a fresh peer.
- New unit tests (36 → 44): ML-DSA-44 signed transfer accepted (positive control); amount tampering
  rejected; signature from another ML-DSA key rejected; chain ID bound into the signed payload
  (re-labelled cross-chain tx fails signature check); `Transaction` field order frozen (JSON
  order + bincode prefix); CLI signing path matches node verification; `known_block`;
  version label consistency.
- New `scripts/multinode_test.sh` (3-node lockstep, follower restart, invalid-input rejection,
  two producers / fork check). Throwaway keys live in a `/tmp` mktemp dir removed by an exit trap.

### Client tooling
- `loadgen` was refactored into shared helpers (`load_client_signing_key`, `sign_transaction`,
  `submit_signed_tx`, `fetch_xsx_nonce`, `new_xsx_transaction`) with unchanged behaviour.
- New `transfer` and `stake` subcommands built on the same helpers. They exist so a second
  validator can be funded and staked in the multi-node test. They sign locally with the account's
  own ML-DSA-44 key file and submit over RPC; no node-side change.

## 13.4.0
Original `main-7.rs` / `Cargo-3.toml` (kept unchanged in `originals/` on the desktop).
