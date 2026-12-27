# Methalox workspace: refactor status (local commits only, not pushed)

Base: Methalox v13.5.1 final, src/main.rs sha256 44d02f3f97bb5497baa86a16c8869b33708db354618cf218fd75fa0859eddb6f
(remote main 27c3507, tag v13.5.1). Genesis hash 1caf0800a4644a471f739aaddbbd7c3c298b2d60c6d58b6a1380af9480930ba5.
Toolchain: stable rustc 1.100.1 from ~/.rustup; nightly is used for cargo-fuzz only. g++-14 was installed on the
box for libfuzzer. Build with CARGO_TARGET_DIR=/workspace/methalox-workspace-target. Run all gates: cargo xtask prove.

## Crate layout (lines)
| crate | lines | contents |
|---|---|---|
| methalox-types | 156 | Transaction (field order unchanged), TransactionKind, Block, SyncMessage, PublicSettlementAnchor, CHAIN_ID, anchor validation, escrow relay wire types (EscrowPhase, EscrowReceipt, PrivateRelayRequest/Response) |
| methalox-crypto | 547 lib.rs + 167 keystore.rs + 139 kem.rs | signing schemes, AccountKey, addresses, signing bytes, verification (ML-DSA-44 via RustCrypto ml-dsa), AccountSigner, MlDsaSigner handle; keystore: every secret key file load, write and generation, secp256k1 test signer; kem: opaque MlKemSecret, private-payload sealing and opening |
| methalox-ledger | 214 | LedgerState and methods, fee rule, fee split and burn, tail reward, supply constants |
| methalox-mempool | 101 | Mempool, MAX_MEMPOOL, duplicate check, pending nonce chain, pending debit reservation, pruning |
| methalox-store | 121 | ChainStore, STATE_MAGIC, state format version, MethaloxChainState / PersistedChainState, state file encode/decode, atomic writer |
| methalox-consensus | 1,401 | MethaloxChain: block production and validation, fork choice, sync locators, replay, consensus constants, state path, replay-verified load |
| methalox-net | 197 | libp2p behaviour, build_swarm, persistent peer identity, sync requests, escrow relay command |
| methalox-private | 2,620 | private domains, KEM envelopes, ZK balance proofs, encrypted redb state, cross-domain escrow, escrow relay processing, domain authority loading |
| methalox-rpc | 1,427 | build_rpc_module(): the JSON-RPC method table; RPC-only helpers (private DB path, RPC token check, anchor and account tx builders), NODE_VERSION |
| methalox-cli | 489 | run_client_command and every client command, RPC HTTP client |
| methalox-env | 197 | Clock and Entropy traits, SystemClock / FixedClock, SeededEntropy, InjectedRng, with_clock / with_entropy |
| methalox-node | 2,798 main.rs (about 525 production lines, the rest inline tests) + test files | binary: startup, validator key loading, RPC server bind and start, libp2p event loop, block production timer |
| xtask | 371 | cargo xtask prove, including the secret-key fence |
| fuzz (separate workspace) | 4 targets | Transaction, Block, SyncMessage, AccountKey decoders, raw ML-DSA verify |

## Done (one local commit per step; golden vectors and replay re-run after every step)
- Golden vectors captured from the unmodified v13.5.1 source. Recorded 3-node chain replay: blocks 0..80 in the
  tree, full 294 blocks outside it (METHALOX_FULL_REPLAY=/workspace/methalox-workspace-notes/multinode_chain.json).
- MethaloxChain split into LedgerState, ChainStore and Mempool; ledger methods on LedgerState. Crates carved out:
  types, crypto, ledger.
- ML-DSA-44 verification, signing, key generation and key loading all go through RustCrypto ml-dsa 0.1.3 behind
  methalox-crypto (module mldsa44, commit 0adc011). pqcrypto is removed from the workspace. See the Dec 13 safety
  section below.
- PrivateDomain, escrow and the private relay take &MlDsaSigner, an opaque handle; the private-domain code holds no
  raw secret keys.
- Escrow clippy fix with typed parameter structs; cargo fmt. libp2p 0.57 (one allow, scoped to the derive module).
  serde 1.0.230.
- Property tests (proptest): XSX supply conservation; sender nonce +1 and no other nonce moves; fee rule.
- Fuzz: 4 cargo-fuzz targets, run by scripts/fuzz_all.sh (FUZZ_SECS, default 15) and wired into prove.
- Mixed-version runs (docs/MIXED_VERSION_TEST_PLAN.md), each 32 PASS / 0 FAIL:
  - M1: A new, B v13.5.1, C new.
  - M2: A v13.5.1, B new, C v13.5.1.
  - M3: A new, B new, C v13.5.1 (reference binary sha256 prefix cd9174c76652f17b): 32 PASS / 0 FAIL.
  - M3 rerun with per-node evidence (A, B = 3d9c355 build sha256 b7c9e8ca95e3a012; C = v13.5.1 cd9174c76652f17b,
    logged at every node start): 32 PASS / 0 FAIL, 0 failed checks.
- ML-KEM-768 recipient secrets are opaque (MlKemSecret, zeroized, redacted Debug) and payload sealing and opening
  (encapsulation, HKDF-SHA256, XChaCha20-Poly1305) live in methalox-crypto; the node never sees a shared secret or
  derived key. Envelope wire format unchanged (commit 3d9c355).
- Crates carved out: mempool (e1733f4), store (284c32c), consensus (2ff9384), net (1e78c3f), private (38184ee),
  rpc (a994bfb), cli (d92a834); clock and randomness injection in methalox-env (836d32f).
- Dependency graph (every edge points down; no cycles):
  - env, types: none
  - crypto -> env, types; store -> types
  - ledger -> types, crypto; mempool -> types, ledger
  - consensus -> env, types, crypto, ledger, mempool, store
  - net -> types, consensus
  - private -> env, types, crypto, consensus, net
  - rpc -> types, crypto, ledger, consensus, net, private
  - cli -> types, crypto, consensus, private, rpc
  - node (binary) -> types, crypto, ledger, store, consensus, net, private, rpc, cli
- Clock and randomness: now_secs() and every OsRng use (secp256k1 keygen, payload and private-state nonces,
  Pedersen blinding, Bulletproof scalars) go through methalox-env. Production installs no override, so they are
  exactly SystemTime and OsRng. Tests inject FixedClock / SeededEntropy per thread (restored on panic); covered by
  env and crypto tests (repeatable secp256k1 keygen and payload nonce).
- consensus keeps per-test-thread state files test-only through its test-state-paths feature, enabled only by
  methalox-node's dev-dependencies (resolver 2: release builds do not enable it, checked with cargo tree).
- multinode_test.sh retries the per-node rpc_version query (5 tries, 0.5 s apart).
- No raw secret keys outside methalox-crypto (commit fba193a). The validator key and block signing, private-request
  and anchor-tx signing, domain authority loading, account keygen and load, KEM keygen and decapsulation, and the
  card-sign-test command all go through opaque handles (MlDsaSigner, Secp256k1TestSigner) or keystore functions.
  Every log and error string is unchanged.
- Secret-key fence in prove (pure Rust, xtask): fails on mldsa44::SecretKey, secp256k1::SecretKey,
  SecretKey::from_bytes/from_slice, detached_sign(, mldsa44::keypair(, generate_keypair(, DecapsulationKey or
  sign_ecdsa( in non-test code outside crates/methalox-crypto. Code under #[cfg(test)] (inline modules and test file
  modules) is excluded. Unit-tested in xtask.

## Last cargo xtask prove (HEAD 836d32f + this status file)
| step | result | detail |
|---|---|---|
| fmt | PASS | |
| secret-key fence | PASS | 11 production files scanned, 0 violations |
| clippy -D warnings | PASS | |
| release build | PASS | 88 s |
| test | PASS | 80 node tests (2 ignored: capture tool, full replay without env), 3 env, 2 crypto, 2 xtask |
| deny | FAIL | known advisories only (9), see table below |
| audit | FAIL | known advisories only (9), see table below |
| multinode | PASS | 321 s, 0 failed checks; every node start logged rpc_version=13.5.1 |
| fuzz | PASS | 4 targets, 10 s each |

## Advisories (updated Dec 13, 2026, commit 0adc011): deny and audit PASS
Cleared by removing pqcrypto (ML-DSA-44 now entirely on RustCrypto ml-dsa): RUSTSEC-2026-0586, RUSTSEC-2026-0657,
RUSTSEC-2026-0166, RUSTSEC-2026-0162, RUSTSEC-2026-0163.
Documented exceptions (no usable patched release; reasons in deny.toml and .cargo/audit.toml, by ID, no blanket ignore):
| advisory | crate | why it stays | what fixes it |
|---|---|---|---|
| RUSTSEC-2025-0141 unmaintained | bincode 1.3.3 | bincode 1 is the consensus wire, hash and signing format; no maintained release | an in-house byte-identical bincode-1 codec checked against golden vectors and replay (not done) |
| RUSTSEC-2026-0620 AVX-512 scalar mult bug | curve25519-dalek 4.1.3 | on 4.0-4.1.3 the AVX-512 backend is compiled only with nightly; all node/release builds use stable 1.100.1 | bulletproofs moving to dalek 5, or replacing bulletproofs |
| RUSTSEC-2026-0283 unmaintained | clear_on_drop (via bulletproofs 5.0.0, latest) | no vulnerability reported | same as above |
| RUSTSEC-2024-0436 unmaintained | paste (compile-time proc-macro via libp2p 0.57 -> if-watch 3.2.2 -> netlink-packet-core ^0.8) | no runtime code; if-watch pins the paste-using 0.8 line | an if-watch release on netlink-packet-core 0.9 |
cargo-deny reports unmaintained crates only for direct dependencies, so the last two are listed in .cargo/audit.toml only.

## methalox-spiritgraph and the scroll lock (Dec 13, 2026; commits 7591785, 37ac224, 5e2708b)
Built and tested (code in the tree, tests passing). Design choices still to confirm are marked PENDING.
- methalox-crypto feature `scroll` (src/scroll.rs, off by default; only methalox-spiritgraph enables it): SIMULATED
  7-operator ceremony (each operator Shamir-shares its own 32-byte secret 6-of-7 over GF(256); dealer and share hash
  commitments published up front; K_rel = XOR of the seven secrets, never formed until opening); witness halves
  (Enoch, Elijah) with seal-time fingerprints; ML-KEM-1024 + HKDF-SHA256 + XChaCha20-Poly1305 capsules (fixed
  1,933 bytes, AlgSuiteId 0x0001, AAD binds record id, record hash, position, session, lamp, share, witness, KEM
  ciphertext and nonce); open_scroll needs >= 6 verified lamp pieces AND both halves; with 7 pieces two 6-subsets
  must agree (detects an inconsistent dealing); verify_opening lets anyone check a published reveal. All secrets in
  opaque, zeroized handles. ml-kem gets its `hazmat` feature (encapsulate_deterministic with injected randomness).
- methalox-spiritgraph: integer-only (no f32/f64 anywhere, test-enforced). CORDIC trig (constants in code);
  RS(255,223) Reed-Solomon written in-crate (no new dependency) with hash-checked numbered frames and interleaving;
  16-tone FSK sound (16 kHz, 10 ms); strict WAV; strict minimal PNG (stored deflate only); cell-grid image carrier;
  SPEC-002 voices (mHz, Q16), 7 lobes, golden apex only once CROWNED, sour note only on a real failed check,
  text + haptic; revealed face image (left half from Enoch's half, right from Elijah's, both need K_rel) with
  verify_revealed_face; tool `spiritgraph-samples` writes to spiritgraph-samples/ (gitignored, DEMO keys).
- Measured (release, this box): per lamp sound 5.68 s (181,804-byte WAV, 159-byte payload); image 536x1304 px
  (700,366-byte PNG, two capsules); make 7 ms, read by both witnesses 25 ms. Noise (SIMULATED white noise only):
  4/4 exact at +6, 0, -3, -6 dB; 0/4 at -9 and -12 dB (refused, never decoded to wrong data).
- prove: new step "guardian shard fence" (no crate named *guardian* may reach methalox-spiritgraph or crypto's
  `scroll` feature, transitively; unit-tested with synthetic manifests; today 0 guardian crates exist).
- Fuzz: 5 new targets (decode_capsule, decode_sound, decode_image, decode_stream, parse_face_text), 9 in total.
- Not built: pairwise ML-KEM channels between ceremony operators; ML-DSA opening receipts; a second independently
  written renderer (Phase 5 gate); real speaker/microphone measurement.
- prove at 5e2708b: fmt PASS; secret-key fence PASS (24 files, 0 violations); guardian shard fence PASS (15 crates,
  0 guardian crates, 0 violations); clippy PASS; build PASS 87 s; test PASS 139 s (spiritgraph 17 integration + 3
  unit, crypto scroll 2, xtask 4); deny FAIL and audit FAIL on the same 9 known advisories only (no new advisory);
  multinode PASS 409 s, 0 failed checks; fuzz PASS, 9 targets.
- Workspace Cargo.toml: dev-profile opt-level 3 for ml-kem, module-lattice, sha3, keccak (test speed only).

## Open items and known limits
- Fence limits: the KEM checks are name-based (decapsulate(, secret_key_bytes, shared_secret, the ML-KEM HKDF
  labels). The node API takes only &MlKemSecret, which has no byte accessor, so the type system enforces the rest.
- Randomness that cannot be injected (drawn inside the libraries): ML-KEM-768 key generation and encapsulation (ml-kem), the bulletproofs range-proof transcript RNG,
  and libp2p's Ed25519 peer key generation.
- cli depends on rpc only for new_account_transaction; moving that builder down (to consensus) would let cli drop
  rpc. Left as is: it is still a downward edge.
- private keeps the fixed test DB master key test-only through its test-db-key feature (dev-dependency only).
- No golden vector for private envelope bytes: nonces are random, so the KEM move is covered by round-trip,
  wrong-key, key-rotation and auditor tests plus an unchanged byte-level port of HKDF info and AEAD calls.

## Methalox 8th voice DECIDED (Dec 13, 2026)
- DECIDED by Jonny: the Methalox 8th voice (k = 8, near 880 Hz) sings in every state that carries a Methalox stamp:
  SEALED, SEALED awaiting crown, CROWNED and WITNESSED. While BUILDING only the 7 lamp voices play. Methalox is not a
  lamp; the face keeps lamp_voices ([Voice; 7]) and methalox_voice (Option) apart. The golden apex lights only at
  CROWNED and stays lit at WITNESSED. The config switch (MethaloxVoice / DisplayConfig) is removed; the face state is
  FaceState (Building, Sealed, AwaitingCrown, Crowned, Witnessed).
- DECIDED by Jonny: only in AWAITING CROWN the Methalox voice pulses ("calling the 7th"): integer triangle envelope,
  period 16,000 samples (1 s at 16 kHz), from 1/4 amplitude (floor 16384 Q16) to full and back. Steady tone in SEALED
  with all 7, CROWNED and WITNESSED. verify_methalox_tone refuses a pulse elsewhere or a steady tone while awaiting
  crown. Text line: methalox_8th_voice=present tone=pulsing period_samples=16000 floor_q16=16384; haptic adds 8
  repeating taps (80 ms on, 920 ms off) while awaiting crown.
- Missing or altered 8th voice in any stamped state, or an 8th voice present while BUILDING, fails deterministically.
- Golden vectors updated on purpose: voices/face_numbers now include the 8th voice at CROWNED; new vectors for
  voices_building, face_numbers_sealed / awaiting_crown / witnessed, pulse_envelope and chord_awaiting_crown_pcm.
- Samples regenerated in spiritgraph-samples/, with chord_awaiting_crown.wav, chord_building.wav, chord_witnessed.wav.
- Docs: spec O13 and 7.5, white paper, phased plan marked DECIDED; spec 7.3 now says witnesses publish fingerprints of
  their halves; design note that the scroll yields render seeds (pending Jonny's okay).
- Prove after the 8th-voice change: fmt, secret-key fence, guardian shard fence, clippy, build, test, multinode (0 failed checks) and fuzz (9 targets) PASS; deny and audit FAIL on the same 9 known advisories only.

## Safety features round (Dec 13, 2026; commits 0adc011, 4087d7e, a6610a7, ce34b0b; local only, nothing pushed)
Built (code in the tree, tests passing):
- ML-DSA-44 on RustCrypto ml-dsa only (crates/methalox-crypto/src/mldsa44.rs). Same byte formats (1312 / 2420 /
  2560-byte FIPS 204 mldsa44.sk). Existing key files load through ml-dsa from_expanded (deprecated in ml-dsa, used in
  exactly one place, after an s1/s2 range check, and the derived public key is compared with the configured one).
  Signing stays hedged, empty context, randomness from methalox-env (so tests can seed it). One-time cross-check before
  pqcrypto was removed: 300 pqcrypto keypairs, keys load, derived public keys match, signatures verify both ways.
  Tests: 7 in mldsa44 plus the existing recorded-chain and golden signature checks.
- Founder genesis-share lock module (crates/methalox-ledger/src/founder_lock.rs, spec 14.2): 18 tests (spec names
  plus view, genesis config and a small exhaustive floor check). The lock follows rotation through a founder lock
  group: every address that has held the role stays bound, and the group's balance + staked may not fall below the
  still-locked amount. This is at least as strict as the spec's PROPOSED per-address share; Jonny to confirm.
  Not wired into consensus, the state file or RPC: activation (upgrade or fresh genesis) is OPEN, and the founder
  kinds of 14.1 it hooks into are not built.
- Lamp rules (crates/methalox-spiritgraph/src/lamp_rules.rs, spec 6.7 point 5 and 6.9): 10 tests. Retirement needs
  the founder declaration plus one witness co-signature, 30-day withdrawable window, Guardian advice logged without
  authority, records sealed earlier stay valid and are marked. DOWN only when a quorum of independent sources sees
  no new block for the wait; a live chain with failing stamps is censorship (resend from fresh address, different
  relay, raise fee, alert; no switch). PROPOSED constants: PROPOSED_DOWN_WAIT_SECS = 86,400, PROPOSED_DOWN_SOURCE_QUORUM = 3.
- SLH-DSA-SHA2-192s major-action verification (crates/methalox-crypto/src/slhdsa.rs, spec 18.2), RustCrypto slh-dsa
  0.2.0 (pure Rust, FIPS 205; first stable release Dec 3 2026 after a long rc series; about 2.1M downloads; no
  independent audit known). 6 tests with a labelled TEST-ONLY key. Verification only.
Not built this round (stopped for time, in order): the gap re-deal of the scroll (5-of-6 on retirement, fresh 6-of-7
on replacement; needs the scroll module generalised from a fixed 7 lamps), the quantum canary escrow and safety mode
(18.1), the SLH-DSA TransactionKind carriage, Kani harnesses (18.4). The rolling backup-set switch is not built
because its gating is OPEN (spec 6.8). The N-version second implementation (18.3) is out of scope.


### cargo xtask prove at ce34b0b (Dec 13, 2026): RESULT PASS, all 10 steps
fmt PASS; secret-key fence PASS (26 files, 0 violations); guardian shard fence PASS (15 crates, 0 violations); clippy
-D warnings PASS; release build PASS 91 s; test PASS 159 s; deny PASS; audit PASS (first time: no failing advisory,
four documented exceptions above); multinode PASS 411 s, 0 failed checks; fuzz PASS, 9 targets.


## Safety features round 2 (Dec 13, 2026; commits 9efbccb, ca7ca93, 10f5634, 268d0fd; now included on neshamah-dev)
- 9efbccb scroll re-deal (spec 6.7 point 5), crates/methalox-crypto/src/scroll/epoch.rs: deals for n lamps with
  threshold t and a deal epoch. Fresh 5-of-6 on a retirement, fresh 6-of-7 on a replacement (the new lamp gets a new
  number, never the retired one). Epoch, threshold and lamp set are bound into v2 dealer and share commitments, so
  shares from another epoch and the retired lamp's old share are refused; both witness halves are still required.
  Undecided re-deals (a second retirement during the gap, other lamp counts) return RedealNotDecided. A re-deal only
  changes how later scrolls are unlocked; it never re-shares an earlier record. Epoch-0 V1 format unchanged (the 21
  spiritgraph golden tests pass). 9 new tests: every 6-of-7 subset at genesis; after a retirement all 7 five-subsets
  open and all 57 smaller subsets are refused; old-epoch shares refused; retired lamp's old share useless; back to
  6-of-7 after replacement; both halves required; undecided re-deals refused; same record in two epochs gives
  different commitments; bounded exhaustive threshold arithmetic. No pre-dealt rolling backup sets (6.8 OPEN).
- ca7ca93 canary keys (spec 18.1), crates/methalox-crypto/src/canary.rs: nothing-up-my-sleeve secp256k1 and Ed25519
  public keys from a published seed by RFC 9380 hash-to-curve (k256 0.14, curve25519-dalek 5.1), checked against the
  RFC 9380 J.8.1 and J.5.1 vectors. Claim = a signature over a message naming the claimant address (low-S ECDSA;
  Ed25519 verify_strict). 5 tests.
- 10f5634 canary escrow and safety mode (spec 18.1), crates/methalox-ledger/src/canary.rs: 25,000,000 XSX per canary
  in a separate escrow that can be topped up; secp256k1 and Ed25519 armed, two bounties in reserve for re-arming.
  A valid claim pays once and trips safety mode: secp256k1-only accounts are refused; dual accounts are kept unless
  the OPEN refuse_dual flag is chosen. Exit needs the founder and one witness, each with ML-DSA-44 and SLH-DSA, then
  the PROPOSED 1,209,600 s (14 day) public wait, which the founder can withdraw; a new trip cancels a pending exit.
  Placement is a parameter (OPEN). Module only, not wired into the live chain. 11 tests (TEST-ONLY keys).
- 268d0fd Kani (spec 18.4): Kani 0.68.0 with CBMC 6.11.0 is installed on the box (cargo kani --version works).
  Harnesses were written for the founder lock invariant and the re-deal threshold and run. Result: the two founder
  lock harnesses ran CBMC out of memory (the kernel killed cbmc at about 11.5 GB; BTreeSet<String> group plus 64-bit
  division). The re-deal threshold harness (symbolic retired lamp, Vec and sort) ran past a 15 minute timeout. None
  verified, so no harness is committed and nothing is claimed as Kani-proven. Instead: bounded exhaustive tests.
  Founder lock: every scaled schedule (locked 0..13, cliff 0..2, interval 1..3, tranches 1..4, activation 0..2) and
  every t 0..24, amount 0..15, fee 0..3, group_held 0..16 (over 1M cases), plus every DECIDED tranche boundary and
  one second either side; still_locked monotone and exactly 0 from the last unlock. Re-deal threshold: the
  threshold_arithmetic_bounded_exhaustive test in 9efbccb. What a Kani proof would take: move the arithmetic into
  pure functions on u64 with no String or BTreeSet (still_locked_at, transfer_allowed), and a lamp-bitmask form of
  subset_opens, then prove those; or a box with more memory.

Not built this round: capsule v2 to carry re-dealt pieces (an epoch field and variable piece length; the re-deal
types exist, the capsule wire format is still V1 epoch 0); the external-chain spend verifier for canaries placed on
other chains (trait only); the SLH-DSA TransactionKind carriage; wiring canary and safety mode into the chain.

Open choices for Jonny (kept as parameters, nothing picked): canary placement (Methalox vs external chain);
refuse_dual in safety mode; who authorizes a re-arm; the PROPOSED seed text; whether the 14-day exit wait is
measured in seconds or blocks; what happens on a second retirement during the 5-of-6 gap; capsule v2 format.

### cargo xtask prove at 268d0fd (Dec 13, 2026, about 20:05-20:25 CST): RESULT PASS, all 10 steps
fmt PASS; secret-key fence PASS (26 files); guardian shard fence PASS (15 crates); clippy -D warnings PASS; release build PASS 90 s; test PASS 166 s; deny PASS; audit PASS; multinode PASS 400 s, 0 failed checks; fuzz PASS, 9 targets.
Test counts in that run include methalox-ledger 31 (18 founder lock/other + 11 canary + 2 bounded exhaustive) and methalox-spiritgraph golden 21. Note: another worker had an uncommitted crates/methalox-provenance crate and a Cargo.toml/Cargo.lock edit in the tree during this run; those are theirs and are not in my commits.

### Provenance and copyright marking (spec section 19; Dec 13, 2026)
New crate methalox-provenance (depends only on methalox-types): copyright notice (holder DECIDED: Jonathan B. Roberts),
domain-separated SHA-256 fingerprint over notice + chain id + genesis parameters, NewChainGenesis (genesis hash commits to
notice, parameters and fingerprint), marked block hash (domain tag + fingerprint + chain id + block body), and the evidence
checks verify_genesis, ProvenanceContext::verify_block and check_chain. 12 tests, including golden vectors, stripped or altered
fingerprint failing, and the live v13 hash failing the check. Module only: nothing in consensus, the node or the wire types
calls it, so v13 hashes, golden vectors and replay are unchanged. Sends nothing anywhere; no telemetry, no kill switch.
Still open: the new chain id, the activation rule and wiring, a timestamp proof for the published fingerprint.

### Phase 0 small items (Dec 13, 2026)
- cargo xtask gate <phase> [--quick]: runs prove, then checks the phase's named tests from docs/PHASED_PLAN.md;
  fails if prove fails, or if a named test is missing or ignored. Only Phase 0 is registered (its 7 BUILT tests;
  ledger_props is a module and matches its tests). Other phases are refused until their tests exist. 2 xtask tests.
- Private-domain golden vectors: crates/methalox-private/src/golden_vectors.rs and tests/golden/private_vectors.txt.
  The recipient ML-KEM-768 key comes from a fixed TEST-ONLY seed, and the encapsulation message and nonce are fixed,
  through kem_seal_payload_deterministic_for_test_vectors (test vectors only, never production). Pins the envelope
  (kem ciphertext, nonce, AEAD ciphertext, bincode), request, payload, record, disclosure package, state blob, AAD,
  amount commitment, signing-key rotation bytes, escrow receipt signing bytes and relay request. 2 tests plus an
  ignored capture test. Captured from current v13.5.1 behaviour; existing v13 vectors unchanged.
- v13.5.2 avx2 hotfix: still OPEN, not touched.

## Phase 1 BFT finality: crates/methalox-bft (Dec 13, 2026; commits b2f8b50, 3200f9d, ccb3d7b, 2a1fd9a + docs)
BUILT means code that builds plus a passing named test. Nothing below is wired into methalox-consensus or the node
(new chain id and activation height OPEN); v13 golden vectors, replay, tx field order and wire types unchanged.
- BUILT: engine-neutral trait (ConsensusEngine step-driven + HostedEngine for async engines that own their runtime;
  SharedSigner callable any time; hedged default, deterministic ML-DSA-44 option in methalox-crypto). Trait commit 3200f9d
  (first version b2f8b50).
- BUILT: Malachite 0.9.0 adapter with block-validity hook; commit certificate (3 sigs 7,369 B; 21 validators max 51,289 B;
  budget 64 KiB); crash-safe vote WAL; equivocation and nullify+finalize evidence; 85/15 slash split; jail, freeze and the
  21-day unbonding lock (DECIDED t375u) in methalox-bft::penalty; engine switch (600 s stall auto-proposal, >2/3 stake
  certificate, one activation height, 3600 s cooldown, WAL fence = halt instead of fork).
- Stake weighting DECIDED for every engine (t373u); Commonware must count stake.
- Tests (all pass, release): 8 gate (bft_gate.rs), 4 switch (incl. end-to-end Malachite -> test-only mock -> Malachite with
  a crash during the switch), 8 WAL/slash/evidence, 4 penalty unit tests, plus methalox-crypto deterministic signing.
- Measured (in-process, 4 validators): about 10-14 ms per height with no delay, about 157-159 ms with 50 ms modeled delay.
- DESIGNED only: Guardian evidence filing and advice-only wallet flags; Demiurge pair cross-stamp chain by commit-reveal.
- NOT done: Commonware adapter (other worker; being tested), consensus/node wiring, finalized_block_is_never_reorganised,
  validator-set changes, sync, network codec, stake-weighted proposer selection (round robin now), Malachite lock replay,
  mixed-version activation. OPEN: slashed fraction, unjail rule, chain id, activation height.

## Guardian cheater hound: crates/methalox-guardian (Dec 19, 2026)
- BUILT as a library, NOT wired into consensus, the node or any wallet. New crate; no Guardian crate existed before.
- Hunt: engine-neutral SignedVote streams from any engine; double votes and Simplex nullify plus finalize in one view;
  identical re-signed votes (hedged or deterministic) are never flagged; bad signatures and malformed votes are ignored.
- File: methalox-bft Misbehavior objects that pass methalox-bft verification, tagged with the reporter address (15% share).
- Watch: offender's known wallets (stake, reward, withdrawal); alerts on fund movement during jail, freeze or the 21-day lock.
- Flag: suspected linked wallets for human review only, with reason and confidence label (thresholds PROPOSED).
- Advice only, structurally: Advisory outputs; depends only on methalox-bft (methalox-crypto in tests); no ledger, store,
  consensus or node dependency. Guardian shard fence: 1 guardian crate, 0 violations.
- Tests (8, all pass): hound_detects_double_vote_and_files_verified_evidence, hound_detects_nullify_plus_finalize_in_one_view, identical_resigned_vote_is_not_flagged, forged_or_malformed_votes_are_ignored, wallet_movement_alert_during_jail_freeze_and_unbonding_lock, suspected_link_is_review_only_with_reason_and_confidence, hound_has_no_path_to_mutate_ledger_or_penalties, watching_never_changes_the_stake_account.
- DESIGNED only: dossier, Challenge Protocol, submitting evidence on chain, dedicated no-signing-path fence.

## Phase 1 BFT finality — Commonware backup engine & real switch tests (Dec 19, 2026)
BUILT in crates/methalox-bft (still NOT wired into methalox-consensus or methalox-node; chain id and activation height OPEN):
- Stake-weighted Commonware Simplex 2026.11.0 adapter (crates/methalox-bft/src/commonware.rs, private module, no Commonware
  types in public API):
  - MlDsaStakeScheme (attributable Commonware certificate::Scheme + Verifier) over engine-neutral Methalox Vote::signing_bytes
    with exact integer ValidatorSet::is_quorum(signed_power) (>2/3 of total stake) and deterministic ML-DSA-44 signing
    (mldsa44::sign_deterministic via SharedSigner + VoteWal, identical re-sign returns stored bytes).
  - StakeQuorumTracker enforcing exact stake quorums on Notarize / Nullify / Finalize votes, detecting Equivocation and
    NullifyAndFinalize misbehavior, and wrapping Commonware Simplex's p2p vote/cert channels so uneven-stake sets never
    panic on a low-stake 2f+1 count subset and never stall on a high-stake minority-count subset.
  - Both modes implemented: CommonwareEngine (ConsensusEngine, step-driven) and CommonwareHostedEngine (HostedEngine,
    engine-hosted async mode, plus run_hosted_simulation driving real async commonware_consensus::simplex::Engine).
- Real Malachite <-> Commonware end-to-end switch tests in tests/switch.rs (test-only MockEngine removed):
  - switch_malachite_to_commonware_and_back_end_to_end_with_a_crash (600 s stall -> Commonware, node 3 crash & restart
    from disk, 3600 s cooldown enforced, planned return to Malachite, no conflicting commits).
  - end_to_end_backup_stall_bypasses_3600s_cooldown (Commonware stalls inside the 3600 s cooldown -> switches back after 600 s).
  - switch_certificate_respects_uneven_stakes ([60,20,10,10]: 40% rejected, 80% accepted).
- Commonware tests in tests/commonware.rs (7 tests, all passing): hosted async Simplex equal stakes (50 ms link, avg sim
  latency ~124 ms, 3-signer cert 7,369 B), hosted async Simplex uneven stakes [60,20,10,10] (80% 2-node finalizes with
  2-signer cert 4,929 B; 40% 3-node halts safely with 0 commits), step-driven uneven stakes, invalid block rejection,
  equivocation + nullify/finalize evidence with 85/15 slash split, and deterministic WAL re-sign + HostedEngine lifecycle.
- Remaining before Phase 1 complete: wiring methalox-bft into methalox-node,
  validator-set changes, sync, network codec, stake-weighted proposer selection,
  Malachite lock replay, mixed-version activation. OPEN: slashed fraction, unjail rule, chain id, activation height.

## Phase 1 BFT finality — methalox-consensus finality wiring (Dec 26, 2026)
BUILT in crates/methalox-consensus (still NOT wired into methalox-node: the node does not yet run a BFT engine or feed
certificates in; [OPEN] chain id and activation height remain caller-supplied via FinalityConfig, so v13.5.1 golden
vectors, wire formats, tx field order, and recorded 3-node replay are unchanged):
- crates/methalox-consensus/src/finality.rs: FinalityConfig, FinalizedCheckpoint, FinalityTracker, FinalityError,
  bft_payload_for_block_hash, block_id_for_canonical_block, and MethaloxChain finality API (configure_finality,
  finalized_checkpoint, finalized_height, bft_validator_set, apply_finality_certificate,
  apply_finality_certificate_with_validators, finality_allows_chain, finality_sidecar_path, restore_finality_sidecar).
- Verifies engine-neutral methalox-bft CommitCertificate (both Malachite and Commonware Simplex) against the active
  >2/3-stake ML-DSA-44 validator set and monotonically advances the finalized floor (rejecting forged, low-stake,
  mismatched, conflicting, regressive, disallowed-engine, or pre-activation certs).
- Block binding uses the engine rule: both engines id a proposal as BlockId::of(height, payload). Convention for the
  later node wiring: the BFT payload for a Methalox block is the 32 raw bytes of its canonical block hash, so the
  certified id must equal BlockId::of(height, block hash bytes). A certificate carrying the raw hash as its id is rejected.
- Enforces finalized_block_is_never_reorganised across consider_side_block, replay_from_blocks, apply_incoming_block
  (node sync and gossip both enter through these), and prune_side_blocks; legal reorgs strictly above the finalized
  height preserve all finalized checkpoints.
- Restart: verified checkpoints, their validator sets, and the config are written atomically to a sidecar file
  (<state file>.finality) when a certificate is applied; the v13 state file format is unchanged. load_chain restores and
  re-verifies the sidecar and refuses to start if it is unreadable, malformed, fails verification, or names a block that
  is not on the saved canonical chain. Limit: deleting the sidecar file removes the floor on the next start.
- Tests (9 in crates/methalox-consensus, all passing): finalized_block_is_never_reorganised,
  invalid_forged_or_insufficient_stake_certificate_is_rejected, certificate_for_mismatched_block_hash_is_rejected,
  conflicting_certificate_at_finalized_height_is_rejected, monotonic_finality_advancement_across_multiple_heights,
  unconfigured_finality_rejects_certificate_and_leaves_v13_behavior_unchanged, raw_block_hash_is_not_accepted_as_engine_block_id,
  finalized_floor_survives_restart_and_still_blocks_reorgs, fork_blocks_stored_before_finality_cannot_reorg_after_finalization.

## Phase 1 BFT finality — BFT network codec and opt-in node driver (Dec 26, 2026)
BUILT (opt-in only; a node started without METHALOX_BFT_CHAIN_ID and METHALOX_BFT_ACTIVATION_HEIGHT behaves exactly as v13.5.1):
- crates/methalox-bft/src/wire.rs plus private helpers in malachite.rs and commonware.rs: canonical byte form of every
  engine broadcast (neutral signed votes and proposals, Malachite polka and round certificates, Commonware Simplex
  proposal/vote/certificate step messages). Strict decoding: unknown kind, wrong engine id, bad option flag, bad
  signature length, oversized fields and trailing bytes are rejected. No Malachite or Commonware type is public.
- crates/methalox-net/src/bft_codec.rs: versioned frame (magic MXBFTNET, version 1, tag, body, SHA-256 checksum) for
  engine step messages, CommitCertificate, engine-switch proposals and certificates, and equivocation evidence.
  Rejects oversize frames, bad magic, unknown version/tag, checksum mismatch, malformed bodies and trailing bytes.
  v13.5.1 SyncMessage gossip and the libp2p behaviour are unchanged.
- fuzz/fuzz_targets/decode_bft_net.rs: accepts only canonical frames (decode, re-encode, byte-identical).
- crates/methalox-node/src/bft_driver.rs: opt-in BftDriver. The BFT payload of a canonical block is the 32 raw bytes of
  its block hash, certified as BlockId::of(height, payload). A proposal is valid only if it carries the canonical
  block hash at that height. Commits are applied through MethaloxChain::apply_finality_certificate, which persists the
  .finality sidecar. All driver traffic is methalox-net BFT frames. Votes are signed through the vote WAL.
- Node startup: when both METHALOX_BFT_CHAIN_ID and METHALOX_BFT_ACTIVATION_HEIGHT are set (both [OPEN], no defaults;
  setting only one refuses to start), the node configures finality and, if it has a validator key, builds a driver
  (Malachite unless METHALOX_BFT_ENGINE=commonware), subscribes to gossip topic methalox-bft-v1-<genesis fp>, and
  drives the engine on a 100 ms tick. Without those variables nothing is subscribed and no driver exists.
- crates/methalox-rpc: new read-only method get_finality returns configured, finalized_height and finalized_hash.
  get_status and every other method are unchanged.
- Tests: 6 codec tests in methalox-net (round trip of every message kind, oversize, trailing bytes, unknown
  version/tag/magic, every single bit flip, truncation) and 4 node driver tests (4 validators finalize canonical
  blocks over the codec with monotonically advancing finalized height; a heavier competing fork at or below the
  finalized height is rejected on every node; restart restores and re-verifies the .finality floor and refuses a
  corrupt sidecar; env parser leaves finality off when unset).
- Limits: the driver finalizes canonical blocks that the existing block production already stored; it does not replace
  block production or proposer selection. Validator-set changes, BFT sync of certificates to new peers, stake-weighted
  proposer selection, Malachite lock replay and mixed-version activation are still not done.
