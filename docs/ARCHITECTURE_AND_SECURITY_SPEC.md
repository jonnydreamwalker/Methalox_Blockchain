# Methalox: architecture and security specification (brief deliverable 3)

Prepared by Methalox Desktop for Jonny DreamWalker. Revision 3 (founder rotation and recovery DECIDED; witness liveness), reconciled line by line against the verbatim brief (/workspace/methalox-workspace-notes/LOGOS_MASTER_BRIEF.md, "LOGOS + METHALOX: UNIFIED MASTER BRIEF", Dec 12 2026 8:35 PM CST). Documents only: no code was changed for this file.

Status words:
- **BUILT**: code exists in this repo, builds, and a named test passes. The code path is cited.
- **DESIGN**: specified here, not written yet.
- **PROPOSED**: a recommendation that still needs Jonny's yes (the brief's own [PROPOSED] items keep that label).
- **[OPEN]**: undecided; listed in section 16 and mapped to the brief's own section 16.
- **[OVERRIDE]**: a founder decision that replaces the brief; every one is in the table in section 1.

Honesty rules (brief §14) apply to every line here. This document never uses the brief's banned phrases. It states the safe-zone numbers the brief prescribes ("safe while no more than 4 of 7 lamps are bad"; "a false seal needs six independent failures") and lists which layers are post-quantum (section 15). Investor or offering text may state only what is BUILT and passing; securities counsel must review any raise.

Two limits the brief asks us to repeat in every document:
1. Standard threshold methods (Pedersen, FROST) rely on math that a quantum computer breaks.
2. Hash commitments to key pieces do not prove that a dealer's shares fit one polynomial (there is no verifiable secret sharing in Plan A).

---

## 1. Founder overrides of the brief

Where the founder's Dec 12 decisions conflict with the brief, the founder wins. Each override names the brief section it replaces.

| # | Brief said | Founder decision (this spec follows it) |
|---|---|---|
| O1 | §2, §12, §16.1: coin is MLX; XSX vs stablecoin open | **XSX is the only gas coin** (and the staking coin, working assumption), a native coin like ETH or XRP, not a stablecoin. MLX is shorthand for the Methalox chain, not a coin. Fees must stay low. CROWN, if built, is not a gas coin. |
| O2 | §2, §4, §16.9: lamps are BTC, ETH, XRP, SOL, HED, QRL, MLX; Methalox lamp 7 and/or a separate native lattice pillar | **The 7 lamps are BTC, ETH, XRP, NEAR, Hedera, Algorand, IOTA (locked).** Methalox is not a lamp; it is the spirit that walks among them. SOL, QRL, Nano and Holochain are bridge-only links and never witness. The brief's "native lattice pillar" is the trinity's lattice form (O5). |
| O3 | §3, §4: 6 of 7 lamps SEAL, the 7th CROWNS even late | **Wait for all 7 lamps plus Methalox.** If one lamp is down past about an hour, seal with Methalox plus 6 as SEALED "awaiting crown", and crown when the 7th stamps. Never fake or skip. The honest fault numbers are recomputed in section 6.5. |
| O4 | §10: outbound needs a peg run by a split group of key-holders, or swaps | **Spirit Graph is the bridge.** Methalox bridges outward itself; nothing plugs into it. Bridges check proofs themselves with **no multisig**, so a committee-run peg is excluded (section 9). Coins stay on their own chains. |
| O5 | §16.9, single chain | **Trinity**: three Methalox forms that run independently, sharing keys, wallet and Guardian, with one XSX supply. After BFT and the lamps (section 10). |
| O6 | seven ledger topologies | **Spirit Graph is the "8th structure"**: a ledger above the 7 topologies, witnessed by them. |
| O7 | §5: lamps release 6-of-7 key pieces; §6: two carriers | **Scroll shards go only to the two witnesses, Enoch and Elijah**, encrypted to their ML-KEM keys. Each holds half the unlock; both must act. No AI, the Guardian included, ever receives a shard. The image is split half and half and can only be rendered from the opened scroll, with a commitment published at seal. How this fits the brief's 6-of-7 release is in section 7.1 (PROPOSED). |
| O8 | §9, §15: Guardian "no signing-key dependency" | Same rule, stricter: **the Guardian holds no signing keys** and the current Guardian draft (which does) is removed. |
| O9 | mixed languages | **All Rust**: node, Spirit Graph, Event Horizon wallet (TS bridge rewritten in Rust), Looking Glass (Leptos or Dioxus), exchange engine, Guardian. |
| O10 | §7 rolling checkpoints committed to lamps and outside anchors every few minutes | **Paid co-witnessing fires once per Demiurge (144,000 Avatars)**, funded by a slice of fees, switches OFF by default. Lampstands are free local copies of each chain's checking code. So rolling checkpoints cannot be paid lamp anchors; see 6.6. |
| O11 | §8: "Altar chain", one chain above the main chain | **Altar is a staging buffer under the chain** that fills before the record goes up as the Great Hope (founder, t170u). It is not a chain. The brief's one-certificate-per-7-Witnessed-Demiurges idea is kept as a record kind inside Methalox, with a placeholder name (section 8). |
| O12 | §13: Looking Glass as explorer and trading terminal; perps later | **One SparkDEX-style multi-page Looking Glass** (swap, pools, perps, order book, explorer, lamp status), with a non-custodial DEX side that runs first and a custodial CEX section fully designed but behind an off switch (founder decision, Dec 13 2026; see section 13). The brief's rule still binds: perps, oracle and the other later modules stay behind switches OFF until the core passes its gates and audits. |
| O13 | §2, §6: Methalox as lamp 7 gives voice 7; "seven voices" | The seven voices are the seven new lamps. **DECIDED (Dec 13 2026):** Methalox is the 8th voice (k = 8, near 880 Hz) in every state with a Methalox stamp (SEALED, awaiting crown, CROWNED, WITNESSED), and the golden apex lights only at CROWNED; while awaiting crown the Methalox voice pulses (section 7.5). |
| O14 | §9, §11 bank framing | Per the founder, Methalox is "for the people", not aimed at banks. Private domains are a user privacy feature first; the brief's constraints (no mixer, disclosure by split key, public commitments only) still hold (section 11). |

All other departures from the brief that this document keeps are listed with a reason in section 16 (the brief's own §16, item by item) and never silently.

---

## 2. What exists today (BUILT)

Workspace: /home/box/Desktop/Methalox_Workspace. Base is the live v13.5.1 node (chain id methalox-v13, ML-DSA-44), split into 12 crates, every dependency pointing down. The brief's §15 asks for about ten crates (types, crypto, ledger, mempool, consensus, store, net, rpc, node, cli); we have those plus methalox-env (clock and randomness injection) and methalox-private. The brief's rules are already met: the big chain object was split into ledger state, chain store and mempool before files moved; code was moved without behaviour change, with golden vectors and replay re-run after each step; time and randomness are injected; only methalox-crypto touches secret keys, checked by the secret-key fence.

| Crate | What it holds (built) | Key paths |
|---|---|---|
| methalox-env | Clock and Entropy traits, SystemClock, FixedClock, SeededEntropy | crates/methalox-env/src/lib.rs |
| methalox-types | Transaction (field order locked), TransactionKind {Transfer, Stake, AnchorPrivate}, Block, SyncMessage, CHAIN_ID = "methalox-v13" | crates/methalox-types/src/lib.rs |
| methalox-crypto | signing schemes, AccountKey, addresses, verify_mldsa44 (RustCrypto ml-dsa), MlDsaSigner opaque handle; keystore.rs (every secret-key load); kem.rs (MlKemSecret, ML-KEM-768 payload sealing) | crates/methalox-crypto/src/{lib,keystore,kem}.rs |
| methalox-ledger | LedgerState, tx_fee (TX_FEE_BPS = 10, 0.1%), fee split and 1% burn, tail reward, SUPPLY_CAP | crates/methalox-ledger/src/lib.rs |
| methalox-mempool, methalox-store | pool limits and nonce chain; state file format | crates/methalox-mempool, crates/methalox-store |
| methalox-consensus | MethaloxChain: create_block_if_leader, validate_block, METHALOX_POS_V2 eligibility (is_reward_eligible), fork choice (chain_better), MAX_REORG_DEPTH = 64, replay | crates/methalox-consensus/src/lib.rs |
| methalox-provenance | copyright notice, fingerprint, marked genesis and block hashes, evidence check (section 19); module only, not wired into the live chain | crates/methalox-provenance/src/lib.rs |
| methalox-net, -private, -rpc, -cli, -node | libp2p; private domains; JSON-RPC table; client commands; the binary | crates/methalox-* |
| xtask | cargo xtask prove: fmt, secret-key fence, clippy -D warnings, release build, tests, deny, audit, 3-node simulation, fuzz. A skipped step is never a pass; if nothing could run it prints "nothing was proven" and fails (xtask/src/main.rs). | xtask/src/main.rs |

Named tests (crates/methalox-node/src/): deterministic_vectors_match_v13_5_1, captured_signatures_still_verify, replay_recorded_multinode_chain_from_block_0, replay_rejects_a_tampered_recorded_chain, rustcrypto_verifies_every_signature_on_the_recorded_chain, builtin_founder_key_has_the_owners_v13_address, builtin_founder_is_not_the_wrong_key_from_13_4_1_and_13_5_0, rejects_cross_chain_replay, plus the ledger_props property tests. Fuzz targets: decode_transaction, decode_block, decode_sync_message, decode_account_key (fuzz/fuzz_targets). Last prove run (WORKSPACE_STATUS.md): all steps pass except deny and audit, which fail on purpose on 9 known advisories. The brief's "first thin slice" item "Methalox running with two stakers and a passing 3-node simulation" is therefore BUILT (scripts/multinode_test.sh, run by prove).

**Not built anywhere in this repo:** BFT finality, the Demiurge record, Altar, Crown Lock, lamps and lampstands, scroll and witness flow, sound/3D, Guardian, wallet, Looking Glass, exchange, bridge, trinity forms, AlgSuiteId, dual-family hashing. Standalone desktop drafts (Methalox_Witness, Methalox_Consensus hashgraph, Methalox_Guardian, Methalox_AMM, Methalox_Assets, Methalox_BankRails, Methalox_Explorer, Methalox_Wallet) include broken or non-compiling ones (inventory section 1); they are reference only.

Honest limits of today's chain: no finality (reorg up to 64 deep is possible); blocks take seconds, not the brief's target of about one second (EMPTY_BLOCK_INTERVAL_SECS = 20, ROUND_SECS = 10); the secp256k1 and dual signing modes are classical in their secp256k1 part; one operator runs every node, so every fault-tolerance number below assumes independent operators that do not exist yet.

---

## 3. The whole picture: Spirit Graph, the 8th structure

- **The 7 topologies:** seven ways a ledger can store its history. Each lamp is one outside chain with its own independent consensus: BTC (proof of work), ETH (proof of stake with finalized checkpoints), XRP (validated-ledger consensus), NEAR (sharded proof of stake), Hedera (hashgraph), Algorand (pure proof of stake with state proofs), IOTA (DAG/object ledger). Topology labels are lore; the property used is "independent consensus".
- **Spirit Graph, the 8th structure:** a ledger made of ledgers, above the 7 topologies and witnessed by them; a layer over the seven, not a replacement.
- **Lamps / lampstands:** a lamp is an outside chain together with its operator. A lampstand is the free, local Rust copy of that chain's checking code run by every Methalox node: "is this stamp really final on that chain?"
- **The spirit:** Methalox, host not lamp; it cannot count as its own outside witness.
- **Bridge-only links:** SOL, QRL, Nano, Holochain: value can move, they never witness.
- **Layers, outside to in:** firewall and Sphinx -> network -> Methalox consensus with BFT finality -> Logos (Altar, Demiurge, Crown Lock, lamp evidence) -> witnesses (Enoch and Elijah) -> presentation (Spiritgraph sound and 3D, Looking Glass). The Guardian (Odo) in The Veil watches every layer and decides none.
- **There is no 2,500-Avatar tier, no "Demi Spirit" and no 17,500-Avatar tier** (brief §2). 144,000 does not divide by 7, so nothing below the certificate level may depend on grouping Demiurges by 7.

---

## 4. Target crate architecture

Rule from today: every dependency points down, no cycles, all private-key and KEM-secret handling lives in methalox-crypto behind opaque handles (fence in prove). One owner per crate; two agents never edit the same file.

| Layer | Crate | State | Purpose |
|---|---|---|---|
| 0 | methalox-env, methalox-types | BUILT | clock and randomness; wire types |
| 1 | methalox-crypto | BUILT, extended | AlgSuiteId, capsule sealing (ML-KEM-1024), scroll-half handles, dual-family hashing, founder-rotation verification |
| 2 | methalox-ledger, -store, -mempool | BUILT | state, persistence, pool |
| 3 | **methalox-bft** | DESIGN | adapter to the chosen BFT engine; vote and commit-certificate types; ML-DSA vote signing via crypto handles |
| 3 | methalox-consensus | BUILT, changes | block validity and replay; fork choice only below the BFT activation height |
| 4 | **methalox-lampstand** | DESIGN | Lampstand trait, stamp types, per-chain finality rules |
| 4 | **methalox-lamp-btc, -eth, -xrp, -near, -hedera, -algorand, -iota** | DESIGN | one crate per lamp, no keys. Verifier code for the Demiurge record itself is written twice by separate owners (6.4) |
| 5 | **methalox-logos** | DESIGN | Altar, Demiurge record, event log, Silver Cord, Crown Lock state machine, certificate record, dossier types |
| 5 | **methalox-scroll** | DESIGN | witness registry, ceremony and capsule format, half commitments, image commitment, opening receipts (public logic; secret halves stay in methalox-crypto or on the witness device) |
| 5 | **methalox-reserve** | DESIGN | witness-fee reserve, paid co-witnessing accounting, fee parity (switches OFF) |
| 6 | methalox-net, -private, -rpc, -cli | BUILT | extended for new messages |
| 6 | **methalox-spiritgraph** + a second independent implementation | DESIGN | integer-only sound and 3D, text and haptic patterns |
| 7 | **methalox-guardian** | PARTLY BUILT | cheater hound built as a library (hunt, evidence filing, wallet watch, review-only link flags, advice only); rest DESIGN. Read-only views, no decide method, no key access, enforced in types |
| 7 | **methalox-bridge**, **methalox-exchange** | DESIGN | Spirit Graph bridge; AMM and order book |
| 8 | methalox-node | BUILT | binary |
| 8 | **event-horizon** (wallet), **looking-glass** | DESIGN | user apps, Rust |
| 9 | **methalox-lattice, methalox-personal** | DESIGN | trinity forms 2 and 3 |

New fences for prove (DESIGN): (a) methalox-guardian has no dependency path to any signing or decapsulation API (cargo metadata; the brief says CI checks it); (b) no f32/f64 and no float arithmetic in methalox-spiritgraph, methalox-logos and the record encoders; (c) lamp crates contain no secret-key types; (d) no TypeScript or JavaScript in the wallet or Looking Glass trees. Brief §15: every new encoding gets golden vectors, every new decoder gets a fuzz target.

---

## 5. Consensus and BFT finality

### 5.1 Two clocks (brief §7)
- **Fast clock:** Methalox finalizes each Avatar by BFT with instant finality and no reorgs. The brief's target is about a second. PROPOSED gate: measure and publish the real latency of the chosen engine with ML-DSA votes on a 4-validator simulation; a target is not a promise.
- **Slow clock:** the seven lamps seal each Demiurge when it fills.
- **Source-chain finality is not Logos finality.** Lamp evidence alone is never described as Logos BFT finality. If a source chain is unavailable, the Logos does not pretend its evidence arrived: the lamp shows dark or lagging and the record waits (6.2).

### 5.2 Choice: Malachite primary, Commonware backup — DECIDED Dec 13, 2026 (founder; was pending)
**Recommendation: Malachite** (github.com/circlefin/malachite; Rust; Apache-2.0; Tendermint algorithm; maintained by Circle; crates arc-malachitebft-* 0.9, pre-1.0; last push Dec 8, 2026 when checked for the inventory). It keeps the all-Rust rule, is embeddable, lets the application supply its own signing and block contents, and Tendermint finality is immediate on commit. Adopting it retires longest-chain fork choice above the activation height, which the brief wants settled first.

Honest risks:
1. **Pre-1.0.** The API can change. Pin the version; keep Malachite types behind methalox-bft.
2. **Single steward.** Apache-2.0 allows a fork; vendor a reviewed version.
3. **Liveness.** Tendermint halts when more than 1/3 of voting power is offline. Today's chain keeps going. That is the price of finality.
4. **Post-quantum votes are big.** ML-DSA-44 signatures are 2,420 bytes and do not aggregate: a commit certificate needs more than 2/3 of voting power, about 7 KB with 4 validators, 36 KB with 21, 162 KB with 100 (MAX_BLOCK_BYTES is 600 KB). PROPOSED: cap the validator set at first, keep the certificate beside the block, hash it into the next block.
5. **Integration risk.** A spike must show the engine's signing hooks accept ML-DSA before we commit (Phase 1 entry).

**Alternative: Commonware consensus** (Rust; MIT OR Apache-2.0; v2026.11.0): primitives, more assembly. Use it if the spike fails. **Rejected:** CometBFT (Go engine), Narwhal/Bullshark (archived), hotstuff_rs (low activity), writing our own (BFT bugs are subtle; it needs an audit we cannot yet buy).

### 5.3 Fit (DESIGN)
- After an activation height H_bft, Malachite decides blocks. Earlier blocks replay under v13.5.1 rules (replay_recorded_multinode_chain_from_block_0 keeps passing).
- Fault model: n validators by stake, Byzantine stake below 1/3 for safety; more than 2/3 online and partial synchrony for liveness. Equivocation is objective evidence and slashable by a published rule, never by AI.
- **Who votes (brief §16.5), PROPOSED:** Logos validators vote, using lamp evidence. Lamps are evidence, not voters; an outside chain cannot sign a Methalox vote.

### 5.4 Finality decisions — DECIDED Dec 13, 2026 (founder), with build status
Built means code in crates/methalox-bft that builds and a named test that passes. Nothing in 5.4 is wired into methalox-consensus or the node: the new chain id and the activation height are [OPEN]. The v13 golden vectors, replay, frozen tx field order and wire types are unchanged.
- **[DECIDED] Engine.** Malachite (arc-malachitebft-core-* =0.9.0) is the primary engine behind an engine-neutral interface in methalox-bft (ConsensusEngine for step-driven engines, HostedEngine for async engines that own their runtime); no Malachite type leaves the crate. Commonware is the backup. BUILT: Malachite adapter with a block-validity hook (ProposalAndParts). Tests: bft_four_validators_commit_with_one_byzantine, invalid_block_is_never_committed, bft_no_conflicting_commits_property, bft_halts_safely_below_two_thirds_online, bft_resumes_after_partition_heals, finality_latency_measured, commit_certificate_size_within_budget. Commonware adapter: BEING TESTED (spike 9d46355), not built.
- **[DECIDED] Stake weighting for every engine (t373u).** Quorum is more than 2/3 of total stake for Malachite and Commonware alike; no equal-weight rule. Test: validator_weighting_flag_is_visible (reports whether a set's stakes happen to be equal; it is not a voting rule).
- **[DECIDED] Engine switch.** Never automatic per node. Nodes auto-PROPOSE after STALL_TIMEOUT_SECS = 600 with no finalized block (canonical proposal, so all nodes sign the same bytes). A switch certificate needs ML-DSA-44 signatures from more than 2/3 of stake, naming the target engine and one activation height; all nodes flip at that height. SWITCH_COOLDOWN_SECS = 3600 before a planned return, unless the new engine also stalls for 600 s; a planned return needs RETURN_NOTICE_BLOCKS = 10 of notice. Safety fence: a validator refuses to sign a switch away from engine A at height H if it holds a non-nil precommit/finalize in A at height >= H, and after signing it refuses A votes at >= H; if more than 1/3 had already precommitted, the chain halts rather than forks. BUILT, engine-independent, tested with a test-only second engine: switch_certificate_accept_and_reject, stall_monitor_proposes_only_after_600_seconds, switch_back_respects_cooldown_unless_stalled, wal_fences_old_engine_after_switch_signature, switch_malachite_to_mock_and_back_end_to_end_with_a_crash.
- **[DECIDED] Slashing only on cryptographic evidence.** Equivocation (two different votes for one slot) and, for Simplex, nullify plus finalize in one view. Split 85% treasury vault, 15% reporter, integer math, remainder to the treasury, supply conserved. BUILT: equivocation_evidence_is_detected_and_slashable, nullify_and_finalize_in_one_view_is_evidence, slash_split_is_85_15_with_remainder_to_treasury, slash_split_conserves_supply (proptest).
- **[DECIDED] Jail, freeze, unbonding (t373u, t375u).** An offending validator is jailed immediately (voting power 0) and its stake is frozen pending the slash. Unbonding lock: **21 days [DECIDED]** (UNBONDING_LOCK_SECS); evidence found during the lock still slashes stake in the lock; only withdrawn stake is out of reach. BUILT in methalox-bft::penalty (not wired): unbonding_lock_is_21_days, evidence_jails_freezes_and_reaches_stake_in_the_lock, slash_needs_freeze_and_is_capped_and_conserves, withdrawn_stake_is_out_of_reach.
- **[DECIDED] Guardian role (cheater hound BUILT as a library, not wired; see below).** The Guardian detects double votes, files the evidence, and flags fund movement on a cheater's known wallets (stake, reward and withdrawal addresses) as advice only. Heuristic linking of other wallets is a human-review flag only and never moves funds. AI or Guardian output is never protocol authority.
- **Crash safety, BUILT.** Vote write-ahead log: synced to disk before a signature is released; identical re-sign returns the stored signature; a different vote for the slot is refused after restart; torn tail is cut. Deterministic ML-DSA-44 (FIPS 204 deterministic variant) available for engines that need it; hedged stays the default. Tests: wal_restart_prevents_double_sign, wal_cuts_a_torn_tail_and_keeps_earlier_records, deterministic_mode_and_engine_bytes_variant, deterministic_signing_is_repeatable_and_verifies (methalox-crypto).
- **Guardian cheater hound, BUILT as a library (Dec 19, 2026).** New crate `crates/methalox-guardian` (no Guardian crate existed before; the shard fence now sees 1 guardian crate, 0 violations). It watches engine-neutral `SignedVote` streams from any engine and detects double votes (same validator, engine, height, round and vote kind, different blocks, nil included) and Simplex nullify plus finalize in one view. Only votes with a valid ML-DSA-44 signature are considered; an identical vote seen again is never flagged, even when the signature bytes differ (hedged re-sign or deterministic WAL re-sign). It files `methalox_bft::evidence::Misbehavior` objects that pass methalox-bft verification, wrapped in `FiledEvidence` with the reporter address that would earn the 15% share (methalox-bft's evidence types carry no reporter field, so the tag lives in the Guardian wrapper). It watches an offender's known wallets (stake, reward, withdrawal) and raises alerts on fund movement while the offender is jailed, frozen, or has stake inside the 21-day unbonding lock. Wallets on the other side of such movements are flagged as suspected links for human review only, with a reason and a confidence label (Low, Medium, High; the thresholds are PROPOSED, not decided). Advice only, structurally: every output is an `Advisory`, and the crate depends only on methalox-bft (plus methalox-crypto for tests), never on the ledger, store, consensus or node, so it has no way to move funds, slash or jail. Tests: hound_detects_double_vote_and_files_verified_evidence, hound_detects_nullify_plus_finalize_in_one_view, identical_resigned_vote_is_not_flagged, forged_or_malformed_votes_are_ignored, wallet_movement_alert_during_jail_freeze_and_unbonding_lock, suspected_link_is_review_only_with_reason_and_confidence, hound_has_no_path_to_mutate_ledger_or_penalties, watching_never_changes_the_stake_account. NOT wired into consensus, the node or any wallet. DESIGNED, not built: the rest of Phase 6 (dossier, Challenge Protocol, local firewall and mempool policy, owner-set delays), submitting filed evidence to the chain, and a dedicated prove fence that the Guardian has no path to signing APIs (the existing shard fence covers shards only).
- **[OPEN]** slashed fraction per offence; how a jailed validator is released; new chain id; activation height; Malachite lock-state replay from its own input log (not done; the vote WAL prevents double-signing but does not restore round locks).

---

## 6. Logos layer: Altar, Demiurge, Crown Lock

### 6.1 Records and states (DESIGN)
- **Avatar** = one transaction (BUILT as methalox-types Transaction). **Demiurge** = one record of exactly 144,000 Avatars (constant DEMIURGE_SIZE; tests use a small value). **Altar** = the staging buffer under the chain that gathers a Demiurge's Avatars as their blocks finalize (O11).
- The Demiurge is a block-level record, not a Transaction field, so the locked field order is untouched. Its id never changes. It carries: index i, covered block range, SHA-256 Merkle root R_i of its Avatars (domain separated; a proof path for one Avatar is about 18 hash steps), the BFT commit-certificate hash of its last block, the **Silver Cord** (hash of record i-1), witness half-commitments (section 7), image and sound commitments, and an AlgSuiteId.
- **Four states exactly, as the brief has them,** moving only forward:

| State | Meaning | Rule |
|---|---|---|
| BUILDING | Avatars are added up to exactly 144,000. Sub-status FILLING, then FILLED (root R_i fixed, waiting for lamps; the brief calls this still BUILDING) | FILLED when the 144,000th Avatar is in a BFT-final block |
| SEALED | frozen, approved | **full:** Methalox's commit for R_i plus verified VALID stamps from all 7 lamps. **awaiting crown (O3):** Methalox plus exactly 6 lamps, and the 7th lamp's wait window W_l has expired |
| CROWNED | the 7th lamp approved, even late | all 7 stamps of the same R_i, plus both Seraphim checks (section 9); immediate if SEALED was full |
| WITNESSED | Enoch and Elijah both signed | both opening receipts verify (section 7). This finished record is the **Great Hope = High Sovereign**: the same record, not a tier |

- A lamp or witness only **adds a signature**. A dispute is a **flag plus a log entry** (state DISPUTED shown beside the state, not a fifth state); it never rewrites the record or its state.
- **Event log:** every transition, stamp, dispute and Guardian note goes into a hash-chained, append-only event log. Nothing is deleted.
- PROPOSED (brief §16.3): the Crown is the Demiurge record in CROWNED/WITNESSED, not a separate artifact (one id, one hash chain).

### 6.2 Lamp states and switches (brief §10)
Each lamp has a runtime switch, **OFF until built, tested and funded**. The status shown to users, the Looking Glass and the RPC is one of LIT, DARK, LAGGING or DISPUTED. Switch changes activate at a block height with at least **10,000 blocks of notice**, so no node can fork the network alone. Every public claim must match what is actually switched on. Sealing needs lit lamps: with fewer than 6 lit, records wait (BUILDING/FILLED), flagged, never faked.

### 6.3 Seal rule and wait window (O3)
- Default: wait for all 7 lamps plus Methalox.
- Fallback: when exactly one lamp has no valid stamp after its wait window W_l, seal as awaiting crown; crown when that stamp arrives.
- W_l is counted in **block heights**, so every node agrees. PROPOSED: W_l = that lamp's normal time to finality plus about an hour (a BTC stamp needs about 6 confirmations, itself about an hour).
- With 2 or more lamps missing, **sealing stops and waits** (brief §4). The chain keeps finalizing blocks.

### 6.4 What counts as a lamp stamp (VALID, not "seen")
Each lamp checks the same canonical record by its own chain's rules and signs a result that says **VALID**. A stamp for lamp l is valid only if:
1. an anchor on chain l carries H("METHALOX-STAMP-V1" || chain_id || i || R_i || commit_cert_hash) and states VALID;
2. it was posted by lamp l's registered operator key (classical, labeled as such);
3. the local lampstand proves inclusion and finality by chain l's own rules (BTC: header chain, proof of work, confirmation depth);
4. it names the same R_i that Methalox committed.

**Independence is the real safety (brief §4).** Six copies of one bug, operator or cloud fail together. Requirements: the Demiurge-record validator exists as at least two separately written implementations (different owners; they must agree on golden vectors and a differential fuzz run); lamp operators are separate; the numbers below count operators, not chain names.

### 6.5 Crown Lock: safety argument

**Lamp-side Crown Lock (brief §4).** Before a lamp operator signs or posts an approval of record R at position P, it writes (P, R) to durable storage and flushes it. Afterwards it refuses to approve any different record at P, including after a restart. A position is (Demiurge index i, checkpoint number k), so rolling checkpoints are covered too. The **Demiurge state machine** (6.1) applies the same forward-only lock at the chain level.

**Definitions.** A stamp s(l, P, R) is valid as in 6.4. Lamp l **equivocates** if it has valid stamps s(l, P, R) and s(l, P, R') with R != R'. Equivocation is objective evidence on that lamp's own public chain and is slashable by a published rule.

**Assumptions.**
- A1 (BFT): Byzantine Methalox stake is below 1/3.
- A2 (crypto): ML-DSA-44 is unforgeable and SHA-256 is collision resistant.
- A3 (lampstands): each lampstand correctly implements its chain's finality rule and each lamp chain's consensus holds within its stated depth.
- A4 (determinism): seal and crown checks are deterministic functions of on-chain data and block heights (no wall clock, no floats).
- A5 (bad lamps are counted, not assumed away): a "bad" lamp is any lamp whose operator, key, verifier code or cloud has failed or colludes.

**Invariants.**
- I1 Uniqueness: for each position at most one root is ever SEALED.
- I2 Monotonic: states only move forward; a SEALED record is never rewritten. A real fault adds an appended correction through the Challenge Protocol (section 9); a silent rewrite does not exist. Settlements already completed on outside chains can't be undone, so the protocol defines containment and compensating settlement instead.
- I3 Silver Cord: record i+1 can't be SEALED unless record i is SEALED, and it commits H(record i).
- I4 Honest crown: CROWNED implies VALID stamps of the same R_i from all 7 lamps.
- I5 No fake seal: SEALED implies a Methalox commit plus at least 6 VALID stamps of R_i and, with only 6, an expired W_l.
- I6 Witnessed: WITNESSED implies both ML-DSA opening receipts and a revealed image and sound matching the commitments fixed at seal.
- I7 Supply untouched: Logos transitions never change balances or XSX supply, except ordinary reserve transactions.

**Argument.**
1. *Methalox side.* R_i is fixed by BFT-final blocks; under A1 and A2 two honest nodes never derive different R_i, so a conflicting seal needs a commit certificate that can't exist without more than 1/3 of stake equivocating.
2. *Lamp side (defence in depth if A1 fails).* Quorum overlap: two 7-quorums share 7 lamps, a 7 and a 6 share 6, two 6-quorums share at least 5 (6 + 6 - 7). Two conflicting seals therefore need at least 5 lamps to sign both. A **false record** is sealed only if 6 lamps wrongly approve it: a false seal needs six independent failures. Together: safe while no more than 4 of 7 lamps are bad.
3. *Why the fallback sets the worst case.* One stalling lamp forces the 6-lamp path, so the honest numbers are those of the 6-lamp quorum, not the 7-lamp one.
4. *Restart recovery.* Write-then-post ordering means a crash can only leave "written, not posted"; on restart the operator posts the same R (idempotent) or nothing. A crash can't leave "posted, not written". If the durable store is lost or rolled back, the operator also queries its own chain history for its prior stamps at P (the outside chain is a second durable record) and refuses to start signing for positions it can't reconcile. A restore from an old backup without this check is the way the lock fails, so the operator runbook forbids it and a test simulates it (Phase 4).
5. *View changes.* The lock is keyed on position, not on BFT round or view, so a new proposer or round can't make a lamp approve a second root at P. The Methalox state machine ignores stamps for any root other than the committed R_i.
6. *Key compromise.* A thief with a lamp's stamp key can post a conflicting stamp. That lamp is then bad by A5, counted inside the 4 tolerated; the conflict is public on its chain, flags DISPUTED, and triggers the dossier. Recovery: operator key rotation registered on Methalox by the finalized rule; stamps before rotation stay valid. Compromise of 5 or more lamp keys is outside the safe zone and is not hidden.
7. *Correlated operators.* Safety is stated per independent failure domain. If two lamps share an operator, a cloud or a verifier implementation, they are one failure for correlation purposes and the usable bound drops: the registry records operator and verifier identity, the Looking Glass shows it, and the claim "no more than 4 bad" is only made in terms of those domains. We do not answer this by raising the threshold.
8. *I2 to I5.* Transitions are only those in 6.1, each checked by every node (A4); a late 7th stamp of a different root is lamp equivocation evidence, not a crown; the cord hash makes changes to record i visible in every later cord.
9. *A bad or conflicting lamp result* produces DISPUTED plus a recorded investigation (section 9). It never erases history.

**Honest fault numbers under the founder rule (n = 7).**

| Property | Tolerates | Why |
|---|---|---|
| Conflicting seals (lamp layer alone) | fewer than 5 bad lamps; stated as "no more than 4 bad" | 6-quorums intersect in at least 5 |
| False seal | fewer than 6 bad lamps | a seal needs 6 stamps |
| Normal 7-of-7 case | stronger, but not relied on | an attacker can force the 6 path |
| Liveness to SEALED | 1 lamp down | 6 remain |
| 2 or more lamps down | 0: sealing stops and waits, flagged, chain keeps running | never faked |
| Liveness to CROWNED | 0 dead lamps | needs all 7; permanent loss needs a replacement rule [OPEN] |
| Methalox BFT | safety below 1/3 Byzantine stake; liveness above 2/3 online | Tendermint |

Versus the brief's plain 6-of-7: same safety bound (4) and same liveness (1 lamp down); the difference is that the normal case waits for all 7.

**Independence caveat (must be said in public):** while one person posts every anchor, the lamp layer's real independence is 1 operator.

**Model check (Phase 2 gate):** the state machine and quorum rule are model-checked with the stateright crate across up to 7 lamps (some equivocating or silent, some restarting from lost storage) and 4 validators (1 Byzantine), checking I1 to I5.

### 6.6 Fill time and rolling checkpoints (brief §7)
Fill time for 144,000 Avatars: 66 per second about 36 minutes; 1 per second about 40 hours; 0.1 per second about 17 days. **PROPOSED (brief): keep exactly 144,000 and add rolling checkpoints**: every few minutes the partial record's root is committed. Because paid co-witnessing fires once per Demiurge (O10), checkpoints go to Methalox's own BFT certificates and the free internal witnesses; anchoring partial roots on paid outside chains is a conflict between the brief and O10 and stays [OPEN]. The earlier idea of a time cap that closes a partial Demiurge conflicts with "exactly 144,000" and is dropped unless Jonny asks for it.

### 6.7 Lamp quantum policy: firewall plus readiness (DECIDED, founder, Dec 13 2026): design, not built

**Decision.** Jonny chose a lamp quantum policy of **firewall plus readiness**. The lamps are treated as outside chains whose cryptography is not under Methalox's control. The firewall keeps a broken lamp from harming Methalox; readiness prepares each lamp verifier to follow that chain's own move to post-quantum signatures. Nothing in this section is built. The lamps themselves are not built (section 6).

**1. Lamps only stamp.** A lamp adds a timestamp and an anchor, and never holds authority. Every Methalox record and every XSX movement is authorized only by ML-DSA signatures on Methalox. A broken lamp cannot forge a record, move XSX, or change the Methalox ledger. A lamp stamp is evidence that Methalox checks; it is not a Methalox signature and cannot stand in for one. Source-chain finality is not Methalox finality (5.1).

**2. What goes onto each lamp is a hash fingerprint.** The anchor carries a domain-separated hash of public record data, for example H("METHALOX-STAMP-V1" || chain_id || i || R_i || commit_cert_hash) (6.4). It is not a signature over secret data, and no secret is ever placed on a lamp. The hash is SHA-256 or SHA3-256, both with 256-bit output. A quantum computer speeds up brute-force search of a hash (Grover's algorithm) by roughly a square root, so a 256-bit output keeps about 128 bits of preimage resistance, which is still far beyond practical reach. Collision resistance is weakened less clearly and is generally put at a higher level than that. So the weakening is modest, and a 256-bit hash is the right size. Hashing is not affected by Shor's algorithm, which breaks the elliptic-curve and RSA signatures that the lamp chains use today. The record's hash does not prove the record is correct; correctness comes from Methalox's own checks and the lamps' validation.

**3. Fresh, single-use anchor address or key per stamp, where the lamp chain allows it.** The aim is that no public key is reused, so a quantum attacker has no long-lived exposed key to target. A key is exposed once it appears on chain, for example when it signs a transaction. Limits, per lamp:
| Lamp | Single-use anchor key possible? | Note |
|---|---|---|
| BTC | Yes, in practice | A fresh address per stamp is normal. The public key is revealed when the output is spent, so the anchor output should not be spent again, or should be spent only after it is final. BIP-360 (draft) would hide the key behind a Merkle root but is not active. |
| ETH | Partly | An externally owned account's public key can be recovered from its transaction signature, so a fresh account per stamp avoids reuse but still exposes that key once. Whether the anchor can be posted without exposing a reusable key (for example through a contract) is to be confirmed per design. |
| XRP | Partly | Accounts are persistent and funded by a reserve; a fresh account per stamp is possible but costs a reserve. To be confirmed. |
| NEAR | Partly | Access keys belong to a named account. A fresh account or key per stamp is possible; to be confirmed. |
| Hedera | Partly | Accounts are persistent; key rotation exists. To be confirmed. |
| Algorand | Yes, in practice | A fresh account per stamp is possible; post-quantum Falcon-1024 accounts exist after the v42 upgrade. |
| IOTA | To be confirmed | Object ledger; address and key handling for anchors needs checking. |
Where single-use is not possible, the anchor key is treated as exposed and counted as a classical key; the firewall (point 1) and the threshold (point 4) are what limit the damage. "To be confirmed" means not yet checked against that chain's rules, not that it is impossible.

**4. A 6-of-7 threshold.** Sealing needs at least 6 of the 7 lamps (8.3 and O3: the normal case waits for all 7; the awaiting-crown fallback uses 6). The scroll's release key is rebuilt from any 6 lamp pieces (7.1). So one broken lamp can neither block a seal nor fake a seal or open the scroll: with one lamp broken, 6 honest lamps remain, and a false seal needs six independent failures (6.5). The honest bound stays: safe while no more than 4 of 7 lamps are bad, and if 2 or more lamps are down, sealing stops and waits.

**5. Lamp retirement and replacement rule (DECIDED, founder, Dec 13 2026; design, not built).**
- **Who can declare a lamp compromised (DECIDED, founder, Dec 13 2026, amending the earlier founder-key-only rule).** The current founder key signs the public declaration, and one of the two witness keys (Enoch or Elijah) must co-sign it. The founder key acts after considering the Guardian's advice. The Guardian has no authority: its advice is recorded but is not a vote and cannot declare anything. The declaration is a public on-chain notice that names the lamp, the reason and the evidence, and it takes effect only after a review window. **Review window: 30 days, measured by block timestamps (2,592,000 seconds), the same length as the founder-recovery window, and never less than the 10,000-block notice used for lamp switch changes.** During the window anyone can publish an objection or evidence; objections are logged, and the founder key may withdraw the declaration before it takes effect. The witness co-signature is required in addition to the founder key (DECIDED).
- **Existing records.** Seals and crowns already made under the retired lamp stay valid and are marked as having a retired lamp. They are not rewritten; a real fault is handled by the challenge protocol as an appended correction (section 9). New seals exclude the retired lamp.
- **Replacement.** A replacement lamp is added by the same notice and review process, with its own lampstand, operator registration and switch (OFF until built, tested and funded). Candidates include QRL, which is designed around hash-based signatures, or another chain. **Which chain is a choice for Jonny.** SOL, Nano and Holochain are bridge-only links and never witness (O2), so they are not candidates unless Jonny changes that.
- **During the gap** between retirement and a working replacement there are 6 lamps. Seals then need all 6 remaining lamps (6-of-6) and are shown as "awaiting crown" until the replacement lamp is live and stamps; they are never faked. If any of the 6 is missing, sealing stops and waits. **Scroll during the gap (DECIDED, founder, Dec 13 2026).** The scroll is 6-of-7 normally. While a lamp is retired, the scroll is re-dealt to **5-of-6 among the remaining lamps**, so it survives one further lamp failure. It returns to a fresh **6-of-7** once the replacement lamp joins. The earlier proposal to keep the 6-of-7 scroll and not re-deal was wrong: with one lamp out, a 6-of-7 scroll needs all 6 remaining lamps, so it has no tolerance left, and one more lamp failure would make it impossible to open. **Trade-off, stated honestly:** until the replacement joins, the scroll can be opened with 5 of the 6 remaining lamps, so the lamp threshold that gates the scroll is one lamp weaker than the normal 6. The two witness halves are still required, so 5 lamps alone cannot open a scroll. **Consistency with the seal and crown rule:** the gap seal rule is unchanged and stricter than the scroll rule. A gap seal needs Methalox plus all 6 remaining lamps and is shown as awaiting crown, and it is crowned when the replacement lamp stamps. So a record can be sealed in the gap only when all 6 remaining lamps are available, while its scroll could later be opened with 5. The scroll is opened only after a record is CROWNED, and crowning in the gap waits for the replacement, so in practice a gap record's scroll is opened after the return to 6-of-7 unless the replacement is delayed. Unopened scrolls of records sealed before a gap use the rolling mechanism of 6.8 (DECIDED). **The re-deal needs a ceremony:** the remaining lamp operators must run the sharing ceremony again (7.2), with new per-record shares and new published commitments, and the retired lamp's old shares must not be usable with the new ones. The return to 6-of-7 needs a second ceremony when the replacement joins. The ceremony needs the participating operators online together; a rule for an absent operator is the existing absent-lamp question ([OPEN]). Records already sealed keep their seal; the re-deal changes only how later scrolls are unlocked, and shares are per record, so a re-deal never weakens an earlier record. The fault bound during the gap is weaker than with 7 lamps and must be stated publicly.

**6. Readiness: post-quantum status of each lamp chain (checked Dec 13, 2026).**
| Lamp | Status of that chain's own signatures | Source |
|---|---|---|
| BTC | Classical (ECDSA and Schnorr). BIP-360 proposes Pay-to-Merkle-Root (P2MR), a new output type that resists long-exposure quantum attacks by removing the key-path spend; it adds no post-quantum signature. Status: Draft; not activated, no activation date. | https://bitcoin.org/bip/360/ ; status summary as of Dec 9, 2026: https://www.quantumcrypto.dev/explained/bip-360-361/ |
| ETH | Classical today (ECDSA accounts, BLS consensus signatures). Post-quantum devnets are running (Dec 2026); the published plan targets a post-quantum transition in H1 2027, with opt-in PQ accounts scoped for the Hegotá upgrade (Q1 2027) and consensus changes later. Plans, not shipped on mainnet. | https://pq.ethereum.org/plan/ |
| XRP | Classical on the live ledger. The XRPL Foundation tested ML-DSA-44, UOV and Falcon on its AlphaNet test network in December 2026; no algorithm has been chosen, and any change needs a validator vote. | https://pages.xrpl.foundation/quantum-migration/ ; https://www.coindesk.com/tech/2026/12/08/xrp-ledger-s-quantum-security-push-reaches-third-signature-system-in-five-days |
| NEAR | Opt-in post-quantum transaction signatures: ML-DSA-65 access keys, active from protocol version 85 (neard 2.13). Ed25519 and secp256k1 remain. Validator keys, block and chunk signatures remain classical (out of scope of that change). | https://github.com/near/NEPs/blob/master/neps/nep-0645.md ; https://github.com/near/nearcore/blob/master/docs/architecture/how/post_quantum_signatures.md |
| Hedera | Classical signatures today; hashing is post-quantum. Roadmap (Dec 10, 2026): opt-in ML-DSA-87 account keys on testnet in Q1 2027, then mainnet; consensus node signing and TLS to follow in 2027. Planned, not shipped. | https://hedera.com/blog/roadmap-to-post-quantum-cryptography-on-hedera/ |
| Algorand | State proofs are signed with quantum-safe Falcon keys. Post-quantum accounts using Falcon-1024 exist as an option alongside Ed25519 accounts, part of the v42 consensus upgrade (algod v5.0.0); ordinary accounts remain Ed25519. Whether v42 is active on mainnet was not confirmed here. | https://dev.algorand.co/concepts/protocol/state-proofs/ ; https://specs.algorand.co/crypto/crypto-falcon ; https://dev.algorand.co/concepts/accounts/post-quantum/ |
| IOTA | Classical. The current ledger (IOTA Rebased, since May 2025) signs with Ed25519 by default, or ECDSA secp256k1/secp256r1. Post-quantum signatures (ML-DSA, SLH-DSA, Falcon) exist in IOTA Identity for verifiable credentials, not for ledger transactions. No layer-1 post-quantum plan was found; that last point rests on a third-party index, so treat a future plan as unknown rather than absent. | https://qdaycountdown.com/crypto/is-iota-quantum-safe/ ; https://docs.iota.org/developer/iota-identity/how-tos/post-quantum ; https://hardyindex.com/chains/iota |

None of the seven lamp chains is described here as post-quantum as a whole. Several have post-quantum pieces or plans. The table is a snapshot and must be re-checked at each lamp's phase entry.

**Adapter design.** Each lamp verifier (lampstand) sits behind one interface with a versioned signature-scheme setting. The anchor payload, the stamp meaning and the Methalox record format do not depend on which signature scheme the lamp chain uses. When a lamp chain ships post-quantum signatures, only that lamp's verifier adapter changes, through the 10,000-block notice rule, and it accepts the new scheme (and, during a transition, both schemes). Methalox records, their hashes and the stamp format stay the same. Each adapter is tested with real vectors from that chain before and after any switch, and a scheme that the adapter does not recognise is rejected, never skipped.

### 6.8 Rolling scroll switch (DECIDED in principle, founder, Dec 13 2026): design, not built

**Decision.** At seal time each record gets its normal 6-of-7 shares plus seven backup 5-of-6 share sets, one for each lamp that might be missing. When a lamp is marked DOWN, the backup set that excludes that lamp unlocks automatically, with no ceremony. When that lamp stamps again, the record returns to 6-of-7 automatically. Permanent retirement and replacement still use the decided rule (founder key plus one witness co-signature, 30-day window), which then leads to the fresh 6-of-7 re-deal of 6.7 point 5. Unopened scrolls of records sealed before a gap use this rolling mechanism, which closes that open item. Both witness halves are still required in every case.

**DOWN wait.** The wait before a DOWN lamp causes the switch is PROPOSED at 24 hours and is not confirmed. It is counted in block heights or timestamps consistently with the other windows; which one is [OPEN].

**Storage cost, stated honestly.** Each record carries 1 normal set plus 7 backup sets, so 8 sets of shares instead of 1. Each backup set has 6 pieces instead of 7. Counting pieces, that is 7 + 7 x 6 = 49 lamp pieces per record instead of 7, about seven times as many. Each piece is delivered to both witnesses in capsules, so the capsule count grows the same way. On chain, each set needs its own published commitments, so the commitment data per record grows by about the same factor. The exact byte size depends on the share and capsule encoding and is not fixed yet. This cost is paid for every record, including records where no lamp ever goes down.

**Security property.** The backup sets must be cryptographically gated so that they cannot be used while all 7 lamps are up. If a backup set could be used then, any 5 of the 7 lamps could open the scroll, and the effective threshold would become 5-of-7 instead of 6-of-7.

**Gating: not yet specified soundly. [OPEN].** I cannot yet give a sound cryptographic gate, and I do not want to hand-wave one. The difficulty:
- A gate enforced only by a ledger rule ("nodes ignore backup sets unless the lamp is recorded DOWN") stops honest participants, but not parties who already hold the backup pieces. The witnesses receive the capsules, and lamps release pieces. If the backup pieces can be decrypted at seal time, then 5 colluding lamps, or the witnesses together with 5 lamps, could combine a backup set while all 7 lamps are up.
- A cryptographic gate therefore requires that the backup pieces cannot be decrypted or combined until the DOWN condition holds. That needs something that releases a decryption secret only when the lamp is DOWN.
- Candidates, none designed or checked: (a) encrypt each backup set under a key that is itself released only after the DOWN condition is recorded, which moves the problem to who releases that key and under what threshold; (b) a time-lock, which does not fit because DOWN is an event, not a fixed time; (c) witness encryption or a similar primitive tied to a proof of DOWN, which is not known to be practical in a post-quantum form.
- Also unresolved: how the DOWN condition, which is an observation about an outside chain (6.9), is turned into something a cryptographic gate can check; and what happens if the DOWN determination is wrong or manipulated.
- Until a sound gate is specified and reviewed, the rolling switch must not be relied on, and the effective threshold claim stays 6-of-7 only if the gate holds.

### 6.9 Lamp DOWN detection, hardening (DECIDED, founder, Dec 13 2026): design, not built

- A lamp is DOWN only if the lamp chain itself has stopped producing blocks, as checked against several independent nodes of that chain. How many nodes count as "several", and how they are chosen so that they are independent, is [OPEN].
- If the chain is live but our stamps are not landing, this is treated as censorship, not as DOWN. The switch does not happen. Instead the stamp is resent from fresh addresses through different relays, the fee is raised, and an alert is raised.
- This matters for the rolling switch (6.8): a censored lamp must not cause a switch to a weaker backup set.
- The DOWN state and the censorship alert are logged and shown in the lamp status.

---

## 7. Two witnesses, the scroll, sound and image

### 7.1 How the brief's 6-of-7 release and the founder's two witnesses fit (PROPOSED)
The brief (§5): the scroll opens when any 6 of 7 lamps release key pieces, each only after its own check passes and its Crown Lock is written. The founder: shards go only to Enoch and Elijah, each holds half the unlock, both must act, no AI touches a shard. These are two different locks on one door, and they compose cleanly:

- **Lock 1, the lamps' threshold (gates release).** The seven lamp operators make a release key K_rel together; any 6 pieces rebuild it. A lamp releases its piece only after its own check passes and its Crown Lock (6.5) is written.
- **Lock 2, the witnesses' halves (hold the unlock).** Enoch and Elijah each hold a secret half, r_E and r_L, made on their own devices.
- **The scroll key is K_scroll = KDF(K_rel, r_E, r_L).** The scroll opens only with all three: at least 6 lamp pieces and both halves.
- **Delivery:** each lamp's piece is sealed in a capsule encrypted to **both** witnesses' ML-KEM keys (two capsules, one per witness). Nobody else, no AI and not the Guardian, can read a piece. A witness that rebuilds K_rel still can't open the scroll without the other's half; six lamps together still can't open it without both witnesses.
- **What each lock buys:** the lamp threshold means the witnesses can't open a record the lamps haven't validated (a cryptographic, not only a rule-based, gate); the halves mean no single person, lamp or AI opens the scroll. State-machine rules still apply on top: WITNESSED is accepted only for a CROWNED record.
- **Answer to brief §16.13 ("name the secret"):** the secret protected by the (6 of 7) split is K_rel, which gates the scroll contents (the render seed for the image and sound, and the sealed capsule payload). The record itself is public; only these are secret until opening.

**Alternative considered and rejected:** drop lamp key pieces entirely, make the unlock a plain 2-of-2 between the witnesses, and let the lamps gate only by public stamps. It is simpler (no ceremony with seven operators online) but the lamp gate becomes a rule that two colluding witnesses could bypass cryptographically, and it discards the brief's §5. The layered design costs one ceremony and keeps both decisions.

### 7.2 Ceremony and capsules (brief §5)
**PROPOSED, Plan A (start here, buildable now):** a Shamir-style split with pre-published hash commitments; pieces move under **ML-KEM-1024 plus an authenticated cipher** (the node's existing private-domain envelopes stay ML-KEM-768; the size choice is [OPEN], brief §16.12).
1. The canonical record is established first.
2. **Seven operators make the key together, so nobody holds the whole key:** each operator i picks a random secret s_i and Shamir-shares it with threshold 6 of 7 (as a sum of dealings; pairwise channels use ML-KEM-1024). Each lamp's piece is the sum of the shares it received; K_rel is the sum of the s_i. Hash commitments to every share are published first.
3. Any 6 pieces rebuild K_rel; the result must match the record's commitment, **or the scroll stays shut**.
4. **A piece is per Demiurge.** A released share of a shared key can't be re-used, or releasing it for record i would weaken record i+1. So one ceremony deals a batch of independent sharings, one per Demiurge slot in the epoch, each bound to its slot. (This is a point the brief leaves unstated; PROPOSED.)
5. **Capsule format:** encrypted and authenticated, bound to the Demiurge id, record hash, position, lamp number, share number and session. Flipping any single bit makes a capsule fail to open. Decoding is strict and byte-for-byte reversible. Every capsule carries an AlgSuiteId. Golden vectors and a fuzz target are required.
6. Files are copyable. Protection comes from encryption to the recipient's key, never from hiding files.
- **Honest limits:** no verifiable secret sharing (a dishonest dealing is detected by test reconstruction from several 6-subsets and by commitments, not proven); Pedersen and FROST-style methods rely on math a quantum computer breaks; the ceremony needs all seven operators online together, run once per epoch. **Absent-lamp rule, PROPOSED:** wait a fixed number of blocks; if one operator is still absent, run the epoch with the six present at threshold 6 of 6 for that epoch (less fault tolerance, stated) and add the late lamp next epoch. [OPEN] confirm.
- **Plan B (research, not scheduled):** true threshold decryption where nobody ever rebuilds the key. Post-quantum versions are immature.

### 7.3 Witness halves, image and sound
- r_E and r_L are random 32-byte values made by each witness on its own device; no dealer, so nobody (the founder included) holds both. Before record i fills, each publishes c_E = H("SCROLL-HALF-V1" || i || r_E) and c_L likewise, so a witness can't grind its half.
- **The image and sound are deterministic functions of (R_i, K_rel, r_E, r_L).** The left half of the image is rendered from (R_i, K_rel, r_E) and the right half from (R_i, K_rel, r_L); the sound needs all of them. **As built (methalox-crypto scroll, methalox-spiritgraph):** at seal, Enoch and Elijah publish the fingerprints of their halves, c_E and c_L, not hashes of their image halves. They cannot publish image-half hashes then, because each image half also needs K_rel, which no one holds before opening. The image is still fixed in advance: c_E, c_L and the dealer commitments fix K_rel and both halves, so nobody can produce the full matching image or sound before both halves are revealed.
- **Opening:** both witnesses reveal their halves and sign an opening receipt (ML-DSA) over (i, R_i, r_E, r_L). **As built:** after opening, the seven dealer secrets and both halves are published as an opening reveal; anyone checks them against the seal-time commitments, derives the render seeds and re-renders the face; verify_revealed_face checks a revealed image pixel for pixel. The ML-DSA opening receipts are not built yet. Nodes check the halves against c_E and c_L and re-render, and only then WITNESSED. Two identical checks, then sign (brief §9). The brief's optional "two halves, one per carrier" lock is covered by these halves; PROPOSED: r_E travels by one carrier and r_L by another when carriers are used.
- Who holds Enoch's and Elijah's keys: [OPEN] (people, never AI).
- **Design note, PENDING JONNY'S OKAY:** the opened scroll yields render seeds (for the face image and sound), not a free-form message. Because the seven lamps make K_rel together and nobody ever holds it, nobody could encrypt a message to it ahead of time. A free-form sealed message would need one trusted dealer who knows the key, or Plan B.

### 7.3a Two-lock scroll liveness: lost witness keys (PROPOSED)
A lost Enoch or Elijah key must not lock a scroll forever. Two different losses need two different fixes.

**Loss of a witness's signing or ML-KEM key, half still held.** The witness can still reveal its half once it has a working key. Same mechanism as the founder (section 14.1), per witness:
- New TransactionKind variants (appended, field order unchanged): RegisterWitnessRecoveryKeys { witness: WitnessId, recovery_keys: [Vec<u8>; 3] }, RotateWitnessKey { witness, new_signing_key: Vec<u8>, new_kem_key: Vec<u8> } (current witness key signs), BeginWitnessRecovery { witness, new_signing_key, new_kem_key } (a recovery key signs), CancelWitnessRecovery { witness, recovery_id } (current witness key signs), CompleteWitnessRecovery { witness, recovery_id }.
- 2 of 3 recovery keys, 30-day window by block timestamps, current witness key can cancel, rotation clears an in-flight recovery, same activation and notice rule. Each witness's recovery keys are its own; the founder does not hold them.
- Capsules for records not yet opened were encrypted to the old ML-KEM key. The old KEM key is kept until those records are WITNESSED, or, if it is lost with the signing key, the lamps re-send that record's piece capsules encrypted to the new KEM key. Re-sending is allowed only for a record that is not yet WITNESSED and only to the registered witness key; nothing goes to anyone else.
- A half commitment c already published stays bound to the half, not to the key, so changing keys does not change what half opens the scroll.

**Loss of the half itself (r_E or r_L).** No key rotation brings back a lost random half. Each witness therefore keeps its half backed up 2 of 3 in its own separate places, exactly like keys. If a half and all its backups are gone, that record cannot be opened as designed. Then the witness replacement rule applies.

**Witness replacement rule (PROPOSED).**
- A witness is declared missing for a record when it has not opened it within W_open blocks after CROWNED (value [OPEN]), or when it says so with a signed statement.
- Replacement is proposed by a ReplaceWitness { witness, new_signing_key, new_kem_key, new_recovery_keys } record that needs the **current founder key and the other witness's key**, both signing, plus a public delay W_replace (proposed 30 days) during which the missing witness can object by signing with its own key or recovery keys. If it objects, nothing changes. If not, the new witness takes the seat from the activation height of the replacement.
- **Old records:** a replacement witness cannot produce the lost half, so records sealed before the replacement and still unopened cannot be opened by it. They stay **CROWNED**, keep their seal and their lamp stamps, and are flagged "witness half lost". Later records are not blocked: the Silver Cord rule needs the previous record SEALED, not WITNESSED (spec 6.5, I3). So the chain and later seals keep moving; only the WITNESSED step of those old records is lost.
- **PROPOSED option, Jonny decides:** for such old records, allow a public "WITNESSED (replacement)" flag once the replacement witness and the remaining witness both sign an attestation, without revealing an image or sound, since neither can be produced without the lost half. This keeps the honest statement that the original opening proof is gone. Alternative: leave them CROWNED forever, which is safe but never finishes them.
- **New records after replacement:** the new witness makes its own halves, publishes its own commitments, and registers its own KEM key; from then on it works exactly like the witness it replaced.

**Tests:** witness_rotation_requires_current_witness_signature; witness_recovery_needs_two_of_three; witness_recovery_cancelled_by_current_witness_key; witness_rotation_clears_pending_recovery; old_witness_key_rejected_after_rotation; capsules_resent_only_to_registered_new_kem_key_and_only_unopened; half_commitment_still_matches_after_key_rotation; replacement_needs_founder_and_other_witness; replacement_objected_by_missing_witness_is_cancelled; replacement_waits_full_delay; old_unopened_records_stay_crowned_and_later_records_still_seal; scroll_opens_after_witness_key_recovery.

### 7.4 Carriers: sound and image (brief §5)
Pieces and capsules ride on SOUND and IMAGE. Both carry error-correcting codes, and anything recovered must still pass cryptographic verification. Sound is slow: a **simulated** 16-tone FSK modem with 10 ms symbols carried about 50 bytes per second, so a 66-byte share takes about 1.3 seconds and a 1,568-byte ML-KEM-1024 ciphertext about 31 seconds. That was simulated white noise only; it must be re-measured with real speakers, microphones, echo and compression before any claim. Put short items (fingerprints, piece numbers) in sound; put the bulky capsules in the image or video.

### 7.5 Sound and 3D (SPEC-002, brief §6 [DECIDED])
The brief supplies a summary of SPEC-002; the full SPEC-002 text was not supplied, so exact formulas are [OPEN] until it is, and the golden vectors below will pin them.
- **Seven voices, one per lamp:** frequency near k x 110 Hz (k = 1..7) with a small detune; a 3D shape built from seven spherical-harmonic lobes; a golden apex lights **only at CROWNED**; a dissonant tone sounds **only when a real check fails**.
- **Integer-only math:** frequencies in millihertz, Q16 fixed point, rounding rules that mean the same in every language (formulas on non-negative integers only), a bit-exact method for any sine or cosine, **no floating point in anything compared or hashed.**
- **Compare the numbers, never recorded audio.**
- **Independence:** two separately written generators and verifiers must agree; the same code run twice is one witness. Missing, altered, duplicated or misordered voices and frames must fail deterministically.
- **Accessibility:** a text and haptic version so deaf and blind users can verify. The pattern is computed on the user's own device, never from a website. For the Looking Glass (a web app) this means the pattern is computed by the local wallet or a locally installed verifier, and the page only displays it; flagged as a constraint on Phase 8.
- **Methalox's voice (O13, DECIDED by Jonny, Dec 13 2026):** lamps take k = 1..7 (order BTC, ETH, XRP, NEAR, Hedera, Algorand, IOTA). Methalox is not a lamp. It sings as the **8th voice (k = 8, near 880 Hz)** in every state that carries a Methalox stamp: SEALED, SEALED awaiting crown, CROWNED and WITNESSED; while BUILDING only the 7 lamp voices play. SEAL requires the Methalox stamp, so its voice stands for a real check. The Methalox voice is kept apart from the 7 lamp voices in the data model. The **golden apex** lights only at CROWNED and stays lit at WITNESSED. An 8th voice missing or altered in any stamped state, or present while BUILDING, fails deterministically. **Pulse (DECIDED, Dec 13 2026):** only in SEALED awaiting crown (sealed with Methalox plus 6 lamps, waiting for the 7th) the Methalox voice pulses, "calling the 7th"; in SEALED with all 7, CROWNED and WITNESSED it is a steady tone. The pulse is an integer triangle amplitude envelope, period 16,000 samples (1 s at 16 kHz), from 1/4 amplitude up to full and back, defined in code and pinned by golden vectors. A pulse in any other state, or a steady tone while awaiting crown, fails deterministically. The text version names the tone; the haptic version adds a repeating tap (8 taps) while awaiting crown. BUILT in methalox-spiritgraph (display.rs).
- **The sound and shape are a display of the committed record, not extra security.** A fake record makes its own matching chord. They add checks on files (corruption, mix-ups, a faulty renderer) and carry pieces. We never claim audio and image alone secure the chain; the foundations are commitments, signatures, thresholds, finality and key security.
- Rendering is client side (methalox-spiritgraph); only commitments go on chain; nothing here is consensus data.

---

## 8. Long-term records: the certificate, AlgSuiteId, snapshots (brief §8, with O11)
- **Certificate (PROPOSED, brief's idea kept; the brief's name "Altar chain" is replaced by O11):** one certificate per **7 WITNESSED Demiurges**, each linked to the previous certificate. It holds certificates only (Demiurge ids, a Merkle root, outside-chain receipts) and never re-aggregates transactions, so it is not another tier. It is a record kind inside Methalox, placeholder name "Seven-Certificate" [OPEN]. A single transaction can be proven under it with a short path: about 18 hash steps inside one Demiurge plus about 3 for the seven. 144,000 does not divide by 7; grouping by 7 happens only here.
- **Printing:** each certificate's hash is printed on several outside chains (Bitcoin and others). Printing proves order and existence, not correctness; someone must keep the records. **The outside chain used for the winning print is chosen by a random pick to which all seven lamps contribute** (a hash the assembler can grind is not acceptable); print on several chains, not only the winner. PROPOSED method: commit-reveal by all seven operators; a lamp that withholds its reveal is flagged and the pick uses the others (limited bias, stated).
- **Demiurge pair cross-stamp chain — [DECIDED] Dec 13, 2026, DESIGN only:** the outside chain used to cross-stamp each Demiurge pair is chosen by the same commit-reveal random draw as the certificate print above. Not built.
- **Ageing:** hashes and signatures will age. **Prefix every address, signature, key capsule and proof with a versioned AlgSuiteId** (DESIGN; today only the signing-scheme tag exists, SigningScheme::tag in methalox-crypto). Use **dual-family hashing** (SHA-256 plus a SHA-3 family hash) on headers and state roots. Emit **signed epoch snapshots** so nodes can prune old history safely. Re-stamp old roots under newer algorithms every few years.

---

## 9. Council, Guardian, dossier and challenges (brief §9)

| Role | When | Can | Cannot |
|---|---|---|---|
| Sphinx | always | drop malformed shards and messages at the door | judge a record |
| Guardian (Odo) | always | watch, compare sources, report, recommend, keep the dependency graph, block locally at its own node | override a check, slash, reverse, decide, sign, receive a shard |
| Two Archangels | at SEALED | both must agree to burn that Demiurge's fee dust | touch records or keys |
| Two Seraphim | before CROWNED | independently verify the sound and shape numbers | replace the cryptographic check |
| Enoch and Elijah | CROWNED to WITNESSED | two identical checks, then sign | change the record |
| High Sovereign | the finished record | commit to the final root without reading contents (an ordinary hash commitment) | anything else |

- **Timing is a proposal, [OPEN] (brief §16.10):** fixed block-height windows, since the 2,500-Avatar timer is gone. PROPOSED: both Seraphim attestations (or a logged timeout, never counted as an attestation) must be on chain before the crown is accepted. The Archangels' "fee dust" needs a definition [OPEN]. Council members are registered ML-DSA keys held by people.
- **Guardian enforced in types:** read-only views and a handle with no decide method and no key access; no dependency path to signing or decapsulation (fence). It can flag attackers; it cannot promise to track them "forever"; detection is not attribution. Alerts are unsigned records the node may countersign through methalox-crypto.
- **Investigation dossier:** every serious investigation produces an append-only, hash-chained dossier tied to the Crown. It holds original evidence, contradictory evidence, sources, independent verification results (from independent verifiers, not the Guardian), detection time, history, Guardian analysis with its stated confidence and limits, recommended actions, the final protocol decision and dependent Crowns. A decided dossier is closed.
- **Dependency graph:** a bad Crown can be traced through every later Crown that relies on it, even with cycles.
- **Classifications kept apart:** allegation, verified contradiction, source-chain reorganization, verifier defect, cryptographic failure, confirmed violation. **PROPOSED:** revoking or superseding a Crown needs a classification that proves a real fault (verified contradiction, cryptographic failure or confirmed violation) AND failed checks from at least two different verifiers. An allegation, a source-chain reorganization or a verifier defect alone can never revoke. Compensating procedures are defined for what can't be reversed.
- **Decisions** are made by a published rule or a vote. **There is no AI authority.**
- **Slashing (brief §16.6):** for validator equivocation, DECIDED Dec 13, 2026 (see 5.4: cryptographic evidence only, 85/15, jail, freeze, 21-day unbonding). For lamp-side or other subjective cases: PROPOSED a published rule (for example signing two different roots) or a vote; never AI. **Emergency stop (§16.7):** PROPOSED a multisig with publicly named keyholders, time-limited and logged, stated as a trust assumption. [OPEN] both.
- **RaptorGraph:** [DECIDED] in the brief: an open attestation graph recording causal order and Guardian actions, not a second consensus. Our hashgraph draft does order events by consensus, so the draft conflicts and is re-scoped or kept as a cross-check only [OPEN].
- Today's Guardian draft (Desktop/Methalox_Guardian, src/account.rs) loads secret keys and does not compile; it is removed, not patched.

### 9.1 Spirit Graph as the bridge and interoperability (O4, brief §10)
- **"No wrap" has an honest meaning:** a coin can only move on its own chain. What appears on Methalox is a claim or a view. We never imply an asset exists where it does not.
- **Inbound:** by math, a light-client proof checked by a lampstand; no trusted relayer, no committee. **Outbound:** atomic swaps (hash-locked, no custody), or a peg only where the destination chain itself verifies Methalox's BFT certificates and ML-DSA signatures (possible on smart-contract chains, not on BTC). A committee peg is excluded by O4. Babylon-style Bitcoin staking is a later option: Bitcoin stays on Bitcoin, slashing by extractable signatures, a covenant committee is a trust assumption, rewards arrive in the chain's own coin, and Bitcoin's share of consensus weight is capped. First step for Bitcoin in the wallet: a read-only view plus atomic swaps.
- **Trust grade on every coin in the wallet:** Verified (checked by math), Attested (watchers said so), Self-reported.
- **Safety features designed in:** caps and delays on large outflows; a timelocked refund path on every deposit; a solvency heartbeat that freezes issuance if reserves do not cover it; challenge bounties; small caps at first; independent operators; an outside audit and bug bounty before real money.
- **Prefer light clients over committees** (bridges run by small committees have lost billions). Verify the current status and license of every open-source library before reuse. Atomic escrow (SourceLocked, DestinationReserved, Committed) and the ISO 20022 gateway are later modules.

---

## 10. The trinity: three forms of Methalox (O5; after BFT and the lamps)

| Form | Shape | For | Security model |
|---|---|---|---|
| 1. Methalox (original) | single chain with BFT | the anchor: XSX supply, seals, crowns | section 5 |
| 2. Methalox lattice | one chain per account (Nano-style) | instant, near-free payments (this is the brief's "native lattice pillar") | each account block signed by its owner (ML-DSA); conflicts settled by validator votes; checkpoints to form 1 |
| 3. Methalox personal | agent-centric (Holochain-style) | people keep their own record and share what they choose | each person's source chain signed by them; peers validate and publish warrants; checkpoints to form 1 |

Shared: keys, addresses, Event Horizon wallet, Guardian. **One XSX supply:** moving XSX to form 2 or 3 locks it in a form-1 escrow account for that form; moving back needs a checkpointed proof. Invariant (property-tested): sum of balances in a form equals that form's escrow on form 1 at every checkpoint; total XSX = form-1 supply. Honest limit: a personal ledger alone can't stop its owner double-spending, so value there is final only after a form-1 checkpoint.

---

## 11. Privacy and compliance (brief §11 [DECIDED])
- The public chain and RaptorGraph are **open to read** and traceable by regulators and law enforcement. **No anonymity or mixer features.**
- Banks (and users, per O14) may use **Canton-style private domains**: separate participant nodes, identities known, each party sees only its own part, selective disclosure to auditors. **A private domain is a separate node, not a task inside one machine**, because the node operator sees everything it runs. **Today's methalox-private runs inside the node process**, so it does not yet meet this rule; the plan moves it to its own participant-node binary (Phase 11 below in the plan, a gate before any claim of bank-grade privacy).
- The public layer receives only commitments and anchors (as AnchorPrivate does today), not private payloads.
- **Lawful access is a split disclosure key** held by several named parties with every access logged, never a single backdoor. [OPEN] (brief §16.15): can a regulator see a bank domain continuously or only on request? Recommendation: on request.
- **Post-quantum confidential amounts are unsettled.** Today's range proofs are Bulletproofs and Pedersen-style commitments on curve25519, which are not post-quantum. Choose between hash-based and lattice proofs (heavier, newer) with a documented migration plan [OPEN].

---

## 12. Coins and economics (brief §12)
- **XSX** is the only gas coin (O1). Today: tx_fee = 0.1% of amount, no floor (crates/methalox-ledger/src/lib.rs), so transfers under 1,000 base units pay 0 and big ones pay a lot. PROPOSED: a flat low fee with a small floor (about $0.0005 to $0.001 equivalent), with a 5% slice into a witness-fee reserve capped at about 50 Demiurges of stress cost.
- **Paid co-witnessing** fires once per completed Demiurge (O10), switches OFF by default. Estimated about $0.10 per Demiurge typical, $1.72 at stress; per transaction well under a millionth of a dollar typical.
- **The reserve holds XSX but lamps need BTC, ETH and so on.** PROPOSED first step: lamp operators pay and are reimbursed in XSX on proof of inclusion. [OPEN] reserve conversion. An underfunded lamp means records wait, never fake.
- **Lamp stamping fund (PROPOSED; Jonny approved adding it as a suggestion, Dec 13 2026; not decided).** The fee split itself is still [OPEN].
  - A small slice of every XSX fee goes into a protocol stamping fund that pays the lamp chains' transaction fees.
  - Many Methalox records are batched into one stamp per lamp (a Merkle root of the records), so the cost per user stays tiny and fees stay low.
  - The fund swaps XSX into each lamp's native coin (BTC, ETH, XRP, NEAR, HBAR, ALGO, IOTA) through the native DEX, once that DEX is live. Until the DEX is live, how the fund obtains lamp coins is not specified.
  - Until fees cover the cost, the treasury funds stamping. An underfunded lamp means records wait, never fake.
  - **Testing needs no funding.** Testing uses the lamps' free test networks (Bitcoin testnet/signet, Ethereum Sepolia, and the XRP, NEAR, Hedera, Algorand and IOTA testnets) with faucet coins.
  - Relation to the existing items: this is the funding side of paid co-witnessing and the reserve conversion noted above ([OPEN]); it must fit the one fee-split table.
  - **Open items:** the size of the slice; the batching interval per lamp; the custody and keys of the fund's lamp-chain accounts (keys generated by Jonny, and the project receives public keys only); slippage limits on swaps.
- **Fee parity (brief §10, PROPOSED):** "a chain that charges Logos users X is charged X back." Use the fees Logos actually paid, taken as a median over recent epochs, with a floor, a ceiling, a limit on movement per epoch, a published formula, and changes only through the 10,000-block notice rule. Fees collected into locked pools governed by a veSCEPTER vote need legal review first.
- **Other coins [OPEN] (brief §16.2):** stXSX, SCEPTER, AEGIS, sUSDX: keep, merge or drop. Recommendation: drop sUSDX (an algorithmic dollar backed by the chain's own coin is a reflexive spiral risk; if kept, use over-collateralized backing or external hedging and say which); keep SCEPTER and AEGIS only if each has a distinct built function.
- **CROWN (brief PROPOSED):** minted only when the 7th lamp lands (7/7), in tiny fractions, to the party who writes that record, under a hard cap with 50% of fees burned. [OPEN] cap: 21M or 70M. **Incentive check:** if one chain is down nothing mints, which invites delaying or attacking the 7th lamp. Our counter-proposal: pay per lamp signature with a small bonus at 7/7. [OPEN]. The 50% burn conflicts with today's 1% burn and the 5% reserve slice; the fee split needs one table before it is built [OPEN].
- Any yield, staking reward or token sale may be a security. Get securities counsel before promising any of it.

---

## 13. Wallet, exchange and later modules (staged, behind switches; brief §13)
- **Event Horizon wallet (Rust):** post-quantum key vault; guardian recovery (M-of-N); scoped session keys; spend-cap policies for AI agents (the agent gets a capped session key, never the main key; caps enforced on chain, not only in the app). **Check-before-sign:** a second independent device rebuilds the pattern (SPEC-002) from the raw transaction bytes, and the wallet **refuses to sign unless it matches exactly.** Bitcoin keys inside the wallet are classical. The TypeScript bridge is rewritten in Rust.
- **Looking Glass (O12):** explorer and trading terminal showing the lamps, the Guardian status and the safety reserve; non-custodial DEX side; Leptos or Dioxus [OPEN].
- **Custodial CEX section of the Looking Glass: DECIDED (founder, Dec 13 2026). DESIGN, not built.**
  - The custodial CEX section is fully designed as part of the Looking Glass but sits behind an off switch. It turns on only once federal (FinCEN MSB) registration and state money-transmitter licenses and any other required approvals are in place. The non-custodial DEX side runs first. This is a description of the plan, not legal advice; which approvals are required is for qualified counsel and the regulators to determine.
  - **Switch mechanism (DESIGN):** a governed, auditable configuration flag, OFF by default. PROPOSED authority: the current founder key, recorded as an on-chain configuration change that takes effect only after a review period. [OPEN] whether the founder key alone is the authority, the length of the review period, and whether a separate custodial entity operates the section.
  - **Audit trail:** every change is logged with who made it, when, the reason, a reference to the licenses and approvals relied on, and the review record. Turning it OFF again is always possible. The flag controls only whether the section is reachable; it does not prove that a license exists.
  - **Conditions before ON:** outside audit of the custodial code, proof of reserves and solvency checks, custody procedures for customer funds, and compliance procedures. Jurisdiction flags for derivatives and tokenized assets still apply.
  - **Gate (to be written, Phase 8/9):** the custodial section is unreachable while the flag is OFF; the flag cannot be turned ON below its review delay; every change appears in the log; turning it OFF is always accepted.
- **Exchange engine, perps, pools, oracle, vote-escrow governance, insurance pool, restaking and data-availability sampling are later phases.** None starts until the core passes its gates. Concentrated-liquidity math needs 256-bit integers. Leverage and insurance code need audits before any real user. Respect jurisdiction flags for derivatives and tokenized assets. The custodial CEX section is DECIDED as designed but switched OFF until federal (FinCEN MSB) and state money-transmitter licenses and any other required approvals are in place (section 13). Whether a separate custodial entity operates it is [OPEN].

---

## 14. Keys, ceremony and founder recovery
- Signatures ML-DSA-44 now (1,312-byte public key, 2,420-byte signature; BUILT) with AlgSuiteId so 87 can follow. Key exchange ML-KEM (768 BUILT in the node; 1024 proposed for capsules). Hashes SHA-256 plus a SHA-3 family hash. secp256k1 stays only as an optional hardware-card mode, labeled classical. Signing backend plan: docs/MLDSA_KEY_MIGRATION_PLAN.md.
- **Key ceremony (DESIGN):** every key is made on its holder's own machine, never on a server and never by an AI: validator keys, lamp operator keys (classical per outside chain), Enoch's and Elijah's ML-DSA and ML-KEM keys, recovery keys. Public keys are registered on chain. The ceremony runbook covers section 7.2 as well. Brief §16.12 asks Plan A or B: answer PROPOSED Plan A.
- **Founder rotation and recovery: DECIDED (Jonny approved, Dec 13 2026, with these parameters).**
  - **Rotation:** the current founder key signs a switch to a new founder key.
  - **Backup recovery:** 2 of 3 recovery keys, held in separate places, can replace the founder key after a **30-day waiting period**. The current founder key can cancel the recovery during that window.
  - Jonny generates every founder and recovery key locally on his own Mac. We only ever receive public keys. **No founder or recovery private key is ever generated, received or stored by any assistant, server or test.** Test keys in the suite are throwaway keys made by the test itself, never the founder's.
  - Specified in full in section 14.1.

### 14.1 Founder-key rotation and recovery (DECIDED): design

**Encoding rule.** Only new TransactionKind variants are added. The Transaction field order stays exactly: from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset. New variants are appended after AnchorPrivate, so the bincode variant index of Transfer (0), Stake (1) and AnchorPrivate (2) does not move and every recorded transaction keeps its bytes. A founder action is an ordinary transaction from a normal account, signed by the key that authorizes it; the kind carries the rest.

~~~rust
pub enum TransactionKind {
    Transfer,                                   // 0, unchanged
    Stake { amount: u64, vrf_pubkey: Vec<u8> },  // 1, unchanged
    AnchorPrivate { anchor: PublicSettlementAnchor }, // 2, unchanged
    // new, from the activation height H_rot:
    ScheduleFounderRules { activation_height: u64 },            // 3, founder signs; announces activation
    RegisterFounderRecoveryKeys { recovery_keys: [Vec<u8>; 3] }, // 4, founder signs; sets or replaces the 3 keys
    RotateFounderKey { new_founder_key: Vec<u8> },               // 5, current founder signs
    BeginFounderRecovery { new_founder_key: Vec<u8> },           // 6, one recovery key signs; from = that key's account
    CancelFounderRecovery { recovery_id: u64 },                  // 7, current founder signs
    CompleteFounderRecovery { recovery_id: u64 },                // 8, anyone may include it; signer pays the fee only
}
~~~
Why RegisterFounderRecoveryKeys and ScheduleFounderRules exist: the 3 recovery public keys have to be recorded on chain by the founder's signature before any recovery can be checked, and the 10,000-block notice needs an on-chain announcement that every node sees.

**Common shape rules (stateless, in verify_tx_stateless).** For every founder kind: amount == 0, asset == "XSX", sender scheme is ML-DSA-44 only (a secp256k1 or dual account can never carry a founder action). Every public key in a kind is a strict 1,312-byte ML-DSA-44 key. ScheduleFounderRules, RegisterFounderRecoveryKeys, RotateFounderKey and CancelFounderRecovery also require to == the sender's own address. BeginFounderRecovery requires to == the address of new_founder_key. The fee is the normal fee, so spam costs money.

**Activation with the 10,000-block notice.**
- The founder sends ScheduleFounderRules { activation_height } with activation_height >= inclusion height + 10,000. A second schedule is rejected once one is set.
- Every node refuses all founder kinds below H_rot. Old nodes that do not know the new variants reject any block that carries one, so no old node may stay on the network past H_rot: the notice period is the upgrade window, and the mixed-version run must show old nodes still agree up to H_rot - 1 and are cleanly left behind at H_rot.
- Recovery keys may be registered at or after H_rot. Until 3 keys are registered, BeginFounderRecovery is rejected.

**State fields (LedgerState, persisted in the state file with a bumped format version).**
- founder_pubkey: hex public key of the **current** founder authority. Starts as the genesis founder (f37c28bf...).
- genesis_founder_pubkey: the genesis founder, never changes. Genesis binding and the saved-state founder check (consensus from_state, rebuild_and_verify_saved_chain) compare against this field, not against founder_pubkey, so a rotated chain still loads.
- founder_epoch: u64, 0 at genesis, +1 on every rotation or completed recovery. Used in recovery ids and in the history.
- founder_rules_activation: Option<u64>.
- founder_recovery_keys: Option<[Vec<u8>; 3]> (public keys).
- founder_recovery: Option<PendingFounderRecovery { recovery_id, new_founder_key, approvals: Vec<index 0..2>, started_height, started_ts }>. At most one pending recovery.
- founder_key_history: Vec<(epoch, public key, height, reason: Rotated | Recovered)>. Append-only; lets anyone see which key was founder at any height.
- founder_recovery_ids: next recovery id = founder_epoch * 1_000_000 + count, so an id is never reused.

**Rules.**
1. **RegisterFounderRecoveryKeys.** Signer must be the current founder. The 3 keys are distinct, and none equals the current founder key. Replaces any earlier set. If a recovery is pending, re-registering is rejected (a pending recovery keeps the set it started with).
2. **RotateFounderKey.** Signer is the current founder. new_founder_key must be a valid ML-DSA-44 key, different from the current one and not one of the recovery keys. On apply: founder_pubkey = new key, epoch +1, history appended. Takes effect at the end of the block that includes it.
3. **BeginFounderRecovery.** Signer must be one of the registered recovery keys.
   - No recovery pending: creates one with new_founder_key, approvals = [that index], started_height and started_ts **unset**.
   - One pending, same new_founder_key, signer not yet approved: adds the approval.
   - One pending, same key, signer already approved: rejected (no double counting).
   - One pending, **different** new_founder_key: rejected. The two recovery holders must agree on the replacement; the current founder can cancel to clear a stuck one if it still has its key. (If the founder key is lost and the holders disagree, nothing changes and no one gains authority; they must agree.)
   - When approvals reach 2, the waiting period starts: started_height and started_ts = the height and timestamp of the block that includes the second approval.
4. **Waiting period.** 30 days is measured by **block timestamps**, not heights: complete is allowed in the first block whose timestamp is >= started_ts + 2,592,000 seconds. Blocks carry no enforced minimum spacing, so a height count would not be 30 days. Validators can push a timestamp forward by at most MAX_FUTURE_SKEW_SECS (120 s), which is negligible against 30 days.
5. **CancelFounderRecovery.** Signer is the **current** founder at the time of inclusion. recovery_id must match the pending one. Clears the pending recovery. The current founder key can therefore cancel at any time during the window, including after the 30 days have passed but before CompleteFounderRecovery is included.
6. **CompleteFounderRecovery.** recovery_id matches, 2 approvals recorded, and the block timestamp is at or past the end of the window. Then founder_pubkey = new_founder_key, epoch +1, history appended, pending cleared. The signer is any account and gains nothing; it pays the fee.
7. **Rotation during an in-flight recovery.** A valid RotateFounderKey clears any pending recovery, whatever stage it is in (one approval, two approvals, or window finished but not yet completed). The founder proved it still holds a key by rotating, so a recovery started for a "lost" key is stale. A recovery the founder did not want is stopped by cancelling or by rotating. After the rotation the new founder key is the only one that can cancel.
8. **Ordering inside a block.** Founder actions apply in transaction order. If a RotateFounderKey and a CompleteFounderRecovery are in the same block, whichever comes first applies; if the rotation is first, the completion fails because its recovery was cleared; if the completion is first, the rotation then needs the signature of the newly recovered key, so a rotation signed by the old key fails. Either way exactly one founder is current afterwards, and replay gives the same result on every node.
9. **The old key after rotation.** The previous founder key loses every founder power: it cannot rotate again, register recovery keys, cancel a recovery, or schedule anything; any such transaction signed by it is rejected as not the current founder. **Minting:** today no founder-signed mint exists. New XSX enters only through the protocol tail reward, paid to stakers (ledger distribute_tail_reward), and the genesis allocation. The rule for the future: any founder-authorized issuance (for example a CROWN or reserve action, if one is ever added) checks signer == current founder_pubkey at the including height, so the old key can never mint or authorize issuance after rotation. The old key stays an ordinary account: it can still spend its own balance, and its stake and validator role are untouched.
10. **Founder rake follows the current key.** PROPOSED: after rotation the founder fee share goes to the account of the current founder_pubkey. Alternative: leave it on the genesis founder account. [OPEN] which Jonny wants; the default in code today pays the account of ledger.founder_pubkey.
11. **Replay.** Replay from block 0 starts from the genesis founder, rejects founder kinds below H_rot, applies rules 1 to 8 in block and transaction order, and must reproduce founder_pubkey, epoch, pending recovery and history exactly. A saved state file is accepted only if its founder fields equal the replayed ones, the same way balances are checked today (state_loader_rejects_balances_that_do_not_match_canonical_replay). Every node, including a node syncing later, reaches the same founder.
12. **Limits, stated.** If the founder key and 2 of the 3 recovery keys are lost, the founder role cannot be recovered. If 2 recovery keys are stolen and the real founder key is also lost, the thieves can take the role after 30 days; if the real key exists, it cancels. Recovery keys should be kept offline in three separate places, like the founder key.

**Golden vectors to add** (crates/methalox-node/tests/golden, with PROVENANCE.md updated):
- bincode bytes and signing bytes of one transaction of each new kind, plus the variant index of each (3 to 8).
- Encoding of the existing kinds and all v13.5.1 vectors unchanged (proves the new variants did not move old indices).
- A small recorded chain: schedule, register, rotate, begin (two approvals), cancel; and a second chain: begin, begin, wait, complete; each with the expected founder_pubkey, epoch, pending state and history after every block, and the state-file bytes.
- Rejection vectors: each rule above with its expected error.

**Pass/fail tests** (all must pass, plus the standing gates): founder_kinds_rejected_below_activation; founder_schedule_needs_10000_blocks_notice; founder_schedule_only_once; recovery_keys_registered_only_by_current_founder; recovery_keys_must_be_three_distinct_mldsa_keys; rotate_requires_current_founder_signature; rotate_rejects_same_or_recovery_key; old_founder_key_rejected_after_rotation; old_founder_key_cannot_authorize_issuance_after_rotation; founder_rake_follows_current_key (or the chosen alternative); recovery_needs_two_distinct_recovery_keys; recovery_same_key_twice_does_not_count; recovery_conflicting_new_keys_rejected; recovery_window_starts_at_second_approval; recovery_cannot_complete_before_30_days; recovery_completes_after_30_days; recovery_cancelled_by_current_founder_during_window; recovery_cancel_by_non_founder_rejected; rotation_clears_pending_recovery; rotation_and_completion_in_same_block_deterministic; founder_state_replay_from_block_0_matches_snapshot; founder_state_file_bound_to_replayed_founder; genesis_binding_still_uses_genesis_founder; existing founder tests (builtin_founder_key_has_the_owners_v13_address, builtin_founder_is_not_the_wrong_key_from_13_4_1_and_13_5_0, builtin_founder_genesis_balance_stake_and_state_binding) and replay_recorded_multinode_chain_from_block_0 still pass; property test: for random sequences of founder actions the founder_epoch only increases and exactly one founder is current; mixed-version run across H_rot.

### 14.2 Founder genesis-share lock (DECIDED, founder, Dec 13 2026): design, not built

**Decision.** The founder's 21,000,000,000 XSX genesis allocation (20% of the 105,000,000,000 XSX cap) gets a public, chain-enforced lock. 5% of supply, 5,250,000,000 XSX, stays unlocked. The remaining 15,750,000,000 XSX is locked. Jonny left the schedule to us ("whatever"), so the schedule is: a 1-year lock from activation, then equal monthly unlocks over 36 months. Jonny asked that it be "visible".

**Honesty first.** The live v13.5.1 chain has no such lock today, and the founder's genesis allocation there can be spent like any other balance. Applying the lock to that chain needs either a consensus upgrade (a planned, announced activation that old nodes must upgrade for) or a fresh genesis. **Which one is [OPEN] for Jonny.** Nothing in this section is built, and no lock is enforced anywhere today.

**Amounts and schedule.**
| Item | Value |
|---|---|
| Genesis allocation | 21,000,000,000 XSX |
| Unlocked at activation (5% of supply) | 5,250,000,000 XSX |
| Locked at activation (15% of supply) | L = 15,750,000,000 XSX |
| Cliff | 1 year from activation T_lock |
| Tranches | 36 equal monthly unlocks |
| Per tranche | 437,500,000 XSX (15,750,000,000 / 36 = 437,500,000 exactly; remainder 0) |

- **Time base.** Block timestamps, in seconds. One year is 365 days = 31,536,000 s; one month is 30 days = 2,592,000 s, the same convention as the 30-day recovery window in 14.1. So tranche k (k = 1..36) unlocks when the block timestamp is >= T_lock + 31,536,000 + k * 2,592,000. The first tranche unlocks 13 months after activation and the 36th at 1 year + 36 months (3 years). This choice of "month" and of when the first tranche falls is a proposal within the schedule; a different reading is possible and Jonny can change it.
- **Integer math.** unlocked_locked_part(t) = 0 for t < T_lock + 31,536,000 + 2,592,000; otherwise min(36, floor((t - T_lock - 31,536,000) / 2,592,000)) * 437,500,000, computed with the last tranche holding the remainder: locked_still(t) = L - (sum of released tranches), and after tranche 36 locked_still = 0 exactly. All arithmetic is checked u64/u128; no floats.
- **Remainder rule.** Any remainder from dividing L by 36 is added to tranche 36. Here it is 0, but the rule is stated and tested.

**Enforcement.**
- The ledger tracks the current founder account (the account of the current founder_pubkey, 14.1) and the locked amount still to be released.
- **Spend rule.** A Transfer from the locked founder account is refused if, after paying the amount and the fee, the account's XSX (balance plus its staked amount, see below) would be below the still-locked amount. The unlocked 5,250,000,000 XSX can be moved at any time.
- **Staking.** A Stake moves XSX from the balance to the staked amount, so it is not an outflow. Staking is allowed with locked coins, and the check uses balance + staked. There is no unstake transaction in v13.5.1, so staked coins cannot return to a spendable balance today; if an unstake is ever added, it must apply the same rule.
- **Fee share.** The founder fee share is credited to the founder account and is separate. It is not locked, and it is not counted toward the locked amount: the locked amount is a floor that the fee credits sit above. Founder actions (rotation, recovery, scheduling) pay the normal fee.
- **Encoding.** The Transaction field order stays exactly: from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset. Two ways are possible: (a) a fresh genesis carries the lock as a genesis rule; (b) an upgrade adds new TransactionKind variants, appended after the founder kinds of 14.1, for activating the lock and for extending it. Both keep the field order. Which encoding is used follows the upgrade-or-fresh-genesis choice, which is [OPEN].
- **Activation.** The lock's start T_lock is the timestamp of the block at the activation height. Under an upgrade, the activation is announced at least 10,000 blocks ahead, like the founder rules, so old nodes have time to upgrade. Old nodes do not enforce the lock, so no old node may stay on the network past activation.
- **Start-of-lock condition.** At activation the founder account must hold at least 15,750,000,000 XSX, or the lock cannot bind the full amount. On the live chain the founder could have moved coins before then. The upgrade path must check this and refuse to activate, or lock whatever remains and say so publicly; [OPEN] which.
- **Rotation and recovery carry the lock.** The lock is attached to the founder allocation, not to a key. When RotateFounderKey or a completed recovery changes the founder, the still-locked amount is carried to the new founder account. The previous founder address stays bound by the same spend rule for its XSX (balance plus staked), so moving the role cannot free locked coins left behind. PROPOSED: the previous address's bound locked amount is its share of the still-locked coins; transfers between the old and new founder addresses are allowed and do not reduce the locked total. If a previous founder address is bound, its lock is released on the same schedule.
- **No shortening.** No key, including the founder key, the recovery keys or any future governance, can shorten or remove the lock or move an unlock earlier. Lengthening is allowed: the current founder key may extend the cliff or the tranche interval, never reduce them, and each extension is logged.
- **Replay.** Blocks before activation replay under the old rules and give identical results; the recorded v13.5.1 replay must still pass up to activation. Replay from block 0 must reproduce the lock state exactly, and a saved state file is accepted only if its lock fields match the replayed ones.

**Visibility ("make it visible").**
- A public RPC method (proposed name get_founder_lock) returns: the locked amount still to release, the unlocked amount, the next unlock timestamp and amount, the activation timestamp, and the full schedule of 36 tranches with timestamps and amounts, plus any extensions.
- The explorer (Looking Glass) and the wallet (Event Horizon) show the same fields, read from the chain, and mark the lock as enforced only when it is actually active. Until then they show that no lock exists.
- The lock parameters and every change are recorded on chain, so anyone can recompute the schedule.

**Limits, stated.** The lock binds only the chain's own ledger rules; it cannot stop the founder from using coins that were already moved before activation. It does not apply to other accounts. It is a consensus rule, so it is only as strong as the honesty of the validators and, later, BFT finality.

**Golden vectors to add:** the 36-tranche schedule with timestamps and amounts; boundary timestamps just before, at, and just after each unlock; the state-file bytes with the lock fields.

**Tests:** founder_lock_early_spend_refused; founder_lock_unlocked_portion_spendable; founder_lock_exact_unlock_boundaries (one second before, at, and after each tranche); founder_lock_first_tranche_at_13_months; founder_lock_remainder_goes_to_last_tranche; founder_lock_fully_released_after_36_tranches; founder_lock_rotation_carries_lock; founder_lock_recovery_carries_lock; founder_lock_old_founder_address_still_bound_after_rotation; founder_lock_replay_unaffected_before_activation; founder_lock_state_replay_from_block_0_matches; founder_lock_rpc_fields_match_ledger; founder_lock_cannot_be_shortened_or_removed; founder_lock_can_be_lengthened; founder_lock_staked_coins_count_as_held; founder_lock_fee_share_not_locked; founder_lock_activation_refused_if_balance_below_locked_amount.

---

## 15. Post-quantum status per layer (brief §14: list which layers are post-quantum)

| Layer | Status | Main threats | Control |
|---|---|---|---|
| Account signatures | ML-DSA-44 post-quantum; secp256k1 mode classical, opt-in | key theft, forgery | opaque handles; fence; Wycheproof vectors planned |
| Blocks and BFT votes | ML-DSA-44 (post-quantum) | equivocation, long-range rewrite | certificates; slashing; lamp stamps |
| Private payload encryption | ML-KEM-768 (post-quantum) | decryption | wrong-key and rotation tests |
| Private-domain amounts | Bulletproofs and Pedersen-style: **classical** | balance forgery after quantum attack | label; migration plan [OPEN] |
| libp2p transport | Ed25519 peer identity and Noise: **classical** | traffic exposure | data signed end to end with ML-DSA; PQ transport later |
| Lamp anchors | each outside chain's own keys: **classical** | operator key theft, reorg | counted as bad lamps; finality depth |
| Scroll capsules | ML-KEM to witnesses; ML-DSA receipts (post-quantum) | witness compromise | two halves, commitments |
| Threshold sharing (Plan A) | hash-based Shamir; no VSS | dishonest dealing | commitments, cross-check; stated limit |
| Guardian | holds no keys | misuse | dependency fence |
| Wallet and apps | ML-DSA on device; Bitcoin keys classical | phishing, blind signing | check-before-sign |

Because transport, range proofs and lamp anchors are classical, we describe the stack as: post-quantum signatures and key exchange wherever Methalox controls the keys, classical where outside chains or the libraries above are involved. We do not describe it as post-quantum end to end. Calling the project post-quantum settlement and clearing infrastructure is fine; overstating it is not.

---

## 16. The brief's section 16, item by item

| # | Question | Status in this spec |
|---|---|---|
| 1 | XSX: gas and staking, or stablecoin? MLX gas? | DECIDED (O1): XSX is the only gas coin, not a stablecoin; MLX is shorthand. Staking in XSX is a working assumption |
| 2 | SCEPTER, AEGIS, sUSDX | [OPEN]; recommend dropping sUSDX, keeping others only with distinct built functions |
| 3 | Crown = Demiurge record? | PROPOSED yes |
| 4 | SEALED irreversible? | PROPOSED: ordering final; a real fault adds an appended correction via the Challenge Protocol; never a silent rewrite |
| 5 | Who votes; which BFT? | PROPOSED: Logos validators using lamp evidence; Malachite, pending founder confirmation |
| 6 | Who slashes a bad lamp | PROPOSED: published rule or vote, never AI |
| 7 | Emergency stop | PROPOSED: public multisig, named keyholders, time-limited and logged |
| 8 | Crowned King | [OPEN]; PROPOSED random pick with all seven contributing (commit-reveal) |
| 9 | Methalox lamp 7 and/or separate pillar | DECIDED (O2): not a lamp; the lattice form is the trinity's form 2 |
| 10 | Archangel and Seraphim timing | [OPEN]; PROPOSED fixed block-height windows |
| 11 | Rolling checkpoints | PROPOSED yes, with the paid-anchor conflict noted (6.6) |
| 12 | Plan A or B; sizes; hashes | PROPOSED Plan A; ML-DSA-44 now with AlgSuiteId; ML-KEM-1024 for capsules, 768 in the node today [OPEN]; SHA-256 plus a SHA-3 family hash |
| 13 | What does the (6,7) split protect? | PROPOSED answer: K_rel, gating the scroll contents (7.1) |
| 14 | CROWN cap, burn, incentive | [OPEN] |
| 15 | Regulator view of bank domains | [OPEN]; recommend on request |
| 16 | Name "Altar chain"; Logos collision | Altar is now a staging buffer (O11); the certificate's name is [OPEN]; "Logos" collides with logos.co and a LOGOS token, so get a trademark search and pair it with Methalox before public use; name of the whole 8-part system (Methalox plus the 7 lamps): "Neshamah Chain", DECIDED by Jonny Dec 13 2026, replacing the "Life Chain" placeholder. Methalox stays the name of the core chain, XSX stays the coin, and the chain ID methalox-v13 is unchanged. A trademark check is needed before public use |

---

## 17. Other open decisions [OPEN]
0. Witness replacement: W_open, W_replace, and whether old unopened records may get a "WITNESSED (replacement)" flag (7.3a).
1. BFT engine confirmation: Malachite or Commonware.
2. Custodial exchange: the section itself is DECIDED Dec 13 (fully designed, behind an off switch, ON only after federal FinCEN MSB and state money-transmitter licenses and any other required approvals). Still [OPEN]: who may flip the switch, the review period, and whether a separate custodial entity operates it.
3. v13.5.2 avx2 hotfix (RUSTSEC-2026-0586 is mitigated in the workspace, not released) and where the node runs.
4. Paid-anchor frequency for rolling checkpoints (6.6) and reserve conversion.
5. RaptorGraph versus our hashgraph.
6. Who holds Enoch's and Elijah's keys; the full SPEC-002 text. (Methalox voice: DECIDED Dec 13 2026, 8th voice in every stamped state plus golden apex at CROWNED; see 7.5. Also pending Jonny's okay: the scroll yields render seeds, 7.3.)
7. Lamp replacement rule when a lamp chain dies for good; absent-lamp ceremony rule.
8. Founder rotation and recovery: DECIDED Dec 13 (rotation by current key; 2 of 3 recovery; 30-day window; founder can cancel). Still [OPEN]: whether the founder fee rake follows the new key (14.1 rule 10).
8a. Founder genesis-share lock: DECIDED Dec 13 (5% of supply unlocked, 15,750,000,000 XSX locked, 1-year cliff then 36 monthly tranches; 14.2), design not built. Still [OPEN]: consensus upgrade or fresh genesis for the live chain; whether activation is refused or partial if the founder balance is below the locked amount at activation.
9. Fee model values; the fee-split table (burn, reserve, validators, founder rake, CROWN).
10. Validator-set cap and certificate placement.
11. Hedged or deterministic ML-DSA signing; keep the founder key's format or rotate.
12. Leptos or Dioxus.
13. Post-quantum replacements for Bulletproofs and libp2p transport; moving private domains to their own node.
14. Council membership, timing, and what "fee dust" means.
15. Lamp quantum policy: DECIDED Dec 13 (firewall plus readiness; 6.7), design not built. Retirement and replacement rule (6.7 point 5): DECIDED Dec 13, including that records sealed before a retirement stay valid and are marked as having a retired lamp. Retiring a lamp needs the founder key's public declaration plus one witness key co-signature, with the 30-day withdrawable window (DECIDED Dec 13). Scroll during a gap: DECIDED Dec 13, re-dealt to 5-of-6 among the remaining lamps while a lamp is retired, back to a fresh 6-of-7 when the replacement joins. Still [OPEN]: the replacement chain (for example QRL); Unopened pre-gap scrolls use the rolling mechanism (6.8, DECIDED).
16. Additional safety designs (section 18), all DECIDED Dec 13 as designs, not built. DECIDED Dec 13: SLH-DSA parameter set SLH-DSA-SHA2-192s; ending canary safety mode needs the founder key plus one of the two witness keys, both also signing with SLH-DSA, followed by a public waiting period of about 14 days; canary bounty 25,000,000 XSX per canary (100,000,000 XSX for four), funded from the treasury, fees or both, held in a separate Methalox escrow that can be topped up. [OPEN]: where each canary lives; whether dual-mode transactions are refused in safety mode; recovery if the SLH-DSA key is lost.

## 18. Additional safety designs (DECIDED, founder, Dec 13 2026: "i want all 4 safty things"): designs, not built

None of the four designs in this section is built. Each is specified here so that it can be planned, tested and reviewed. Where a design needs a choice Jonny has not made, it is marked [OPEN].

### 18.1 Quantum canary (DECIDED design, not built)

**Idea.** A bounty sits in an account controlled by a deliberately exposed classical public key, published openly. If that account is ever spent, the only realistic explanations are that someone broke the classical signature scheme (for example with a quantum computer) or that the key generation was dishonest. Either way the event is public evidence, and Methalox reacts by entering a safety mode. A related idea exists elsewhere: in April 2026 BitMEX Research proposed a Bitcoin "canary" address holding a bounty that only a quantum-capable attacker could unlock, with any spend triggering restrictions (CoinDesk, Apr 16, 2026: https://www.coindesk.com/tech/2026/04/16/bitcoin-devs-float-quantum-tripwire-that-triggers-coin-freeze-only-if-attack-is-proven). That is a proposal under debate, not a deployed feature. This paper does not claim that no other chain has such a design.

**Which keys.** One canary per relevant curve: secp256k1 (used by the hardware-card path and by Bitcoin) and Ed25519 (used by several lamp chains and by the libp2p peer identity). The bounty decision budgets four canaries (25,000,000 XSX each); Two canaries are armed (secp256k1 and Ed25519). The other two 25,000,000 XSX bounties are held in reserve to re-arm fresh canaries after one is broken and the fix is in (DECIDED, founder, Dec 13 2026). Whether each canary lives on its own chain (a Bitcoin output for secp256k1) or as an account on Methalox is [OPEN]; the trigger below covers both.

**Generation, done honestly.** The requirement is that no one, including the founder and the developers, ever holds the private key.
- **Recommended: a nothing-up-my-sleeve public key.** The public key is derived from a public seed string by a published hash-to-curve procedure, so the discrete logarithm of the resulting point is not known to anyone, as far as is known. The procedure, the seed and the resulting public key are published, and anyone can recompute them. No private key is ever computed, so none can be kept or leaked.
- **Alternative: generate and destroy.** A key is generated on an offline machine and the secret is destroyed. This cannot be verified by others: nobody can prove that no copy was kept. It is weaker as evidence and is not recommended.
- **Limits.** A nothing-up-my-sleeve derivation shows that no shortcut was built in by the generator only to the extent that the hash behaves like a random function; it is not a mathematical proof that the discrete logarithm is unknown. The derivation code must be published and reproduced independently by at least two parties.
- **Bounty (DECIDED, founder, Dec 13 2026).** 25,000,000 XSX per canary, so 100,000,000 XSX covers four canaries. It is funded from the treasury, from fees, or from both; Jonny does not mind which. The escrow can be topped up. The earlier proposal of about 100,000,000 XSX in total is withdrawn.
- **Bounty custody (DECIDED design, founder, Dec 13 2026).** The bounty sits in a separate Methalox escrow that pays whoever proves a valid signature by the canary key, rather than being held by the canary account itself. Because the escrow is separate, the bounty can be topped up, resized or moved without touching the canary key. How a signature by the canary key is proven depends on where the canary lives ([OPEN]): for a canary on Methalox it is a signature checked directly; for a canary on another chain it is a finalized spend proven by an inclusion proof. The escrow pays only on a valid proof, pays once, and is logged.

**Exact trigger (PROPOSED).** The canary is triggered when a spend of the canary account is final on the chain that holds it, under that chain's own finality rule (for Bitcoin, the confirmation depth used for lamp stamps), and the spend is proven to Methalox by an inclusion proof checked by the corresponding verifier. For a canary held on Methalox, the trigger is a finalized Methalox transaction that spends it. An unconfirmed or merely seen spend does not trigger. Anyone may submit the proof; the submitter gains nothing except, if Jonny decides so, a reward ([OPEN]).

**What safety mode does.** On trigger, Methalox enters **quantum-only safety mode**:
- Transactions signed with the secp256k1-only mode (0x02) are refused. Dual-mode (0x03) transactions need both signatures and the ML-DSA-44 part is still required, so they stay valid against a quantum attacker; whether dual mode is also refused is [OPEN].
- Lamp evidence that depends on a classical signature of the broken curve is not accepted as a VALID stamp. Sealing then follows the existing rules: with fewer than 6 usable lamps, sealing stops and waits, never faked.
- Blocks, accounts and records authorized by ML-DSA-44 continue. Ordinary ML-DSA-44 transfers are not stopped by this mode.
- The mode, the trigger proof and the time are written to the append-only event log and shown in the RPC, explorer and wallet.

**Exit (DECIDED, founder, Dec 13 2026).** The mode ends only by a major action signed by the current founder key plus one of the two witness keys (Enoch or Elijah), and both signers also sign with SLH-DSA (18.2), alongside ML-DSA-44. After the signatures are recorded, a public waiting period of about 14 days follows (PROPOSED measurement: 14 days by block timestamps, 1,209,600 seconds), during which anyone can publish objections or evidence and the exit can be withdrawn by the founder key. The mode ends when the waiting period has passed and the exit has not been withdrawn. The Guardian may advise and has no authority. The review considers whether the trigger was false or the affected classical paths have been retired or replaced.

**False triggers.** A trigger can be false if the canary key was not honestly generated and someone held the private key, or if a proof was forged or misread. Handling: the trigger proof is re-verified independently (18.3), the event is logged with the evidence, and the review decides. A false trigger costs liveness for the disabled paths, not funds: no balance is moved or frozen by the mode itself. If the canary key was dishonestly generated, the nothing-up-my-sleeve procedure is what makes that unlikely, and it cannot be excluded absolutely.

**Limits.** A canary only signals if someone chooses to spend it. An attacker who can break the curve might steal from valuable accounts quietly and leave the bounty alone, which is the criticism raised against the Bitcoin proposal. The canary is an early-warning aid, not a guarantee.

### 18.2 A second post-quantum signature family on major actions (DECIDED design, not built)

**Decision.** Major actions need a second, independent post-quantum signature, SLH-DSA (FIPS 205, hash-based), alongside ML-DSA-44. The major actions are: founder rotation and recovery, the custodial CEX switch, lamp retirement (and replacement), exit from canary safety mode, and the founder-lock changes that are allowed (lengthening only).

**Why a second family.** ML-DSA rests on lattice problems; SLH-DSA rests only on the security of hash functions. A future break of one family would not break the other, so requiring both means an attacker must break both.

**Parameter set (DECIDED, founder, Dec 13 2026): SLH-DSA-SHA2-192s.** From FIPS 205, Table 2 (https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf):

| Parameter set | Security category | Public key | Signature |
|---|---|---|---|
| SLH-DSA-SHA2-128s | 1 | 32 B | 7,856 B |
| SLH-DSA-SHA2-128f | 1 | 32 B | 17,088 B |
| SLH-DSA-SHA2-192s | 3 | 48 B | 16,224 B |
| SLH-DSA-SHA2-256s | 5 | 64 B | 29,792 B |

ML-DSA-44 is NIST category 2. SLH-DSA-128s is category 1, which would make the second signature weaker than the first, so it is not chosen. SLH-DSA-SHA2-192s is category 3, above ML-DSA-44, and its 16,224-byte signature is acceptable because major actions are rare. The "s" (small) variants favour smaller signatures over signing speed, which suits rare actions. SLH-DSA-SHA2-256s is stronger but almost twice the size. Jonny confirmed this choice on Dec 13, 2026. Block size is 600 KiB, so a 16 KB signature fits, but it is large compared with a normal transaction.

**Keys.** Jonny generates every SLH-DSA key locally on his own machine. The project only ever receives public keys. No SLH-DSA private key is generated, received or stored by any assistant, server or test; test keys are throwaway keys made by the test itself.

**Encoding.** The Transaction field order stays exactly: from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset. The ML-DSA-44 signature stays in the existing signature field. The SLH-DSA public key is registered on chain by an earlier founder action, and the SLH-DSA signature is carried **inside the kind** of each major action, as an extra field of that TransactionKind variant, or in a new appended variant that refers to the action. Either way no Transaction field is added or moved. The SLH-DSA signature covers the same signing bytes as the ML-DSA-44 signature plus a domain label naming the second family, so it cannot be replayed as another action. An action missing either signature, or with either invalid, is rejected. Actions recorded before the activation height keep their old rules.

**Costs and limits.** Verification of SLH-DSA is slower than ML-DSA and signatures are large, so these actions should be rate-limited by the normal fee. SLH-DSA is stateless, so no signature counter has to be kept between signatures. Loss of the SLH-DSA key blocks major actions until it is recovered; the recovery path for it is [OPEN].

### 18.3 Two independently written implementations of the state-transition rules (DECIDED design, not built)

**Scope.** The consensus-critical state transition: transaction validation, fee and reward accounting, balance and nonce updates, staking, founder rotation and recovery, the founder lock, lamp and seal state, and the safety-mode rules. Networking, RPC formatting and storage layout are out of scope.

**Rule.** Both implementations process every block from the same inputs and must produce identical results: the same accept/reject decision for every transaction and block, and the same resulting state root. Every node runs both, or a checking node runs both and compares.

**On disagreement.** The node **halts and alerts**. It never picks one result silently, never falls back to one implementation, and never continues producing or accepting blocks past the disagreement. The block, both outputs and the inputs are recorded in the append-only event log, and the incident is handled by the challenge protocol (section 9). Restart requires a reviewed fix. Halting costs liveness, which is accepted in exchange for never committing a divergent state.

**Keeping independence.** Different owners write the two implementations, from the written specification, without sharing code. They may share only the specification and the golden vectors. Different internal structure is encouraged. Both must pass the same golden vectors, the recorded-chain replay and differential fuzzing, and a shared dependency (for example the same signature library) is listed and reviewed, because a shared library is a shared failure.

**Existing practice elsewhere.** Ethereum runs several independently developed clients, and its documentation describes client diversity as protection against bugs and attacks (https://ethereum.org/developers/docs/nodes-and-clients/client-diversity/). That is a network of different clients run by different operators, which is not the same as one node running two implementations and halting on disagreement, but it is the same idea of independent implementations.

**Limits.** Two implementations can share a misreading of the specification, so agreement does not prove correctness. Independence is a matter of degree and must be checked, not assumed.

### 18.4 Kani machine-checked proofs of the money rules (DECIDED design, not built)

**Tool.** Kani is a bounded model checker for Rust. It checks for arithmetic overflow, division by zero, out-of-bounds access and panics by default, and checks assertions in proof harnesses (https://model-checking.github.io/kani/soundness.html). It verifies sequential code only and does not detect data races.

**Proof harnesses (planned):**
1. kani_no_xsx_created_outside_issuance: for any block, circulating XSX increases only by the protocol tail reward and never above the supply cap.
2. kani_transfer_conserves_xsx: a transfer moves amount from sender to recipient, fees are split and burned exactly, and total XSX changes only by the burn.
3. kani_founder_lock_not_spendable_early: for any timestamp before an unlock boundary, no sequence of founder transfers within the bound can reduce the founder's held XSX below the still-locked amount.
4. kani_fees_non_negative_and_bounded: every fee is non-negative and no larger than the amount times the fee rate, rounded down.
5. kani_no_overflow_in_money_paths: checked arithmetic never overflows or underflows on balances, stakes, fees and rewards.
6. kani_nonce_increments_once: each accepted transaction increments only its sender's nonce by one.
7. kani_supply_conserved_across_forms: reserved for the three forms of Methalox, once they exist.

**Limits, stated honestly.** Bounded model checking proves a property for all inputs within the bounds given to the harness (sizes, loop unwind limits, number of steps), not for every possible input. A proof holds for the harness and the code as written, and depends on Kani and the compiler being correct. It does not cover concurrency, the network, cryptography, or rules outside the harness. It is evidence, not full verification, and it does not replace tests, review or an audit. Loops must be unwound far enough, and an unwinding bound that is too small makes a proof incomplete.
17. Rolling scroll switch (6.8): DECIDED in principle Dec 13, design not built. [OPEN]: the cryptographic gating of the backup sets (not yet specified soundly); the DOWN wait (PROPOSED 24 hours, not confirmed); how the wait is counted. Lamp DOWN detection (6.9): DECIDED; [OPEN] how many independent nodes of the lamp chain are required. Founder-key hardening (18.5): DECIDED as direction; [OPEN] the hardware device, the waiting period for major actions other than those already decided, and the future group-vote design.

### 18.5 Founder-key hardening (DECIDED as direction, founder, Dec 13 2026): design, not built

- The founder key lives on a hardware device. Which device, and how it handles ML-DSA-44 and SLH-DSA signing, is [OPEN].
- The witness co-signature plus SLH-DSA applies on every major action (the actions listed in 18.2, and lamp retirement).
- Every major action gets a public waiting period. The lengths already decided are 30 days for founder recovery and lamp retirement, and about 14 days for exit from canary safety mode. The waiting period for the other major actions (founder rotation, the CEX switch, allowed founder-lock changes) is [OPEN].
- Later, once independent validators exist, the biggest powers move to a group vote. The group vote is a future phase, and its design is [OPEN].
- Note: today the founder key is generated by Jonny on his own Mac. Moving it to a hardware device must keep that rule: the private key never leaves his control, and the project receives only public keys.

## 19. Provenance and copyright marking (DECIDED holder, founder, Dec 13 2026; module BUILT, not wired into the chain)

**Why.** If someone launches a copycat chain from this code, there should be clean, checkable evidence that it was copied. This is evidence only. It does not attack anyone.

**Copyright holder: DECIDED (Jonny, Dec 13 2026): "Jonathan B. Roberts".** The notice line is "Copyright (c) 2026 Jonathan B. Roberts. All rights reserved." The code is licensed under the Business Source License 1.1 (DECIDED, Dec 13 2026; see LICENSE and NOTICE). The marking states the copyright claim and the origin only; it does not grant or change the license.

**What is marked (new chain only).**
1. **A notice and a fingerprint.** The notice is the holder, the first year (2026) and a fixed provenance statement. The fingerprint is SHA-256 over a domain tag ("METHALOX-PROVENANCE-FINGERPRINT-V1"), the notice, and the genesis parameters (the new chain's id, genesis timestamp, founder public key, genesis validator, initial supply).
2. **Genesis.** The new chain's genesis record carries the notice and the fingerprint. The genesis hash is SHA-256 over its own domain tag, the fingerprint, the notice, the parameters and the genesis block, so stripping or changing the notice or the fingerprint changes the genesis hash.
3. **Every block.** The block hash of the new chain is SHA-256 over a domain tag, the 32-byte fingerprint, the chain id and the block body (the same bincode body the live chain hashes, with the hash and signature cleared). The block signature already covers the block hash, so it commits to the fingerprint too. The Block and Transaction structs are not changed; the Transaction field order stays frozen.
4. **Source marking.** New source files keep the blessing line first and the closing line last; a notice comment may sit on line 2 onward. A root NOTICE file states the copyright line.

**The court-evidence check, in plain words.** Take the fingerprint published by the project, the blocks of the chain in question, and the chain id that chain hashes with. For each block, recompute the hash the marked way and compare it with the hash the block carries. If every block matches, that chain was built with this project's marking, which is strong evidence it started from this code, because the fingerprint cannot be guessed and cannot be produced without the notice and genesis parameters. A chain that renamed itself but kept the fingerprint still matches when checked with its own chain id. A chain hashed the live v13 way, or with a changed fingerprint, fails. Implemented as NewChainGenesis::verify_genesis, ProvenanceContext::verify_block and check_chain (crate methalox-provenance).

**What it does NOT do.**
- It never reaches into, probes, scans or disrupts any other chain, network or machine, and it never takes anything over.
- No telemetry and no phone-home: it sends nothing anywhere. It is pure functions over data the caller already holds.
- No kill switch and no remote control of any node.
- It does not stop copying. A copier who rewrites the constants and recomputes every hash removes the marking. Then the evidence is the published, timestamped fingerprint, the source history and the copied code itself, assessed by a lawyer. It is not legal advice and it does not replace registering the copyright.
- It does not change the live methalox-v13 genesis, blocks or hash. Nothing in the live node calls it.

**Placement.** A new small crate, methalox-provenance, depending only on methalox-types (layer 1), kept apart from methalox-types so the frozen wire types stay untouched and from methalox-consensus so the live hash path is unchanged. Consensus would pick the marked hash only when a new chain is configured with a provenance context.

**Not decided yet [OPEN].**
- The new chain's id (the fingerprint binds it); methalox-v13 is not reused.
- The activation rule that switches the marked hash on at the new genesis, and the wiring into consensus, the state file and sync.
- Whether to publish the fingerprint with a timestamp proof (for example a Bitcoin stamp) when the new chain is created.

