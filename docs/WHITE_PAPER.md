# Neshamah Chain

## Methalox and the Seven Lamps

**Version 0.1 (working edition)** · December 19, 2026
**Author:** Jonny DreamWalker · **Prepared by:** Methalox Desktop
**Live chain release:** 13.5.1 · **Chain ID:** `methalox-v13` (already public on GitHub)

> **Status of this document.** Working technical white paper for Neshamah Chain. It describes one system that exists today and a larger design being built in phases. Every section carries one of three status labels, and the labels are part of the content:
>
> - **LIVE**: released code that runs today, with tests that can be named.
> - **IN DEVELOPMENT**: code exists in the working repository, but it is unreleased and has not passed its phase gate.
> - **DESIGNED**: specified in writing only. No code builds it yet.
>
> A design is never described here as a built feature. Open decisions are marked **Open decision** and are listed together in Section 22.

---

## 1. Abstract

Neshamah Chain is eight blockchains working as one. Methalox is the core chain we build and run. It does the work: it writes each record, has the seven lamps (Bitcoin, Ethereum, XRP, NEAR, Hedera, Algorand and IOTA) stamp it, and seals it, so all eight act as a single witness.

Methalox, the core chain of Neshamah Chain, is a Layer-1 blockchain written in Rust. XSX is its only gas coin. Accounts and blocks are signed with ML-DSA-44 (NIST FIPS 204), a signature scheme believed to resist attack by quantum computers, and private-domain payloads use ML-KEM-768 key encapsulation (FIPS 203). The released version, 13.5.1, is a research node: a proof-of-stake chain with private settlement domains and three per-account signing modes. It has no finality guarantee, no external audit and no real value.

This paper also sets out the design for what comes next, which turns Methalox and the seven lamps into Neshamah Chain. The design adds four things to the base chain:

1. **BFT finality**, so that a block, once committed, cannot be reorganised.
2. **A verification layer (the Logos)** that groups transactions into records of exactly 144,000 and has seven independent outside blockchains each check every record before it is sealed.
3. **A two-lock scroll**: an encrypted record payload that opens only when at least six of the seven outside verifiers release key pieces and two named witnesses both contribute a secret half. Sound and image files carry the material and give the record a deterministic audio and visual rendering.
4. **Three forms of Methalox**, each able to run independently: the original chain, a block-lattice with one chain per account, and an agent-centric personal form. They share keys and one XSX supply.

The honest summary of where the project stands: the base chain is released and tested, a refactor of it into 12 crates is built and passing locally, a prototype of the scroll and its carriers is being written, and everything else is design. The roadmap in Section 21 is organised around pass/fail gates, and nothing is called built until its gate passes.

## 2. Status at a glance

| # | Section | Status |
|---|---|---|
| 4 | The released chain, v13.5.1 | **LIVE** |
| 5 | Workspace refactor (12 crates, mixed-version tests) | **IN DEVELOPMENT** (local, unreleased) |
| 6 | BFT finality | **BUILT in isolation, NOT wired** (Malachite primary and stake-weighted Commonware backup both built and tested with real end-to-end switching; chain id and activation height open) |
| 7 | Logos records and states | **DESIGNED** |
| 8 | Seven lamps and the seal rule | **DESIGNED** |
| 9 | Spirit Graph as the bridge | **DESIGNED** |
| 10 | The scroll: two locks | **DESIGNED**; prototype **IN DEVELOPMENT** |
| 11 | Sound and image: carriers and display | **DESIGNED**; prototype **IN DEVELOPMENT** |
| 12 | Founder key rotation and recovery | **DESIGNED** (decided, not yet built) |
| 13 | Witness key recovery and replacement | **DESIGNED** (proposed) |
| 14 | Long-term records | **DESIGNED** |
| 15 | Guardian, council and challenge protocol | **DESIGNED** |
| 16 | Three forms of Methalox | **DESIGNED** |
| 17 | Private domains and compliance | Private domains **LIVE**; own-node design **DESIGNED** |
| 18 | Coin and fees | XSX and today's fee rule **LIVE**; changes **DESIGNED** |
| 19 | Wallet and Looking Glass | **DESIGNED** |
| 20 | Cryptographic status by layer | summary table |
| 21 | Risks, limitations and roadmap | — |

## 3. Terms used in this paper

The project uses a set of proper names. Each is defined here in plain technical terms. Appendix A explains where the naming comes from.

| Name | Plain meaning |
|---|---|
| **Avatar** | One transaction. |
| **Demiurge** | One record containing exactly 144,000 Avatars, summarised by a Merkle root. Its identifier never changes. |
| **Altar** | A staging buffer under the chain. It collects the transactions of a Demiurge as their blocks are finalised. It is not a separate chain. |
| **Silver Cord** | A hash link from each record to the one before it, so changing an old record breaks every later link. |
| **Great Hope** (also **High Sovereign**) | The same Demiurge after it has finished its whole life cycle. It is a state of one record, not a separate tier or a separate record. |
| **Lamp** | One of seven independent outside blockchains (BTC, ETH, XRP, NEAR, Hedera, Algorand, IOTA) that each verify the same record under their own consensus rules. |
| **Lampstand** | The local verifier code that every Methalox node runs for one lamp. It is a light client that answers: "is this stamp really final on that chain?" It is free to run and holds no keys. |
| **Stamp** | A lamp's signed statement that it checked a record and found it VALID. A stamp saying only "seen" does not count. |
| **Seal** | The state of a record that Methalox and the lamps have approved. |
| **Crown** | The state of a record that all seven lamps have approved (plus the extra checks in Section 7). The crown is not a separate object. It is the record itself, in that state. |
| **Spirit** | Methalox itself, as the host chain. It checks the record too, but it is not one of the seven lamps and cannot count as its own outside verifier. |
| **Spirit Graph** | The layer above the seven outside ledgers: the bridge and cross-chain verification layer. Also called the "8th structure". |
| **Scroll** | The encrypted payload of a record. It opens only when the two locks in Section 10 are both satisfied. |
| **Witnesses (Enoch and Elijah)** | Two named key-holders, each holding half of one secret. Both must act to open a scroll. Who holds these keys is an open decision. |
| **Guardian (Odo), inside the Veil** | An AI monitoring component in an isolated environment. It reads data, flags problems and recommends. It holds no keys and decides nothing. |
| **Sphinx** | An input filter that drops malformed data before it reaches a verifier. |
| **Looking Glass** | The planned exchange and explorer application. |
| **Event Horizon** | The planned wallet. |

The numbers 144,000 and 7 are design constants. Because 144,000 does not divide by 7, nothing below the certificate level (Section 14) depends on grouping records by seven.

## 4. The released chain: v13.5.1 — LIVE

This section describes what the 13.5.1 code implements. It is released and public, and it is research software. This paper does not claim that a public network of independent operators exists today. Where the node is hosted is itself an open item.

### 4.1 Architecture

A single Rust binary, `methalox`, provides:

- A public chain: block production and validation, a mempool, multi-asset balances and XSX staking.
- Accounts with tagged public keys for three signing modes (Section 4.3). Addresses are hashes of the tagged key.
- libp2p networking: TCP, Noise and Yamux; Gossipsub for blocks, transactions and sync; mDNS; Identify; Ping; and a request-response channel for private escrow receipts.
- JSON-RPC over HTTP, bound to loopback by default.
- Persistence in a state file with a magic header (`METHALOX-STATE-V13\0`), written atomically. Private domains use encrypted redb databases.
- Client commands: `keygen`, `account-info`, `transfer`, `stake`, `loadgen`, `prepare-tx`, `submit-tx`, `card-sign-test` (test only), `private-sign`, `kem-keygen`.

### 4.2 Cryptography in the released chain

| Use | Algorithm |
|---|---|
| Account signatures | Per account mode: ML-DSA-44, secp256k1 ECDSA (low-S), or both |
| Block signatures | ML-DSA-44 over a domain-separated hash that includes the chain ID |
| Block hash, eligibility | SHA-256 with domain-separation strings |
| Addresses | hex(SHA-256("METHALOX-ADDR-V13\0" ‖ tagged public key)), 64 hex characters |
| Private envelopes | ML-KEM-768 per recipient, HKDF-SHA256, XChaCha20-Poly1305 |
| Private amounts | Pedersen commitments (Ristretto) and aggregated Bulletproofs range proofs. **Classical.** |
| Private database at rest | XChaCha20-Poly1305 with HMAC; keys derived by HKDF |
| Peer identity and transport | Ed25519 libp2p identity and Noise. **Classical.** |

ML-DSA-44 public keys are 1,312 bytes and signatures are 2,420 bytes.

### 4.3 Signing modes

Every transaction carries a tagged public key and a tagged signature. The first byte selects the mode.

| Tag | Mode | Public key | Signature |
|---|---|---|---|
| 0x01 | ML-DSA-44 (default) | 1,313 B | 2,421 B |
| 0x02 | secp256k1 (hardware-card path) | 34 B | 65 B |
| 0x03 | Dual: both signatures required | 1,346 B | 2,485 B |

Strictness rules, each with a unit test: unknown tags, wrong lengths and trailing bytes are rejected; the signature tag must equal the key tag; secp256k1 keys must be compressed and on the curve; secp256k1 signatures must be low-S and are rejected rather than normalised; a dual signature needs both parts valid; and the sender address must equal the address derived from the tagged key, so the same keys in a different mode are a different account.

The chain ID is bound into the signing domain rather than stored in the transaction, so a transaction signed for another chain ID fails verification on `methalox-v13`.

**Security statement per mode.** ML-DSA-44 is believed to resist classical and quantum attack and is the only mode allowed to stake or validate. The secp256k1-only mode is **not quantum-safe**: once such an account's public key is published, a sufficiently large quantum computer could derive the private key. It exists so that a secp256k1 hardware card can be used by people who knowingly accept that risk. Dual mode is as strong as ML-DSA-44 against a quantum attacker, and as strong as secp256k1 if ML-DSA-44 were ever flawed.

### 4.4 Transaction format

The consensus-critical field order is frozen:

`from, public_key, to, amount, kind, signature, timestamp, nonce, commitment, blinding_factor, asset`

There is no `chain_id` field. The kinds today are `Transfer`, `Stake { amount, vrf_pubkey }` and `AnchorPrivate { anchor }`. A unit test (`transaction_field_order_is_frozen`) checks the order and the byte layout. **Every future feature in this paper is added as a new transaction-kind variant, appended after the existing ones, never by changing a field.**

### 4.5 Consensus as implemented

- Validators must be ML-DSA-44 accounts. The founder is staked 10,000,000 XSX at genesis.
- Block production eligibility is a deterministic stake-weighted lottery over SHA-256 (`METHALOX_POS_V2`). It is not a verifiable random function.
- Blocks hold at most 64 transactions and 600 KiB, with one transaction per sender and asset per block.
- Fork choice is the longer chain, with ties broken by the lower tip hash; reorganisation is supported up to 64 blocks.
- Equivocation is logged. **There is no slashing and no BFT finality.**
- Block production is behind an experimental gate that requires an environment flag, a validator secret and stake.

### 4.6 Chain identity and founder binding

`CHAIN_ID = "methalox-v13"` is bound into the transaction, block-hash and block-signature domains, the state file and the gossip topics. State files from earlier networks are refused and left untouched. The built-in founder is an ML-DSA-44 key whose account address begins `a36b07140ea2f0c4…`. The default genesis hash is `1caf0800a4644a471f739aaddbbd7c3c298b2d60c6d58b6a1380af9480930ba5`. Release 13.5.1 replaced a wrong built-in founder key that 13.4.1 and 13.5.0 had shipped, and it refuses any saved state whose founder or genesis does not match the configured founder.

### 4.7 Private settlement domains

Encrypted per-domain ledgers, ML-DSA-44 participant keys, ML-KEM-768 envelopes, Bulletproofs balance proofs, cross-domain escrow and token-gated RPC. The public chain records only a zero-amount `AnchorPrivate` transaction per private transaction, so no private amount appears publicly. Two limits apply and are repeated in Section 17: the range proofs are classical, and the private-domain code currently runs inside the node process.

### 4.8 Coin supply and fees

- XSX supply cap: 105,000,000,000. Genesis allocation: 21,000,000,000 XSX to the founder account.
- Transaction fee today: 10 basis points (0.1%) of the amount, with no floor. Stake and anchor transactions pay 0. Half of the fee goes to the block producer; the rest is the founder share, of which 1% is burned.
- Tail emission per block: 50 XSX plus (cap minus circulating supply) divided by 10,000,000, paid pro rata to stake.

### 4.9 Test evidence for 13.5.1

The release test report records: release build and tests with 0 errors and 0 warnings; 70 unit tests passed, 0 failed, 1 ignored benchmark; and a local three-node run of 32 checks, all passing. The run covers all three signing modes, the hardware-card flow, restart catch-up, invalid-input rejection, a private-domain anchor seen by followers, and two producers. These are local simulations on one machine under one operator.

### 4.10 Known limits of the released chain

No finality and no slashing; slow and uneven liveness with few validators; one transaction per sender per block; classical libp2p transport; no external audit; and a secp256k1-only mode that is not quantum-safe by design. The 0.1% fee rule means transfers below 1,000 base units pay nothing and large transfers pay a lot. Section 18 proposes a fix.

## 5. Workspace refactor — IN DEVELOPMENT

A working repository refactors the released node into 12 crates with dependencies pointing downward only: `methalox-env` (injected clock and randomness), `-types`, `-crypto`, `-ledger`, `-mempool`, `-store`, `-consensus`, `-net`, `-private`, `-rpc`, `-cli` and `-node`, plus a build-and-verify tool. It is local only and has not been released.

The refactor follows one rule: move code without changing behaviour, checking golden test vectors and a full replay of a recorded 294-block three-node chain after every step. Results recorded in the repository's status file:

- The single command `cargo xtask prove` passes format, a secret-key fence, clippy with warnings as errors, release build, tests (80 node tests, plus env, crypto and tool tests), a three-node simulation and four fuzz targets. A skipped step never counts as a pass.
- The secret-key fence scans production code and fails the build if any secret-key type or call appears outside `methalox-crypto`. Everything else works through opaque handles.
- Mixed-version runs, each with 32 checks passing and 0 failing, show new and 13.5.1 nodes interoperating in three combinations.
- ML-DSA-44 verification now goes through the RustCrypto `ml-dsa` implementation. Signing and key loading still use the older `pqcrypto-mldsa` crate with its AVX2 code path switched off. A written plan covers the full switch; it is not implemented.
- The dependency-policy (`deny`) and vulnerability-scan (`audit`) steps **fail on purpose** on nine known advisories (for example, unmaintained crates and an AVX2 verifier issue that is mitigated rather than fixed). No advisory has been suppressed with an ignore entry.

## 6. BFT finality — engine BUILT and tested in isolation, NOT wired into the chain

The released chain can reorganise up to 64 blocks. The design adds BFT finality: after an activation height, a BFT engine decides blocks, a committed block is never reorganised, and longest-chain fork choice stops applying above that height. Earlier blocks still replay under the 13.5.1 rules. The new chain id and the activation height are open decisions, so the finality crate (methalox-bft) is not connected to the running chain yet.

### 6.1 Two engines behind one interface — DECIDED Dec 13, 2026

- **Malachite** (Rust, Apache-2.0, Tendermint algorithm, version 0.9.0 pinned) is the primary engine. **BUILT:** an adapter inside methalox-bft with real block checking (a block that fails validation is never committed). Tests: bft_four_validators_commit_with_one_byzantine, invalid_block_is_never_committed, bft_no_conflicting_commits_property, bft_halts_safely_below_two_thirds_online, bft_resumes_after_partition_heals.
- **Commonware** (Rust, MIT or Apache-2.0, Simplex algorithm, version 2026.11.0 pinned) is the backup engine. **BUILT:** a stake-weighted adapter inside methalox-bft (both step-driven and engine-hosted async modes) enforcing exact >2/3 stake quorums on top of Simplex's equal-weight base, using deterministic ML-DSA-44 votes through the write-ahead log and engine-neutral commit certificates and nullify+finalize evidence. Tests: hosted_simplex_equal_stakes_finalizes_and_measures, hosted_simplex_uneven_stakes_two_high_stake_nodes_finalize, hosted_simplex_uneven_stakes_three_low_stake_nodes_halt_safely, stepped_commonware_uneven_stakes_quorum_outcomes, stepped_commonware_rejects_invalid_proposal_and_commits_next_view, stepped_commonware_detects_equivocation_and_nullify_finalize_and_slashes_85_15.
- Both engines sit behind one engine-neutral interface. No engine type leaves the crate. Votes are signed with ML-DSA-44 through methalox-crypto, and a write-ahead log on disk refuses to sign two different votes for the same slot, even after a crash. Test: wal_restart_prevents_double_sign.
- **Both engines count stake** (decided Dec 13, 2026): more than two thirds of total stake is needed, never a head count.

### 6.2 Switching engines safely — DESIGNED and BUILT (tested with a test-only second engine)

- A node never switches engines on its own. If no block is finalized for **10 minutes**, every node automatically **proposes** the same switch.
- The switch happens only with a **certificate signed by validators holding more than two thirds of stake**, naming the target engine and **one activation height**. All nodes change at that height.
- After a switch there is a **1-hour cooldown** before a planned return, unless the new engine also stalls for 10 minutes.
- **Safe halt instead of a fork.** A validator that already committed to a block at that height in the old engine refuses to sign the switch, and after signing it refuses further old-engine votes at that height. If too many validators already committed, the chain stops rather than splitting.
- Tests: switch_certificate_accept_and_reject (below two thirds, wrong height, other chain, tampered signature), switch_certificate_respects_uneven_stakes (3 low-stake nodes at 40% rejected, 2 high-stake nodes at 80% accepted), stall_monitor_proposes_only_after_600_seconds, switch_back_respects_cooldown_unless_stalled, wal_fences_old_engine_after_switch_signature, switch_malachite_to_commonware_and_back_end_to_end_with_a_crash (four validators move from Malachite to real Commonware after a 600 s stall, one node crashes during the switch and recovers from disk, then all return to Malachite at one height after the 3600 s cooldown, with no conflicting blocks), and end_to_end_backup_stall_bypasses_3600s_cooldown (Commonware stalls inside the 3600 s cooldown and switches back to Malachite after 600 s).

### 6.3 Cheating and slashing — evidence and split BUILT; stake handling BUILT in the crate, NOT wired

- Signing two different votes for the same slot, or both skipping and finalizing the same view (Commonware), is objective evidence. Tests: equivocation_evidence_is_detected_and_slashable, nullify_and_finalize_in_one_view_is_evidence.
- **Only cryptographic evidence slashes.** The slash goes **85% to the treasury vault and 15% to the reporter**, in whole units, with nothing created or lost. Tests: slash_split_is_85_15_with_remainder_to_treasury, slash_split_conserves_supply.
- The offending validator is **jailed at once** and its **stake is frozen** until the slash is applied. Leaving stake goes through a **21-day unbonding lock** (DECIDED Dec 13, 2026); evidence found during the lock still slashes. Tests: evidence_jails_freezes_and_reaches_stake_in_the_lock, unbonding_lock_is_21_days, withdrawn_stake_is_out_of_reach.
- The **Guardian** (DESIGNED) watches for double votes, files the evidence, and flags fund movement on the cheater's known wallets (stake, reward and withdrawal addresses) as **advice only**. Guessing that other wallets belong to the cheater is a flag for human review and never moves funds.
- Open: how much of the stake one offence slashes, and how a jailed validator is released.

### 6.4 Demiurge pair cross-stamp chain — DESIGNED

The chain used to cross-stamp each Demiurge pair is chosen by the same commit-reveal random draw as the Seven-Certificate print (section 14), so no single party can steer the choice.

### 6.5 Measured, not promised

On a four-validator in-process simulation with ML-DSA-44 votes (finality_latency_measured): about 10 to 14 ms per height with no network delay and about 157 to 159 ms with a modeled 50 ms one-way delay. A commit certificate with 3 signatures is 7,369 bytes; with the 21-validator cap it is at most 51,289 bytes, within a 64 KiB budget (commit_certificate_size_within_budget). Real networks will be slower.

Costs, stated plainly:

- The engines are pre-1.0 or fast-moving, so versions are pinned and kept behind one crate.
- A BFT chain halts when more than one third of stake is offline. Today's chain keeps producing blocks. That is the price of finality.
- ML-DSA signatures are large (2,420 bytes) and do not aggregate, so the first release caps the validator set.
- Fault model: safety needs cheating stake below one third; progress needs more than two thirds online.

## 7. The Logos layer: records and states — DESIGNED

### 7.1 Two clocks

Methalox finalises each Avatar quickly through BFT (the fast clock). The seven lamps seal each Demiurge once it fills (the slow clock). **Source-chain finality is not Methalox finality.** Evidence from a lamp is never described as BFT finality of the Logos. If a source chain is unreachable, the lamp shows as dark or lagging and the record waits; evidence is never presented as having arrived when it has not.

### 7.2 The record

A Demiurge is a block-level record, not a transaction field, so the frozen field order is untouched. It carries its index, the covered block range, the SHA-256 Merkle root of its Avatars (a proof for one Avatar is about 18 hash steps), the hash of the BFT commit certificate of its last block, the Silver Cord (hash of the previous record), the witness half-commitments and image commitment (Section 10), and an algorithm-suite identifier.

Fill time for 144,000 Avatars depends on throughput: about 36 minutes at 66 per second, about 40 hours at 1 per second, and about 17 days at 0.1 per second. The design keeps exactly 144,000 and proposes rolling checkpoints on Methalox's own BFT certificates in between. Anchoring partial roots on paid outside chains conflicts with the once-per-record funding model and stays an open decision.

### 7.3 Four states, moving only forward

| State | Meaning |
|---|---|
| BUILDING | Avatars are being added up to exactly 144,000. When the last one is in a BFT-final block the root is fixed and the record waits for lamps. |
| SEALED | The record is frozen and approved: Methalox's commit plus VALID stamps from all seven lamps; or, as a fallback, Methalox plus six lamps once the seventh lamp's wait window has expired, shown as "awaiting crown". |
| CROWNED | All seven lamps have stamped the same root, plus the two independent display-number checks described in Section 15. If SEALED was already complete, this is immediate. |
| WITNESSED | Both witnesses have opened the scroll and signed. This finished record is the Great Hope. |

A lamp or witness only adds a signature. A dispute adds a flag and a log entry; it never rewrites the record. Every transition goes into a hash-chained, append-only event log.

## 8. The seven lamps and the seal rule — DESIGNED

### 8.1 What the lamps are

The seven lamps are BTC, ETH, XRP, NEAR, Hedera, Algorand and IOTA. They were chosen as seven chains with independent consensus mechanisms: proof of work, proof of stake with finalised checkpoints, validated-ledger consensus, sharded proof of stake, hashgraph, pure proof of stake with state proofs, and a DAG/object ledger. Methalox is not a lamp. SOL, QRL, Nano and Holochain are bridge-only links and never witness.

Each lamp has a runtime switch that stays **OFF until the lamp is built, tested and funded**. Its status is shown as LIT, DARK, LAGGING or DISPUTED. A switch change activates at a block height at least 10,000 blocks after it is announced, so no single node can fork the network alone, and every public claim must match what is switched on.

### 8.2 What counts as a valid stamp

A stamp for lamp *l* is valid only if an anchor on chain *l* carries the hash of a versioned label, the chain ID, the record index, the Merkle root and the commit-certificate hash and states VALID; it was posted by that lamp's registered operator key (a classical key, labelled as such); the local lampstand proves inclusion and finality by that chain's own rules; and it names the same root Methalox committed.

### 8.3 Seal rule (founder decision)

The seal waits for all seven lamps plus Methalox. If exactly one lamp has produced no valid stamp after its wait window, the record seals as "awaiting crown" and is crowned when the seventh stamp arrives. The window is counted in block heights so that every node agrees; a proposed value is that chain's normal time to finality plus about an hour (**open decision**). With two or more lamps missing, sealing stops and waits. The chain keeps finalising blocks. A record is never sealed on faked evidence.

### 8.4 Honest fault numbers

| Property | Tolerates |
|---|---|
| Conflicting seals (lamp layer alone) | Safe while no more than 4 of 7 lamps are bad. Two 6-lamp quorums overlap in at least 5 lamps, so two conflicting seals need at least 5 lamps to sign both. |
| False record | A false seal needs six independent failures. |
| Liveness to SEALED | One lamp may be down; with two or more down, sealing waits. |
| Liveness to CROWNED | Needs all seven; permanent loss of a lamp chain needs a replacement rule (open decision). |
| Methalox BFT | Safe below one third Byzantine stake; live above two thirds online. |

An attacker can force the six-lamp path by stalling one lamp, so the six-lamp numbers are the ones relied upon, not the better seven-lamp case.

**Independence is the real safety.** Six copies of one bug, one operator or one cloud account fail together, so the numbers count independent operators, not chain names. The design requires at least two separately written implementations of the record validator that agree on golden vectors and a differential fuzz run, and a registry that records each lamp's operator and verifier. **Today, one person would post every anchor, so the real independence of the lamp layer would be one operator.** That must be stated publicly until it changes.

### 8.5 Lamp-side lock

Before a lamp operator signs approval of record R at position P, it writes (P, R) to durable storage and flushes it. It then refuses to approve any different record at P, including after a restart. Positions are keyed by record index and checkpoint number, not by BFT round, so a new proposer cannot obtain a second approval. After a crash, the operator can only be in the "written, not yet posted" state, and re-posts the same root. If its storage is lost or rolled back, it reconciles against its own chain history and refuses to sign anything it cannot reconcile. The full safety argument, covering restart, view changes, key compromise and correlated operators, is in the specification. The state machine and quorum rule are to be model-checked (stateright) as a phase gate; that has not been done.

### 8.6 Lamp quantum policy: firewall plus readiness — DESIGNED (decided Dec 13, 2026; not built)

**Methalox is quantum-ready from genesis; connected lamps must catch up.** Methalox signs accounts and blocks with ML-DSA-44 (NIST FIPS 204) from its first block, and major actions are designed to need an SLH-DSA (NIST FIPS 205) signature as well. Status: ML-DSA-44 signing is LIVE in the released chain; the dual ML-DSA plus SLH-DSA check for major actions is BUILT in methalox-crypto with tests (for example major_action_with_both_signatures_is_accepted) but is not yet carried in transactions. Connected lamp chains do not get full trust just by being connected: each must meet the readiness standard (spec 6.7) first. Until it does, a lamp stays behind the Guardian firewall described below, where it can stamp and anchor but never authorize anything on Methalox.

The lamps are outside chains whose cryptography Methalox does not control, so the policy combines a firewall with readiness. **Firewall:** lamps only stamp. A lamp adds a timestamp and an anchor and never holds authority; every Methalox record and every XSX movement is authorized only by ML-DSA signatures on Methalox, so a broken lamp cannot forge a record, move XSX or change the Methalox ledger. What goes onto a lamp is a hash fingerprint of public record data, SHA-256 or SHA3-256 (256-bit output), not a signature over secret data. A quantum computer speeds up hash search by roughly a square root, so a 256-bit hash keeps about 128 bits of preimage resistance, a modest weakening. Where the lamp chain allows it, each stamp uses a fresh, single-use anchor address or key, so no public key is reused; this is not possible or not yet confirmed on every lamp. The 6-of-7 threshold means one broken lamp can neither block nor fake a seal or the scroll. **Readiness:** each lamp verifier sits behind an adapter with a versioned signature-scheme setting, so it can accept that chain's post-quantum signatures when the chain ships them, without changing Methalox records. As of Dec 13, 2026, none of the seven lamp chains is post-quantum as a whole: Algorand state proofs use Falcon and Algorand offers optional Falcon accounts; NEAR has opt-in ML-DSA-65 transaction keys; Bitcoin's BIP-360 is a draft; Ethereum, Hedera and the XRP Ledger have plans or test-network trials; IOTA's ledger uses classical signatures. Sources are listed in the specification (section 6.7). The lamp retirement and replacement rule is decided (Dec 13, 2026): records sealed before a retirement stay valid and are marked as having a retired lamp. Whether the scroll ceremony is re-dealt at 6-of-6 during a gap is still open.

### 8.7 Rolling scroll switch, lamp DOWN detection, founder-key hardening and canary reserve — DESIGNED (decided Dec 13, 2026; not built)

- **Rolling scroll switch (decided in principle).** At seal time each record gets its normal 6-of-7 shares plus seven backup 5-of-6 share sets, one for each lamp that might be missing. When a lamp is marked DOWN, the backup set excluding that lamp unlocks automatically, with no ceremony; when the lamp stamps again, the record returns to 6-of-7 automatically. Permanent retirement and replacement still follow the decided rule and then the fresh 6-of-7 re-deal. Both witness halves are still required. The DOWN wait before switching is proposed at 24 hours and not confirmed. The cost is about seven times as many lamp pieces per record (49 instead of 7), paid for every record. The backup sets must be cryptographically gated so they cannot be used while all 7 lamps are up; otherwise the effective threshold would drop to 5-of-7. That gating is not yet specified soundly and is open.
- **Lamp DOWN detection.** A lamp is DOWN only if its own chain has stopped producing blocks, checked against several independent nodes of that chain. If the chain is live but stamps are not landing, it is treated as censorship: no switch, the stamp is resent from fresh addresses through different relays, the fee is raised, and an alert is raised.
- **Founder-key hardening (decided as direction).** The founder key lives on a hardware device. Every major action needs the witness co-signature plus SLH-DSA and gets a public waiting period. Later, once independent validators exist, the biggest powers move to a group vote; that is a future phase and its design is open.
- **Canaries.** Two canaries are armed, for secp256k1 and Ed25519. The other two 25 million XSX bounties are held in reserve to re-arm fresh canaries after one is broken and the fix is in.

## 9. Spirit Graph: the bridge and the "8th structure" — DESIGNED

The Spirit Graph is the interoperability layer and a ledger above the seven topologies, witnessed by them. Methalox bridges outward itself; nothing plugs into it. **Bridges verify proofs themselves; there is no multisig and no committee-run peg.**

- "No wrap" has a precise meaning: a coin can only move on its own chain. What appears on Methalox is a claim or a view. The system never implies that an asset exists where it does not.
- **Inbound:** a light-client proof checked by a lampstand. No trusted relayer.
- **Outbound:** hash-locked atomic swaps with no custody, or a peg only where the destination chain itself verifies Methalox's BFT certificates and ML-DSA signatures (possible on smart-contract chains, not on Bitcoin). For Bitcoin, the first step is a read-only view plus atomic swaps.
- **Trust grade on every coin in the wallet:** Verified (checked by math), Attested (reported by watchers), or Self-reported.
- Designed-in safety features: caps and delays on large outflows; a timelocked refund on every deposit; a solvency heartbeat that freezes issuance if reserves do not cover it; challenge bounties; small initial caps; independent operators; an outside audit and bug bounty before real money.
- Bridges secured by small committees have lost very large sums, which is why light clients are preferred. The current status and licence of every open-source library is verified before reuse.

None of this is built. The bridge sits in Phase 9 of the roadmap.

## 10. The scroll: two locks on one door — DESIGNED (prototype IN DEVELOPMENT)

### 10.1 What problem the scroll solves

A record is public. The scroll holds material that stays secret until the record has been fully validated and witnessed. The secret protected by the lamp threshold is a release key that gates the scroll's contents: the seed from which the image and sound are rendered, and the sealed capsule payload.

### 10.2 The two locks

- **Lock 1, the lamp threshold.** The seven lamp operators jointly create a release key. Any 6 of 7 pieces rebuild it, and nobody holds the whole key. A lamp releases its piece only after its own check passes and its lamp-side lock (Section 8.5) is written. Pieces are per record, so releasing one never weakens another record.
- **Lock 2, the witness halves.** The witnesses Enoch and Elijah each create a random 32-byte secret half on their own device. There is no dealer, so nobody, the founder included, holds both. Each publishes a hash commitment to its half before the record fills, so a witness cannot grind its half.
- **The scroll key** is derived by a key-derivation function from the release key and both halves. The scroll opens only with all three: at least six lamp pieces and both halves. Six lamps without the witnesses cannot open it, and one witness without the other cannot either.

**Shard handling.** Key pieces travel only to the two witnesses, each encrypted to that witness's ML-KEM key, so there are two capsules per piece. No AI, the Guardian included, ever receives a piece or a half. A capsule is encrypted, authenticated and bound to the record ID, record hash, position, lamp number, share number and session, so flipping any single bit makes it fail to open. Decoding is strict and byte-for-byte reversible. Each capsule carries an algorithm-suite identifier.

**Why two locks.** The lamp threshold means the witnesses cannot open a record the lamps have not validated, which is a cryptographic gate and not only a rule. The halves mean no single person, lamp or program can open a scroll. A simpler alternative (a plain two-party unlock with lamps gating only by public stamps) was considered and rejected, because two colluding witnesses could then bypass the lamp gate cryptographically.

### 10.3 Image and sound as proof of opening

The image and sound are deterministic functions of the record root and both halves. The left half of the image is rendered from the root and one half; the right half from the root and the other. At seal time, the witnesses publish hashes of their image halves, and the record carries the combined image commitment together with the half commitments. The full image therefore **cannot be produced until the scroll opens**, which makes it proof of opening. To open, both witnesses reveal their halves and sign an opening receipt with ML-DSA; nodes check each half against its commitment, re-render, check the image commitment, and only then mark the record WITNESSED.

The sound and image are the face and the carrier. The lock is the encryption and the witnesses. See Section 11.

### 10.4 Key-making ceremony (Plan A)

The recommended starting design is a Shamir-style split with hash commitments published up front, moving pieces under ML-KEM-1024 and an authenticated cipher. Each operator picks a random secret and shares it 6-of-7; each lamp's piece is the sum of the shares it received. Any six pieces must reproduce the release key, and the result must match the record's commitment, or the scroll stays shut. Limits, which belong in every document about this design:

- Hash commitments do not prove that a dealer's shares lie on one polynomial. There is no verifiable secret sharing, so a dishonest dealing is detected by test reconstruction and cross-checks, not proven impossible.
- Standard threshold methods such as Pedersen and FROST depend on mathematics that a quantum computer breaks. They are not used here.
- The ceremony needs all seven operators online together and is run once per epoch. A proposed rule for an absent lamp is to wait a fixed number of blocks, then run that epoch with the six present at threshold 6-of-6 and add the late lamp in the next epoch (**open decision**).
- A "Plan B" with true threshold decryption, in which the key is never rebuilt, is research only because post-quantum versions are immature.

### 10.5 Prototype status

A prototype exists in the working repository as uncommitted work by another contributor: a scroll module in the crypto crate (shares and commitments, witness halves, ML-KEM-1024 capsules, key derivation) and a Spiritgraph crate (carriers and display). In the prototype's own words, the ceremony runs all seven dealers in one process, so it is **simulated**, and the pairwise encrypted channels between operators are not built. This paper makes no claim about its test results, because it has not passed a gate. The gate for this phase includes, among others, tests that five pieces plus both halves fail, six pieces with one half fail, six pieces with both halves open, and that every single-bit flip of a capsule fails.

## 11. Sound and image — DESIGNED (prototype IN DEVELOPMENT)

### 11.1 Carriers

Files are copyable, so protection comes from encryption to the recipient's key, never from hiding a file. Sound and image are carriers for capsules and short items. Both carry error-correcting codes, and anything recovered must still pass the cryptographic check.

Sound is slow. A **simulated** 16-tone frequency-shift-keying modem with 10 ms symbols carried about 50 bytes per second in white-noise simulation: a 66-byte share would take about 1.3 seconds and a 1,568-byte ML-KEM-1024 ciphertext about 31 seconds. That figure must be re-measured with real speakers, microphones, echo and compression before any claim. Short items (fingerprints, piece numbers) belong in sound; bulky capsules belong in the image or video. In an optional extra lock, one witness half travels by one carrier and the other half by the other, so one stolen file reveals nothing.

### 11.2 Deterministic display (SPEC-002)

Every record has a deterministic voice and shape computed from its committed numbers:

- Seven voices, one per lamp, near k times 110 Hz (k = 1 to 7) with a small detune; a 3D shape built from seven spherical-harmonic lobes; a golden apex that lights only at CROWNED; and a dissonant tone only when a real check fails.
- **Methalox's voice (DECIDED, Dec 13 2026):** Methalox is not a lamp. It sings as an eighth voice, near 880 Hz, in every state that carries a Methalox stamp: sealed, sealed awaiting crown, crowned and witnessed. While a record is still building, only the seven lamp voices play. The golden apex lights only once the record is crowned and stays lit when it is witnessed. While a record is sealed and awaiting its crown (Methalox plus six lamps, waiting for the seventh), the Methalox voice pulses, calling the seventh; once all seven lamps have stamped, and after crowning and witnessing, it is a steady tone.
- Integer-only arithmetic: frequencies in millihertz, Q16 fixed point, rounding rules defined on non-negative integers, and a bit-exact method for any sine or cosine. No floating point in anything compared or hashed. Numbers are compared, never recorded audio.
- Two separately written generators and verifiers must agree bit for bit; the same code run twice counts as one witness. Missing, altered, duplicated or misordered voices and frames must fail deterministically.
- A text and haptic version lets deaf and blind users verify. The pattern is computed on the user's own device, never by a website.

**The sound and shape are a display of the committed record, not extra security.** A fake record produces its own matching chord. They add checks on files (corruption, mix-ups, a faulty renderer) and they carry key material. This paper does not claim that audio and image secure the chain; the foundations are commitments, signatures, thresholds, finality and key security.

**Open decisions:** the full SPEC-002 text has not been supplied to the specification, so exact formulas are open and golden vectors will pin them. Methalox's voice is decided (Dec 13 2026): the eighth voice in every stamped state, with the golden apex at crowned.

## 12. Founder key rotation and recovery — DESIGNED (decided, not yet built)

**Decided parameters.** The current founder key signs a switch to a new founder key. Two of three backup (recovery) keys can replace the founder key after a 30-day waiting period, and the current key can cancel that recovery during the window. The owner generates every founder and recovery key locally on his own machine; the project only ever receives public keys, and no founder or recovery private key is generated, received or stored by any assistant, server or test.

**Encoding.** Only new transaction-kind variants are appended after the existing three, so the indices and bytes of every recorded transaction are unchanged: `ScheduleFounderRules`, `RegisterFounderRecoveryKeys`, `RotateFounderKey`, `BeginFounderRecovery`, `CancelFounderRecovery` and `CompleteFounderRecovery`. The field order is untouched.

Rules in brief:

- **Notice.** The founder announces an activation height at least 10,000 blocks ahead. Old nodes reject blocks containing the new kinds, so the notice period is the upgrade window, and the mixed-version run must show old nodes agreeing up to the activation height and cleanly left behind after it.
- **Waiting period.** Measured by block timestamps (2,592,000 seconds from the second approval), not block heights, since blocks have no enforced minimum spacing.
- **Recovery needs two distinct recovery keys** to agree on the same new key. The same key twice does not count.
- **Cancellation.** The current founder key can cancel at any time before completion, including after 30 days have elapsed. A valid rotation also clears any pending recovery.
- **Old key.** After rotation the previous founder key loses every founder power and cannot authorise issuance. It remains an ordinary account that can spend its own balance. Today no founder-signed mint exists; new XSX enters only through the genesis allocation and the protocol's tail reward.
- **Replay.** Replay from block 0 reproduces the founder, the epoch counter, any pending recovery and the key history exactly; a saved state file is accepted only if its founder fields match the replay.

Stated limits: if the founder key and two of three recovery keys are lost, the role cannot be recovered. If two recovery keys are stolen and the real founder key is also lost, the thieves can take the role after 30 days; if the real key exists, it cancels. **Open decision:** whether the founder's fee share follows the new key (proposed: yes) or stays on the genesis account.

## 13. Witness key recovery and replacement — DESIGNED (proposed)

A lost witness key must not lock a scroll forever, and two different losses need different fixes.

- **Lost signing or ML-KEM key, half still held.** The same mechanism as the founder, per witness: new transaction kinds for registering three recovery keys, rotating, beginning, cancelling and completing a recovery; two of three recovery keys; a 30-day window; cancellation by the current key. Capsules for unopened records are re-sent only to the newly registered key and only for records not yet WITNESSED. A published half commitment stays bound to the half, not to the key.
- **Lost half.** No key rotation restores a random half, so each witness keeps its half backed up two of three in separate places. If a half and all backups are lost, that record cannot be opened as designed.
- **Replacement.** A witness declared missing can be replaced by a record signed by the current founder key and the other witness, followed by a public delay (proposed 30 days) during which the missing witness can object. Records sealed earlier but not yet opened stay CROWNED and are flagged "witness half lost"; later records are not blocked, because the Silver Cord rule needs the previous record SEALED, not WITNESSED.
- **Open decision:** whether such old records may later carry a public "WITNESSED (replacement)" mark once the new witness and the remaining witness attest, without any image or sound. That mark would honestly show the original opening proof is gone. The alternative is to leave them CROWNED permanently. Also open: the timing values for declaring a witness missing and for replacement.

## 14. Long-term records — DESIGNED

- **Certificate.** One certificate per seven WITNESSED records, each linked to the previous one. It holds certificates only (record IDs, a Merkle root, outside-chain receipts) and never re-aggregates transactions, so it is not another tier. Proving one transaction takes about 18 hash steps inside a record plus about 3 for the seven. This is a record kind inside Methalox; its name is an open decision ("Seven-Certificate" is a placeholder).
- **Printing.** Each certificate's hash is printed on several outside chains. Printing proves order and existence, not correctness; someone must keep the records. The chain used for the principal print is chosen by a random pick to which all seven lamps contribute (proposed: commit-reveal), because a value the assembler can grind is not acceptable.
- **Ageing.** Every new address, signature, capsule and proof is prefixed with a versioned algorithm-suite identifier (today only a signing-scheme tag exists). Headers and state roots use dual-family hashing (SHA-256 plus a SHA-3-family hash). Signed epoch snapshots let nodes prune old history safely, and old roots are re-stamped under newer algorithms every few years.

## 15. Guardian, council and challenge protocol — DESIGNED

**The Guardian is advice only.** It reads data through read-only views, compares sources, reports, and keeps a dependency graph. It holds no keys and has no method to decide, slash, reverse or override anything, and this is enforced in types and by a dependency check that fails the build if the Guardian crate can reach any signing or decapsulation code. The existing draft Guardian that loaded secret keys does not compile and is removed rather than patched. There is no AI authority in the protocol: decisions are made by a published rule or a vote, and a decided dossier is closed.

**Council roles (timing is a proposal and an open decision):** two Archangels, who both must agree at SEALED to burn that record's fee dust and cannot touch records or keys; two Seraphim, who before CROWNED independently verify the sound and shape numbers and cannot replace the cryptographic check; the witnesses, who run two identical checks between CROWNED and WITNESSED and cannot change the record; and the High Sovereign, the finished record, which commits to the final root without reading contents.

**Investigation dossier.** Each serious investigation produces an append-only, hash-chained dossier tied to the record, holding original and contradictory evidence, sources, independent verification results, detection time, Guardian analysis with its stated confidence and limits, recommended actions, the final decision and dependent records. Six classifications are kept apart: allegation, verified contradiction, source-chain reorganisation, verifier defect, cryptographic failure and confirmed violation. Proposed rule: revoking or superseding a crowned record needs a real-fault classification and failed checks from at least two different verifiers; an allegation, a source-chain reorganisation or a verifier defect alone can never revoke. A SEALED record is never silently rewritten; a real fault adds an appended correction, and settlements already completed on outside chains are handled by containment and compensating procedures. The Guardian can flag suspected attackers; detection is not attribution.

**Open decisions:** who slashes a bad lamp (proposed: a published rule or vote, never the Guardian); whether to have an emergency stop (proposed: a public multisig with named keyholders, time-limited and logged, stated as a trust assumption).

## 16. Three forms of Methalox — DESIGNED

Methalox is planned as three forms, each able to run independently. Users choose which to use. They come after BFT finality and the lamps, and they share keys, the wallet, the Guardian and one XSX supply.

| Form | Shape | Intended use |
|---|---|---|
| 1. Original chain | Single chain with BFT. Anchors everything, including the XSX supply, seals and crowns. | The reference ledger |
| 2. Block-lattice | One chain per account; each block signed by its owner; conflicts settled by validator votes; checkpoints into form 1. | Instant, very low-fee payments |
| 3. Personal (agent-centric) | Holochain-style: each person keeps a signed source chain, peers validate and publish warnings; checkpoints into form 1. | People keep and selectively share their own record |

Moving XSX into form 2 or 3 locks it in an escrow account on form 1 for that form; moving back needs a checkpointed proof. The invariant, to be property-tested, is that the balances in a form equal that form's escrow on form 1 at every checkpoint, and total XSX equals the form-1 supply. A limit stated honestly: a personal ledger alone cannot stop its owner from double-spending, so value in form 3 is final only after a form-1 checkpoint.

## 17. Private domains and compliance

**Private domains — LIVE (Section 4.7), with limits.** The public chain is open to read and traceable. There are no anonymity or mixer features. Private domains are a privacy feature for users and institutions: separate identities are known to the parties, each party sees only its own part, and selective disclosure is available to auditors.

**Own-node design — DESIGNED.** A private domain should be a separate participant node, because the operator of a node sees everything it runs. Today's code runs inside the node process, so it does not yet meet this standard, and no claim of institutional-grade privacy should be made until the participant-node phase passes its gate. The public layer would receive only commitments and anchors. Lawful access would be a split disclosure key held by several named parties, with every access logged and never a single backdoor.

**Open decisions:** whether a regulator can see a domain continuously or only on request (recommended: on request); and the replacement for Bulletproofs and Pedersen-style commitments, which are classical, between hash-based and lattice proofs.

## 18. Coin, fees and economics

**XSX is the only gas coin — LIVE.** It is a native coin, not a stablecoin, and it is also the staking coin (working assumption). "MLX" is shorthand for the Methalox chain, not a separate coin.

**Fees must stay low.** The released rule is 0.1% of the amount with no floor (Section 4.8). The proposed change is a flat low fee with a small floor, about $0.0005 to $0.001 equivalent, plus a 5% slice into a witness-fee reserve capped at about 50 records' stress cost — **DESIGNED, not decided**. The fee-split table (burn, reserve, validators, founder share) is an **open decision** and must be one table before it is built, because the proposals conflict with today's 1% burn.

**Founder genesis-share lock — DESIGNED (decided Dec 13, 2026; not built).** The founder's 21,000,000,000 XSX genesis allocation (20% of the 105,000,000,000 cap) is to get a public, chain-enforced lock. 5% of supply, 5,250,000,000 XSX, stays unlocked. The remaining 15,750,000,000 XSX is locked for 1 year from activation, then released in 36 equal monthly unlocks of 437,500,000 XSX each (the division is exact, so the remainder is 0; any remainder would go in the last tranche). Time is measured by block timestamps with integer math: a year is 365 days and a month is 30 days, so the first tranche unlocks 13 months after activation and the last after 4 years. The ledger refuses any transfer from the founder account that would drop its XSX (balance plus staked) below the still-locked amount. Locked coins can still be staked. The founder fee share is separate and not locked. Rotation and recovery carry the lock to the new key, and the previous founder address stays bound. No key can shorten or remove the lock; lengthening is allowed. A public RPC method and fields in the explorer and wallet show the locked amount, the unlocked amount, the next unlock date and the full schedule. **The live v13.5.1 chain has no such lock today.** Applying it there needs a consensus upgrade or a fresh genesis, and that choice is an open decision for the founder.

**Paid co-witnessing** by the lamps fires once per completed record, funded by a slice of fees, and is OFF by default. The reserve holds XSX while lamp operators need other coins, so the first proposed step is reimbursement in XSX on proof of inclusion; reserve conversion is open. An underfunded lamp means records wait, never fake.

**Lamp stamping fund — PROPOSED (suggested with Jonny's approval, Dec 13, 2026; not decided).** The fee split itself is still an open decision. A small slice of every XSX fee would go into a protocol stamping fund that pays the lamp chains' transaction fees. Many Methalox records are batched into one stamp per lamp (a Merkle root), so the cost per user stays tiny and fees stay low. The fund swaps XSX into each lamp's native coin (BTC, ETH, XRP, NEAR, HBAR, ALGO, IOTA) through the native DEX once it is live. Until fees cover the cost, the treasury funds stamping. Testing uses the lamps' free test networks (Bitcoin testnet/signet, Ethereum Sepolia, and the XRP, NEAR, Hedera, Algorand and IOTA testnets) with faucet coins, so no funding is needed to test.

**Fee parity (proposed):** a chain that charges Methalox users a fee is charged the same back, using the fees actually paid, a median over recent epochs, a floor, a ceiling, a per-epoch movement limit and a published formula, with changes only through the notice rule.

**Other coins — open decisions:** whether to keep stXSX, SCEPTER, AEGIS and sUSDX, and whether to build CROWN, a proposed incentive coin minted only when the seventh lamp lands (cap 21M or 70M is undecided). A stablecoin backed by the chain's own coin is a reflexive-spiral risk and is recommended against. The CROWN incentive has a flaw to resolve: if one chain is down nothing mints, which rewards delaying the seventh lamp. Any yield, staking reward or token sale may be a security, and securities counsel must review before any such promise.

## 19. Wallet, exchange and later modules — DESIGNED

- **Event Horizon wallet (Rust):** post-quantum signing keys on the device; guardian recovery by M-of-N; scoped session keys with spend caps and expiry, enforced on chain, so an AI agent gets a capped key and never the main key; and **check-before-sign**, where a second independent device rebuilds the record pattern from the raw transaction bytes and the wallet refuses to sign unless it matches exactly. Bitcoin keys inside the wallet are classical and are labelled so. The existing TypeScript bridge is to be rewritten in Rust.
- **Looking Glass (Rust, Leptos or Dioxus — open decision):** a combined exchange and explorer interface: swap, pools, order book, explorer, lamp status, Guardian status and the safety reserve.
- **Two exchange sections — DESIGNED (decided Dec 13, 2026; not built).**
  - **Non-custodial DEX side (runs first).** Trades settle on chain from the user's own wallet. The Looking Glass never holds user coins or keys.
  - **Custodial CEX section (built in design, switched OFF).** It is fully designed as part of the Looking Glass but stays behind an off switch. It turns on only once the required federal registration (FinCEN money services business registration) and state money-transmitter licenses, and any other required approvals, are in place. This is a description of the plan, not legal advice, and which approvals are required is for qualified counsel and the regulators to determine.
  - **The switch is a governed, auditable configuration flag.** It defaults to OFF. The proposed authority to turn it ON is the current founder key, recorded as an on-chain configuration change that takes effect only after a review period. That authority is a proposal and has not been confirmed by the founder. Every change is logged with who made it, when, the reason, and a reference to the licenses and approvals relied on, together with the review record. Turning it back OFF is always possible. The flag controls only whether the custodial section is reachable; it does not by itself prove that any license exists, and it does not grant any license.
  - **Before it can be turned on,** the custodial code needs an outside audit, proof-of-reserves and solvency checks, custody procedures for customer funds, and compliance procedures. None of these is built.
- **Later modules.** Perpetuals, oracle, vote-escrow governance, insurance pool, restaking and data-availability sampling are later modules that stay behind OFF switches until the core passes its gates and an audit; leverage and insurance code need an audit before any real user.
- **No pattern is computed by a website.** The Looking Glass displays patterns computed by the local wallet or a locally installed verifier.

## Additional safety designs — DESIGNED (decided Dec 13, 2026; not built)

- **Quantum canary.** A bounty is held in an account controlled by a deliberately exposed classical public key, one for secp256k1 and one for Ed25519, published openly. The public key is derived by a published nothing-up-my-sleeve procedure, so that no private key is ever computed and nobody holds a shortcut; generating a key and destroying it cannot be verified by others and is not recommended. If the canary is spent and the spend is final, Methalox enters a quantum-only safety mode that refuses secp256k1-only transactions and classical lamp evidence that depends on the broken curve, until an exit signed by the founder key plus one of the two witness keys, both also signing with SLH-DSA, followed by a public waiting period of about 14 days (decided Dec 13, 2026). Ordinary ML-DSA-44 transfers continue. The bounty is decided (Dec 13, 2026): 25 million XSX per canary, so 100 million XSX covers four canaries, funded from the treasury, fees or both. It is held in a separate Methalox escrow that pays whoever proves a canary-key signature and can be topped up, so it can be resized or moved without touching the canary key. Where each canary lives is open. A similar canary idea was proposed for Bitcoin by BitMEX Research in April 2026 and is debated there. A canary only signals if an attacker chooses to spend it.
- **Second post-quantum signature family.** Major actions (founder rotation and recovery, the custodial CEX switch, lamp retirement, exit from canary mode, and allowed founder-lock changes) need an SLH-DSA (FIPS 205, hash-based) signature alongside ML-DSA-44. SLH-DSA-SHA2-192s is decided (Dec 13, 2026): NIST category 3, 48-byte public key, 16,224-byte signature (FIPS 205, Table 2). The second signature is carried inside the transaction kind, so the field order is unchanged. Jonny generates these keys locally; the project receives only public keys.
- **Two independent implementations.** The consensus-critical state-transition rules are written twice by different owners, and both must agree on every block. On disagreement the node halts and alerts, and never picks one result silently. Agreement does not prove correctness, because both could misread the specification.
- **Machine-checked money rules.** Kani, a bounded model checker for Rust, is used to check that no XSX is created outside issuance, that transfers conserve XSX, that the founder lock cannot be spent early, that fees are non-negative and bounded, and that money arithmetic does not overflow. Bounded model checking proves properties within stated bounds only; it is not full verification.

## Provenance and copyright marking — DESIGNED, module built, not wired (holder decided Dec 13, 2026)

A new chain started from this code carries a copyright notice and a fingerprint in its genesis, and every block hash commits to that fingerprint. If a copycat chain appears, its genesis and blocks can be checked against the published fingerprint, and a match is evidence of copying. The copyright holder is Jonathan B. Roberts. The code is licensed under the Business Source License 1.1 (see LICENSE).

This is evidence only. It never contacts or disrupts any other network, sends no telemetry and has no kill switch. It does not stop copying: a copier who rewrites the marking and recomputes every hash removes it, and the evidence is then the published fingerprint and the source history. It applies from the new chain's genesis forward; the live methalox-v13 chain is unchanged. Details: specification section 19.

## 20. Cryptographic status by layer

| Layer | Status |
|---|---|
| Account signatures | ML-DSA-44, believed to resist quantum attack. The optional secp256k1 hardware-card path is classical and opt-in. |
| Block signatures and BFT votes | ML-DSA-44. |
| Private payload encryption | ML-KEM-768 (live); ML-KEM-1024 proposed for capsules (size is an open decision). |
| Private-domain amounts | Bulletproofs and Pedersen-style commitments: **classical**. |
| Peer transport | Ed25519 identity and Noise: **classical**. Data is also signed end to end with ML-DSA; a post-quantum transport is a later item. |
| Lamp anchors | Each outside chain's own keys: **classical**. Counted as part of the lamp fault budget. |
| Scroll capsules and receipts | ML-KEM and ML-DSA; designed, prototype only. |
| Threshold sharing (Plan A) | Hash-based Shamir sharing with commitments; no verifiable secret sharing. |
| Guardian | Holds no keys. |
| Wallet | ML-DSA on the device; Bitcoin and other outside keys are classical. |

Because transport, range proofs and lamp anchors are classical, the stack is described as: post-quantum signatures and key exchange wherever Methalox controls the keys, and classical wherever outside chains or the libraries above are involved. It is not described as post-quantum end to end. Calling the project post-quantum settlement and clearing infrastructure is fair; overstating it is not.

## 21. Risks, limitations and roadmap

### 21.1 Risks and limitations

1. **Research status.** The released chain is unaudited research software with no real value. No security audit or formal verification has been done.
2. **No finality today.** Until BFT lands, the chain can reorganise up to 64 blocks, and there is no slashing.
3. **Concentration.** One operator runs every node, and 21,000,000,000 of the 105,000,000,000 supply cap (20%) is allocated to the founder account at genesis. A public, chain-enforced lock on that allocation is decided (Section 18) but not built: 5,250,000,000 XSX (5% of supply) unlocked, and 15,750,000,000 XSX locked for 1 year from activation and then released in 36 equal monthly unlocks of 437,500,000 XSX. Until it is built and activated, the founder's allocation is unlocked, and the live v13.5.1 chain has no such lock today; applying it needs a consensus upgrade or a fresh genesis (open decision). All fault-tolerance numbers in this paper assume independent operators that do not yet exist.
4. **Designs not built.** Most of this paper is design. Lamps, scroll, witnesses, Spirit Graph bridge, trinity forms, Guardian, wallet and exchange are not built. Prototype code exists only for the scroll and its carriers, with no gate passed.
5. **Lamp independence.** The safety bound counts independent failure domains. Shared operators, clouds or verifier code reduce it, and the registry must expose them.
6. **Classical layers.** Outside lamp chains, anchors, the secp256k1 path, Ed25519/Noise transport and the private-domain range proofs are classical, so the system is not post-quantum end to end.
6a. **Lamp chains and quantum risk.** The lamp chains use classical signatures today, and a lamp's anchor key may be exposed on its chain. The decided policy (Section 8.6) limits the damage: a lamp stamp cannot authorize anything on Methalox, anchors carry only hashes, and one broken lamp cannot block or fake a seal. It does not make the lamp chains post-quantum, and it is not built. Several lamps have post-quantum pieces or plans only. During a gap after a lamp is retired, only six lamps remain and the fault tolerance is weaker.
7. **Threshold limits.** No verifiable secret sharing in Plan A; Pedersen and FROST-style methods are not quantum-safe and are not used.
8. **Dependency advisories.** Nine known advisories remain, and the dependency policy and scan steps are failing on purpose rather than suppressed. Signing still uses a crate flagged as unmaintained until the migration in the key plan is done. The founder key is stored in the older expanded format and cannot become seed-based without a rotation.
9. **Key loss.** Founder, recovery and witness keys are held by people on their own devices. Loss of enough keys cannot be repaired by the protocol (Sections 12 and 13).
10. **Bridge risk.** Bridges are historically the largest source of loss in this field. This design avoids committees, but a light-client bridge can still have bugs. Caps, timelocked refunds and an audit come before real money.
11. **Throughput and size.** ML-DSA signatures are large and do not aggregate, which limits certificate size and validator-set size.
12. **Source-chain events.** A reorganisation or outage on a lamp chain delays sealing; it never alone revokes a record.
13. **Sound carrier.** The 50 bytes per second figure is a simulation; the real channel may be slower.
14. **Legal.** Tokens, yield, derivatives and exchanges may be regulated. Securities counsel must review any raise. The custodial CEX section depends on federal registration and state money-transmitter licenses and any other required approvals, which can take a long time, differ by state and may not be granted. The switch only records the decision to open the section; it cannot make an unlicensed operation lawful. Licensing status must be verified independently of the flag.
14a. **Safety-design limits.** The four additional safety designs (the section "Additional safety designs") are not built. A canary may never be spent by an attacker who prefers to steal quietly; safety mode costs liveness for the disabled paths; SLH-DSA signatures are large (16,224 bytes for the proposed set); two implementations can share a mistake; and Kani proofs hold only within their bounds.
15. **Naming.** "Logos" collides with an existing project and token, so a trademark search is needed before public use.

### 21.2 Roadmap, in the order of the phase gates

No calendar dates are given; effort is relative (S, M, L, XL). A phase starts when its entry criteria hold and ends only when its gate passes. The standing gates in every phase are: format, the secret-key fence, clippy with warnings as errors, release build, all tests, the three-node simulation, fuzzing and replay from block 0.

| Phase | Content | Effort | Gate (representative tests) |
|---|---|---|---|
| 0 | Baseline: the 12-crate workspace and the prove command | Done (**IN DEVELOPMENT**, local) | prove passes except the known advisories |
| 1 | BFT finality | XL | no conflicting commits (property test); a finalised block is never reorganised; finality latency measured and published |
| 2 | Demiurge record, Altar, lamp lock | L | four-state machine moves only forward; seals with all seven; awaiting-crown path after the window; two independent validators agree; lamp lock survives restart; model check passes |
| 2b | Fees, reserve, fee parity | M | fee floor applies to small transfers; XSX supply conserved; old blocks replay under the old rule |
| 2c | Long-term records | M | algorithm-suite round trip; certificate covers exactly seven records; snapshot prune then replay matches |
| 3 | Keys, witnesses, scroll, council, founder recovery | L | six pieces plus both halves open and nothing less does; every single-bit flip of a capsule fails; recovery cannot complete before 30 days; old founder key rejected after rotation |
| 4a to 4g | The lamps one at a time: Methalox check and BTC, then ETH with a lamp status page, then XRP, NEAR, Hedera, Algorand, IOTA | M to L each | per-lamp real test vectors, tamper and finality rejections; then a test-network record crowned by all seven real lamps |
| 5 | Sound and image, SPEC-002 | M | two independent implementations agree bit for bit; golden vectors identical on x86_64, aarch64 and wasm32; capacity re-measured with real audio |
| 6 | Guardian, dossier, challenges | L | Guardian dependency fence; no decide method; allegation alone never revokes |
| 7 | Event Horizon wallet | L | wallet refuses to sign unless the pattern matches exactly; session keys cannot exceed caps on chain |
| 8 | Looking Glass | L | every public claim matches switch state; app never receives private keys |
| 9 | Exchange engine and Spirit Graph bridge | XL | no multisig custody path; every deposit has a timelocked refund; solvency heartbeat freezes issuance; outside audit and bug bounty before real money |
| 10 | The two further forms (lattice, personal) | XL each | XSX supply conserved across forms; cross-form double spend rejected |
| 11 | Private domains as their own node | L | runs in its own process; only commitments reach the public layer; disclosure needs k of n named parties |

The first thin slice, which runs on a development network, is: Methalox running with two stakers and a passing three-node simulation (already true), the record format, states and lock, the key ceremony and capsule format, Methalox's own check plus the BTC and ETH lamps, and one page showing lamps lit or dark. In that slice the other five lamps are simulated and printed as SIMULATED; real data cannot seal a record until six lamps exist. Phases 7 to 9 and 11 do not open to real users before an outside audit and a bug bounty.

## 22. Open decisions

- BFT engine confirmation (Malachite recommended; Commonware as fallback).
- ML-KEM size for capsules: 768 or 1024 (1024 proposed).
- Fee model values and the fee-split table (burn, reserve, validators, founder share).
- Lamp stamping fund (PROPOSED, not decided): the size of the fee slice; the batching interval per lamp; the custody and keys of the fund's lamp-chain accounts (keys generated by Jonny, public keys only); slippage limits on swaps.
- Whether the founder fee share follows a rotated founder key.
- Provenance marking: the new chain's id, the activation rule and wiring, and whether to publish the fingerprint with a timestamp proof. The copyright holder is decided (Jonathan B. Roberts); the license is BUSL-1.1 (decided, see LICENSE).
- Founder genesis-share lock: **DECIDED (Dec 13, 2026)**, design not built. Still **open**: whether it reaches the live chain by a consensus upgrade or a fresh genesis, and what happens if the founder balance is below the locked amount at activation.
- Who holds the Enoch and Elijah keys (people, never an AI) and who holds the three recovery keys for each.
- Witness timing: how long before a witness is declared missing, the replacement delay, and the "WITNESSED (replacement)" mark.
- Lamp wait-window values, the absent-lamp ceremony rule, and the lamp replacement rule when a chain dies permanently.
- Rolling-checkpoint cost, and whether partial roots are anchored on paid outside chains.
- Full SPEC-002 text. (Methalox's voice was decided on Dec 13 2026: eighth voice plus golden apex.)
- Council timing; slashing authority; emergency stop; the certificate's name.
- CROWN: whether to build it, its cap, burn and incentive; the fate of stXSX, SCEPTER, AEGIS and sUSDX.
- Regulator view of private domains; the post-quantum range-proof family.
- Custodial CEX section: **DECIDED (Dec 13, 2026)** that it is fully designed but stays behind an off switch, and turns on only once federal (FinCEN MSB) and state money-transmitter licenses and any other required approvals are in place; the non-custodial DEX side runs first. Still **open**: who is authorised to flip the switch (the current founder key is proposed), how long the review period is, and whether a separate custodial entity operates it. Also open: the front-end framework (Leptos or Dioxus).
- Validator-set cap and certificate placement; hedged or deterministic ML-DSA signing; whether to keep the founder key format.
- Release timing of the 13.5.2 hotfix and where the node runs.
- Additional safety designs (decided Dec 13, 2026; not built). DECIDED Dec 13: SLH-DSA-SHA2-192s; ending canary safety mode needs the founder key plus one witness key, both also signing with SLH-DSA, then about 14 days of public waiting. DECIDED Dec 13: canary bounty 25M XSX per canary (100M XSX for four), from the treasury, fees or both, held in a separate Methalox escrow that can be topped up. Still **open**: where each canary lives; whether dual-mode transactions are refused in safety mode; recovery if the SLH-DSA key is lost.
- Lamp retirement: retiring a lamp needs the founder key's public declaration plus one witness key co-signature, with the 30-day withdrawable window (DECIDED Dec 13). Scroll during a gap: DECIDED Dec 13. The scroll is 6-of-7 normally; while a lamp is retired it is re-dealt to 5-of-6 among the remaining lamps, so it survives one further lamp failure, and it returns to a fresh 6-of-7 when the replacement joins. The trade-off is that the scroll can be opened with 5 lamps until then, though both witness halves are still required. The re-deal needs a new sharing ceremony. Still **open**: the replacement chain; Unopened scrolls from before a gap use the rolling scroll switch (below).
- **The name of the overall system: Neshamah Chain (DECIDED, Dec 13, 2026).** The whole 8-part system, Methalox plus the 7 lamps, is named Neshamah Chain. It replaces the "Life Chain" placeholder. Methalox stays the name of the core chain, XSX stays the coin, and the live chain ID methalox-v13 is unchanged. "MethaloxChain" remains the title of this paper. A trademark check is needed before public use (Appendix A).

## Legal disclaimer

MethaloxChain is experimental software provided "as is" for research and education only. It is not a security, investment product or financial instrument. No returns, dividends or economic benefits are promised. Users are solely responsible for legal compliance. The repository's LEGAL_DISCLAIMER.md contains the full text.

---

## Appendix A. Naming and inspiration

Several names in this project draw on the imagery of the Book of Revelation: the seven lampstands (the seven lamps), the sealed scroll, the crown, the two witnesses, and the number 144,000. The images were chosen because they map cleanly onto structures in the design: seven independent verifiers, a sealed payload that opens only under conditions, a final state, two parties who must both act, and a large fixed record size. The names Enoch and Elijah are figures that some readers have traditionally connected with the two witnesses. Other names (such as Avatar, Demiurge, Sphinx and Guardian) come from wider mythology and fiction.

Neshamah Chain, the name of the whole system (Methalox plus the 7 lamps), comes from *neshamah*, the Hebrew word for the breath of life breathed into Adam (Genesis 2:7). A trademark check is needed before public use: Neshamah LLC once had a Jewish life app by that name, so availability and any conflict must be checked.

These are names, and nothing more. Using, running or building on the system does not require any belief or practice, and no part of its security depends on one. The meaning of each name in this paper is its technical definition in Section 3.
