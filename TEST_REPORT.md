# Methalox v13.4.1 — Test Report

**Date:** December 7, 2026 (America/Chicago, CST)
**Toolchain:** rustc 1.100.1 (20ddd0171 2026-11-25) / cargo 1.100.1 (3acc79c0c 2026-11-05)
**Host:** local Linux box, loopback networking only
**Release binary SHA-256:** `12378b71b5d9eb91e4185a67275f0ce03990ce308c4a02204238da99282dc5a0` (10,489,200 bytes; same binary for all runs below)

All numbers below are copied from real command output. Nothing is estimated.

## 1. Build

| Command | Errors | Warnings |
|---|---|---|
| 13.4.0 `main-7.rs` as shipped | does not compile without `use ml_kem::KeyExport` (from the 13.4.0 report; not re-run here) | — |
| 13.4.0 + KeyExport import, `cargo build --release` | 0 | 6 |
| 13.4.0 + KeyExport import, `cargo test` build | 0 | 11 |
| **13.4.1 `cargo build --release`** | **0** | **0** |
| **13.4.1 `cargo test`** | **0** | **0** |
| 13.4.1 `cargo clippy --all-targets` | 0 | 2 (`too_many_arguments`, see CHANGELOG); 29 before the clippy fixes |

## 2. Unit tests

```
test result: ok. 44 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 49.08s
```

44 tests (36 from 13.4.0 + 8 new). Full list:

```
test hybrid_private_tests::auditor_without_envelope_cannot_disclose_old_transaction ... ok
test hybrid_private_tests::confidential_transfer_selectively_discloses_to_parties_and_auditor ... ok
test hybrid_private_tests::cross_domain_escrow_abort_requires_destination_ack_before_unlock ... ok
test hybrid_private_tests::cross_domain_escrow_commits_once_and_replay_is_idempotent ... ok
test hybrid_private_tests::cross_domain_escrow_rejects_tampered_receipt_terms ... ok
test hybrid_private_tests::cross_domain_escrow_requires_sender_authorization ... ok
test hybrid_private_tests::cross_domain_workflow_rejects_unknown_domain_and_tracks_recovery ... ok
test hybrid_private_tests::cross_domain_workflow_requires_both_prepares_before_commit ... ok
test hybrid_private_tests::disclosure_recipients_must_be_in_sender_signed_payload ... ok
test hybrid_private_tests::encryption_key_rotation_preserves_old_envelopes_and_revocation_blocks_new_ones ... ok
test hybrid_private_tests::escrow_abort_recovers_when_destination_never_received_lock ... ok
test hybrid_private_tests::failed_private_transfer_does_not_mutate_balances_or_nonce ... ok
test hybrid_private_tests::initial_balance_cannot_be_overwritten ... ok
test hybrid_private_tests::participant_signing_key_rotation_requires_current_key_authorization ... ok
test hybrid_private_tests::persistent_private_domain_survives_reload_and_detects_corruption ... ok
test hybrid_private_tests::private_domain_nonce_helper_tracks_authorized_sender ... ok
test hybrid_private_tests::private_transfer_rejects_tampered_signature ... ok
test hybrid_private_tests::public_chain_records_private_anchor_once_without_public_amount ... ok
test hybrid_private_tests::signed_relay_receipts_complete_both_domain_state_machines ... ok
test hybrid_private_tests::wrong_key_cannot_decrypt_private_envelope ... ok
test hybrid_private_tests::zk_balance_proof_rejects_commitment_tampering ... ok
test tests::chain_id_is_bound_into_signed_payload ... ok
test tests::client_sign_transaction_matches_node_verification ... ok
test tests::domain_authority_env_prefix_is_collision_free ... ok
test tests::duplicate_sender_in_block_rejected ... ok
test tests::fee_mismatch_rejected ... ok
test tests::forged_block_rejected ... ok
test tests::known_block_tracks_canonical_blocks ... ok
test tests::mldsa44_signed_transfer_is_accepted_positive_control ... ok
test tests::oversized_block_rejected ... ok
test tests::same_nonce_double_spend_not_both_in_block ... ok
test tests::saved_chain_balances_are_rebuilt_from_canonical_blocks ... ok
test tests::short_validator_id_is_64_hex ... ok
test tests::signature_from_other_ml_dsa_key_is_rejected ... ok
test tests::sole_staker_block_is_valid_positive_control ... ok
test tests::stake_amount_must_equal_debit_to_prevent_burning_remainder ... ok
test tests::stake_balance_lookup_uses_validator_id_key ... ok
test tests::state_loader_rejects_balances_that_do_not_match_canonical_replay ... ok
test tests::tail_reward_is_paid_to_spendable_address ... ok
test tests::tampered_amount_after_signing_is_rejected ... ok
test tests::transaction_field_order_is_frozen ... ok
test tests::unsigned_block_rejected ... ok
test tests::version_labels_are_consistent ... ok
test tests::wrong_chain_tx_rejected ... ok
```

## 3. Multi-node test — `scripts/multinode_test.sh`

Nodes A (P2P 5011 / RPC 9951), B (5012 / 9952), C (5013 / 9953), heartbeat 1 s, same
throwaway founder key on all nodes, B and C dial A via `METHALOX_BOOTNODE` (mDNS also active).
Keys and state were in a `/tmp` mktemp dir that the exit trap deleted. Run finished with exit code 0.

| Phase | Check | Result |
|---|---|---|
| 1 · 3 nodes, 1 producer, 75 s | progress | heights A=76 B=76 C=76 |
| | lockstep | max height spread **0** over 15 samples (every 5 s) |
| | same tip | block 75 hash `670619933cb70c63…` on A, B and C |
| | tx load | loadgen submitted 20, rejected 0; founder nonce 20 on A and on B |
| 2 · follower restart | C stopped at 76, down 20 s while A reached 96 | C caught up in **1 s** after restart; then A=98 B=98 C=98, block 97 identical |
| 3 · invalid input | malformed tx bytes | rejected: `Invalid transaction format` |
| | validly signed tx from an unfunded key | rejected: `Insufficient confirmed balance after reserving pending transactions` |
| | key that does not match the claimed address | refused before submission: `secret does not match address` |
| 4 · 2 producers, 122 s | stake | 20,000,000 XSX sent to validator 2, 10,000,000 staked; `get_status`: validators=2, total_stake=20,000,000 |
| | both produce | canonical blocks 103–127: founder **17**, validator 2 **8** |
| | no permanent fork | 25 of 25 heights have identical hashes on A, B, C (0 differ); final A=B=C=129 |
| | lockstep | max spread **0** over 24 samples |
| | block interval | mean 5.0 s, max 20 s (10 s eligibility rounds) |
| | forks seen | reorg lines 0, side-store lines 0 |

Raw output:

```
throwaway keys: founder=6deedd06e94f… validator2=2f6ddfa75107… (in /tmp/methalox-v1341-test.U2xm2m, deleted on exit)
== binary: $CARGO_TARGET_DIR/release/methalox (12378b71b5d9eb91)
== Phase 1: 3-node mesh, 75s, 1 producer ==
{"chain_id":"methalox-v11","genesis_fp":"86ad6932","height":1,"ok":true,"version":"13.4.1"}
t=5s A=6 B=6 C=6  spread=0
t=10s A=11 B=11 C=11  spread=0
t=15s A=16 B=16 C=16  spread=0
t=20s A=21 B=21 C=21  spread=0
t=26s A=26 B=26 C=26  spread=0
t=31s A=31 B=31 C=31  spread=0
t=36s A=36 B=36 C=36  spread=0
t=41s A=41 B=41 C=41  spread=0
t=46s A=46 B=46 C=46  spread=0
t=51s A=51 B=51 C=51  spread=0
t=56s A=56 B=56 C=56  spread=0
t=61s A=61 B=61 C=61  spread=0
t=66s A=66 B=66 C=66  spread=0
t=71s A=71 B=71 C=71  spread=0
t=76s A=76 B=76 C=76  spread=0
loadgen done submitted=20 rejected=0
PHASE1_FINAL A=76 B=76 C=76  samples=15 max_spread=0
PASS phase1_progress — min height 76 after 75s
PASS phase1_lockstep — max height spread 0 across 15 samples
PASS phase1_same_tip — hash@75 A=670619933cb70c63 B=670619933cb70c63 C=670619933cb70c63
PASS phase1_txs_confirmed — founder nonce on A = 20 (20 loadgen txs submitted)
PASS phase1_txs_replicated — founder nonce on B = 20
== Phase 2: follower restart ==
C stopped at height 76
after 20s down: A=96 (C was 76)
PHASE2 C_restart_height_before=76 A_at_restart=96 caught_up=yes in 1s now: A=98 B=98 C=98 
PASS phase2_catchup — C caught up 20+ blocks in 1s
PASS phase2_same_chain — hash@97 identical on A,B,C
== Phase 3: invalid input rejection ==
PASS phase3_garbage_tx — malformed bytes -> Invalid transaction format
PASS phase3_unfunded — unfunded signer -> rejected: rpc error: {"code":-32602,"message":"Insufficient confirmed balance after reserving pending transactions"}
PASS phase3_wrong_key — validator2 key claiming founder address -> secret does not match address
== Phase 4: two producers ==
submitted nonce=21 amount=20000000 from=6deedd06..b2ea61 to=2f6ddfa7..3b66ae
validator2 balance on A: 20000000
submitted nonce=1 amount=10000000 from=2f6ddfa7..3b66ae to=2f6ddfa7..3b66ae
{"chain_id":"methalox-v11","height":100,"mempool":0,"supply_cap":105000000000,"total_stake":20000000,"validators":2,"version":"13.4.1","xsx_circulating":21000844801}
PASS phase4_stake_registered — validator2 staked=10000000 on A
B restarted as producer with validator2 at A-height 102
t=5s A=102 B=102 C=102  spread=0
t=11s A=103 B=103 C=103  spread=0
t=16s A=103 B=103 C=103  spread=0
t=21s A=105 B=105 C=105  spread=0
t=26s A=110 B=110 C=110  spread=0
t=31s A=110 B=110 C=110  spread=0
t=36s A=110 B=110 C=110  spread=0
t=41s A=110 B=110 C=110  spread=0
t=46s A=111 B=111 C=111  spread=0
t=51s A=112 B=112 C=112  spread=0
t=56s A=112 B=112 C=112  spread=0
t=61s A=113 B=113 C=113  spread=0
t=66s A=113 B=113 C=113  spread=0
t=71s A=115 B=115 C=115  spread=0
t=76s A=115 B=115 C=115  spread=0
t=81s A=118 B=118 C=118  spread=0
t=86s A=118 B=118 C=118  spread=0
t=91s A=119 B=119 C=119  spread=0
t=96s A=119 B=119 C=119  spread=0
t=102s A=119 B=119 C=119  spread=0
t=107s A=119 B=119 C=119  spread=0
t=112s A=122 B=122 C=122  spread=0
t=117s A=126 B=126 C=126  spread=0
t=122s A=126 B=126 C=126  spread=0
PHASE4_FINAL A=126 B=126 C=126  samples=24 max_spread=0 settled: A=129 B=129 C=129 
PHASE4 blocks 103..127: agree=25 disagree=0 by_founder=17 by_validator2=8
PHASE4 log counts: reorg/switch lines=0 side-store lines=0
PHASE4 block intervals (A, canonical 102..127): mean=5.0s max=20s over 25 blocks
PASS phase4_both_produce — founder=17 validator2=8 canonical blocks
PASS phase4_no_permanent_fork — 25 heights identical on A,B,C, 0 differ
PASS phase4_lockstep — max spread 0 across 24 samples
== SUMMARY: 0 failed checks ==
cleanup: removed /tmp/methalox-v1341-test.U2xm2m (keys + state); logs in $LOG_DIR
```

## 4. What was not shown

- **No competing blocks happened in the 2-producer run**, so the side-store / reorg path was not
  exercised live. No unit test drives a reorg either. The fork check above shows only that the two
  validators did not split the network in this run.
- Invalid **blocks** were not injected over gossip, because that needs a rogue-node tool. Block
  rejection is covered by unit tests: `forged_block_rejected`, `unsigned_block_rejected`,
  `fee_mismatch_rejected`, `oversized_block_rejected`, `duplicate_sender_in_block_rejected`,
  `same_nonce_double_spend_not_both_in_block`.
- Private-domain RPCs were not tested over the network, only by the 21 `hybrid_private_tests`.
- Liveness with 2 validators is slow and uneven: 25 blocks in about 125 s, with one 20 s gap.
  That matches 10 s eligibility rounds, in which sometimes no validator is eligible.
- Single host, loopback only. There was no WAN latency, partition or long-duration soak.
