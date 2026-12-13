# Mixed-version network test plan (v13.5.1 on libp2p 0.53 with workspace builds on libp2p 0.57)

Goal: show that upgraded nodes and v13.5.1 nodes still form one network. Checks: same gossip topics, block sync,
transaction relay, private-relay request/response, and no permanent fork.

## Harness
scripts/multinode_test.sh accepts a binary per node: METHALOX_BIN_A, METHALOX_BIN_B, METHALOX_BIN_C (default
METHALOX_BIN). Ports can be changed with MULTINODE_P2P_BASE and MULTINODE_RPC_BASE, so runs never collide with
another worker or the running node. Client commands (keygen, transfer, loadgen) use METHALOX_BIN.

Reference v13.5.1 binary: built from the unmodified final v13.5.1 main.rs (sha256 44d02f3f...) in a scratch copy,
saved at /workspace/methalox-workspace-notes/bin-v13.5.1/methalox (outside the tree).

## Matrix
| Run | A (founder producer) | B (follower, then 2nd producer in phase 4) | C (follower) |
|---|---|---|---|
| M1 | new | v13.5.1 | new |
| M2 | v13.5.1 | new | v13.5.1 |
| M3 | new | new | v13.5.1 (restart and catch-up phase on old node) |

Pass criteria: all of the script's checks pass (phase 1 lockstep and replication, signing modes, restart catch-up,
invalid-input rejection, private anchor seen on all nodes, phase 4 two producers with no permanent fork).

## Results
See WORKSPACE_STATUS.md.
