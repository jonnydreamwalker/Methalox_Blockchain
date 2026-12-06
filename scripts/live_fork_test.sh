#!/usr/bin/env bash
# Live fork-prevention test: four MethaloxChain v10 nodes on localhost, DEV chain only.
#
#   A  honest, genesis validator (throwaway dev block key)
#   B  honest, starts as a follower; its block key is registered on chain by a signed Stake tx
#      (wallet), after which A and B share the slots by stake (50/50)
#   C  rogue (`--features dev-adversary`): publishes unsigned, forged-proposer and unregistered blocks
#   D  rogue: publishes out-of-turn blocks signed with a copy of B's registered key
#
# Checks: A and B both produce, converge on the same chain, never accept a rogue block, log every
# rejection with its reason, and ban both rogue peers (after 3 invalid messages each).
#
# Every key, keystore and state file lives in a mktemp dir that is deleted on exit. The founder and
# genesis validator are throwaway DEV keys on "methalox-testnet-v10-dev" (never the real founder).
# Only processes started here are stopped, by PID. LOG_DIR=<dir> keeps the node logs (no secrets).
#
# Needs: target/release/methalox_end_game, target/dev-adversary/release/methalox_end_game
# (cargo build --release --features dev-adversary --target-dir target/dev-adversary), the wallet
# CLI (W, default ../Methalox_Wallet/target/release/methalox), curl and jq.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
NODE=${NODE:-$HERE/target/release/methalox_end_game}
ROGUE=${ROGUE:-$HERE/target/dev-adversary/release/methalox_end_game}
W=${W:-$HERE/../Methalox_Wallet/target/release/methalox}
P2P_BASE=${P2P_BASE:-4031}
RPC_BASE=${RPC_BASE:-9951}
for bin in "$NODE" "$ROGUE" "$W"; do [ -x "$bin" ] || { echo "missing binary $bin"; exit 2; }; done

D=$(mktemp -d /tmp/methalox-v10-live.XXXXXX)
PIDS=()
cleanup() {
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
  if [ -n "${LOG_DIR:-}" ]; then mkdir -p "$LOG_DIR" && cp "$D"/*.log "$LOG_DIR"/ 2>/dev/null || true; fi
  rm -rf "$D"
}
trap cleanup EXIT

export METHALOX_KEYSTORE=$D/ks.json METHALOX_WALLET_PASSPHRASE=live-test-only
export METHALOX_CHAIN_ID=methalox-testnet-v10-dev
FAIL=0
ok()  { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; FAIL=1; }
rpc() { curl -s -m 3 -X POST -H 'Content-Type: application/json' \
          -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":${3:-[]}}" "http://127.0.0.1:$1" | jq -c '.result'; }
height() { rpc "$1" get_head | jq -r '.height // 0' 2>/dev/null || echo 0; }
eligible() { rpc "$1" get_validators | jq '[.[] | select(.eligible)] | length' 2>/dev/null || echo 0; }
peer_id() { grep -o 'Local Peer ID: .*' "$D/$1.log" | awk '{print $4}'; }
wait_for() { # seconds description command...
  local secs=$1 what=$2; shift 2
  for _ in $(seq "$secs"); do "$@" > /dev/null 2>&1 && return 0; sleep 1; done
  bad "timeout after ${secs}s: $what"; return 1
}
at_least() { [ "$("$1" "$2")" -ge "$3" ]; }   # at_least <fn> <rpc port> <min>

echo "== keys (throwaway, dev chain only) in $D"
"$W" init > /dev/null
"$W" account new --name founder --scheme mldsa44 > /dev/null
"$W" account new --name bstaker --scheme mldsa44 > /dev/null
acct() { jq -r --arg n "$1" --arg f "$2" '.accounts[] | select(.name == $n) | .[$f]' "$METHALOX_KEYSTORE"; }
FOUNDER_PK=$(acct founder public_key_hex)
STAKER=$(acct bstaker address)
for n in a b c d; do mkdir -m 700 "$D/$n"; done
"$NODE" validator-keygen "$D/a/validator.key" > /dev/null
"$NODE" validator-keygen "$D/b/validator.key" > /dev/null
install -m 600 "$D/b/validator.key" "$D/d/validator.key"        # rogue D: copy of B's key
install -m 644 "$D/b/validator.key.pub" "$D/d/validator.key.pub"
GV_PK=$(tr -d '[:space:]' < "$D/a/validator.key.pub")
export METHALOX_DEV_FOUNDER_PUBKEY_HEX=$FOUNDER_PK METHALOX_DEV_GENESIS_VALIDATOR_PUBKEY_HEX=$GV_PK

start() { # name binary index [extra env...]
  local n=$1 bin=$2 i=$3; shift 3
  local key=()
  [ -f "$D/$n/validator.key" ] && key=(METHALOX_VALIDATOR_KEY="$D/$n/validator.key")
  (cd "$D/$n" && exec env "${key[@]}" METHALOX_STATE_FILE="$D/$n/state.bin" \
     METHALOX_PORT=$((P2P_BASE + i)) METHALOX_RPC_PORT=$((RPC_BASE + i)) "$@" "$bin" > "$D/$n.log" 2>&1) &
  PIDS+=($!)
  echo "started node $n (pid $!, p2p $((P2P_BASE + i)), rpc $((RPC_BASE + i)))"
}
RA=$RPC_BASE RB=$((RPC_BASE + 1))

echo "== 1. node A (genesis validator) produces"
start a "$NODE" 0
wait_for 30 "A produces" at_least height "$RA" 3
grep -q "Validator: block key registered to" "$D/a.log" && ok "A runs as the registered genesis validator"
BOOT="/ip4/127.0.0.1/tcp/$P2P_BASE/p2p/$(peer_id a)"

echo "== 2. node B (block key not registered yet) follows A"
start b "$NODE" 1 METHALOX_BOOTNODE="$BOOT"
wait_for 40 "B syncs to A" at_least height "$RB" 3
grep -q "NOT registered on this chain yet" "$D/b.log" && ok "B starts as a follower (key not registered)"

echo "== 3. register B's block key with a signed Stake tx (account key signs; PoP from B's block key)"
export METHALOX_RPC=http://127.0.0.1:$RA
# Same stake as the genesis validator (10,000,000), so B leads about half the slots.
"$W" send --from founder --to "$STAKER" --amount 10001000 > /dev/null
wait_for 30 "staker funded" sh -c "\"$W\" balance $STAKER | grep -q 'balance: *10001000 '"
POP=$("$NODE" validator-pop "$STAKER" "$D/b/validator.key" 2> /dev/null)
"$W" send --from bstaker --stake --amount 10000000 \
  --validator-pubkey-file "$D/b/validator.key.pub" --validator-pop "$POP" > /dev/null
wait_for 30 "two eligible validators" at_least eligible "$RA" 2 && ok "B's key registered by a signed Stake tx"
wait_for 60 "B produces a block" grep -q "BLOCK PRODUCED" "$D/b.log" && ok "B produces after registration"

echo "== 4. rogue nodes C and D publish invalid blocks"
start c "$ROGUE" 2 METHALOX_BOOTNODE="$BOOT" METHALOX_DEV_ADVERSARY=unsigned,forged-proposer,unregistered
start d "$ROGUE" 3 METHALOX_BOOTNODE="$BOOT" METHALOX_DEV_ADVERSARY=out-of-turn
wait_for 90 "C published all three attacks" sh -c "for a in Unsigned ForgedProposer Unregistered; do grep -q \"ADVERSARY published \$a\" '$D/c.log' || exit 1; done"
wait_for 90 "D published out-of-turn blocks" grep -q "ADVERSARY published OutOfTurn" "$D/d.log"
wait_for 90 "both rogue peers banned by A and B" sh -c "[ \$(grep -c BANNED '$D/a.log') -ge 2 ] && [ \$(grep -c BANNED '$D/b.log') -ge 2 ]"
sleep 12   # let A and B run on after the attack

echo "== 5. results"
for n in a b; do
  for reason in Unsigned BadSignature UnregisteredProposer WrongProposerKey OutOfTurn; do
    c=$(grep -c "REJECTED block .*: $reason" "$D/$n.log" || true)
    [ "$c" -gt 0 ] && echo "  node $n rejected $c block(s) with $reason"
  done
done
for reason in Unsigned BadSignature UnregisteredProposer OutOfTurn; do
  cat "$D/a.log" "$D/b.log" | grep -q "REJECTED block .*: $reason" && ok "rogue block rejected: $reason" || bad "no $reason rejection"
done
for n in a b; do
  for r in c d; do
    grep -q "BANNED peer $(peer_id $r)" "$D/$n.log" && ok "node $n banned rogue $r ($(peer_id $r))" || bad "node $n did not ban rogue $r"
  done
  for h in a b; do
    grep -q "BANNED peer $(peer_id $h)" "$D/$n.log" && bad "node $n banned honest node $h"
  done
done

HA=$(height "$RA"); HB=$(height "$RB")
H=$(( (HA < HB ? HA : HB) - 1 ))
echo "  heights: A=$HA B=$HB; comparing blocks 0..$H"
SAME=1; FROM_A=0; FROM_B=0; SIGNED=1; ROGUE_ON_CHAIN=0
for i in $(seq 0 "$H"); do
  ba=$(rpc "$RA" get_block "[$i]"); bb=$(rpc "$RB" get_block "[$i]")
  hash=$(jq -r .hash <<< "$ba")
  [ "$hash" = "$(jq -r .hash <<< "$bb")" ] || { SAME=0; echo "  block $i differs"; }
  cat "$D/c.log" "$D/d.log" | grep -q " hash $hash " && ROGUE_ON_CHAIN=1
  [ "$i" -eq 0 ] && continue
  [ "$(jq '.signature | length' <<< "$ba")" -eq 2420 ] || SIGNED=0
  if [ "$(jq -r .validator <<< "$ba")" = "$STAKER" ]; then FROM_B=$((FROM_B + 1)); else FROM_A=$((FROM_A + 1)); fi
done
[ "$SAME" = 1 ] && ok "A and B hold the identical chain up to height $H" || bad "A and B diverged"
[ "$ROGUE_ON_CHAIN" = 0 ] && ok "none of the rogue blocks is on either chain" || bad "a rogue block is on chain"
[ "$SIGNED" = 1 ] && ok "every non-genesis block carries a 2420-byte ML-DSA-44 signature" || bad "unsigned block on chain"
echo "  blocks by genesis validator: $FROM_A, by B's validator: $FROM_B"
[ "$FROM_B" -gt 0 ] && [ "$FROM_A" -gt 0 ] && ok "both validators produced on the shared chain" || bad "one validator produced nothing"
echo "  head A: $(rpc "$RA" get_head)"
echo "  head B: $(rpc "$RB" get_head)"
echo "  validators: $(rpc "$RA" get_validators | jq -c '[.[] | {stake, eligible}]')"
echo "  equivocation evidence on A: $(rpc "$RA" get_equivocations | jq length)"
echo "  rogue blocks published: C=$(grep -c 'ADVERSARY published' "$D/c.log") D=$(grep -c 'ADVERSARY published' "$D/d.log")"
PANICS=$(cat "$D"/*.log | grep -ci panic || true)
[ "$PANICS" = 0 ] && ok "no panics" || bad "$PANICS panic lines"
[ "$FAIL" = 0 ] && echo "LIVE TEST OK" || { echo "LIVE TEST FAILED"; exit 1; }
