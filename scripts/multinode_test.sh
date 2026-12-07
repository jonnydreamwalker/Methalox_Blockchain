#!/usr/bin/env bash
# Methalox v13.4.1 — local multi-node test harness (loopback only, throwaway keys).
#
# Phases:
#   1. 3-node mesh (A producer, B+C followers) for PHASE1_SECS with tx load; heights sampled
#      every 5 s, tip hashes compared across nodes.
#   2. Follower restart: stop C, let the chain advance, restart C on its saved state and time
#      how long it takes to catch back up.
#   3. Invalid-input rejection over RPC (malformed bytes, unfunded signer, replayed nonce).
#   4. Two producers: fund + stake a second ML-DSA-44 validator, restart B as producer,
#      run PHASE4_SECS and check that all nodes agree on the same block hashes (no permanent fork).
#
# All keys / state live in a mktemp dir under /tmp and are deleted on exit (trap).
# Logs are copied to $LOG_DIR before cleanup. Only processes started by this script are killed.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${METHALOX_BIN:-${CARGO_TARGET_DIR:-$ROOT/target}/release/methalox}"
LOG_DIR="${LOG_DIR:-/tmp/methalox-multinode-logs}"   # node logs only (no keys)
PHASE1_SECS="${PHASE1_SECS:-75}"
PHASE4_SECS="${PHASE4_SECS:-120}"
WORK="$(mktemp -d /tmp/methalox-v1341-test.XXXXXX)"
declare -A PID P2P RPC
P2P=([A]=5011 [B]=5012 [C]=5013)
RPC=([A]=9951 [B]=9952 [C]=9953)
FAILS=0

cleanup() {
  for n in "${!PID[@]}"; do kill "${PID[$n]}" 2>/dev/null; done
  wait 2>/dev/null
  mkdir -p "$LOG_DIR" && cp "$WORK"/*.log "$LOG_DIR"/ 2>/dev/null
  rm -rf "$WORK"            # throwaway ML-DSA keys, peer identities, chain_state files
  echo "cleanup: removed $WORK (keys + state); logs in $LOG_DIR"
}
trap cleanup EXIT INT TERM

[ -x "$BIN" ] || { echo "binary not found: $BIN"; exit 2; }
# Stale processes from an earlier run of THIS binary hold the RPC ports; never touch other nodes.
pkill -f "^$BIN\$" 2>/dev/null; sleep 1
for p in 5011 5012 5013 9951 9952 9953; do
  if ss -ltn "( sport = :$p )" | grep -q ":$p"; then echo "port $p busy — aborting"; exit 2; fi
done

check() { # check <name> <condition-result 0/1> <detail>
  if [ "$2" = 0 ]; then echo "PASS $1 — $3"; else echo "FAIL $1 — $3"; FAILS=$((FAILS+1)); fi
}
rpc() { # rpc <node> <method> <json-params>
  curl -s -m 5 -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" "http://127.0.0.1:${RPC[$1]}"
}
height() { rpc "$1" get_height '[]' | jq -r '.result // "ERR"'; }
hash_at() { rpc "$1" get_block "[$2]" | jq -r '.result.hash // "none"'; }
validator_at() { rpc "$1" get_block "[$2]" | jq -r '.result.validator // "none"'; }
heights() { for n in A B C; do printf '%s=%s ' "$n" "$(height $n)"; done; }
spread() { # max-min of current heights (ERR counts as failure)
  local hs=() h; for n in A B C; do h=$(height $n); [[ "$h" =~ ^[0-9]+$ ]] || { echo 9999; return; }; hs+=("$h"); done
  printf '%s\n' "${hs[@]}" | sort -n | awk 'NR==1{m=$1} {M=$1} END{print M-m}'
}
min_height() { for n in A B C; do height $n; done | sort -n | head -1; }
hashes_agree() { # hashes_agree <index> -> 0 if A,B,C have identical hash at index
  local a b c; a=$(hash_at A "$1"); b=$(hash_at B "$1"); c=$(hash_at C "$1")
  [ "$a" != none ] && [ "$a" = "$b" ] && [ "$b" = "$c" ]
}

keygen() { "$BIN" keygen "$WORK/$1.sk" | sed -n 's/^address=//p'; }
K1=$(keygen founder); K2=$(keygen validator2)
echo "throwaway keys: founder=${K1:0:12}… validator2=${K2:0:12}… (in $WORK, deleted on exit)"

start_node() { # start_node <name> [producer_secret producer_address]
  local n=$1 sk=${2:-} addr=${3:-follower-$1}
  local env=(RUST_LOG=info METHALOX_PORT=${P2P[$n]} METHALOX_RPC_PORT=${RPC[$n]}
    METHALOX_STATE_FILE="$WORK/$n.chain_state.bin" METHALOX_PEER_KEY_FILE="$WORK/$n.peer.key"
    METHALOX_FOUNDER_ADDRESS="$K1" METHALOX_NODE_ADDRESS="$addr" METHALOX_HEARTBEAT_SECS=1)
  [ -n "$sk" ] && env+=(METHALOX_ENABLE_EXPERIMENTAL_POS=1 METHALOX_VALIDATOR_SECRET_FILE="$sk")
  [ "$n" != A ] && [ -n "${BOOT:-}" ] && env+=(METHALOX_BOOTNODE="$BOOT")
  (cd "$WORK" && exec env "${env[@]}" "$BIN" >>"$WORK/$n.log" 2>&1) &
  PID[$n]=$!
  for _ in $(seq 1 30); do [ "$(height $n)" != ERR ] && return 0; sleep 0.5; done
  echo "node $n RPC did not come up"; return 1
}
stop_node() { kill "${PID[$1]}" 2>/dev/null; wait "${PID[$1]}" 2>/dev/null; unset "PID[$1]"; }

echo "== binary: $BIN ($(sha256sum "$BIN" | cut -c1-16))"
echo "== Phase 1: 3-node mesh, ${PHASE1_SECS}s, 1 producer =="
start_node A "$WORK/founder.sk" "$K1" || exit 1
PEER_A=$(grep -m1 -o 'Local Peer ID: [A-Za-z0-9]*' "$WORK/A.log" | awk '{print $4}')
BOOT="/ip4/127.0.0.1/tcp/${P2P[A]}/p2p/$PEER_A"
start_node B || exit 1; start_node C || exit 1
rpc A health '[]' | jq -c '.result'
"$BIN" loadgen "http://127.0.0.1:${RPC[A]}" "$WORK/founder.sk" "$K1" 20 1 > "$WORK/loadgen.log" 2>&1 &
LOADGEN=$!
MAXSPREAD=0; T0=$(date +%s); SAMPLES=0
while [ $(( $(date +%s) - T0 )) -lt "$PHASE1_SECS" ]; do
  sleep 5; s=$(spread); SAMPLES=$((SAMPLES+1)); [ "$s" -gt "$MAXSPREAD" ] && MAXSPREAD=$s
  echo "t=$(( $(date +%s) - T0 ))s $(heights) spread=$s"
done
wait $LOADGEN; tail -1 "$WORK/loadgen.log"
FINAL1=$(heights); H=$(min_height)
echo "PHASE1_FINAL $FINAL1 samples=$SAMPLES max_spread=$MAXSPREAD"
check phase1_progress "$([ "$H" -ge 20 ] && echo 0 || echo 1)" "min height $H after ${PHASE1_SECS}s"
check phase1_lockstep "$([ "$MAXSPREAD" -le 2 ] && echo 0 || echo 1)" "max height spread $MAXSPREAD across $SAMPLES samples"
hashes_agree $((H-1)); check phase1_same_tip "$?" "hash@$((H-1)) A=$(hash_at A $((H-1)) | cut -c1-16) B=$(hash_at B $((H-1)) | cut -c1-16) C=$(hash_at C $((H-1)) | cut -c1-16)"
N1=$(rpc A get_balance "[\"$K1\"]" | jq -r .result.nonce)
check phase1_txs_confirmed "$([ "$N1" = 20 ] && echo 0 || echo 1)" "founder nonce on A = $N1 (20 loadgen txs submitted)"
NB=$(rpc B get_balance "[\"$K1\"]" | jq -r .result.nonce)
check phase1_txs_replicated "$([ "$NB" = "$N1" ] && echo 0 || echo 1)" "founder nonce on B = $NB"

echo "== Phase 2: follower restart =="
HC_STOP=$(height C); stop_node C; echo "C stopped at height $HC_STOP"
sleep 20; HA=$(height A); echo "after 20s down: A=$HA (C was $HC_STOP)"
T0=$(date +%s); start_node C || exit 1
CAUGHT=no
for _ in $(seq 1 60); do
  hc=$(height C); ha=$(height A)
  if [[ "$hc" =~ ^[0-9]+$ ]] && [ "$hc" -ge "$HA" ] && [ $((ha-hc)) -le 1 ]; then CAUGHT=yes; break; fi
  sleep 1
done
CATCHUP=$(( $(date +%s) - T0 ))
echo "PHASE2 C_restart_height_before=$HC_STOP A_at_restart=$HA caught_up=$CAUGHT in ${CATCHUP}s now: $(heights)"
check phase2_catchup "$([ "$CAUGHT" = yes ] && echo 0 || echo 1)" "C caught up $((HA-HC_STOP))+ blocks in ${CATCHUP}s"
H=$(min_height); hashes_agree $((H-1)); check phase2_same_chain "$?" "hash@$((H-1)) identical on A,B,C"

echo "== Phase 3: invalid input rejection =="
R=$(rpc A submit_tx '[[1,2,3,4]]' | jq -r '.error.message // "ACCEPTED"')
check phase3_garbage_tx "$([ "$R" != ACCEPTED ] && echo 0 || echo 1)" "malformed bytes -> $R"
OUT=$("$BIN" transfer "http://127.0.0.1:${RPC[A]}" "$WORK/validator2.sk" "$K2" "$K1" 1000 2>&1)
check phase3_unfunded "$(echo "$OUT" | grep -q rejected && echo 0 || echo 1)" "unfunded signer -> $(echo "$OUT" | tail -1 | cut -c1-120)"
OUT=$("$BIN" transfer "http://127.0.0.1:${RPC[A]}" "$WORK/validator2.sk" "$K1" "$K2" 1000 2>&1)
check phase3_wrong_key "$(echo "$OUT" | grep -q 'does not match' && echo 0 || echo 1)" "validator2 key claiming founder address -> $(echo "$OUT" | tail -1)"

echo "== Phase 4: two producers =="
"$BIN" transfer "http://127.0.0.1:${RPC[A]}" "$WORK/founder.sk" "$K1" "$K2" 20000000
for _ in $(seq 1 30); do b=$(rpc A get_balance "[\"$K2\"]" | jq -r .result.balance); [ "$b" -ge 20000000 ] 2>/dev/null && break; sleep 1; done
echo "validator2 balance on A: $b"
"$BIN" stake "http://127.0.0.1:${RPC[A]}" "$WORK/validator2.sk" "$K2" 10000000
for _ in $(seq 1 30); do st=$(rpc A get_balance "[\"$K2\"]" | jq -r .result.staked); [ "$st" -ge 10000000 ] 2>/dev/null && break; sleep 1; done
rpc A get_status '[]' | jq -c '.result'
check phase4_stake_registered "$([ "${st:-0}" -ge 10000000 ] 2>/dev/null && echo 0 || echo 1)" "validator2 staked=$st on A"
sleep 3
H4START=$(height A)
stop_node B; start_node B "$WORK/validator2.sk" "$K2" || exit 1
echo "B restarted as producer with validator2 at A-height $H4START"
T0=$(date +%s); MAXSPREAD=0; SAMPLES=0
while [ $(( $(date +%s) - T0 )) -lt "$PHASE4_SECS" ]; do
  sleep 5; s=$(spread); SAMPLES=$((SAMPLES+1)); [ "$s" -gt "$MAXSPREAD" ] && MAXSPREAD=$s
  echo "t=$(( $(date +%s) - T0 ))s $(heights) spread=$s"
done
FINAL4=$(heights)
sleep 12   # let in-flight blocks / fork choice settle before comparing hashes
H=$(min_height); HEND=$((H-2))
AGREE=0; DIS=0; V1=0; V2=0
vid() { python3 -c 'import hashlib,sys; print(hashlib.sha256(bytes.fromhex(sys.argv[1])).hexdigest())' "$1"; }  # short validator id = sha256(pubkey)
VID1=$(vid "$K1"); VID2=$(vid "$K2")
for i in $(seq $((H4START+1)) $HEND); do
  if hashes_agree "$i"; then AGREE=$((AGREE+1)); else DIS=$((DIS+1)); fi
  v=$(validator_at A "$i"); [ "$v" = "$VID1" ] && V1=$((V1+1)); [ "$v" = "$VID2" ] && V2=$((V2+1))
done
echo "PHASE4_FINAL $FINAL4 samples=$SAMPLES max_spread=$MAXSPREAD settled: $(heights)"
echo "PHASE4 blocks $((H4START+1))..$HEND: agree=$AGREE disagree=$DIS by_founder=$V1 by_validator2=$V2"
REORGS=$(cat "$WORK"/A.log "$WORK"/B.log "$WORK"/C.log | grep -ciE 'reorg|switch(ed|ing) to')
SIDE=$(cat "$WORK"/A.log "$WORK"/B.log "$WORK"/C.log | grep -c 'side store')
echo "PHASE4 log counts: reorg/switch lines=$REORGS side-store lines=$SIDE"
echo "PHASE4 block intervals (A, canonical ${H4START}..$HEND): $(for i in $(seq "$H4START" "$HEND"); do rpc A get_block "[$i]" | jq -r .result.timestamp; done | awk 'NR>1{d=$1-p; s+=d; if(d>m)m=d; n++} {p=$1} END{printf "mean=%.1fs max=%ds over %d blocks", s/n, m, n}')"
check phase4_both_produce "$([ "$V1" -gt 0 ] && [ "$V2" -gt 0 ] && echo 0 || echo 1)" "founder=$V1 validator2=$V2 canonical blocks"
check phase4_no_permanent_fork "$([ "$DIS" = 0 ] && [ "$AGREE" -gt 0 ] && echo 0 || echo 1)" "$AGREE heights identical on A,B,C, $DIS differ"
check phase4_lockstep "$([ "$MAXSPREAD" -le 3 ] && echo 0 || echo 1)" "max spread $MAXSPREAD across $SAMPLES samples"

echo "== SUMMARY: $FAILS failed checks =="
exit $FAILS
