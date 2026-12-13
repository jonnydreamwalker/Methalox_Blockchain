#!/usr/bin/env bash
# Methalox v13.5.0 — local multi-node test harness (loopback only, throwaway keys).
#
# Phases:
#   1. 3-node mesh (A producer, B+C followers) for PHASE1_SECS with ML-DSA-44 loadgen;
#      heights sampled every 5 s, tip hashes compared across nodes.
#   1b. Signing modes: the founder (ML-DSA-44) funds a secp256k1 account, a dual account
#      (software secp part) and a dual "hardware card" account (only the card pubkey is
#      imported; the card is simulated by `card-sign-test`). Each mode then sends a transfer;
#      balances / nonces must match on A, B and C.
#   2. Follower restart: stop C, let the chain advance, restart C on its saved state and time
#      how long it takes to catch back up (including the mode-account balances).
#   3. Invalid input over RPC: malformed bytes, unfunded signer, wrong card signature,
#      replayed card transaction, stake from a secp256k1 account.
#   3b. Private domain on A: encrypted ledger transfer whose zero-amount public anchor must
#      be confirmed on the public chain and visible as anchored on followers B and C.
#   4. Two producers: fund + stake a second ML-DSA-44 validator, restart B as producer,
#      run PHASE4_SECS and check that all nodes agree on the same block hashes.
#
# All keys / state live in a mktemp dir under /tmp and are deleted on exit (trap).
# Logs are copied to $LOG_DIR before cleanup. Only processes started by this script are killed.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${METHALOX_BIN:-${CARGO_TARGET_DIR:-$ROOT/target}/release/methalox}"
LOG_DIR="${LOG_DIR:-/tmp/methalox-multinode-logs}"   # node logs only (no keys)
PHASE1_SECS="${PHASE1_SECS:-75}"
PHASE4_SECS="${PHASE4_SECS:-120}"
WORK="$(mktemp -d /tmp/methalox-v1350-test.XXXXXX)"
declare -A PID P2P RPC
PB="${MULTINODE_P2P_BASE:-5011}"; RB="${MULTINODE_RPC_BASE:-9951}"   # overridable so parallel runs do not collide
P2P=([A]=$PB [B]=$((PB+1)) [C]=$((PB+2)))
RPC=([A]=$RB [B]=$((RB+1)) [C]=$((RB+2)))
FAILS=0
PRIV_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"          # throwaway
PRIV_MASTER="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"         # throwaway

cleanup() {
  for n in "${!PID[@]}"; do kill "${PID[$n]}" 2>/dev/null; done
  wait 2>/dev/null
  mkdir -p "$LOG_DIR" && cp "$WORK"/*.log "$LOG_DIR"/ 2>/dev/null
  rm -rf "$WORK"            # throwaway keys, peer identities, chain_state + private DB files
  echo "cleanup: removed $WORK (keys + state); logs in $LOG_DIR"
}
trap cleanup EXIT INT TERM

[ -x "$BIN" ] || { echo "binary not found: $BIN"; exit 2; }
pkill -f "^$BIN\$" 2>/dev/null; sleep 1
for p in "${P2P[@]}" "${RPC[@]}"; do
  if ss -ltn "( sport = :$p )" | grep -q ":$p"; then echo "port $p busy — aborting"; exit 2; fi
done

check() { # check <name> <0 = pass> <detail>
  if [ "$2" = 0 ]; then echo "PASS $1 — $3"; else echo "FAIL $1 — $3"; FAILS=$((FAILS+1)); fi
}
ok() { if "$@"; then echo 0; else echo 1; fi; }
rpc() { # rpc <node> <method> <json-params>
  curl -s -m 5 -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" "http://127.0.0.1:${RPC[$1]}"
}
url() { echo "http://127.0.0.1:${RPC[$1]}"; }
height() { rpc "$1" get_height '[]' | jq -r '.result // "ERR"'; }
hash_at() { rpc "$1" get_block "[$2]" | jq -r '.result.hash // "none"'; }
validator_at() { rpc "$1" get_block "[$2]" | jq -r '.result.validator // "none"'; }
bal() { rpc "$1" get_balance "[\"$2\"]" | jq -r '.result.balance // "ERR"'; }
nonce() { rpc "$1" get_balance "[\"$2\"]" | jq -r '.result.nonce // "ERR"'; }
heights() { for n in A B C; do printf '%s=%s ' "$n" "$(height $n)"; done; }
spread() {
  local hs=() h; for n in A B C; do h=$(height $n); [[ "$h" =~ ^[0-9]+$ ]] || { echo 9999; return; }; hs+=("$h"); done
  printf '%s\n' "${hs[@]}" | sort -n | awk 'NR==1{m=$1} {M=$1} END{print M-m}'
}
min_height() { for n in A B C; do height $n; done | sort -n | head -1; }
hashes_agree() {
  local a b c; a=$(hash_at A "$1"); b=$(hash_at B "$1"); c=$(hash_at C "$1")
  [ "$a" != none ] && [ "$a" = "$b" ] && [ "$b" = "$c" ]
}
same_on_all() { # same_on_all <fn> <addr> -> 0 if fn gives identical numeric value on A,B,C
  local a b c; a=$($1 A "$2"); b=$($1 B "$2"); c=$($1 C "$2")
  [[ "$a" =~ ^[0-9]+$ ]] && [ "$a" = "$b" ] && [ "$b" = "$c" ]
}
wait_until() { # wait_until <secs> <cmd...>
  local t=$1; shift; for _ in $(seq 1 "$t"); do "$@" && return 0; sleep 1; done; return 1
}
nonce_is() { [ "$(nonce "$1" "$2")" = "$3" ]; }

keygen() { # keygen <name> <mode> [card_pubkey]  -> sets ADDR_<name>, MLDSA_<name>, SECP_<name>
  local out; out=$("$BIN" keygen "$2" "$WORK/$1" ${3:-}) || { echo "keygen $1 failed: $out"; exit 2; }
  printf -v "ADDR_$1" '%s' "$(sed -n 's/^address=//p' <<<"$out")"
  printf -v "MLDSA_$1" '%s' "$(sed -n 's/^mldsa44_public_key=//p' <<<"$out")"
  printf -v "SECP_$1" '%s' "$(sed -n 's/^secp256k1_public_key=//p' <<<"$out")"
}
keygen founder mldsa44; keygen validator2 mldsa44; keygen unfunded mldsa44
keygen secp secp256k1; keygen dual dual
keygen cardsim secp256k1                       # stands in for the hardware card's secret
keygen card dual "$SECP_cardsim"               # imports ONLY the card public key
keygen alice mldsa44; keygen bob mldsa44       # private-domain participant signing keys
[ -f "$WORK/card/secp256k1.sk" ] && { echo "card account must not hold a secp secret"; exit 2; }
K1=$MLDSA_founder; K2=$MLDSA_validator2
echo "throwaway accounts (in $WORK, deleted on exit):"
for a in founder validator2 secp dual card; do v="ADDR_$a"; echo "  $a=${!v:0:16}…"; done

node_rpc_version() { # node_rpc_version <node>: health version, up to 5 tries 0.5 s apart ("?" if none)
  local v=""
  for _ in 1 2 3 4 5; do
    v=$(rpc "$1" health '[]' 2>/dev/null | jq -r '.result.version // empty' 2>/dev/null)
    [ -n "$v" ] && break
    sleep 0.5
  done
  echo "${v:-?}"
}
start_node() { # start_node <name> [producer_account_dir producer_mldsa_pubkey]
  local n=$1 dir=${2:-} addr=${3:-follower-$1}
  local env=(RUST_LOG=info METHALOX_PORT=${P2P[$n]} METHALOX_RPC_PORT=${RPC[$n]}
    METHALOX_STATE_FILE="$WORK/$n.chain_state.bin" METHALOX_PEER_KEY_FILE="$WORK/$n.peer.key"
    METHALOX_FOUNDER_ADDRESS="$K1" METHALOX_NODE_ADDRESS="$addr" METHALOX_HEARTBEAT_SECS=1
    METHALOX_PRIVATE_RPC_TOKEN="$PRIV_TOKEN" METHALOX_PRIVATE_DB_MASTER_KEY_HEX="$PRIV_MASTER"
    METHALOX_PRIVATE_DATA_DIR="$WORK/$n.private")
  [ -n "$dir" ] && env+=(METHALOX_ENABLE_EXPERIMENTAL_POS=1 METHALOX_VALIDATOR_SECRET_FILE="$dir/mldsa44.sk")
  [ "$n" != A ] && [ -n "${BOOT:-}" ] && env+=(METHALOX_BOOTNODE="$BOOT")
  # Optional per-node binary (METHALOX_BIN_A/B/C) for mixed-version runs; default $BIN.
  local bin_var="METHALOX_BIN_$n"; local nbin="${!bin_var:-$BIN}"
  (cd "$WORK" && exec env "${env[@]}" "$nbin" >>"$WORK/$n.log" 2>&1) &
  PID[$n]=$!
  for _ in $(seq 1 30); do
    if [ "$(height $n)" != ERR ]; then
      # Evidence for mixed-version runs: which binary each node runs and the version it reports.
      echo "== node $n: binary $nbin sha256=$(sha256sum "$nbin" | cut -c1-16) rpc_version=$(node_rpc_version $n) startup=[$(grep -o 'Methalox v[0-9][0-9.]*' "$WORK/$n.log" | tail -1)] pid=${PID[$n]}"
      return 0
    fi
    sleep 0.5
  done
  echo "node $n RPC did not come up"; return 1
}
stop_node() { kill "${PID[$1]}" 2>/dev/null; wait "${PID[$1]}" 2>/dev/null; unset "PID[$1]"; }

echo "== binary: $BIN ($(sha256sum "$BIN" | cut -c1-16))"
echo "== Phase 1: 3-node mesh, ${PHASE1_SECS}s, 1 producer =="
start_node A "$WORK/founder" "$K1" || exit 1
PEER_A=$(grep -m1 -o 'Local Peer ID: [A-Za-z0-9]*' "$WORK/A.log" | awk '{print $4}')
BOOT="/ip4/127.0.0.1/tcp/${P2P[A]}/p2p/$PEER_A"
start_node B || exit 1; start_node C || exit 1
rpc A health '[]' | jq -c '.result'
grep -h -o 'methalox-[a-z]*-v13-[0-9a-f]*' "$WORK/A.log" | sort -u | head -3 | sed 's/^/  topic: /'
"$BIN" loadgen "$(url A)" "$WORK/founder" 20 1 > "$WORK/loadgen.log" 2>&1 &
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
N1=$(nonce A "$ADDR_founder")
check phase1_txs_confirmed "$([ "$N1" = 20 ] && echo 0 || echo 1)" "founder (ML-DSA-44) nonce on A = $N1 (20 loadgen txs)"
check phase1_txs_replicated "$(ok same_on_all nonce "$ADDR_founder")" "founder nonce A/B/C = $(nonce A "$ADDR_founder")/$(nonce B "$ADDR_founder")/$(nonce C "$ADDR_founder")"

echo "== Phase 1b: transfers from every signing mode =="
FUND=1000000
for a in secp dual card; do
  v="ADDR_$a"; "$BIN" transfer "$(url A)" "$WORK/founder" "${!v}" $FUND || FAILS=$((FAILS+1))
  wait_until 30 nonce_is A "$ADDR_founder" $(( $(nonce A "$ADDR_founder") + 1 ))
done
wait_until 30 bash -c "[ \"\$(curl -s -m 5 -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"get_balance\",\"params\":[\"$ADDR_card\"]}' $(url C) | jq -r .result.balance)\" = $FUND ]"
for a in secp dual card; do v="ADDR_$a"; echo "  funded $a: A=$(bal A "${!v}") B=$(bal B "${!v}") C=$(bal C "${!v}")"; done
V2_BEFORE=$(bal A "$ADDR_validator2")
"$BIN" transfer "$(url A)" "$WORK/secp" "$ADDR_validator2" 1000; R_SECP=$?
"$BIN" transfer "$(url A)" "$WORK/dual" "$ADDR_validator2" 2000; R_DUAL=$?
PREP=$("$BIN" prepare-tx "$(url A)" "$WORK/card" "$ADDR_validator2" 3000 "$WORK/card_tx.hex")
DIGEST=$(sed -n 's/^secp256k1_digest=//p' <<<"$PREP")
CARD_SIG=$("$BIN" card-sign-test "$WORK/cardsim/secp256k1.sk" "$DIGEST")
"$BIN" submit-tx "$(url A)" "$WORK/card" "$WORK/card_tx.hex" "$CARD_SIG"; R_CARD=$?
echo "  card digest=${DIGEST:0:16}… card signature=${CARD_SIG:0:16}… (64-byte compact low-S)"
wait_until 40 nonce_is C "$ADDR_card" 1 && wait_until 20 nonce_is C "$ADDR_secp" 1 && wait_until 20 nonce_is C "$ADDR_dual" 1
for a in secp dual card; do
  v="ADDR_$a"; n=$(nonce A "${!v}")
  check "phase1b_${a}_confirmed" "$([ "$n" = 1 ] && echo 0 || echo 1)" "$a nonce on A = $n, balance A/B/C = $(bal A "${!v}")/$(bal B "${!v}")/$(bal C "${!v}")"
  check "phase1b_${a}_replicated" "$(ok same_on_all bal "${!v}")" "$a balance identical on A,B,C"
done
check phase1b_submits "$([ $R_SECP = 0 ] && [ $R_DUAL = 0 ] && [ $R_CARD = 0 ] && echo 0 || echo 1)" "secp=$R_SECP dual=$R_DUAL card=$R_CARD exit codes"
V2_GAIN=$(( $(bal C "$ADDR_validator2") - V2_BEFORE ))
check phase1b_recipient "$([ "$V2_GAIN" = 6000 ] && echo 0 || echo 1)" "validator2 received $V2_GAIN on C (expected 1000+2000+3000)"

echo "== Phase 1c: throughput (${TPUT_SECS:=30}s, ${TPUT_SENDERS:=64} parallel ML-DSA-44 senders on the 3-node mesh) =="
# Consensus allows one tx per sender per block, so the load is spread over TPUT_SENDERS accounts
# (64 = the per-block tx cap). Funding is a two-level tree so it takes ~15 block confirmations.
for i in $(seq 1 "$TPUT_SENDERS"); do "$BIN" keygen mldsa44 "$WORK/lg$i" | sed -n 's/^address=//p' > "$WORK/lg$i.addr"; done
LGA() { cat "$WORK/lg$1.addr"; }
send_confirmed() { # send_confirmed <from_dir> <from_addr> <to_addr> <amount>
  local n0; n0=$(nonce A "$2"); "$BIN" transfer "$(url A)" "$1" "$3" "$4" >/dev/null && wait_until 30 nonce_is A "$2" $((n0 + 1))
}
ROOTS=8; PER=$(( (TPUT_SENDERS - ROOTS + ROOTS - 1) / ROOTS ))
for r in $(seq 1 $ROOTS); do send_confirmed "$WORK/founder" "$ADDR_founder" "$(LGA $r)" 10000000; done
FUND_PIDS=()
for r in $(seq 1 $ROOTS); do
  ( for k in $(seq 1 $PER); do c=$(( ROOTS + (r-1)*PER + k )); [ $c -le "$TPUT_SENDERS" ] && send_confirmed "$WORK/lg$r" "$(LGA $r)" "$(LGA $c)" 1000000; done ) &
  FUND_PIDS+=($!)
done
for p in "${FUND_PIDS[@]}"; do wait "$p"; done
FUNDED=0; for i in $(seq 1 "$TPUT_SENDERS"); do [ "$(bal A "$(LGA $i)")" -gt 0 ] 2>/dev/null && FUNDED=$((FUNDED+1)); done
echo "  funded senders: $FUNDED/$TPUT_SENDERS"
declare -A LGN0; for i in $(seq 1 "$TPUT_SENDERS"); do LGN0[$i]=$(nonce A "$(LGA $i)"); done
TH0=$(height A); TT0=$(date +%s)
LOAD_PIDS=()
for i in $(seq 1 "$TPUT_SENDERS"); do
  "$BIN" loadgen "$(url A)" "$WORK/lg$i" 1000000 1 "$TPUT_SECS" > "$WORK/tput$i.log" 2>&1 &
  LOAD_PIDS+=($!)
done
for p in "${LOAD_PIDS[@]}"; do wait "$p"; done
TT1=$(date +%s); TH1=$(height A)
TACC=0; TREJ=0; TBYTES=0
for i in $(seq 1 "$TPUT_SENDERS"); do
  l=$(grep 'loadgen done' "$WORK/tput$i.log"); a=$(sed -n 's/.*submitted=\([0-9]*\).*/\1/p' <<<"$l"); r=$(sed -n 's/.*rejected=\([0-9]*\).*/\1/p' <<<"$l")
  b=$(sed -n 's/.*avg_tx_bytes=\([0-9]*\).*/\1/p' <<<"$l"); TACC=$((TACC + ${a:-0})); TREJ=$((TREJ + ${r:-0})); TBYTES=$((TBYTES + ${a:-0} * ${b:-0}))
done
REJ_REASONS=$(cat "$WORK"/tput*.log | grep -o '"message":"[^"]*"' | sed 's/expects [0-9]*/expects N/' | sort | uniq -c | tr '\n' ';')
echo "  accepted=$TACC rejected=$TREJ in $((TT1-TT0))s -> accepted_tps=$(python3 -c "print(round($TACC/max($TT1-$TT0,1),2))") avg_tx_bytes=$(( TACC ? TBYTES / TACC : 0 )) reject_reasons: ${REJ_REASONS:-none}"
all_drained() { local i; for i in $(seq 1 "$TPUT_SENDERS"); do nonce_is C "$(LGA $i)" $(( LGN0[$i] + $(sed -n 's/.*submitted=\([0-9]*\).*/\1/p' "$WORK/tput$i.log") )) || return 1; done; }
TD0=$(date +%s); wait_until 600 all_drained; DRAINED=$?; TD1=$(date +%s); TH2=$(height A)
python3 - "$TH0" "$TH2" "$(url A)" "$TT0" "$TT1" > "$WORK/tput_blocks.txt" <<'PY'
import json, sys, urllib.request
h0, h2, url, t0, t1 = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
def call(m, p):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=10))["result"]
rows = [call("get_block_size", [i]) for i in range(h0 + 1, h2 + 1)]
loaded = [r for r in rows if r["tx_count"] > 0]
win = [r for r in rows if t0 <= r["timestamp"] <= t1]
txs = sum(r["tx_count"] for r in loaded)
span = loaded[-1]["timestamp"] - loaded[0]["timestamp"] + 1 if loaded else 0
full = [r for r in loaded if r["tx_count"] == r["max_txs_per_block"]]
intervals = [b["timestamp"] - a["timestamp"] for a, b in zip(loaded, loaded[1:])]
print(f"window_blocks={len(win)} window_txs={sum(r['tx_count'] for r in win)} window_confirmed_tps={sum(r['tx_count'] for r in win) / max(t1 - t0, 1):.2f} | "
      f"run_blocks={len(loaded)} run_txs={txs} run_span={span}s sustained_confirmed_tps={txs / span if span else 0:.2f} | "
      f"avg_txs_per_block={txs / max(len(loaded), 1):.1f} full_blocks={len(full)} "
      f"avg_block_bytes={sum(r['bytes'] for r in loaded) // max(len(loaded), 1)} max_block_bytes={max((r['bytes'] for r in loaded), default=0)} "
      f"full_64tx_block_bytes={full[0]['bytes'] if full else 'n/a'} cap={rows[0]['max_txs_per_block'] if rows else '?'}tx/{rows[0]['max_block_bytes'] if rows else '?'}B "
      f"mean_block_interval={sum(intervals) / max(len(intervals), 1):.2f}s")
PY
echo "  $(cat "$WORK/tput_blocks.txt")"
echo "PHASE1C senders=$TPUT_SENDERS accepted=$TACC rejected=$TREJ drained_to_C=$([ $DRAINED = 0 ] && echo yes || echo no) drain_after_load=$((TD1-TD0))s heights=$(heights)"
check phase1c_all_accepted_confirmed "$([ $DRAINED = 0 ] && [ "$TACC" -gt 0 ] && echo 0 || echo 1)" "$TACC accepted txs all confirmed and replicated to C"
check phase1c_same_chain "$(ok hashes_agree $(( $(min_height) - 1 )))" "tip hash identical on A,B,C after load"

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
check phase2_mode_balances "$( { same_on_all bal "$ADDR_secp" && same_on_all bal "$ADDR_dual" && same_on_all bal "$ADDR_card"; } && echo 0 || echo 1)" "mode-account balances identical after restart"

echo "== Phase 3: invalid input rejection =="
R=$(rpc A submit_tx '[[1,2,3,4]]' | jq -r '.error.message // "ACCEPTED"')
check phase3_garbage_tx "$([ "$R" != ACCEPTED ] && echo 0 || echo 1)" "malformed bytes -> $R"
OUT=$("$BIN" transfer "$(url A)" "$WORK/unfunded" "$ADDR_founder" 1000 2>&1)
check phase3_unfunded "$(echo "$OUT" | grep -q rejected && echo 0 || echo 1)" "unfunded ML-DSA signer -> $(echo "$OUT" | tail -1 | cut -c1-120)"
"$BIN" prepare-tx "$(url A)" "$WORK/card" "$ADDR_founder" 10 "$WORK/card_tx2.hex" >/dev/null
OTHER_SIG=$("$BIN" card-sign-test "$WORK/secp/secp256k1.sk" "$DIGEST")
OUT=$("$BIN" submit-tx "$(url A)" "$WORK/card" "$WORK/card_tx2.hex" "$OTHER_SIG" 2>&1)
check phase3_wrong_card_sig "$(echo "$OUT" | grep -qiE 'invalid|rejected' && echo 0 || echo 1)" "dual card tx with another key's signature -> $(echo "$OUT" | tail -1 | cut -c1-120)"
OUT=$("$BIN" submit-tx "$(url A)" "$WORK/card" "$WORK/card_tx.hex" "$CARD_SIG" 2>&1)
check phase3_replay "$(echo "$OUT" | grep -q rejected && echo 0 || echo 1)" "replayed confirmed card tx -> $(echo "$OUT" | tail -1 | cut -c1-120)"
OUT=$("$BIN" stake "$(url A)" "$WORK/secp" 100 2>&1)
check phase3_secp_stake "$(echo "$OUT" | grep -q 'only ML-DSA-44' && echo 0 || echo 1)" "stake from secp256k1 account -> $(echo "$OUT" | tail -1 | cut -c1-120)"

echo "== Phase 3b: private-domain transfer anchored on the public chain =="
PR() { rpc A "$1" "$2"; }
"$BIN" kem-keygen "$WORK/alice/mlkem768.sk" > "$WORK/alice.kem" && "$BIN" kem-keygen "$WORK/bob/mlkem768.sk" > "$WORK/bob.kem"
KEM_A=$(sed -n 's/^mlkem768_public_key_hex=//p' "$WORK/alice.kem"); KEM_B=$(sed -n 's/^mlkem768_public_key_hex=//p' "$WORK/bob.kem")
D=bank-a
PR private_domain_open "[\"$PRIV_TOKEN\",\"$D\"]" | jq -c '.result.ok // .error'
PR private_domain_register_participant "[\"$PRIV_TOKEN\",\"$D\",\"alice\",\"$MLDSA_alice\",\"$KEM_A\",[\"AdministerDomain\",\"InitiateTransfer\",\"ReceiveTransfer\",\"ViewTransaction\"]]" | jq -c '.result.ok // .error'
PR private_domain_register_participant "[\"$PRIV_TOKEN\",\"$D\",\"bob\",\"$MLDSA_bob\",\"$KEM_B\",[\"ReceiveTransfer\",\"ViewTransaction\"]]" | jq -c '.result.ok // .error'
PR private_domain_set_initial_balance "[\"$PRIV_TOKEN\",\"$D\",\"alice\",\"alice\",\"USD\",1000]" | jq -c '.result.ok // .error'
PN=$(PR private_domain_next_nonce "[\"$PRIV_TOKEN\",\"$D\",\"alice\"]" | jq -r '.result // "ERR"')
echo "  alice next private nonce: $PN"
TS=$(date +%s)
PAYLOAD=$(PR private_domain_transfer_signing_payload "[\"$PRIV_TOKEN\",\"$D\",\"alice\",\"bob\",\"USD\",250,$PN,$TS,\"\",[]]" | jq -r .result.payload_hex)
PSIG=$("$BIN" private-sign "$WORK/alice/mldsa44.sk" "$PAYLOAD" 2>"$WORK/private-sign.log")
SIGARR=$(python3 -c 'import sys; print(list(bytes.fromhex(sys.argv[1])))' "$PSIG" | tr -d ' ')
REQ="{\"domain_id\":\"$D\",\"from\":\"alice\",\"to\":\"bob\",\"asset\":\"USD\",\"amount\":250,\"nonce\":$PN,\"timestamp\":$TS,\"memo\":\"\",\"disclosure_readers\":[],\"signature\":$SIGARR}"
SUB=$(PR private_domain_submit_transfer "[\"$PRIV_TOKEN\",\"$D\",$REQ,[]]")
TXID=$(jq -r '.result.transaction_id // "none"' <<<"$SUB")
echo "  submit: $(jq -c '{ok:.result.ok, zk:.result.zk_balance_proof_valid, mempool:.result.public_anchor_submitted_to_mempool, gossiped:.result.public_anchor_gossiped, anchor_nonce:.result.public_anchor_nonce, err:(.result.public_anchor_error // .error)}' <<<"$SUB") txid=${TXID:0:16}…"
anchored_on() { [ "$(rpc "$1" get_private_anchor_status "[\"$PRIV_TOKEN\",\"$D\",\"$TXID\"]" | jq -r .result.anchored)" = true ]; }
T0=$(date +%s); wait_until 60 anchored_on A; wait_until 30 anchored_on B; wait_until 30 anchored_on C; ANCHOR_SECS=$(( $(date +%s) - T0 ))
for n in A B C; do
  check "phase3b_anchor_seen_$n" "$(ok anchored_on $n)" "get_private_anchor_status anchored on $n (within ${ANCHOR_SECS}s of submit)"
done
HNOW=$(height B); ANCHOR_BLOCK=none; ANCHOR_TX=
for i in $(seq "$HNOW" -1 $((HNOW-40))); do
  t=$(rpc B get_block "[$i]" | jq -c '[.result.transactions[]? | select(.asset=="PRIVATE_ANCHOR") | {amount, from, pk_tag:.public_key[0], sig_tag:.signature[0], sig_len:(.signature|length)}][0] // empty')
  [ -n "$t" ] && { ANCHOR_BLOCK=$i; ANCHOR_TX=$t; break; }
done
echo "  anchor tx on B in block $ANCHOR_BLOCK: $ANCHOR_TX"
check phase3b_anchor_public_tx "$(jq -e --arg a "$ADDR_founder" '.amount==0 and .from==$a and .pk_tag==1 and .sig_tag==1 and .sig_len==2421' <<<"${ANCHOR_TX:-null}" >/dev/null && echo 0 || echo 1)" "zero-amount ML-DSA-44 anchor from the node account, block $ANCHOR_BLOCK"
BA=$(PR private_domain_balance "[\"$PRIV_TOKEN\",\"$D\",\"alice\",\"USD\"]" | jq -c '.result'); BB=$(PR private_domain_balance "[\"$PRIV_TOKEN\",\"$D\",\"bob\",\"USD\"]" | jq -c '.result')
echo "  private balances on A: alice=$BA bob=$BB"
NOTB=$(rpc B private_domain_balance "[\"$PRIV_TOKEN\",\"$D\",\"bob\",\"USD\"]" | jq -r '.error.message // "VISIBLE"')
check phase3b_private_stays_private "$([ "$NOTB" != VISIBLE ] && echo 0 || echo 1)" "follower B has no private ledger for $D -> $NOTB"

echo "== Phase 4: two producers =="
"$BIN" transfer "$(url A)" "$WORK/founder" "$ADDR_validator2" 20000000
for _ in $(seq 1 30); do b=$(bal A "$ADDR_validator2"); [ "$b" -ge 20000000 ] 2>/dev/null && break; sleep 1; done
echo "validator2 balance on A: $b"
"$BIN" stake "$(url A)" "$WORK/validator2" 10000000
for _ in $(seq 1 30); do st=$(rpc A get_balance "[\"$ADDR_validator2\"]" | jq -r .result.staked); [ "$st" -ge 10000000 ] 2>/dev/null && break; sleep 1; done
rpc A get_status '[]' | jq -c '.result'
check phase4_stake_registered "$([ "${st:-0}" -ge 10000000 ] 2>/dev/null && echo 0 || echo 1)" "validator2 staked=$st on A"
sleep 3
H4START=$(height A)
stop_node B; start_node B "$WORK/validator2" "$K2" || exit 1
echo "B restarted as producer with validator2 at A-height $H4START"
T0=$(date +%s); MAXSPREAD=0; SAMPLES=0
while [ $(( $(date +%s) - T0 )) -lt "$PHASE4_SECS" ]; do
  sleep 5; s=$(spread); SAMPLES=$((SAMPLES+1)); [ "$s" -gt "$MAXSPREAD" ] && MAXSPREAD=$s
  echo "t=$(( $(date +%s) - T0 ))s $(heights) spread=$s"
done
FINAL4=$(heights)
sleep 12
H=$(min_height); HEND=$((H-2))
AGREE=0; DIS=0; V1=0; V2=0
for i in $(seq $((H4START+1)) $HEND); do
  if hashes_agree "$i"; then AGREE=$((AGREE+1)); else DIS=$((DIS+1)); fi
  v=$(validator_at A "$i"); [ "$v" = "$ADDR_founder" ] && V1=$((V1+1)); [ "$v" = "$ADDR_validator2" ] && V2=$((V2+1))
done
echo "PHASE4_FINAL $FINAL4 samples=$SAMPLES max_spread=$MAXSPREAD settled: $(heights)"
echo "PHASE4 blocks $((H4START+1))..$HEND: agree=$AGREE disagree=$DIS by_founder=$V1 by_validator2=$V2"
REORGS=$(cat "$WORK"/A.log "$WORK"/B.log "$WORK"/C.log | grep -ciE 'reorg|switch(ed|ing) to')
SIDE=$(cat "$WORK"/A.log "$WORK"/B.log "$WORK"/C.log | grep -c 'side store')
echo "PHASE4 log counts: reorg/switch lines=$REORGS side-store lines=$SIDE"
echo "PHASE4 block intervals (A, canonical ${H4START}..$HEND): $(for i in $(seq "$H4START" "$HEND"); do rpc A get_block "[$i]" | jq -r .result.timestamp; done | awk 'NR>1{d=$1-p; s+=d; if(d>m)m=d; n++} {p=$1} END{if(n) printf "mean=%.1fs max=%ds over %d blocks", s/n, m, n}')"
check phase4_both_produce "$([ "$V1" -gt 0 ] && [ "$V2" -gt 0 ] && echo 0 || echo 1)" "founder=$V1 validator2=$V2 canonical blocks"
check phase4_no_permanent_fork "$([ "$DIS" = 0 ] && [ "$AGREE" -gt 0 ] && echo 0 || echo 1)" "$AGREE heights identical on A,B,C, $DIS differ"
check phase4_lockstep "$([ "$MAXSPREAD" -le 3 ] && echo 0 || echo 1)" "max spread $MAXSPREAD across $SAMPLES samples"

# Optional: record node A's canonical chain (public blocks + founder PUBLIC key only) for replay tests.
if [ -n "${MULTINODE_RECORD_OUT:-}" ]; then
  HREC=$(height A)
  { printf '{"founder_pubkey":"%s","height":%s,"blocks":[' "$K1" "$HREC"
    for i in $(seq 0 "$HREC"); do [ "$i" -gt 0 ] && printf ','; rpc A get_block "[$i]" | jq -c .result; done
    printf ']}\n'; } > "$MULTINODE_RECORD_OUT"
  echo "recorded chain 0..$HREC from A to $MULTINODE_RECORD_OUT"
fi
echo "== SUMMARY: $FAILS failed checks =="
exit $FAILS
