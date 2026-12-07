#!/usr/bin/env bash
# Methalox v11.2 2-node simulation (signed blocks)
# Requires: cargo-built target/release/methalox_end_game
# Usage:
#   ./sim_2node.sh
#   HEAD_START=15 RUN_SECS=40 ./sim_2node.sh
#   RESTART_B=1 ./sim_2node.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
BIN="${BIN:-$ROOT/target/release/methalox_end_game}"
if [[ ! -x "$BIN" ]]; then
  echo "Building release binary..."
  (cd "$ROOT" && cargo build --release)
  BIN="$ROOT/target/release/methalox_end_game"
fi

HEAD_START="${HEAD_START:-30}"
RESTART_B="${RESTART_B:-0}"
RUN_SECS="${RUN_SECS:-45}"
WORKDIR="${WORKDIR:-/tmp/methalox_sim_$$}"
# Fast heartbeat for catch-up tests (prod default is 20s)
HEARTBEAT="${METHALOX_HEARTBEAT_SECS:-1}"
export METHALOX_HEARTBEAT_SECS="$HEARTBEAT"
mkdir -p "$WORKDIR/a" "$WORKDIR/b"

# Fresh research founder key for this sim (v11 chain)
KEY="$WORKDIR/founder.sk"
OUT=$("$BIN" keygen "$KEY")
FOUNDER=$(echo "$OUT" | sed -n 's/^address=//p' | head -1)
if [[ -z "$FOUNDER" ]]; then
  echo "keygen failed:"; echo "$OUT"; exit 1
fi
echo "Sim founder=$FOUNDER"
echo "KEY=$KEY"

cleanup() {
  [[ -n "${PID_A:-}" ]] && kill "$PID_A" 2>/dev/null || true
  [[ -n "${PID_B:-}" ]] && kill "$PID_B" 2>/dev/null || true
}
trap cleanup EXIT

rpc_height() {
  python3 -c "import json,urllib.request;b=json.dumps({'jsonrpc':'2.0','id':1,'method':'get_height','params':[]}).encode();r=urllib.request.Request('http://127.0.0.1:$1',data=b,headers={'Content-Type':'application/json'});print(json.loads(urllib.request.urlopen(r,timeout=2).read())['result'])" 2>/dev/null || echo err
}

echo "WORKDIR=$WORKDIR HEAD_START=$HEAD_START"
# Node A = founder producer
METHALOX_NODE_ADDRESS="$FOUNDER" \
METHALOX_FOUNDER_ADDRESS="$FOUNDER" \
METHALOX_VALIDATOR_SECRET_FILE="$KEY" \
METHALOX_STATE_FILE="$WORKDIR/a/s.bin" \
METHALOX_PEER_KEY_FILE="$WORKDIR/a/peer.key" \
METHALOX_PORT=14001 METHALOX_RPC_PORT=19933 RUST_LOG=info \
"$BIN" >"$WORKDIR/a.log" 2>&1 &
PID_A=$!
sleep 2
PEER_A=$(grep -oP 'Local Peer ID: \K[^ ]+' "$WORKDIR/a.log" | head -1)
echo "A peer=$PEER_A"
if [[ -z "$PEER_A" ]]; then
  echo "A failed to start:"; tail -50 "$WORKDIR/a.log"; exit 1
fi

if [[ "$HEAD_START" -gt 0 ]]; then
  echo "Letting A mine for ${HEAD_START}s before B joins..."
  sleep "$HEAD_START"
fi

# Node B = follower (no validator key)
METHALOX_NODE_ADDRESS=follower_b \
METHALOX_FOUNDER_ADDRESS="$FOUNDER" \
METHALOX_STATE_FILE="$WORKDIR/b/s.bin" \
METHALOX_PEER_KEY_FILE="$WORKDIR/b/peer.key" \
METHALOX_PORT=14002 METHALOX_RPC_PORT=19934 \
METHALOX_BOOTNODE="/ip4/127.0.0.1/tcp/14001/p2p/$PEER_A" \
RUST_LOG=info \
"$BIN" >"$WORKDIR/b.log" 2>&1 &
PID_B=$!

END=$((SECONDS + RUN_SECS))
while (( SECONDS < END )); do
  HA=$(rpc_height 19933)
  HB=$(rpc_height 19934)
  echo "t+${SECONDS}s  A=$HA  B=$HB"
  if [[ "$RESTART_B" == "1" && -z "${DID_RESTART:-}" && SECONDS -ge $((HEAD_START + 15)) ]]; then
    echo "Restarting B..."
    kill "$PID_B" 2>/dev/null || true
    sleep 1
    METHALOX_NODE_ADDRESS=follower_b \
    METHALOX_FOUNDER_ADDRESS="$FOUNDER" \
    METHALOX_STATE_FILE="$WORKDIR/b/s.bin" \
    METHALOX_PEER_KEY_FILE="$WORKDIR/b/peer.key" \
    METHALOX_PORT=14002 METHALOX_RPC_PORT=19934 \
    METHALOX_BOOTNODE="/ip4/127.0.0.1/tcp/14001/p2p/$PEER_A" \
    RUST_LOG=info \
    "$BIN" >"$WORKDIR/b.log" 2>&1 &
    PID_B=$!
    DID_RESTART=1
  fi
  sleep 5
done

HA=$(rpc_height 19933)
HB=$(rpc_height 19934)
echo "FINAL A=$HA B=$HB"
ACC=$(grep -c 'Accepted incoming block' "$WORKDIR/b.log" || true)
echo "Accepted on B: $ACC"
python3 - << PY
ha, hb = "$HA", "$HB"
try:
  a, b = int(ha), int(hb)
except Exception:
  raise SystemExit("FAIL: bad heights")
if abs(a-b) <= 3 and a > 0 and b > 0:
  print("PASS: heights within 3")
else:
  print("FAIL: heights diverge or zero"); raise SystemExit(1)
PY
