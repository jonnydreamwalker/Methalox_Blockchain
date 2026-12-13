#!/usr/bin/env bash
# Run every cargo-fuzz target for FUZZ_SECS seconds (default 15). Needs the nightly toolchain and cargo-fuzz.
# Crashes are saved under fuzz/artifacts/<target>/ and fail the run.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SECS="${FUZZ_SECS:-15}"
export CARGO_TARGET_DIR="${FUZZ_TARGET_DIR:-/workspace/methalox-workspace-fuzz-target}"
cd "$ROOT/fuzz" || exit 2
# Put the nightly toolchain first so cargo-fuzz's cargo and rustc are nightly (needs -Zsanitizer).
NIGHTLY_BIN="$(rustup run nightly rustc --print sysroot)/bin"
export PATH="$NIGHTLY_BIN:$HOME/.cargo/bin:$PATH"
unset RUSTC RUSTDOC
# libfuzzer-sys compiles C++; use g++ if no generic c++ is installed.
if ! command -v c++ >/dev/null 2>&1; then export CXX="${CXX:-$(command -v g++ || command -v g++-14)}"; fi
FAILS=0
for t in $(cargo fuzz list); do
  echo "== fuzz $t ($SECS s)"
  if cargo fuzz run "$t" -- -max_total_time="$SECS" -rss_limit_mb=2048 >"/tmp/methalox-fuzz-$t.log" 2>&1; then
    echo "PASS fuzz $t — $(grep -Eo 'Done [0-9]+ runs' "/tmp/methalox-fuzz-$t.log" | tail -1)"
  else
    echo "FAIL fuzz $t — see /tmp/methalox-fuzz-$t.log"; tail -20 "/tmp/methalox-fuzz-$t.log"; FAILS=$((FAILS+1))
  fi
done
exit $FAILS
