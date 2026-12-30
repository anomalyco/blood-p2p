#!/usr/bin/env bash
# Emits one `blood.app-bench/1` JSONL row for anomalyco/blood-p2p covering cold check,
# cold lint, release build, peak RSS, artifact sizes, deterministic 100-seed chaos
# runtime, and live 8 MiB encrypted direct loopback throughput (p2p-peer control).
#
# Usage: bash scripts/bench.sh [--out path/to/out.jsonl] [--wasm-opt 2|3]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BLOOD="${BLOOD:-blood}"
OUT=""
WASM_OPT="${WASM_OPT:-3}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --wasm-opt) WASM_OPT="$2"; shift 2 ;;
    *) echo "usage: $0 [--out FILE] [--wasm-opt N]" >&2; exit 2 ;;
  esac
done

cd "$ROOT"
# shellcheck disable=SC1091
source scripts/blood-rev

WORK="$(mktemp -d "${TMPDIR:-/tmp}/p2p-bench.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
CORES="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 0)"
HOST_PROFILE="${OS}-${ARCH}-${CORES}c"
TARGET="${OS}-${ARCH}"
REV="$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
BVER_RAW="$("$BLOOD" --version 2>/dev/null | head -n 1 || echo "")"
BIMAGE="$(printf '%s' "$BVER_RAW" | grep -oE '#[0-9a-f]{6,16}' | head -n 1 || echo unknown)"
BVER="${BLOOD_VERSION_OVERRIDE:-$BLOOD_TAG}"
LOAD1="$(python3 -c 'import os; print(f"{os.getloadavg()[0]:.2f}")' 2>/dev/null || echo "")"

PKGS="pkg/p2p_core pkg/p2p_stun pkg/p2p_dtls pkg/p2p_sctp pkg/p2p_ice pkg/p2p_relay pkg/p2p_conn pkg/p2p_verify pkg/p2p_io pkg/p2p_ffi_core pkg/p2p_ffi pkg/p2p_ffi_wasm"

time_ms() {
  python3 -c 'import subprocess, sys, time
t0 = time.perf_counter()
r = subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
dt = (time.perf_counter() - t0) * 1000.0
if r.returncode != 0:
    sys.exit(r.returncode)
print(f"{dt:.1f}")' "$@"
}

# 1. Cold check + peak RSS
CHECK_MS="$(time_ms "$BLOOD" --db "$WORK/db-chk" --no-color check --all-errors)"
rm -rf "$WORK/db-chk"

# 2. Cold lint (all 10 packages)
LINT_MS="$(time_ms "$BLOOD" --db "$WORK/db-lnt" --no-color lint $PKGS)"
rm -rf "$WORK/db-lnt"

# 3. Release build p2p-peer (with peak RSS via /usr/bin/time when available)
BUILD_MS="$(time_ms "$BLOOD" --db "$WORK/db-bld" --no-color build p2p_io.main --release -o "$WORK/p2p-peer")"
PEAK_RSS="null"
if [[ -x /usr/bin/time ]]; then
  if [[ "$OS" == "darwin" ]]; then
    RSS_VAL="$(/usr/bin/time -l "$BLOOD" --db "$WORK/db-rss" --no-color build p2p_io.main --release -o "$WORK/p2p-peer-rss" 2>&1 | awk '/maximum resident set size/{print $1}' | tail -n 1 || true)"
  else
    RSS_KB="$(/usr/bin/time -v "$BLOOD" --db "$WORK/db-rss" --no-color build p2p_io.main --release -o "$WORK/p2p-peer-rss" 2>&1 | awk '/Maximum resident set size/{print $NF}' | tail -n 1 || true)"
    RSS_VAL="$( [[ -n "$RSS_KB" ]] && echo $((RSS_KB * 1024)) || true )"
  fi
  if [[ "$RSS_VAL" =~ ^[0-9]+$ ]]; then PEAK_RSS="$RSS_VAL"; fi
  rm -rf "$WORK/db-rss" "$WORK/p2p-peer-rss"
fi
cp "$WORK/p2p-peer" "$WORK/p2p-peer-stripped"
strip "$WORK/p2p-peer-stripped" 2>/dev/null || true
BIN_BYTES="$(wc -c < "$WORK/p2p-peer-stripped" | tr -d ' ')"

# 4. WASM32 cdylib release size (when wasm-ld is available)
WASM_BYTES="null"
if command -v wasm-ld >/dev/null 2>&1 || [[ -n "${BLOOD_WASM_LD:-}" ]]; then
  if BLOOD_CC="${BLOOD_WASM_CC:-${BLOOD_CC:-}}" "$BLOOD" --db "$WORK/db-bld" --no-color build p2p_ffi_wasm.main --target wasm32-unknown-unknown --cdylib --release --opt "$WASM_OPT" -o "$WORK/blood_p2p.wasm" >/dev/null 2>&1; then
    WASM_BYTES="$(wc -c < "$WORK/blood_p2p.wasm" | tr -d ' ')"
  fi
fi

# 5. iOS arm64 staticlib size (macOS only)
IOS_BYTES="null"
if [[ "$OS" == "darwin" && "$ARCH" == "arm64" ]]; then
  if "$BLOOD" --db "$WORK/db-bld" --no-color build p2p_ffi.main --staticlib --release --target ios-arm64 --rt-prefix blood_p2p -o "$WORK/libblood_p2p_ios.a" >/dev/null 2>&1; then
    IOS_BYTES="$(wc -c < "$WORK/libblood_p2p_ios.a" | tr -d ' ')"
  fi
fi

# 6. Deterministic 100-seed chaos sweep (--release)
CHAOS_MS="$(time_ms "$BLOOD" --db "$WORK/db-bld" --no-color test --release --seeds 0:100 'p2p_verify.mv_tape_swarm_chaos')"

# 7. Live 8 MiB encrypted direct loopback throughput (256 x 32 KiB, median of 3 runs)
THROUGHPUT_MIB_S="$(python3 - "$WORK/p2p-peer" <<'PY'
import queue, statistics, subprocess, sys, threading, time
BIN = sys.argv[1]
def sp(args):
    p = subprocess.Popen([BIN, "control"] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    q = queue.Queue()
    def rd():
        for l in p.stdout:
            q.put(l.rstrip("\n"))
    threading.Thread(target=rd, daemon=True).start()
    return p, q
def wp(q, pref, t=15):
    end = time.monotonic() + t
    while time.monotonic() < end:
        try:
            l = q.get(timeout=0.1)
            if l.startswith(pref): return l
        except queue.Empty: pass
    raise TimeoutError(pref)
pa, qa = sp(["--role","offer","--bind","127.0.0.1:0","--seed","11"*32,"--remote-pub","a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0","--quiet-rx","--timeout","45"])
pb, qb = sp(["--role","answer","--bind","127.0.0.1:0","--seed","22"*32,"--remote-pub","d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737","--quiet-rx","--timeout","45"])
try:
    pb.stdin.write(wp(qa, "SDP ") + "\n"); pb.stdin.flush()
    pa.stdin.write(wp(qb, "SDP ") + "\n"); pa.stdin.flush()
    for p in (pa, pb):
        p.stdin.write("CAND a=end-of-candidates\n"); p.stdin.flush()
    wp(qa, "CONNECTED "); wp(qb, "CONNECTED ")
    samples = []
    for _ in range(3):
        pa.stdin.write("BENCH 256 32768\n"); pa.stdin.flush()
        parts = wp(qa, "BENCH_DONE ", 25).split()
        total_b = int(parts[1])
        mbps_x100 = int(parts[3])
        # Convert decimal MB/s * 100 to MiB/s
        samples.append((mbps_x100 / 100.0) * (1_000_000.0 / 1_048_576.0))
    print(f"{statistics.median(samples):.2f}")
finally:
    pa.kill(); pb.kill()
PY
)"

ROW="$(python3 - <<PY
import json
ios = None if "${IOS_BYTES}" == "null" else int("${IOS_BYTES}")
metrics = {
    "chaos_100_seeds_ms": {"value": float("${CHAOS_MS}"), "unit": "ms", "lower_is_better": True},
    "direct_8mib_throughput_mib_s": {"value": float("${THROUGHPUT_MIB_S}"), "unit": "MiB/s", "lower_is_better": False},
}
if ios is not None:
    metrics["ios_arm64_staticlib_bytes"] = {"value": ios, "unit": "bytes", "lower_is_better": True}
row = {
    "schema_version": 1,
    "v": "blood.app-bench/1",
    "repo": "anomalyco/blood-p2p",
    "rev": "${REV}",
    "at": "${AT}",
    "blood_version": "${BVER}",
    "blood_rev": "${BLOOD_REV:0:12}",
    "blood_image": "${BIMAGE}",
    "target": "${TARGET}",
    "host_profile": "${HOST_PROFILE}",
    "opt": 3,
    "lto": "thin",
    "flags": ["--release", f"--wasm-opt=${WASM_OPT}"],
    "binary_bytes": int("${BIN_BYTES}"),
    "wasm_bytes": None if "${WASM_BYTES}" == "null" else int("${WASM_BYTES}"),
    "compile": {
        "check_cold_ms": float("${CHECK_MS}"),
        "lint_cold_ms": float("${LINT_MS}"),
        "build_release_ms": float("${BUILD_MS}"),
        "peak_rss_bytes": None if "${PEAK_RSS}" == "null" else int("${PEAK_RSS}"),
    },
    "metrics": metrics,
}
if "${LOAD1}":
    row["host_load_1m"] = float("${LOAD1}")
print(json.dumps(row, separators=(",", ":")))
PY
)"

echo "$ROW"
if [[ -n "$OUT" ]]; then
  mkdir -p "$(dirname "$OUT")"
  echo "$ROW" >> "$OUT"
fi