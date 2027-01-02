#!/usr/bin/env bash
# Native Linux (glibc) client release, run from the workspace root.
set -euo pipefail
out="${1:-.build}"
so="$out/libblood_p2p.so"
mkdir -p "$out"

# Blood v0.0.28 rejects -Wl,-z,nodelete in package ld_flags and has no
# build flag for it. Scope the compiler override to this one build.
P2P_CLANG="${BLOOD_CC:-clang}" BLOOD_CC="$PWD/scripts/clang-nodelete" \
  blood --no-color build p2p_ffi.main --emit cdylib --release \
    --emit-header "$out/blood_p2p.h" -o "$so"

# Thread cleanup can still call into the image after blood_thread_leave.
# Keep it mapped until process exit even when the host drops its last handle.
if ! LC_ALL=C readelf -d "$so" | grep -E '\(FLAGS_1\).*\bNODELETE\b'; then
  echo "missing DF_1_NODELETE in $so" >&2
  exit 1
fi

ulimit -c 0
test_bin="$(mktemp "$out/test-unload.XXXXXX")"
trap 'rm -f "$test_bin"' EXIT
"${BLOOD_CC:-clang}" -std=c11 -Wall -Wextra -Werror -pthread -I"$out" \
  scripts/test-unload.c -ldl -o "$test_bin"
timeout 15 "$test_bin" "$so"
