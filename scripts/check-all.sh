#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BLOOD="${BLOOD:-blood}"
cd "$ROOT"

CORE_PKGS=(pkg/mesh_core pkg/mesh_stun pkg/mesh_dtls pkg/mesh_sctp pkg/mesh_ice pkg/mesh_relay pkg/mesh_conn)

echo "==> check --all-errors"
"$BLOOD" --no-color check --all-errors

echo "==> lint (core + optional verify/io/ffi)"
for p in "${CORE_PKGS[@]}" pkg/mesh_verify pkg/mesh_io pkg/mesh_ffi pkg/mesh_relay_srv; do
  if [[ -f "$p/package.blood" ]]; then
    "$BLOOD" --no-color lint "$p"
  fi
done

echo "==> test (native, scrubbed, uncached)"
for p in "${CORE_PKGS[@]}" pkg/mesh_verify pkg/mesh_io pkg/mesh_ffi pkg/mesh_relay_srv; do
  if [[ -f "$p/package.blood" ]]; then
    echo "--- $p ---"
    BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 "$BLOOD" --no-color test --engine native "$p"
  fi
done

echo "==> hygiene grep (zero unsafe/@intrinsic/std.rt/str.clear in core)"
if grep -RIn --include='*.blood' -w 'unsafe' "${CORE_PKGS[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//'; then
  echo "error: forbidden unsafe in core" >&2; exit 1
fi
if grep -RIn --include='*.blood' -E '@intrinsic|std\.rt\.|str\.clear' "${CORE_PKGS[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//'; then
  echo "error: forbidden intrinsic/std.rt/str.clear in core" >&2; exit 1
fi
if grep -RIn --include='package.blood' -E 'allow_ffi|^[[:space:]]*ffi:|caps: \[[^]]+\]' "${CORE_PKGS[@]}"; then
  echo "error: core package must be caps: [] with zero FFI" >&2; exit 1
fi

echo "==> all checks passed"