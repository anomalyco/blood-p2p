#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BLOOD="${BLOOD:-blood}"
cd "$ROOT"

CORE_PKGS=(pkg/p2p_core pkg/p2p_stun pkg/p2p_dtls pkg/p2p_sctp pkg/p2p_ice pkg/p2p_relay pkg/p2p_conn pkg/p2p_pair)

echo "==> check --all-errors"
"$BLOOD" --no-color check --all-errors

echo "==> lint (core + verify/io/ffi/relay_srv)"
for p in "${CORE_PKGS[@]}" pkg/p2p_verify pkg/p2p_io pkg/p2p_endpoint pkg/p2p_probe pkg/p2p_ffi_core pkg/p2p_ffi pkg/p2p_ffi_wasm pkg/p2p_relay_srv; do
  if [[ -f "$p/package.blood" ]]; then
    "$BLOOD" --no-color lint "$p"
  fi
done

echo "==> test (native, scrubbed, uncached)"
for p in "${CORE_PKGS[@]}" pkg/p2p_verify pkg/p2p_io pkg/p2p_endpoint pkg/p2p_probe pkg/p2p_ffi pkg/p2p_relay_srv; do
  if [[ -f "$p/package.blood" ]]; then
    echo "--- $p ---"
    BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 "$BLOOD" --no-color test --engine native --timeout 120 "$p"
  fi
done

echo "==> hygiene grep (zero unsafe/@intrinsic/std.rt/str.clear/Fs in core)"
if grep -RIn --include='*.blood' -w 'unsafe' "${CORE_PKGS[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//'; then
  echo "error: forbidden unsafe in core" >&2; exit 1
fi
if grep -RIn --include='*.blood' -E '@intrinsic|std\.rt\.|str\.clear|std\.sys\.Fs|std\.sys\.TlsRoots|TrustStore' "${CORE_PKGS[@]}" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//'; then
  echo "error: forbidden intrinsic/std.rt/str.clear/Fs/TlsRoots in core" >&2; exit 1
fi
# Core packages declare caps: [.Fs] solely because Blood's pkg/tls widens
# std.sys.TlsRoots from .Fs; forbid FFI, non-empty test_caps, and any other cap.
if grep -RIn --include='package.blood' -E 'allow_ffi|^[[:space:]]*ffi:|test_caps: \[[^]]+\]' "${CORE_PKGS[@]}"; then
  echo "error: core package must have test_caps: [] and zero FFI" >&2; exit 1
fi
if grep -RIn --include='package.blood' -E 'caps: \[[^]]*\]' "${CORE_PKGS[@]}" | grep -vE 'caps: \[\]|caps: \[\.Fs\]'; then
  echo "error: core package may only carry .Fs (propagated from pkg/tls)" >&2; exit 1
fi

echo "==> all checks passed"
