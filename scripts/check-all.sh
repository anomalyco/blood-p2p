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

echo "==> external .Git consumer check (p2p_endpoint)"
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  EXT_TMP="$(mktemp -d "${TMPDIR:-/tmp}/p2p-ext-check.XXXXXX")"
  trap 'rm -rf "$EXT_TMP"' EXIT
  EXT_REV="$(git rev-parse HEAD)"
  EXT_TC="$(sed -n 's/^[[:space:]]*toolchain:[[:space:]]*"\([^"]*\)".*/\1/p' workspace.blood | head -n 1)"
  # shellcheck disable=SC1091
  source "$ROOT/scripts/blood-rev"
  mkdir -p "$EXT_TMP/ws/pkg/consumer" "$EXT_TMP/db"
  chmod 700 "$EXT_TMP/db"
  cat > "$EXT_TMP/ws/workspace.blood" <<EOF
Workspace {
    toolchain: "$EXT_TC"
    members: ["pkg/consumer"]
    default: ["pkg/consumer"]
    grants: [
        Grant { via: ["p2p_conn", "p2p_dtls"], source: .Git { url: "file://$ROOT", path: "pkg/p2p_dtls" }, caps: [.Fs] }
        Grant { via: ["p2p_conn", "p2p_sctp"], source: .Git { url: "file://$ROOT", path: "pkg/p2p_sctp" }, caps: [.Fs] }
        Grant { via: ["p2p_core", "tls"], source: .Blood, caps: [.Fs] }
    ]
}
EOF
  cat > "$EXT_TMP/ws/pkg/consumer/package.blood" <<EOF
Package {
    name: "consumer"
    caps: [.Fs, .Random, .Clock, .Net]
    ffi: Ffi { symbols: [] }
    deps: [
        Dep { name: "crypto", source: .Git { url: "https://github.com/${BLOOD_REPO}.git", rev: "$BLOOD_CRYPTO_REV", path: "pkg/crypto" }, caps: [] }
        Dep { name: "dtls", source: .Git { url: "https://github.com/${BLOOD_REPO}.git", rev: "$BLOOD_CRYPTO_REV", path: "pkg/dtls" }, caps: [] }
        Dep { name: "p2p_core", source: .Git { url: "file://$ROOT", rev: "$EXT_REV", path: "pkg/p2p_core" }, caps: [.Fs] }
        Dep { name: "p2p_conn", source: .Git { url: "file://$ROOT", rev: "$EXT_REV", path: "pkg/p2p_conn" }, caps: [.Fs] }
        Dep { name: "p2p_ice", source: .Git { url: "file://$ROOT", rev: "$EXT_REV", path: "pkg/p2p_ice" }, caps: [.Fs] }
        Dep { name: "p2p_stun", source: .Git { url: "file://$ROOT", rev: "$EXT_REV", path: "pkg/p2p_stun" }, caps: [.Fs] }
        Dep { name: "p2p_relay", source: .Git { url: "file://$ROOT", rev: "$EXT_REV", path: "pkg/p2p_relay" }, caps: [.Fs] }
        Dep { name: "p2p_endpoint", source: .Git { url: "file://$ROOT", rev: "$EXT_REV", path: "pkg/p2p_endpoint" }, allow_ffi: true, caps: [.Fs, .Random, .Clock, .Net] }
    ]
}
EOF
  cat > "$EXT_TMP/ws/pkg/consumer/main.blood" <<'EOF'
namespace consumer
pub fn tune(ep: p2p_endpoint.Endpoint) needs { std.os.Libc } {
    p2p_endpoint.me_tune_udp(ep)
}
EOF
  (
    cd "$EXT_TMP/ws"
    BLOOD_PKG_ALLOW_LOCAL=1 "$BLOOD" --no-color pkg update
    BLOOD_PKG_ALLOW_LOCAL=1 "$BLOOD" --no-color --frozen --db "$EXT_TMP/db" check --all-errors .
    BLOOD_PKG_ALLOW_LOCAL=1 "$BLOOD" --no-color --frozen --db "$EXT_TMP/db" lint .
  )
  rm -rf "$EXT_TMP"
  trap - EXIT
fi

echo "==> all checks passed"
