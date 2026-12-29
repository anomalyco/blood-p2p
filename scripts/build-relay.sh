#!/usr/bin/env bash
# Builds the release mesh-relay binary and enforces a maximum required glibc
# version so binaries built on newer-glibc hosts (e.g. Arch, Ubuntu 26.04) are
# rejected before Thermite uploads them to Inferno (Debian 13, glibc 2.41).
set -euo pipefail

OUT="${1:-./out/mesh-relay}"
MAX_GLIBC="${MAX_GLIBC:-2.41}"
BLOOD="${BLOOD:-blood}"

mkdir -p "$(dirname "$OUT")"
"$BLOOD" --no-color build mesh_relay_srv.main --release -o "$OUT"

if [[ "$(uname -s)" == "Linux" ]]; then
  if ! command -v objdump >/dev/null 2>&1; then
    echo "error: objdump is required to verify glibc version of $OUT" >&2
    rm -f "$OUT"
    exit 1
  fi
  max_found="$(
    objdump -T "$OUT" 2>/dev/null \
      | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' \
      | sed 's/^GLIBC_//' \
      | sort -Vu \
      | tail -n 1 || true
  )"
  if [[ -n "$max_found" ]]; then
    highest="$(printf '%s\n%s\n' "$MAX_GLIBC" "$max_found" | sort -V | tail -n 1)"
    if [[ "$highest" != "$MAX_GLIBC" ]]; then
      echo "error: $OUT requires GLIBC_${max_found}, exceeding MAX_GLIBC=${MAX_GLIBC} (Inferno runs Debian 13 / glibc 2.41)" >&2
      objdump -T "$OUT" | grep -E "GLIBC_${max_found}\b" >&2 || true
      rm -f "$OUT"
      exit 1
    fi
    echo "glibc check ok: max GLIBC_${max_found} <= ${MAX_GLIBC}"
  else
    echo "glibc check ok: no GLIBC_* versioned symbols"
  fi
fi
