#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT/scripts/blood-rev"
cd "$ROOT"
if [[ -n "${BLOOD_PRIVATE_DIR:-}" && -d "$BLOOD_PRIVATE_DIR/.git" ]]; then
  rm -rf "${BLOOD_PKGS[@]}"
  git -C "$BLOOD_PRIVATE_DIR" archive "$BLOOD_REV" "${BLOOD_PKGS[@]}" | tar -x -C "$ROOT"
  echo "synced ${BLOOD_PKGS[*]} at $BLOOD_TAG (${BLOOD_REV:0:8}) from local checkout"
else
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  git clone --quiet --depth 1 --filter=blob:none --sparse --branch "$BLOOD_TAG" "https://github.com/${BLOOD_REPO}.git" "$TMP/bp"
  git -C "$TMP/bp" sparse-checkout set "${BLOOD_PKGS[@]}"
  rm -rf "${BLOOD_PKGS[@]}"
  for p in "${BLOOD_PKGS[@]}"; do cp -R "$TMP/bp/$p" "$ROOT/$p"; done
  echo "synced ${BLOOD_PKGS[*]} at $BLOOD_TAG"
fi