#!/usr/bin/env bash
# Mirrors BLOOD_TAG/BLOOD_REV from scripts/blood-rev into a prerelease in this
# repo, so CI installs Blood with GITHUB_TOKEN instead of a cross-repo token.
# Run locally (needs read access to blood-private and push access here), then
# paste the printed TOOLCHAIN_* lines into scripts/blood-rev.
#
# Usage: BLOOD_PRIVATE_DIR=/path/to/blood-private bash scripts/mirror-toolchain.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT_DIR/scripts/blood-rev"
: "${BLOOD_PRIVATE_DIR:?set BLOOD_PRIVATE_DIR to a blood-private checkout}"

REPO="${MESH_REPO:-anomalyco/mesh}"
SHORT="${BLOOD_REV:0:8}"
VER="${BLOOD_TAG#v}"
TAG="toolchain-$BLOOD_TAG-$SHORT"
PKGS_TAR="blood-pkgs-$VER-$SHORT.tar.gz"
PKGS=("${BLOOD_PKGS[@]}")

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
    else shasum -a 256 "$1" | awk '{print $1}'
    fi
}
hash_check() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum -c -
    else shasum -a 256 -c -
    fi
}

OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

gh release download "$BLOOD_TAG" -R "$BLOOD_REPO" \
    -p "blood-$VER-linux-x86_64.tar.gz" \
    -p "blood-$VER-macos-arm64.tar.gz" \
    -p SHA256SUMS.txt -D "$OUT"
(cd "$OUT" && grep -E "blood-$VER-(linux-x86_64|macos-arm64)\\.tar\\.gz" SHA256SUMS.txt | hash_check && rm SHA256SUMS.txt)
git -C "$BLOOD_PRIVATE_DIR" fetch -q origin "$BLOOD_REV" 2>/dev/null || true
git -C "$BLOOD_PRIVATE_DIR" archive --format=tar.gz "$BLOOD_REV" "${PKGS[@]}" > "$OUT/$PKGS_TAR"
(cd "$OUT" && for f in ./*.tar.gz; do printf '%s  %s\n' "$(hash_file "$f")" "${f#./}"; done > SHA256SUMS.txt)

gh release create "$TAG" -R "$REPO" --target dev --prerelease \
    --title "Blood toolchain mirror $BLOOD_TAG ($SHORT)" \
    --notes "CI mirror of $BLOOD_REPO release $BLOOD_TAG ($BLOOD_REV): unmodified Linux/macOS compiler tarballs plus a git archive of ${PKGS[*]} at that commit." \
    "$OUT"/*

cat <<EOF
TOOLCHAIN_TAG=$TAG
TOOLCHAIN_PKGS=$PKGS_TAR
TOOLCHAIN_PKGS_SHA256=$(hash_file "$OUT/$PKGS_TAR")
TOOLCHAIN_LINUX_X86_64_SHA256=$(hash_file "$OUT/blood-$VER-linux-x86_64.tar.gz")
TOOLCHAIN_MACOS_ARM64_SHA256=$(hash_file "$OUT/blood-$VER-macos-arm64.tar.gz")
EOF