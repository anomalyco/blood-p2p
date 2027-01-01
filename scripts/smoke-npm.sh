#!/usr/bin/env bash
# Installs packed @anomaly/p2p and @anomaly/p2p-<platform> tarballs into a fresh
# directory outside the repo (with BLOOD_P2P_LIB unset) and verifies imports,
# .d.ts declarations, automatic native library resolution + bp_* FFI calls, and
# browser bundling.
set -euo pipefail

TARBALL_DIR="$(cd "${1:?usage: smoke-npm.sh <tarball-dir> <version> [platform]}" && pwd)"
VERSION="${2:?usage: smoke-npm.sh <tarball-dir> <version> [platform]}"
PLATFORM="${3:-linux-x64}"

MAIN_TGZ="$TARBALL_DIR/anomaly-p2p-$VERSION.tgz"
PLAT_TGZ="$TARBALL_DIR/anomaly-p2p-$PLATFORM-$VERSION.tgz"
test -s "$MAIN_TGZ"
test -s "$PLAT_TGZ"

BASE_TMP="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
WORK="$(mktemp -d "$BASE_TMP/p2p-npm-smoke.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

cd "$WORK"
printf '{"name":"p2p-npm-smoke","private":true,"type":"module"}\n' > package.json

# Install the local platform tarball and main tarball without hitting the repo .build/ fallback.
# --omit=optional prevents bun from failing on unpublished sibling platform versions during
# pre-publish smoke tests; the host platform tarball is installed explicitly right beside it.
env -u BLOOD_P2P_LIB bun add --omit=optional "$PLAT_TGZ" "$MAIN_TGZ"

# Verify .d.ts declarations and compiled ESM outputs exist for every export.
for entry in index signal bun ffi pair pair-token stun browser testing; do
  test -s "node_modules/@anomaly/p2p/dist/$entry.js"
  test -s "node_modules/@anomaly/p2p/dist/$entry.d.ts"
done
test -s "node_modules/@anomaly/p2p/LICENSE"
test -s "node_modules/@anomaly/p2p-$PLATFORM/LICENSE"
test -s "node_modules/@anomaly/p2p-$PLATFORM/blood_p2p.h"

# Verify all 6 entrypoints import and native FFI resolves from @anomaly/p2p-<platform>.
env -u BLOOD_P2P_LIB PLATFORM="$PLATFORM" bun -e '
  import * as root from "@anomaly/p2p"
  import * as signal from "@anomaly/p2p/signal"
  import * as browser from "@anomaly/p2p/browser"
  import * as bunMod from "@anomaly/p2p/bun"
  import * as ffi from "@anomaly/p2p/ffi"
  import * as pair from "@anomaly/p2p/pair"
  import * as pairToken from "@anomaly/p2p/pair-token"
  import * as stun from "@anomaly/p2p/stun"
  import * as testing from "@anomaly/p2p/testing"

  if (process.env.BLOOD_P2P_LIB) throw new Error("BLOOD_P2P_LIB must be unset")
  if (typeof root.SignalClient !== "function") throw new Error("missing root.SignalClient")
  if (typeof signal.identityFromSeed !== "function") throw new Error("missing signal.identityFromSeed")
  if (typeof browser.splitChunks !== "function") throw new Error("missing browser.splitChunks")
  if (typeof bunMod.bind !== "function") throw new Error("missing bun.bind")
  if (typeof pair.encodePairCode !== "function") throw new Error("missing pair.encodePairCode")
  if (typeof pairToken.generatePairToken !== "function") throw new Error("missing pairToken.generatePairToken")
  if (typeof stun.buildStunBindingRequest !== "function") throw new Error("missing stun.buildStunBindingRequest")
  if (typeof testing.startMockRelay !== "function") throw new Error("missing testing.startMockRelay")

  const resolved = ffi.defaultLibPath()
  const expectedSeg = `@anomaly/p2p-${process.env.PLATFORM}`
  if (!resolved.includes(expectedSeg) || resolved.includes(".build")) {
    throw new Error(`unexpected resolved lib path: ${resolved}`)
  }

  const lib = ffi.loadBloodP2p()
  const ver = lib.bp_version()
  if (ver !== ffi.BP_VERSION) throw new Error(`ABI mismatch: ${ver}`)
  const eng = lib.bp_engine_new(4)
  if (eng === 0n) throw new Error("bp_engine_new returned 0")
  const rc = lib.bp_engine_free(eng)
  if (rc !== ffi.BP_OK) throw new Error(`bp_engine_free failed: ${rc}`)
  console.log(`smoke ok: resolved=${resolved} bp_version=0x${ver.toString(16)}`)
'

# Verify browser-safe entrypoints bundle cleanly with zero bun:ffi or node:* imports.
printf 'export * from "@anomaly/p2p/browser"\n' > entry-browser.js
printf 'export * from "@anomaly/p2p/signal"\n' > entry-signal.js
printf 'export * from "@anomaly/p2p/pair-token"\n' > entry-pair-token.js
printf 'export * from "@anomaly/p2p"\n' > entry-index.js
bun build --target=browser --outdir=bundle entry-browser.js entry-signal.js entry-pair-token.js entry-index.js
if grep -rnE 'bun:ffi|node:' bundle/; then
  echo "error: browser bundle references bun:ffi or node:*" >&2
  exit 1
fi
echo "browser bundle ok"
