#!/usr/bin/env bash
# Fetches and verifies the locked first-party Blood packages (crypto, crypto.awslc, dtls, dtls.awslc, tls, tls.awslc, verify) in package.lock.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BLOOD="${BLOOD:-blood}"
cd "$ROOT"
"$BLOOD" --no-color pkg fetch
