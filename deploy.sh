#!/usr/bin/env bash
# Deploy mesh-relay to an Inferno stage: builds the Blood release binary and registers it in the stage's Inferno bucket.
#   ./deploy.sh dev
set -euo pipefail
STAGE="${1:?usage: ./deploy.sh <dev> [thermite apply args...]}"
shift
DIR="$(cd "$(dirname "$0")" && pwd)"
case "$STAGE" in
  dev) export AWS_PROFILE=anomaly-dev ;;
  *) echo "only the dev stage exists for now" >&2; exit 2 ;;
esac
key="$(AWS_PROFILE=anomaly-secrets aws secretsmanager get-secret-value --region us-east-1 --secret-id "inferno/$STAGE/apps/mesh-relay/DEPLOY_KEY" --query SecretString --output text)"
INFERNO_AWS_ACCESS_KEY_ID="$(jq -er .AWS_ACCESS_KEY_ID <<<"$key")"
INFERNO_AWS_SECRET_ACCESS_KEY="$(jq -er .AWS_SECRET_ACCESS_KEY <<<"$key")"
export INFERNO_AWS_ACCESS_KEY_ID INFERNO_AWS_SECRET_ACCESS_KEY
unset key

if [[ -n "${BLOOD:-}" ]]; then
  export PATH="$(dirname "$BLOOD"):$PATH"
else
  # shellcheck disable=SC1091
  source "$DIR/scripts/blood-rev"
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) PLATFORM=linux-x86_64 ;;
    Darwin-arm64) PLATFORM=macos-arm64 ;;
    *) echo "unsupported platform $(uname -s)-$(uname -m)" >&2; exit 2 ;;
  esac
  local_blood="$DIR/.build/blood-toolchain/${BLOOD_TAG}-${PLATFORM}/blood"
  if [[ -x "$local_blood" && -d "$DIR/pkg/tls" ]]; then
    export PATH="$(dirname "$local_blood"):$PATH"
  else
    tc_dir="$(bash "$DIR/scripts/install-toolchain.sh")"
    export PATH="$tc_dir:$PATH"
  fi
fi

exec thermite apply --stage "$STAGE" --dir "$DIR" --yes "$@"