#!/usr/bin/env bash
# Deploy p2p-relay to an Inferno stage: builds the Blood release binary and registers it in the stage's Inferno bucket.
#   ./deploy.sh dev
#   ./deploy.sh production
# Runs strictly under the per-app least-privilege IAM role (inferno-<stage>-deploy-p2p-relay):
#   - CI: GitHub OIDC (aws-actions/configure-aws-credentials sets AWS_SESSION_TOKEN).
#   - Local: assumes the role via AWS_PROFILE=anomaly-<stage> and unsets AWS_PROFILE.
set -euo pipefail
STAGE="${1:?usage: ./deploy.sh <dev|production> [thermite apply args...]}"
shift
DIR="$(cd "$(dirname "$0")" && pwd)"
case "$STAGE" in
  dev)
    PROFILE="anomaly-dev"
    ROLE_ARN="arn:aws:iam::438095551154:role/inferno-dev-deploy-p2p-relay"
    export THERMITE_BACKEND="s3://anomaly-thermite-dev/p2p-relay?region=us-east-1&kms=alias/thermite/inferno"
    ;;
  production)
    PROFILE="anomaly-production"
    ROLE_ARN="arn:aws:iam::161170470658:role/inferno-production-deploy-p2p-relay"
    export THERMITE_BACKEND="s3://anomaly-thermite-production/p2p-relay?region=us-east-1&kms=alias/thermite/inferno"
    ;;
  *) echo "unknown stage: $STAGE (expected dev or production)" >&2; exit 2 ;;
esac
if [[ -z "${AWS_SESSION_TOKEN:-}" ]]; then
  read -r AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN < <(
    AWS_PROFILE="$PROFILE" aws sts assume-role \
      --role-arn "$ROLE_ARN" \
      --role-session-name local-deploy \
      --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
      --output text
  )
  export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
  export AWS_REGION=us-east-1
  unset AWS_PROFILE
fi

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
  local_blood="$DIR/.build/blood-toolchain/${BLOOD_TAG}-${PLATFORM}/bin/blood"
  if [[ ! -x "$local_blood" ]]; then
    local_blood="$DIR/.build/blood-toolchain/${BLOOD_TAG}-${PLATFORM}/blood"
  fi
  if [[ -x "$local_blood" ]]; then
    export PATH="$(dirname "$local_blood"):$PATH"
  else
    tc_dir="$(bash "$DIR/scripts/install-toolchain.sh")"
    export PATH="$tc_dir:$PATH"
  fi
fi

# On a fresh checkout/CI runner, out/p2p-relay is absent even when build.Build inputs
# match state (e.g. a route/env-only change in thermite.js). Refresh so Thermite
# rebuilds the artifact before inferno.App tries to read it.
if [[ ! -f "$DIR/out/p2p-relay" ]]; then
  thermite refresh --write --stage "$STAGE" --dir "$DIR"
fi

exec thermite apply --stage "$STAGE" --dir "$DIR" --yes "$@"