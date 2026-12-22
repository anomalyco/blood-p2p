#!/usr/bin/env bash
# Deploy mesh-relay to an Inferno stage: builds the Blood release binary and registers it in the stage's Inferno bucket.
#   ./deploy.sh dev
# Runs strictly under the per-app least-privilege IAM role (inferno-<stage>-deploy-mesh-relay):
#   - CI: GitHub OIDC (aws-actions/configure-aws-credentials sets AWS_SESSION_TOKEN).
#   - Local: assumes the role via AWS_PROFILE=anomaly-dev and unsets AWS_PROFILE.
set -euo pipefail
STAGE="${1:?usage: ./deploy.sh <dev> [thermite apply args...]}"
shift
DIR="$(cd "$(dirname "$0")" && pwd)"
case "$STAGE" in
  dev) ROLE_ARN="arn:aws:iam::438095551154:role/inferno-dev-deploy-mesh-relay" ;;
  *) echo "only the dev stage exists for now" >&2; exit 2 ;;
esac
if [[ -z "${AWS_SESSION_TOKEN:-}" ]]; then
  read -r AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN < <(
    AWS_PROFILE=anomaly-dev aws sts assume-role \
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
  local_blood="$DIR/.build/blood-toolchain/${BLOOD_TAG}-${PLATFORM}/blood"
  if [[ -x "$local_blood" && -d "$DIR/pkg/tls" ]]; then
    export PATH="$(dirname "$local_blood"):$PATH"
  else
    tc_dir="$(bash "$DIR/scripts/install-toolchain.sh")"
    export PATH="$tc_dir:$PATH"
  fi
fi

exec thermite apply --stage "$STAGE" --dir "$DIR" --yes "$@"