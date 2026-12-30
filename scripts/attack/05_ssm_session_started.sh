#!/usr/bin/env bash
# Scenario 5: start a port-forwarding SSM session to the lab host for ~20 seconds.
# Expected detection: OOB-SSM-001.
# Requires the AWS Session Manager plugin locally:
#   https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html

source "$(dirname "$0")/_common.sh"
INSTANCE_ID="$(param /oob/lab/instance-id)"
confirm

if ! command -v session-manager-plugin >/dev/null 2>&1; then
  echo "session-manager-plugin is not installed; install it to run StartSession from the CLI." >&2
  exit 1
fi

echo "Opening a port-forwarding session to $INSTANCE_ID for 20 seconds..."
timeout 20 aws ssm start-session --region "$REGION" --target "$INSTANCE_ID" \
  --document-name AWS-StartPortForwardingSession \
  --parameters '{"portNumber":["8443"],"localPortNumber":["18443"]}' || true

echo "Expected finding: OOB-SSM-001 (allow ~15-60s)."
