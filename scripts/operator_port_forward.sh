#!/usr/bin/env bash
# Open an SSM port-forwarding session to the mock PiKVM appliance API.
# Prerequisites: aws CLI v2 + Session Manager plugin, operator credentials with
# MFA-authenticated temporary credentials (see docs/runbook.md).
#
# In another terminal:
#   curl --cacert ca.crt --cert operator.crt --key operator.key https://localhost:8443/api/status

set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
INSTANCE_ID="$(aws ssm get-parameter --name /oob/lab/instance-id --query Parameter.Value --output text --region "$REGION")"

echo "Forwarding localhost:8443 -> $INSTANCE_ID:8443 over SSM (Ctrl-C to stop)..."
exec aws ssm start-session --region "$REGION" --target "$INSTANCE_ID" \
  --document-name AWS-StartPortForwardingSession \
  --parameters '{"portNumber":["8443"],"localPortNumber":["8443"]}'
