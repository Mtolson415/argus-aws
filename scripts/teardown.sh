#!/usr/bin/env bash
# Destroy the entire OOB lab: CDK detection stack first, then the Terraform foundation.
# The Object-Locked log bucket is emptied (GOVERNANCE bypass) before terraform destroy.
#
# Requirements: cdk CLI, terraform, aws CLI v2, python3 + boto3, admin credentials for the lab account.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REGION="${AWS_REGION:-us-east-1}"

echo "WARNING: this destroys the OOB lab in $REGION:"
echo "  - CDK stack OobDetectionStack (Lambdas, DynamoDB tables, SNS topic, EventBridge rules)"
echo "  - Terraform foundation (EC2, VPC, S3 log bucket, CloudTrail, KMS key, IAM roles/user, SSM params)"
read -r -p "Type destroy to continue: " answer
[[ "$answer" == "destroy" ]] || { echo "aborted"; exit 1; }

if command -v cdk >/dev/null 2>&1; then
  (cd "$ROOT/cdk" && CDK_DEFAULT_REGION="$REGION" cdk destroy --force)
else
  echo "cdk CLI not found. Install it (npm i -g aws-cdk) or run: (cd cdk && npx aws-cdk destroy --force)" >&2
  exit 1
fi

BUCKET="$(aws ssm get-parameter --name /oob/lab/log-bucket --query Parameter.Value --output text --region "$REGION" 2>/dev/null || true)"
if [[ -n "${BUCKET:-}" ]]; then
  echo "Emptying Object-Locked bucket $BUCKET (GOVERNANCE bypass)..."
  python3 "$ROOT/scripts/empty_bucket.py" "$BUCKET" "$REGION"
fi

echo "Destroying Terraform foundation..."
(cd "$ROOT/terraform" && terraform destroy -auto-approve -var="aws_region=$REGION")

echo "Teardown complete. Check the AWS console for any leftover resources (budgets, SSM params)."
