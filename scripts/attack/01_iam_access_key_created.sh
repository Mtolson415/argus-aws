#!/usr/bin/env bash
# Scenario 1: create an IAM access key in your own account.
# Expected detection: OOB-IAM-001 (CloudTrail CreateAccessKey -> EventBridge -> Lambda -> SNS/DynamoDB).
# Cleanup: trap deletes the key and the test user if this script created it.

source "$(dirname "$0")/_common.sh"
confirm

USER_NAME="oob-lab-attacker"
CREATED_USER=0

if ! aws iam get-user --user-name "$USER_NAME" >/dev/null 2>&1; then
  aws iam create-user --user-name "$USER_NAME" >/dev/null
  CREATED_USER=1
fi

cleanup() {
  local keys
  keys="$(aws iam list-access-keys --user-name "$USER_NAME" --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null || true)"
  for key in $keys; do
    [[ "$key" == "None" ]] && continue
    aws iam delete-access-key --user-name "$USER_NAME" --access-key-id "$key" >/dev/null 2>&1 || true
  done
  if [[ "$CREATED_USER" -eq 1 ]]; then
    aws iam delete-user --user-name "$USER_NAME" >/dev/null 2>&1 || true
  fi
  echo "cleanup complete"
}
trap cleanup EXIT

echo "Creating access key for $USER_NAME..."
KEY_ID="$(aws iam create-access-key --user-name "$USER_NAME" --query 'AccessKey.AccessKeyId' --output text)"
echo "Created access key: $KEY_ID"
echo "Expected finding: OOB-IAM-001 (allow ~15-60s for the EventBridge event and Lambda)."
echo "Check: aws sns / DynamoDB oob-lab-findings, or the alert email."
