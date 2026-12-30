#!/usr/bin/env bash
# Scenario 2: attach AdministratorAccess to a lab test user (IAM privilege escalation path).
# Expected detection: OOB-IAM-003.
# Cleanup: trap detaches the policy and deletes the test user if this script created it.

source "$(dirname "$0")/_common.sh"
confirm

USER_NAME="oob-lab-attacker"
POLICY_ARN="arn:aws:iam::aws:policy/AdministratorAccess"
CREATED_USER=0

if ! aws iam get-user --user-name "$USER_NAME" >/dev/null 2>&1; then
  aws iam create-user --user-name "$USER_NAME" >/dev/null
  CREATED_USER=1
fi

cleanup() {
  aws iam detach-user-policy --user-name "$USER_NAME" --policy-arn "$POLICY_ARN" >/dev/null 2>&1 || true
  if [[ "$CREATED_USER" -eq 1 ]]; then
    aws iam delete-user --user-name "$USER_NAME" >/dev/null 2>&1 || true
  fi
  echo "cleanup complete"
}
trap cleanup EXIT

echo "Attaching AdministratorAccess to $USER_NAME..."
aws iam attach-user-policy --user-name "$USER_NAME" --policy-arn "$POLICY_ARN"
echo "Expected finding: OOB-IAM-003 (allow ~15-60s for the EventBridge event and Lambda)."
