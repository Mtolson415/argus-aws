#!/usr/bin/env bash
# Shared helpers for the authorized, own-account attack simulations.
# These scripts ONLY target the lab resources in the caller's own AWS account.

set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"

param() {
  aws ssm get-parameter --name "$1" --query Parameter.Value --output text --region "$REGION"
}

confirm() {
  echo "Authorized lab simulation against YOUR OWN account: $ACCOUNT_ID ($REGION)"
  read -r -p "Type yes to continue: " answer
  [[ "$answer" == "yes" ]] || { echo "aborted"; exit 1; }
}
