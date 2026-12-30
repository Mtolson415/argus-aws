#!/usr/bin/env bash
# Deploy the OOB lab to a real AWS account: Terraform foundation, then the CDK
# detection stack. Designed for your own lab account only.
#
# Usage (from the repository root):
#   AWS_PROFILE=lab ./scripts/deploy-aws.sh                 # confirm, then Terraform apply + CDK deploy
#   AWS_PROFILE=lab ./scripts/deploy-aws.sh --yes           # skip the script's confirmation prompt
#   AWS_PROFILE=lab ./scripts/deploy-aws.sh --terraform-only
#   AWS_PROFILE=lab ./scripts/deploy-aws.sh --cdk-only
#   AWS_REGION=us-east-1 ALERT_EMAIL=you@example.com ./scripts/deploy-aws.sh
#
# Options:
#   --region REGION     AWS region (default: $AWS_REGION or us-east-1)
#   --yes               skip the "type deploy" confirmation
#   --terraform-only    only run Terraform init/apply
#   --cdk-only          only install CDK deps, bootstrap and deploy
#   --auto-approve      pass -auto-approve to Terraform and --require-approval never to CDK
#   -h, --help          this help
#
# This script never creates IAM access keys, console passwords or MFA devices.
# Operator credentials and MFA are manual steps in docs/real-use.md and docs/runbook.md.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

REGION="${AWS_REGION:-us-east-1}"
ASSUME_YES=0
TERRAFORM_ONLY=0
CDK_ONLY=0
AUTO_APPROVE=0
CDK_VERSION="2.1153.0"

usage() { sed -n '2,22p' "$0"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --region) REGION="${2:?--region needs a value}"; shift 2 ;;
    --yes|-y) ASSUME_YES=1; shift ;;
    --terraform-only) TERRAFORM_ONLY=1; shift ;;
    --cdk-only) CDK_ONLY=1; shift ;;
    --auto-approve) AUTO_APPROVE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done

die() { echo "[deploy-aws] error: $*" >&2; exit 1; }
log() { echo "[deploy-aws] $*"; }
have() { command -v "$1" >/dev/null 2>&1; }

export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"
export CDK_DEFAULT_REGION="$REGION"

# --- preflight ----------------------------------------------------------------------------
have aws || die "aws CLI v2 is required"
have terraform || die "terraform is required"
have python3 || die "python3 is required"

for bin in git; do have "$bin" || die "$bin is required"; done

ACCOUNT="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)" \
  || die "could not authenticate to AWS; configure a profile/credentials first"
CALLER_ARN="$(aws sts get-caller-identity --query Arn --output text)"

if [[ "$CDK_ONLY" -eq 0 ]]; then
  [[ -f "$ROOT/terraform/terraform.tfvars" ]] || {
    cp "$ROOT/terraform/terraform.tfvars.example" "$ROOT/terraform/terraform.tfvars"
    log "created terraform/terraform.tfvars from the example (defaults are free-tier oriented; edit alert_email if you want budget mail)"
  }
fi

log "planned deployment"
echo "  account:   $ACCOUNT ($CALLER_ARN)"
echo "  region:    $REGION"
echo "  terraform: $([[ "$CDK_ONLY" -eq 1 ]] && echo skipped || echo 'foundation apply')"
echo "  cdk:       $([[ "$TERRAFORM_ONLY" -eq 1 ]] && echo skipped || echo 'detection stack deploy')"
echo "  alert:     ${ALERT_EMAIL:-<unset; edit terraform.tfvars alert_email for budgets, export ALERT_EMAIL for SNS>}"
echo
echo "This deploys billable AWS resources into $ACCOUNT/$REGION. Lab defaults stay near the free tier"
echo "(~$1/month KMS key plus public IPv4 while the instance runs). See docs/cost.md."
echo "After deployment, follow docs/real-use.md for operator MFA setup, access checks and detection tests."

if [[ "$ASSUME_YES" -eq 0 ]]; then
  read -r -p "Type deploy to continue: " answer
  [[ "$answer" == "deploy" ]] || { echo "aborted"; exit 1; }
fi

# --- Terraform foundation -----------------------------------------------------------------
if [[ "$CDK_ONLY" -eq 0 ]]; then
  log "Terraform init + apply (terraform/ contains the foundation)"
  TF_ARGS=(-input=false -var="aws_region=${REGION}")
  [[ -n "${ALERT_EMAIL:-}" ]] && TF_ARGS+=(-var="alert_email=${ALERT_EMAIL}")
  [[ "$AUTO_APPROVE" -eq 1 ]] && TF_ARGS+=(-auto-approve)
  (cd "$ROOT/terraform" && terraform init -input=false -no-color && terraform apply "${TF_ARGS[@]}" -no-color)
  log "Terraform outputs:"
  (cd "$ROOT/terraform" && terraform output -no-color)
fi

# --- CDK detection stack ------------------------------------------------------------------
if [[ "$TERRAFORM_ONLY" -eq 0 ]]; then
  have node || die "Node.js is required for the CDK CLI"
  have npm || die "npm is required for the CDK CLI"
  log "preparing CDK Python environment"
  (cd "$ROOT/cdk" \
    && [[ -d .venv ]] || python3 -m venv .venv \
    && . .venv/bin/activate \
    && pip install -q -r requirements.txt)

  if have cdk; then
    CDK_CMD=(cdk)
  elif have npx; then
    CDK_CMD=(npx --yes "aws-cdk@${CDK_VERSION}")
  else
    die "cdk CLI not found (install it with: npm install -g aws-cdk@${CDK_VERSION})"
  fi

  export CDK_DEFAULT_ACCOUNT="$ACCOUNT"
  export ALERT_EMAIL="${ALERT_EMAIL:-}"
  (
    cd "$ROOT/cdk"
    # shellcheck disable=SC1091
    source .venv/bin/activate
    log "CDK bootstrap (idempotent)"
    "${CDK_CMD[@]}" bootstrap "aws://${ACCOUNT}/${REGION}"
    log "CDK deploy"
    "${CDK_CMD[@]}" deploy --require-approval never
  )
fi

cat <<EOF

Deployment complete for account $ACCOUNT ($REGION).
Next steps (full detail: docs/real-use.md, docs/runbook.md):
  1. Confirm the SNS email subscription if you set ALERT_EMAIL.
  2. Create the oob-operator credentials + MFA and start a session (docs/real-use.md step 4-5).
  3. Run the own-account attack simulations (scripts/attack/) and check findings.
  4. Capture evidence (docs/evidence/README.md).
  5. Tear down when finished: scripts/teardown.sh
EOF
