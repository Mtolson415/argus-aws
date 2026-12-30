#!/usr/bin/env bash
# Run the lab's Terraform foundation against the local Floci emulator (rootless Podman).
#
#   terraform-local.sh init
#   terraform-local.sh plan
#   terraform-local.sh apply
#   terraform-local.sh output
#   terraform-local.sh destroy
#
# Works on a throwaway copy under $OOB_DATA_DIR/terraform-local so the repo's terraform/
# directory and its state stay untouched. The copy gets zz_floci_override.tf (provider
# endpoints -> http://127.0.0.1:4566).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config
# shellcheck disable=SC1091
source "$SCRIPT_DIR/env.sh"

CMD="${1:-apply}"
shift || true

have terraform || die "terraform is not installed (run ./install.sh)"
have aws || die "aws CLI is not installed (run ./install.sh)"

if ! port_responds "$OOB_API_PORT" "/"; then
  log "Floci is not answering on port ${OOB_API_PORT}; starting the stack"
  "$OOB_DIR/up.sh" >/dev/null
fi

WORK="$OOB_TERRAFORM_DIR"
TFDIR="$WORK/terraform"
mkdir -p "$TFDIR"
# Sync static config files each run; keep terraform state and .terraform cache.
for f in "$OOB_REPO_ROOT"/terraform/*.tf; do
  cp "$f" "$TFDIR/$(basename "$f")"
done
rm -rf "$WORK/lab"
cp -r "$OOB_REPO_ROOT/lab" "$WORK/lab"
cp "$OOB_DIR/terraform/floci_override.tf" "$TFDIR/zz_floci_override.tf"

TF_VAR_ARGS=(-var="aws_region=${OOB_REGION}" -var="alert_email=")

tf_init() {
  terraform -chdir="$TFDIR" init -input=false -no-color >/dev/null
}

empty_log_bucket() {
  local bucket
  bucket="$(aws --endpoint-url "$OOB_ENDPOINT" --region "$OOB_REGION" ssm get-parameter \
    --name /oob/lab/log-bucket --query Parameter.Value --output text 2>/dev/null || true)"
  if [[ -n "$bucket" && "$bucket" != "None" ]]; then
    log "emptying Floci log bucket $bucket before terraform destroy"
    python3 "$OOB_REPO_ROOT/scripts/empty_bucket.py" "$bucket" "$OOB_REGION" || \
      warn "bucket empty reported errors (continuing with destroy)"
  fi
}

# The synthetic data machine creates /aws/oob/* log groups when they are missing.
# Terraform owns those groups (retention + KMS key), so pause synth and clear any
# existing copies before apply/destroy; restart synth afterwards.
SYNTH_WAS_RUNNING=0
pause_synth() {
  if container_running "$OOB_SYNTH_CONTAINER"; then
    SYNTH_WAS_RUNNING=1
    "$OOB_DIR/synth.sh" stop >/dev/null 2>&1 || true
  fi
}
resume_synth() {
  if [[ "$SYNTH_WAS_RUNNING" -eq 1 ]]; then
    "$OOB_DIR/synth.sh" start >/dev/null 2>&1 || warn "could not restart the synth container; run ./synth.sh start"
  fi
}
clear_lab_log_groups() {
  local group
  for group in /aws/oob/lab-host /aws/oob/ssm; do
    if aws --endpoint-url "$OOB_ENDPOINT" --region "$OOB_REGION" logs delete-log-group \
        --log-group-name "$group" >/dev/null 2>&1; then
      log "removed existing Floci log group $group so Terraform can own it"
    fi
  done
}

case "$CMD" in
  init)
    tf_init
    ok "terraform initialised in $TFDIR"
    ;;
  plan)
    tf_init
    terraform -chdir="$TFDIR" plan -input=false -no-color "${TF_VAR_ARGS[@]}" "$@"
    ;;
  apply)
    pause_synth
    clear_lab_log_groups
    tf_init
    if terraform -chdir="$TFDIR" apply -auto-approve -input=false -no-color "${TF_VAR_ARGS[@]}" "$@"; then
      resume_synth
    else
      resume_synth
      die "terraform apply failed (state kept in $TFDIR)"
    fi
    ;;
  destroy)
    pause_synth
    empty_log_bucket
    if terraform -chdir="$TFDIR" destroy -auto-approve -input=false -no-color "${TF_VAR_ARGS[@]}" "$@"; then
      resume_synth
    else
      resume_synth
      die "terraform destroy failed (state kept in $TFDIR)"
    fi
    ;;
  output)
    terraform -chdir="$TFDIR" output -no-color "$@"
    ;;
  *)
    die "usage: terraform-local.sh [init|plan|apply|destroy|output] [terraform args...]"
    ;;
esac
