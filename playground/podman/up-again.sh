#!/usr/bin/env bash
# Bring the local playground back after down.sh:
#   1. start Floci + GUIs + synthetic data machine (up.sh)
#   2. deploy the lab's Terraform foundation against Floci (terraform-local.sh apply)
#   3. restart the synthetic data machine (if it was enabled)
#   4. run the full verification (verify.sh)
#
# Usage: up-again.sh [--no-terraform] [--no-verify]
#   --no-terraform  only start containers/GUIs (same as up.sh, plus verification)
#   --no-verify     skip verify.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config

NO_TERRAFORM=0
NO_VERIFY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-terraform) NO_TERRAFORM=1 ;;
    --no-verify) NO_VERIFY=1 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

require_podman

log "starting local playground stack (Floci, GUIs, synthetic data machine)"
"$OOB_DIR/up.sh"

if [[ "$NO_TERRAFORM" -eq 0 ]]; then
  if [[ "${OOB_SYNTH_ENABLED:-1}" != "0" ]]; then
    "$OOB_DIR/synth.sh" stop >/dev/null 2>&1 || true
  fi
  log "deploying the lab Terraform foundation against Floci"
  "$OOB_DIR/terraform-local.sh" apply
  if [[ "${OOB_SYNTH_ENABLED:-1}" != "0" ]]; then
    "$OOB_DIR/synth.sh" start
  fi
else
  log "skipping Terraform apply (--no-terraform)"
fi

if [[ "$NO_VERIFY" -eq 0 ]]; then
  "$OOB_DIR/verify.sh"
fi

cat <<EOF

Local AWS playground is back up.
  Portal            http://127.0.0.1:${OOB_PORTAL_PORT}/
  Floci Console     http://127.0.0.1:${OOB_UI_PORT}/
  DynamoDB Admin    http://127.0.0.1:${OOB_DDB_ADMIN_PORT}/
  AWS endpoint      http://127.0.0.1:${OOB_API_PORT}
  Synthetic machine ./synth.sh status
  Stop everything   ./down.sh

Point your shell at it: source playground/podman/env.sh
EOF
