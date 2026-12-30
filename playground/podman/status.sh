#!/usr/bin/env bash
# Show the status of the local playground and its GUIs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config

require_podman

echo "Containers:"
podman ps -a --format '  {{.Names}}  {{.Status}}  {{.Ports}}' \
  | grep -E "(${OOB_FLOCI_CONTAINER}|${OOB_DDB_ADMIN_CONTAINER}|${OOB_PORTAL_CONTAINER}|${OOB_UI_CONTAINER}|${OOB_UI_RUNTIME_CONTAINER}|floci-aws-ui|${OOB_SYNTH_CONTAINER})" || echo "  (none)"

echo
echo "Endpoints:"
check() {
  local label="$1" url="$2"
  if curl -sS -o /dev/null --max-time 3 "$url" 2>/dev/null; then
    printf '  %-22s %s  [up]\n' "$label" "$url"
  else
    printf '  %-22s %s  [down]\n' "$label" "$url"
  fi
}
check "Floci API" "http://127.0.0.1:${OOB_API_PORT}/"
check "Floci Console" "http://127.0.0.1:${OOB_UI_PORT}/"
check "DynamoDB Admin" "http://127.0.0.1:${OOB_DDB_ADMIN_PORT}/"
check "Portal" "http://127.0.0.1:${OOB_PORTAL_PORT}/"

echo
echo "Port mapping:"
echo "  AWS_ENDPOINT_URL=http://127.0.0.1:${OOB_API_PORT}"
echo "  account=${OOB_ACCOUNT_ID} region=${OOB_REGION} access_key=${OOB_ACCESS_KEY_ID}"

if [[ -x "$OOB_DIR/vms/vm-list.sh" ]]; then
  echo
  echo "VMs:"
  "$OOB_DIR/vms/vm-list.sh" || true
fi
