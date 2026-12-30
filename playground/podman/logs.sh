#!/usr/bin/env bash
# Show logs for a playground container: logs.sh [floci|ui|ddb|portal|synth] [more podman logs args]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config

require_podman

case "${1:-floci}" in
  floci|api) name="$OOB_FLOCI_CONTAINER" ;;
  ui) name="$OOB_UI_RUNTIME_CONTAINER"; container_exists "$name" || name="floci-aws-ui" ;;
  ddb|ddb-admin) name="$OOB_DDB_ADMIN_CONTAINER" ;;
  synth) name="$OOB_SYNTH_CONTAINER" ;;
  portal) name="$OOB_PORTAL_CONTAINER" ;;
  *) name="$1" ;;
esac
shift || true
podman logs --tail 100 -f "$name" "$@"
