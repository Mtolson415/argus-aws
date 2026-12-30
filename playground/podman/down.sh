#!/usr/bin/env bash
# Stop and remove the playground containers. Data volume, images and VM images are kept.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config

require_podman

for name in "$OOB_PORTAL_CONTAINER" "$OOB_DDB_ADMIN_CONTAINER" "$OOB_UI_CONTAINER" "$OOB_UI_RUNTIME_CONTAINER" "floci-aws-ui" "$OOB_SYNTH_CONTAINER" "$OOB_FLOCI_CONTAINER"; do
  if container_exists "$name"; then
    log "removing container $name"
    podman rm -f "$name" >/dev/null
  fi
done
ok "playground stopped (volume, network, images and VM images kept; use purge.sh to delete them)"
