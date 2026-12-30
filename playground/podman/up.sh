#!/usr/bin/env bash
# Start the rootless Podman local AWS playground (Floci + GUIs + portal).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config

require_podman
ensure_podman_socket

if ! image_exists "$FLOCI_IMAGE"; then
  log "pulling missing image $FLOCI_IMAGE"
  podman pull "$FLOCI_IMAGE"
fi
for img in "$FLOCI_UI_IMAGE" "$DYNAMODB_ADMIN_IMAGE" "$PORTAL_IMAGE"; do
  if ! image_exists "$img"; then
    log "pulling missing image $img"
    podman pull "$img"
  fi
done

if ! podman network exists "$OOB_NETWORK" 2>/dev/null; then
  podman network create "$OOB_NETWORK" >/dev/null
  log "created podman network $OOB_NETWORK"
fi

if ! podman volume exists "$OOB_FLOCI_DATA_VOLUME" 2>/dev/null; then
  podman volume create "$OOB_FLOCI_DATA_VOLUME" >/dev/null
  log "created podman volume $OOB_FLOCI_DATA_VOLUME"
fi

# --- Floci (rootless settings per Floci docs: named network, podman socket, SELinux label off,
#     container-name DNS so Lambda containers can reach the Runtime API) -------------------
if container_running "$OOB_FLOCI_CONTAINER"; then
  log "Floci is already running ($OOB_FLOCI_CONTAINER)"
else
  if container_exists "$OOB_FLOCI_CONTAINER"; then
    podman start "$OOB_FLOCI_CONTAINER" >/dev/null
    log "started existing Floci container"
  else
    log "creating Floci container ($FLOCI_IMAGE)"
    podman run -d --name "$OOB_FLOCI_CONTAINER" \
      --network "$OOB_NETWORK" \
      -p "127.0.0.1:${OOB_API_PORT}:4566" \
      -v "${OOB_PODMAN_SOCKET}:/var/run/docker.sock" \
      --security-opt label=disable \
      -e "FLOCI_SERVICES_LAMBDA_DOCKER_NETWORK=${OOB_NETWORK}" \
      -e "FLOCI_HOSTNAME=${OOB_FLOCI_CONTAINER}" \
      -e "FLOCI_DOCKER_HOST_OVERRIDE=${OOB_FLOCI_CONTAINER}" \
      -e "FLOCI_STORAGE_MODE=hybrid" \
      -e "FLOCI_STORAGE_PERSISTENT_PATH=/app/data" \
      -e "FLOCI_SERVICES_UI_IMAGE=${FLOCI_UI_IMAGE}" \
      -e "FLOCI_SERVICES_UI_CONTAINER_NAME=${OOB_UI_CONTAINER}" \
      -e "FLOCI_SERVICES_UI_PORT=${OOB_UI_PORT}" \
      -e "FLOCI_SERVICES_UI_BIND_ADDRESS=127.0.0.1" \
      -v "${OOB_FLOCI_DATA_VOLUME}:/app/data" \
      "$FLOCI_IMAGE" >/dev/null
  fi
  if ! wait_http "$OOB_API_PORT" "/" 60; then
    podman logs --tail 30 "$OOB_FLOCI_CONTAINER" 2>&1 || true
    die "Floci did not become ready on http://127.0.0.1:${OOB_API_PORT}"
  fi
fi
ok "Floci API  http://127.0.0.1:${OOB_API_PORT}"

# --- DynamoDB Admin GUI -------------------------------------------------------------------
if container_running "$OOB_DDB_ADMIN_CONTAINER"; then
  log "DynamoDB Admin is already running"
else
  if container_exists "$OOB_DDB_ADMIN_CONTAINER"; then
    podman rm -f "$OOB_DDB_ADMIN_CONTAINER" >/dev/null
  fi
  log "creating DynamoDB Admin container ($DYNAMODB_ADMIN_IMAGE)"
  podman run -d --name "$OOB_DDB_ADMIN_CONTAINER" \
    --network "$OOB_NETWORK" \
    -p "127.0.0.1:${OOB_DDB_ADMIN_PORT}:8001" \
    -e "DYNAMO_ENDPOINT=http://${OOB_FLOCI_CONTAINER}:4566" \
    -e "AWS_REGION=${OOB_REGION}" \
    -e "AWS_DEFAULT_REGION=${OOB_REGION}" \
    -e "AWS_ACCESS_KEY_ID=${OOB_ACCESS_KEY_ID}" \
    -e "AWS_SECRET_ACCESS_KEY=${OOB_SECRET_ACCESS_KEY}" \
    "$DYNAMODB_ADMIN_IMAGE" >/dev/null
  if ! wait_http "$OOB_DDB_ADMIN_PORT" "/" 45; then
    podman logs --tail 30 "$OOB_DDB_ADMIN_CONTAINER" 2>&1 || true
    warn "DynamoDB Admin did not answer on port ${OOB_DDB_ADMIN_PORT} yet"
  fi
fi
ok "DynamoDB Admin  http://127.0.0.1:${OOB_DDB_ADMIN_PORT}"

# --- Static portal (nginx) -----------------------------------------------------------------
render_portal
if container_running "$OOB_PORTAL_CONTAINER"; then
  log "portal is already running"
else
  if container_exists "$OOB_PORTAL_CONTAINER"; then
    podman rm -f "$OOB_PORTAL_CONTAINER" >/dev/null
  fi
  podman run -d --name "$OOB_PORTAL_CONTAINER" \
    -p "127.0.0.1:${OOB_PORTAL_PORT}:80" \
    -v "$OOB_DATA_DIR/portal:/usr/share/nginx/html:ro,Z" \
    "$PORTAL_IMAGE" >/dev/null
  wait_http "$OOB_PORTAL_PORT" "/" 30 || warn "portal did not answer on port ${OOB_PORTAL_PORT}"
fi
ok "Portal  http://127.0.0.1:${OOB_PORTAL_PORT}"

# --- Warm and wait for the Floci Web Console sidecar ---------------------------------------
log "starting/waiting for Floci Web Console on port ${OOB_UI_PORT} (first start may take a few seconds)"
curl -sS -o /dev/null --max-time 10 "http://127.0.0.1:${OOB_API_PORT}/_floci/ui" 2>/dev/null || true
if wait_http "$OOB_UI_PORT" "/" 90; then
  ok "Floci Web Console  http://127.0.0.1:${OOB_UI_PORT}"
else
  warn "Floci Web Console did not answer on port ${OOB_UI_PORT}. Check: ./logs.sh ui"
fi

# --- Synthetic data machine (container oob-synth on floci-net) ----------------------------
if [[ "${OOB_SYNTH_ENABLED:-1}" != "0" ]]; then
  if ! "$OOB_DIR/synth.sh" start; then
    warn "synthetic data machine failed to start; see ./synth.sh status"
  fi
else
  log "synthetic data machine disabled (OOB_SYNTH_ENABLED=0)"
fi

cat <<EOF

Local AWS playground is up (rootless Podman).
  Portal            http://127.0.0.1:${OOB_PORTAL_PORT}/
  Floci Console     http://127.0.0.1:${OOB_UI_PORT}/
  DynamoDB Admin    http://127.0.0.1:${OOB_DDB_ADMIN_PORT}/
  AWS endpoint      http://127.0.0.1:${OOB_API_PORT}

Point your shell at it:
  source playground/podman/env.sh
Open the GUIs:
  playground/podman/gui.sh
EOF
