#!/usr/bin/env bash
# Manage the synthetic data machine (container `oob-synth`) for the playground.
#
#   synth.sh build        build localhost/oob-synth:0.1.0 from synth/Dockerfile
#   synth.sh start        build if needed, start the loop container on floci-net
#   synth.sh stop         stop/remove the container
#   synth.sh status       container + data summary
#   synth.sh logs         follow container logs
#   synth.sh once [args]  one-shot run on the host (args passed to generator.py)
#   synth.sh dry-run [--count N]   generate locally without AWS (no network calls)
#
# The container talks to Floci at http://<OOB_FLOCI_CONTAINER>:4566 on the floci-net
# podman network with test credentials. Nothing here touches real AWS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config
# shellcheck disable=SC1091
source "$OOB_DIR/env.sh"

require_podman

GEN="$OOB_DIR/synth/generator.py"

build_image() {
  if image_exists "$SYNTH_IMAGE"; then
    log "synth image already present: $SYNTH_IMAGE"
    return 0
  fi
  log "building $SYNTH_IMAGE (base $SYNTH_BASE_IMAGE, boto3 $SYNTH_BOTO3_VERSION)"
  podman build -q \
    --build-arg "BASE_IMAGE=$SYNTH_BASE_IMAGE" \
    --build-arg "BOTO3_VERSION=$SYNTH_BOTO3_VERSION" \
    -t "$SYNTH_IMAGE" "$OOB_DIR/synth" >/dev/null
  ok "built $SYNTH_IMAGE"
}

run_host_once() {
  # Use host python3 if it has boto3; otherwise fall back to uv run with boto3.
  if python3 -c 'import boto3' >/dev/null 2>&1; then
    python3 "$GEN" --endpoint "$OOB_ENDPOINT" --region "$OOB_REGION" --account "$OOB_ACCOUNT_ID" --once "$@"
  elif have uv; then
    uv run --quiet --with "boto3==${SYNTH_BOTO3_VERSION}" "$GEN" --endpoint "$OOB_ENDPOINT" --region "$OOB_REGION" --account "$OOB_ACCOUNT_ID" --once "$@"
  else
    die "boto3 is required for 'synth.sh once' (run it via the container: ./synth.sh start, or install boto3)"
  fi
}

cmd="${1:-status}"; shift || true
case "$cmd" in
  build)
    build_image
    ;;
  start)
    if ! port_responds "$OOB_API_PORT" "/"; then
      log "Floci is not answering; starting the playground stack"
      "$OOB_DIR/up.sh" >/dev/null
    fi
    build_image
    if container_running "$OOB_SYNTH_CONTAINER"; then
      log "synth container already running: $OOB_SYNTH_CONTAINER"
      exit 0
    fi
    if container_exists "$OOB_SYNTH_CONTAINER"; then
      podman rm -f "$OOB_SYNTH_CONTAINER" >/dev/null
    fi
    if ! podman network exists "$OOB_NETWORK" 2>/dev/null; then
      podman network create "$OOB_NETWORK" >/dev/null
    fi
    log "starting $OOB_SYNTH_CONTAINER (every ${OOB_SYNTH_INTERVAL}s, count=${OOB_SYNTH_COUNT})"
    podman run -d --name "$OOB_SYNTH_CONTAINER" \
      --network "$OOB_NETWORK" \
      --security-opt label=disable \
      -e "AWS_ENDPOINT_URL=http://${OOB_FLOCI_CONTAINER}:4566" \
      -e "AWS_REGION=${OOB_REGION}" \
      -e "AWS_DEFAULT_REGION=${OOB_REGION}" \
      -e "AWS_ACCESS_KEY_ID=${OOB_ACCESS_KEY_ID}" \
      -e "AWS_SECRET_ACCESS_KEY=${OOB_SECRET_ACCESS_KEY}" \
      -e "OOB_ACCOUNT_ID=${OOB_ACCOUNT_ID}" \
      -e "PYTHONUNBUFFERED=1" \
      "$SYNTH_IMAGE" --loop --interval "$OOB_SYNTH_INTERVAL" --count "$OOB_SYNTH_COUNT" --seed "${OOB_SYNTH_SEED:-42}" >/dev/null
    # Wait for the first tick to land (the generator prints one JSON line per tick).
    for i in $(seq 1 30); do
      if [[ "$(podman logs "$OOB_SYNTH_CONTAINER" 2>&1 | grep -c '"synth": "tick"')" -ge 1 ]]; then
        ok "synth machine running (first tick written)"
        podman logs --tail 1 "$OOB_SYNTH_CONTAINER" 2>&1 | tail -1
        exit 0
      fi
      sleep 1
    done
    podman logs --tail 20 "$OOB_SYNTH_CONTAINER" 2>&1 || true
    die "synth container did not complete a tick in 30s"
    ;;
  stop)
    if container_exists "$OOB_SYNTH_CONTAINER"; then
      podman rm -f "$OOB_SYNTH_CONTAINER" >/dev/null
      ok "stopped $OOB_SYNTH_CONTAINER"
    else
      log "synth container is not running"
    fi
    ;;
  status)
    echo "Container:"
    podman ps -a --format '  {{.Names}}  {{.Status}}  {{.Image}}' | grep "$OOB_SYNTH_CONTAINER" || echo "  (not created)"
    if port_responds "$OOB_API_PORT" "/"; then
      echo "Data:"
      aws --endpoint-url "$OOB_ENDPOINT" --region "$OOB_REGION" dynamodb scan \
        --table-name oob-lab-findings --select COUNT \
        --query 'Count' --output text 2>/dev/null | awk '{print "  findings rows: " $1}'
      aws --endpoint-url "$OOB_ENDPOINT" --region "$OOB_REGION" ssm get-parameter \
        --name /oob/synth/last-run --query 'Parameter.Value' --output text 2>/dev/null | awk '{print "  last run:      " $1}'
      aws --endpoint-url "$OOB_ENDPOINT" --region "$OOB_REGION" s3api list-objects-v2 \
        --bucket oob-lab-synth-data --query 'length(Contents)' --output text 2>/dev/null | awk '{print "  s3 objects:    " $1}'
    fi
    ;;
  logs)
    podman logs --tail 100 -f "$OOB_SYNTH_CONTAINER" "$@"
    ;;
  once)
    run_host_once "$@"
    ;;
  dry-run)
    python3 "$GEN" --dry-run "$@"
    ;;
  *)
    die "usage: synth.sh [build|start|stop|status|logs|once|dry-run] [args...]"
    ;;
esac
