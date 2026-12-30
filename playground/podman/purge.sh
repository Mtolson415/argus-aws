#!/usr/bin/env bash
# Remove the playground completely: containers, network, Floci volume, pulled images
# and optionally the data directory (VM images, rendered portal, terraform-local state).
# Usage: purge.sh [--yes] [--keep-data] [--keep-images]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config

require_podman

YES=0; KEEP_DATA=0; KEEP_IMAGES=0
for arg in "$@"; do
  case "$arg" in
    --yes|-y) YES=1 ;;
    --keep-data) KEEP_DATA=1 ;;
    --keep-images) KEEP_IMAGES=1 ;;
    *) die "unknown option: $arg" ;;
  esac
done

if [[ "$YES" -eq 0 ]]; then
  echo "This removes the OOB playground containers, network '$OOB_NETWORK', volume '$OOB_FLOCI_DATA_VOLUME',"
  echo "and (unless --keep-*) images and data in $OOB_DATA_DIR."
  read -r -p "Type purge to continue: " answer
  [[ "$answer" == "purge" ]] || { echo "aborted"; exit 1; }
fi

"$OOB_DIR/down.sh" >/dev/null 2>&1 || true
if podman volume exists "$OOB_FLOCI_DATA_VOLUME" 2>/dev/null; then
  podman volume rm -f "$OOB_FLOCI_DATA_VOLUME" >/dev/null && log "removed volume $OOB_FLOCI_DATA_VOLUME"
fi
if podman network exists "$OOB_NETWORK" 2>/dev/null; then
  if podman network rm "$OOB_NETWORK" >/dev/null 2>&1; then
    log "removed network $OOB_NETWORK"
  else
    warn "could not remove network $OOB_NETWORK (still in use?)"
  fi
fi
if [[ "$KEEP_IMAGES" -eq 0 ]]; then
  while IFS='|' read -r profile image; do
    [[ -z "${profile:-}" || "$profile" == \#* ]] && continue
    if image_exists "$image"; then
      podman rmi "$image" >/dev/null 2>&1 && log "removed image $image" || warn "could not remove image $image"
    fi
  done < "$OOB_DIR/images/images.txt"
  for extra in "$SYNTH_IMAGE" "public.ecr.aws/lambda/python:3.12"; do
    if image_exists "$extra"; then
      podman rmi "$extra" >/dev/null 2>&1 || true
    fi
  done
fi
if [[ "$KEEP_DATA" -eq 0 && -d "$OOB_DATA_DIR" ]]; then
  rm -rf "$OOB_DATA_DIR"
  log "removed data directory $OOB_DATA_DIR"
fi
ok "purge complete"
