#!/usr/bin/env bash
# Stop a running playground VM (SIGTERM to QEMU; flushes the qcow2 overlay).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/../lib/common.sh"
load_config

NAME="${1:-}"
[[ -n "$NAME" ]] || die "usage: vm-stop.sh NAME"
VM_DIR="$OOB_DATA_DIR/vms/$NAME"
[[ -d "$VM_DIR" ]] || die "no such VM '$NAME'"

if [[ ! -f "$VM_DIR/qemu.pid" ]]; then
  log "VM '$NAME' has no pid file (already stopped?)"
  exit 0
fi
PID="$(cat "$VM_DIR/qemu.pid")"
if kill -0 "$PID" 2>/dev/null; then
  log "stopping VM '$NAME' (pid $PID)"
  kill -TERM "$PID" 2>/dev/null || true
  for _ in $(seq 1 20); do
    if ! kill -0 "$PID" 2>/dev/null; then break; fi
    sleep 0.5
  done
  if kill -0 "$PID" 2>/dev/null; then
    warn "QEMU did not exit after 10s; sending SIGKILL"
    kill -KILL "$PID" 2>/dev/null || true
  fi
fi
rm -f "$VM_DIR/qemu.pid"
ok "VM '$NAME' stopped (overlay and state kept)"
