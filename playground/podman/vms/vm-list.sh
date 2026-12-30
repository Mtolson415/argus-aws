#!/usr/bin/env bash
# List playground VMs with their state, SSH port and base image.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/../lib/common.sh"
load_config

VMS_ROOT="$OOB_DATA_DIR/vms"
if [[ ! -d "$VMS_ROOT" ]] || ! ls "$VMS_ROOT"/*/vm.conf >/dev/null 2>&1; then
  echo "  (no VMs; create one with: vms/up-vm.sh lab-ubuntu --image ubuntu-2404)"
  exit 0
fi

for conf in "$VMS_ROOT"/*/vm.conf; do
  dir="$(dirname "$conf")"
  name="$(basename "$dir")"
  port="$(awk -F= '$1=="SSH_PORT"{print $2}' "$conf")"
  image="$(awk -F= '$1=="IMAGE"{print $2}' "$conf")"
  state="stopped"
  if [[ -f "$dir/qemu.pid" ]] && kill -0 "$(cat "$dir/qemu.pid")" 2>/dev/null; then
    state="running (pid $(cat "$dir/qemu.pid"))"
  fi
  printf '  %-16s %-24s ssh 127.0.0.1:%s  image=%s\n' "$name" "$state" "$port" "$image"
done
