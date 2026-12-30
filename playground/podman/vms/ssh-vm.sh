#!/usr/bin/env bash
# SSH into a playground VM (rootless QEMU user-mode port forward on 127.0.0.1).
# Usage: ssh-vm.sh NAME [command ...]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/../lib/common.sh"
load_config

NAME="${1:-}"; shift || true
[[ -n "$NAME" ]] || die "usage: ssh-vm.sh NAME [command ...]"

VM_DIR="$OOB_DATA_DIR/vms/$NAME"
CONF="$VM_DIR/vm.conf"
[[ -f "$CONF" ]] || die "no such VM '$NAME' (see vm-list.sh)"

PORT="$(awk -F= '$1=="SSH_PORT"{print $2}' "$CONF")"
USER_NAME="$(awk -F= '$1=="SSH_USER"{print $2}' "$CONF")"
if [[ -f "$VM_DIR/qemu.pid" ]] && ! kill -0 "$(cat "$VM_DIR/qemu.pid")" 2>/dev/null; then
  die "VM '$NAME' is not running (recreate it with up-vm.sh $NAME --reset)"
fi

exec ssh -i "$VM_DIR/id_ed25519" -p "$PORT" \
  -o StrictHostKeyChecking=accept-new \
  -o UserKnownHostsFile="$VM_DIR/known_hosts" \
  -o ConnectTimeout=8 \
  "${USER_NAME:-lab}@127.0.0.1" "$@"
