#!/usr/bin/env bash
# Stop and delete a playground VM (overlay, seed, keys, logs). Base cloud images are kept.
# Usage: vm-destroy.sh NAME [--yes]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/../lib/common.sh"
load_config

NAME="${1:-}"; shift || true
[[ -n "$NAME" ]] || die "usage: vm-destroy.sh NAME [--yes]"
YES=0
[[ "${1:-}" == "--yes" || "${1:-}" == "-y" ]] && YES=1

VM_DIR="$OOB_DATA_DIR/vms/$NAME"
[[ -d "$VM_DIR" ]] || die "no such VM '$NAME'"

if [[ "$YES" -eq 0 ]]; then
  read -r -p "Destroy VM '$NAME' and its overlay/key material? [y/N] " answer
  [[ "$answer" =~ ^[Yy]$ ]] || { echo "aborted"; exit 1; }
fi

"$SCRIPT_DIR/vm-stop.sh" "$NAME" >/dev/null 2>&1 || true
rm -rf "$VM_DIR"
ok "VM '$NAME' destroyed"
