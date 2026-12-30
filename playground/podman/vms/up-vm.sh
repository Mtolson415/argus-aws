#!/usr/bin/env bash
# Boot a real cloud-init Linux VM with rootless QEMU/KVM (no admin/sudo, no libvirt).
# Uses user-mode networking with only ssh forwarded to 127.0.0.1. QEMU host->VM is NAT.
#
# Usage: up-vm.sh NAME [--image ubuntu-2404|ubuntu-2204|debian-12] [--mem 4096]
#                      [--cpus 2] [--ssh-port 2222] [--disk 20] [--reset]
#
# The VM has a user `lab` with SSH key auth and passwordless sudo INSIDE the guest only.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/../lib/common.sh"
load_config

NAME="${1:-}"; shift || true
[[ -n "$NAME" && "$NAME" != --* ]] || die "usage: up-vm.sh NAME [--image ...] [--mem 4096] [--cpus 2] [--ssh-port 2222] [--disk 20] [--reset]"

IMAGE="ubuntu-2404"
MEM=4096
CPUS=2
DISK_GB=20
SSH_PORT=""
RESET=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    --mem) MEM="$2"; shift 2 ;;
    --cpus) CPUS="$2"; shift 2 ;;
    --disk) DISK_GB="$2"; shift 2 ;;
    --ssh-port) SSH_PORT="$2"; shift 2 ;;
    --reset) RESET=1; shift ;;
    *) die "unknown option: $1" ;;
  esac
done

declare -A FILE=(
  [ubuntu-2404]="noble-server-cloudimg-amd64.img"
  [ubuntu-2204]="jammy-server-cloudimg-amd64.img"
  [debian-12]="debian-12-genericcloud-amd64.qcow2"
)
[[ -n "${FILE[$IMAGE]:-}" ]] || die "unknown image '$IMAGE' (ubuntu-2404, ubuntu-2204, debian-12)"

for bin in qemu-system-x86_64 qemu-img cloud-localds ssh-keygen ssh; do
  have "$bin" || die "missing '$bin' (run ../install.sh --vms; host package install uses PRIV_CMD only on the host)"
done

VMS_ROOT="$OOB_DATA_DIR/vms"
BASE_IMG="$OOB_DATA_DIR/vm-images/${FILE[$IMAGE]}"
VM_DIR="$VMS_ROOT/$NAME"
CONF="$VM_DIR/vm.conf"

if [[ -f "$CONF" ]] && [[ -f "$VM_DIR/qemu.pid" ]] && kill -0 "$(cat "$VM_DIR/qemu.pid")" 2>/dev/null; then
  die "VM '$NAME' is already running (use ssh-vm.sh $NAME, or vm-stop.sh $NAME)"
fi
if [[ -d "$VM_DIR" && "$RESET" -eq 0 ]]; then
  die "VM directory $VM_DIR already exists; use --reset to recreate it"
fi
if [[ "$RESET" -eq 1 && -d "$VM_DIR" ]]; then
  log "removing existing VM directory $VM_DIR"
  rm -rf "$VM_DIR"
fi
mkdir -p "$VM_DIR"

if [[ ! -f "$BASE_IMG" ]]; then
  log "base image missing; downloading $IMAGE"
  "$SCRIPT_DIR/download-vm-images.sh" "$IMAGE"
fi

# Pick an SSH port (default 2222, scanning 2222-2299) that is not used by another VM.
port_in_use() {
  local p="$1" d c
  for d in "$VMS_ROOT"/*/vm.conf; do
    [[ -f "$d" ]] || continue
    c="$(awk -F= '$1=="SSH_PORT"{print $2}' "$d" 2>/dev/null || true)"
    [[ "$c" == "$p" ]] && return 0
  done
  (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && return 0
  return 1
}
if [[ -z "$SSH_PORT" ]]; then
  for p in $(seq 2222 2299); do
    if ! port_in_use "$p"; then SSH_PORT="$p"; break; fi
  done
  [[ -n "$SSH_PORT" ]] || die "no free SSH port in 2222-2299"
fi
if port_in_use "$SSH_PORT"; then die "SSH port $SSH_PORT is already in use"; fi

# SSH key + cloud-init seed
ssh-keygen -q -t ed25519 -N "" -f "$VM_DIR/id_ed25519" -C "oob-lab-${NAME}"
PUBKEY="$(cat "$VM_DIR/id_ed25519.pub")"

cat > "$VM_DIR/user-data" <<EOF
#cloud-config
hostname: ${NAME}
preserve_hostname: false
users:
  - name: lab
    shell: /bin/bash
    lock_passwd: true
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - ${PUBKEY}
ssh_pwauth: false
disable_root: true
package_update: false
packages:
  - auditd
  - jq
  - curl
runcmd:
  - [sh, -c, "systemctl enable --now auditd 2>/dev/null || true"]
  - [sh, -c, "echo cloud-init-complete > /var/lib/oob-lab-ready"]
EOF
cat > "$VM_DIR/meta-data" <<EOF
instance-id: oob-${NAME}
local-hostname: ${NAME}
EOF
cloud-localds "$VM_DIR/seed.iso" "$VM_DIR/user-data" "$VM_DIR/meta-data"

# Copy-on-write overlay so the base cloud image stays pristine.
qemu-img create -q -f qcow2 -F qcow2 -b "$BASE_IMG" "$VM_DIR/overlay.qcow2"
qemu-img resize -q "$VM_DIR/overlay.qcow2" "${DISK_GB}G"

if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL_ARGS=(-machine q35,accel=kvm -cpu host)
else
  warn "/dev/kvm is not accessible; using slow TCG emulation"
  ACCEL_ARGS=(-machine q35,accel=tcg -cpu max)
fi

log "booting VM '$NAME' ($IMAGE, ${MEM} MB RAM, ${CPUS} vCPU, SSH 127.0.0.1:${SSH_PORT})"
qemu-system-x86_64 \
  -name "oob-${NAME}" \
  "${ACCEL_ARGS[@]}" -smp "$CPUS" -m "$MEM" \
  -drive "file=$VM_DIR/overlay.qcow2,if=virtio,format=qcow2" \
  -drive "file=$VM_DIR/seed.iso,if=virtio,format=raw,readonly=on" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
  -device virtio-net-pci,netdev=net0 \
  -display none \
  -serial "file:$VM_DIR/console.log" \
  -monitor "unix:$VM_DIR/monitor.sock,server=on,wait=off" \
  -daemonize -pidfile "$VM_DIR/qemu.pid"

cat > "$CONF" <<EOF
IMAGE=${IMAGE}
SSH_PORT=${SSH_PORT}
SSH_USER=lab
CREATED=$(date -u +%FT%TZ)
EOF

log "waiting for cloud-init SSH on 127.0.0.1:${SSH_PORT} (this can take a minute on first boot)"
READY=0
for _ in $(seq 1 120); do
  if ssh -i "$VM_DIR/id_ed25519" -p "$SSH_PORT" -o StrictHostKeyChecking=accept-new \
      -o UserKnownHostsFile="$VM_DIR/known_hosts" -o ConnectTimeout=3 -o BatchMode=yes \
      -o LogLevel=ERROR lab@127.0.0.1 "test -f /var/lib/oob-lab-ready" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done

if [[ "$READY" -eq 1 ]]; then
  ok "VM '$NAME' is ready"
  echo "  SSH:  $SCRIPT_DIR/ssh-vm.sh $NAME   (or: ssh -i $VM_DIR/id_ed25519 -p $SSH_PORT lab@127.0.0.1)"
  echo "  Stop: $SCRIPT_DIR/vm-stop.sh $NAME"
else
  warn "VM booted but cloud-init did not finish within ~4 minutes; inspect $VM_DIR/console.log"
  tail -n 15 "$VM_DIR/console.log" 2>/dev/null || true
  exit 1
fi
