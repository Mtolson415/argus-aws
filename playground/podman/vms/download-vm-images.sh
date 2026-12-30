#!/usr/bin/env bash
# Download official Linux cloud images (qcow2) for the rootless QEMU/KVM practice VMs.
# Checksums are fetched from each vendor's checksum file and verified before use.
# No admin/sudo is used: QEMU runs in user mode using /dev/kvm directly and SLIRP networking.
#
# Usage: download-vm-images.sh [--list] [image ...]
#   images: ubuntu-2404 (default), ubuntu-2204, debian-12
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/../lib/common.sh"
load_config

VM_IMG_ROOT="$OOB_DATA_DIR/vm-images"
mkdir -p "$VM_IMG_ROOT"

ALL_IMAGES=(ubuntu-2404 ubuntu-2204 debian-12)
declare -A URL=(
  [ubuntu-2404]="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
  [ubuntu-2204]="https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img"
  [debian-12]="https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2"
)
declare -A SUM_URL=(
  [ubuntu-2404]="https://cloud-images.ubuntu.com/noble/current/SHA256SUMS"
  [ubuntu-2204]="https://cloud-images.ubuntu.com/jammy/current/SHA256SUMS"
  [debian-12]="https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS"
)
declare -A SUM_ALGO=([ubuntu-2404]=sha256 [ubuntu-2204]=sha256 [debian-12]=sha512)
declare -A FILE=(
  [ubuntu-2404]="noble-server-cloudimg-amd64.img"
  [ubuntu-2204]="jammy-server-cloudimg-amd64.img"
  [debian-12]="debian-12-genericcloud-amd64.qcow2"
)

list_images() {
  echo "Available VM images:"
  local name
  for name in "${ALL_IMAGES[@]}"; do
    echo "  $name  ($(basename "$URL[$name]"))"
  done
}

if [[ "${1:-}" == "--list" ]]; then
  list_images
  exit 0
fi
if [[ $# -eq 0 ]]; then
  set -- "${ALL_IMAGES[@]}"
fi

fetch_sum() {
  local sum_url="$1" file="$2"
  curl -fsSL --retry 3 "$sum_url" | awk -v f="$file" '{name=$2; sub(/^\*/, "", name); gsub(/\r/, "", name); if (name==f) {print $1; exit}}'
}

download_one() {
  local name="$1"
  [[ -n "${URL[$name]:-}" ]] || die "unknown VM image '$name' (use --list)"
  have curl || die "curl is required"
  have qemu-img || die "qemu-img is required (install.sh --vms installs QEMU with PRIV_CMD)"
  local dest="$VM_IMG_ROOT/${FILE[$name]}"
  local algo="${SUM_ALGO[$name]}" expected actual part
  log "fetching checksum for $name"
  expected="$(fetch_sum "${SUM_URL[$name]}" "${FILE[$name]}" || true)"
  [[ -n "$expected" ]] || die "could not find ${FILE[$name]} in ${SUM_URL[$name]}"

  if [[ -f "$dest" && -f "${dest}.sha" && "$(cat "${dest}.sha")" == "$expected" ]]; then
    log "already downloaded and verified: $dest"
    return 0
  fi

  part="${dest}.part"
  log "downloading $name -> $dest"
  curl -fL --retry 3 --retry-delay 3 -C - -o "$part" "${URL[$name]}" || die "download failed for $name"
  actual="$("${algo}sum" "$part" | awk '{print $1}')"
  if [[ "$actual" != "$expected" ]]; then
    rm -f "$part"
    die "checksum mismatch for $name: expected $expected got $actual"
  fi
  mv -f "$part" "$dest"
  echo "$expected" > "${dest}.sha"
  ok "verified $dest ($("${algo}sum" "$dest" | awk '{print $1}' | cut -c1-16)…)"
}

for name in "$@"; do
  download_one "$name"
done
log "VM images stored in $VM_IMG_ROOT"
