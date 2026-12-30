#!/usr/bin/env bash
# Shared helpers for the rootless Podman local AWS playground.
# shellcheck shell=bash

if [[ -n "${OOB_COMMON_LOADED:-}" ]]; then
  return 0 2>/dev/null || exit 0
fi
OOB_COMMON_LOADED=1

set -euo pipefail

if [[ -t 1 ]]; then
  C_RESET=$'\e[0m'; C_BLUE=$'\e[34m'; C_GREEN=$'\e[32m'; C_YELLOW=$'\e[33m'; C_RED=$'\e[31m'
else
  C_RESET=""; C_BLUE=""; C_GREEN=""; C_YELLOW=""; C_RED=""
fi

log()  { printf '%s[oob]%s %s\n' "$C_BLUE" "$C_RESET" "$*"; }
ok()   { printf '%s[oob][ok]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s[oob][warn]%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()  { printf '%s[oob][error]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

OOB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OOB_REPO_ROOT="$(cd "$OOB_DIR/../.." && pwd)"

load_config() {
  local cfg="$OOB_DIR/config.env"
  if [[ ! -f "$cfg" && -f "$OOB_DIR/config.env.example" ]]; then
    cp "$OOB_DIR/config.env.example" "$cfg"
    log "created $cfg from config.env.example (edit it to customize)"
  fi
  # shellcheck disable=SC1091
  [[ -f "$cfg" ]] && source "$cfg"
  # shellcheck disable=SC1091
  source "$OOB_DIR/versions.lock"

  export OOB_REPO_ROOT OOB_DIR
  export OOB_DATA_DIR="${OOB_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/oob-lab}"
  export OOB_BIN_DIR="${OOB_BIN_DIR:-$HOME/.local/bin}"
  export OOB_NETWORK="${OOB_NETWORK:-floci-net}"
  export OOB_FLOCI_CONTAINER="${OOB_FLOCI_CONTAINER:-oob-floci}"
  export OOB_FLOCI_DATA_VOLUME="${OOB_FLOCI_DATA_VOLUME:-oob-floci-data}"
  export OOB_API_PORT="${OOB_API_PORT:-4566}"
  export OOB_UI_PORT="${OOB_UI_PORT:-4500}"
  export OOB_DDB_ADMIN_CONTAINER="${OOB_DDB_ADMIN_CONTAINER:-oob-dynamodb-admin}"
  export OOB_DDB_ADMIN_PORT="${OOB_DDB_ADMIN_PORT:-8001}"
  export OOB_PORTAL_CONTAINER="${OOB_PORTAL_CONTAINER:-oob-portal}"
  export OOB_PORTAL_PORT="${OOB_PORTAL_PORT:-8088}"
  export OOB_ACCOUNT_ID="${OOB_ACCOUNT_ID:-123456789012}"
  export OOB_REGION="${OOB_REGION:-us-east-1}"
  export OOB_ACCESS_KEY_ID="${OOB_ACCESS_KEY_ID:-123456789012}"
  export OOB_SECRET_ACCESS_KEY="${OOB_SECRET_ACCESS_KEY:-test}"
  export OOB_UI_CONTAINER="${OOB_UI_CONTAINER:-oob-floci-ui}"
  export OOB_UI_RUNTIME_CONTAINER="floci-aws-${OOB_UI_CONTAINER}"
  export OOB_SYNTH_CONTAINER="${OOB_SYNTH_CONTAINER:-oob-synth}"
  export OOB_SYNTH_INTERVAL="${OOB_SYNTH_INTERVAL:-30}"
  export OOB_SYNTH_COUNT="${OOB_SYNTH_COUNT:-3}"
  export OOB_SYNTH_SEED="${OOB_SYNTH_SEED:-42}"
  export OOB_SYNTH_ENABLED="${OOB_SYNTH_ENABLED:-1}"
  export OOB_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  export OOB_PODMAN_SOCKET="$OOB_RUNTIME_DIR/podman/podman.sock"
  export OOB_ENDPOINT="http://127.0.0.1:${OOB_API_PORT}"
  export OOB_TERRAFORM_DIR="$OOB_DATA_DIR/terraform-local"
}

require_podman() {
  have podman || die "podman is not installed (run ./install.sh; it will install host packages with PRIV_CMD)"
  if [[ "$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null || true)" != "true" ]]; then
    warn "podman is not running rootless; this playground is designed for rootless Podman"
  fi
}

ensure_podman_socket() {
  if [[ -S "$OOB_PODMAN_SOCKET" ]]; then
    return 0
  fi
  if have systemctl && systemctl --user list-unit-files podman.socket >/dev/null 2>&1; then
    log "enabling rootless podman.socket (systemd --user)"
    systemctl --user enable --now podman.socket || die "could not start podman.socket"
  else
    die "podman.socket is not available at $OOB_PODMAN_SOCKET. Start it manually: podman system service --time=0 unix://$OOB_PODMAN_SOCKET"
  fi
  local i
  for i in $(seq 1 30); do
    [[ -S "$OOB_PODMAN_SOCKET" ]] && return 0
    sleep 0.25
  done
  die "podman.socket did not appear at $OOB_PODMAN_SOCKET"
}

# Resolve the host elevation command. We prefer `admin` (the user's sudo replacement) and
# fall back to `sudo` only if `admin` is unavailable. Only used for OS package installation.
priv_resolve() {
  if [[ -n "${PRIV_CMD:-}" ]] && have "$PRIV_CMD"; then
    PRIV_RESOLVED="$PRIV_CMD"
    return 0
  fi
  if have admin; then
    PRIV_RESOLVED="admin"
    return 0
  fi
  if have sudo; then
    PRIV_RESOLVED="sudo"
    warn "PRIV_CMD='${PRIV_CMD:-admin}' not found; falling back to sudo for host packages"
    return 0
  fi
  PRIV_RESOLVED=""
  return 1
}

priv_run() {
  if priv_resolve; then
    if [[ "$PRIV_RESOLVED" == "sudo" ]]; then
      sudo "$@"
    else
      "$PRIV_RESOLVED" "$@"
    fi
  else
    die "no elevation command available (set PRIV_CMD=admin or install the missing package manually): $*"
  fi
}

port_responds() {
  local port="$1" path="${2:-/}"
  curl -sS -o /dev/null --max-time 2 "http://127.0.0.1:${port}${path}" 2>/dev/null
}

wait_http() {
  local port="$1" path="${2:-/}" tries="${3:-60}" i
  for ((i = 0; i < tries; i++)); do
    if port_responds "$port" "$path"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

container_running() {
  [[ "$(podman inspect -f '{{.State.Running}}' "$1" 2>/dev/null || true)" == "true" ]]
}

container_exists() {
  podman container exists "$1" 2>/dev/null
}

image_exists() {
  podman image exists "$1" 2>/dev/null
}

# Render the portal template with the configured ports/credentials.
render_portal() {
  local src="$OOB_DIR/portal/index.html" outdir="$OOB_DATA_DIR/portal"
  mkdir -p "$outdir"
  sed -e "s|__API_PORT__|${OOB_API_PORT}|g" \
      -e "s|__UI_PORT__|${OOB_UI_PORT}|g" \
      -e "s|__DDB_PORT__|${OOB_DDB_ADMIN_PORT}|g" \
      -e "s|__ACCOUNT_ID__|${OOB_ACCOUNT_ID}|g" \
      -e "s|__REGION__|${OOB_REGION}|g" \
      "$src" > "$outdir/index.html"
}
