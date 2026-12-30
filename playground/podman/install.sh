#!/usr/bin/env bash
# Rootless Podman local AWS playground installer.
#
# Pulls pinned images, installs user-level tools, prepares rootless Podman and starts
# Floci + its Web Console + DynamoDB Admin + a local portal. Host packages are installed
# with $PRIV_CMD (default: admin, then sudo fallback); nothing else uses elevation.
# VMs launched by vms/ never use admin/sudo.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config

WITH_EXTRAS=0
WITH_SOC=0
WITH_VMS=0
SKIP_IMAGES=0
IMAGES_ONLY=0
NO_START=0
NO_VERIFY=0
NO_TOOLS=0
PULL_ALWAYS=0
DRY_RUN=0
ASSUME_YES=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

  --core            pull core images only (default)
  --extras          also pull LocalEmu + Moto images (optional alternates)
  --soc             also pull OpenSearch/Dashboards/Grafana/Loki images (not wired)
  --vms             also download Linux cloud images for vms/ (Ubuntu 24.04/22.04, Debian 12)
  --all             --extras --soc --vms
  --skip-images     do not pull container images
  --images-only     pull images and exit (no tools/start/verify)
  --no-tools        skip user-level tool installs (sigma-cli, moto, aws-cdk, awscli, terraform)
  --no-start        do not start the stack
  --no-verify       do not run verify.sh
  --pull-always     pull images even if present
  --dry-run         print what would happen and exit
  --yes             assume yes for the confirmation prompt
  --upgrade         reinstall user tools even if already present
  -h, --help        this help

Host elevation: set PRIV_CMD in config.env (default: admin, falls back to sudo if admin is
missing). Elevation is used ONLY for OS package installation on the host. VMs never elevate.
EOF
}

UPGRADE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --core) ;;
    --extras) WITH_EXTRAS=1 ;;
    --soc) WITH_SOC=1 ;;
    --vms) WITH_VMS=1 ;;
    --all) WITH_EXTRAS=1; WITH_SOC=1; WITH_VMS=1 ;;
    --skip-images) SKIP_IMAGES=1 ;;
    --images-only) IMAGES_ONLY=1 ;;
    --no-tools) NO_TOOLS=1 ;;
    --no-start) NO_START=1 ;;
    --no-verify) NO_VERIFY=1 ;;
    --pull-always) PULL_ALWAYS=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    --upgrade) UPGRADE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

arch_name() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
}

is_fedora() { [[ -r /etc/os-release ]] && grep -q '^ID=fedora' /etc/os-release; }

# --- plan ---------------------------------------------------------------------------------
PLANNED_IMAGES=()
while IFS='|' read -r profile image; do
  [[ -z "${profile:-}" || "$profile" == \#* ]] && continue
  case "$profile" in
    core) PLANNED_IMAGES+=("$image") ;;
    extras) [[ "$WITH_EXTRAS" -eq 1 ]] && PLANNED_IMAGES+=("$image") ;;
    soc) [[ "$WITH_SOC" -eq 1 ]] && PLANNED_IMAGES+=("$image") ;;
    synth) PLANNED_IMAGES+=("$image") ;;
  esac
done < "$OOB_DIR/images/images.txt"

log "rootless Podman playground install plan:"
echo "  repo:            $OOB_REPO_ROOT"
echo "  data dir:        $OOB_DATA_DIR"
echo "  privilege cmd:   PRIV_CMD=${PRIV_CMD:-admin} (host packages only; VMs never elevate)"
echo "  container images:"
for img in "${PLANNED_IMAGES[@]}"; do echo "    - $img"; done
[[ "$SKIP_IMAGES" -eq 1 ]] && echo "    (skipped by --skip-images)"
echo "  user tools:      $([[ "$NO_TOOLS" -eq 1 ]] && echo skipped || echo 'sigma-cli, moto[server], aws-cdk, awscli v2, terraform')"
echo "  VM cloud images: $([[ "$WITH_VMS" -eq 1 ]] && echo 'ubuntu-2404, ubuntu-2204, debian-12' || echo 'not requested (--vms)')"
echo "  start stack:     $([[ "$NO_START" -eq 1 || "$IMAGES_ONLY" -eq 1 ]] && echo no || echo yes)"
echo "  verify:          $([[ "$NO_VERIFY" -eq 1 || "$IMAGES_ONLY" -eq 1 ]] && echo no || echo yes)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  log "dry run; nothing changed"
  exit 0
fi

if [[ "$ASSUME_YES" -eq 0 ]]; then
  read -r -p "Continue? [y/N] " answer
  [[ "$answer" =~ ^[Yy]$ ]] || { echo "aborted"; exit 1; }
fi

# --- package prerequisites ----------------------------------------------------------------
# Fedora package names for the commands we need. Only missing commands trigger elevation.
declare -A PKG=(
  [podman]=podman [curl]=curl [jq]=jq [openssl]=openssl [tar]=tar [git]=git
  [python3]=python3 [ssh-keygen]=openssh-clients [unzip]=unzip
  [genisoimage]=genisoimage [cloud-localds]=cloud-utils-cloud-localds
  [qemu-img]=qemu-img [qemu-system-x86_64]=qemu-kvm [uv]=uv [npm]=npm
)
REQ_BINS=(podman curl jq openssl tar git python3)
if [[ "$WITH_VMS" -eq 1 ]]; then
  REQ_BINS+=(ssh-keygen genisoimage cloud-localds qemu-img qemu-system-x86_64)
fi
if [[ "$NO_TOOLS" -eq 0 ]]; then
  REQ_BINS+=(unzip)
fi

if ! have podman; then
  if is_fedora; then
    log "installing podman with host elevation"
    priv_run dnf install -y podman
  else
    die "podman is missing and this installer only automates Fedora dnf package installs"
  fi
fi

MISSING_PKGS=()
for bin in "${REQ_BINS[@]}"; do
  if ! have "$bin"; then
    pkg="${PKG[$bin]:-$bin}"
    MISSING_PKGS+=("$pkg")
    echo "  missing command '$bin' -> package '$pkg'"
  fi
done
if [[ "${#MISSING_PKGS[@]}" -gt 0 ]]; then
  if is_fedora; then
    if ! priv_resolve; then
      die "missing host packages (${MISSING_PKGS[*]}); set PRIV_CMD=admin or sudo and re-run"
    fi
    log "installing missing host packages with ${PRIV_RESOLVED}: ${MISSING_PKGS[*]}"
    if [[ "$PRIV_RESOLVED" == "sudo" ]]; then
      sudo dnf install -y "${MISSING_PKGS[@]}"
    else
      "$PRIV_RESOLVED" dnf install -y "${MISSING_PKGS[@]}"
    fi
  else
    die "missing commands: ${REQ_BINS[*]}; install the host packages manually and re-run"
  fi
fi

require_podman
ensure_podman_socket

mkdir -p "$OOB_DATA_DIR" "$OOB_BIN_DIR" "$OOB_DATA_DIR/npm"

# --- user-level tools (no elevation) ------------------------------------------------------
install_awscli() {
  if have aws && [[ "$UPGRADE" -eq 0 ]]; then
    ok "aws CLI present: $(aws --version 2>&1 | head -1)"
    return 0
  fi
  local arch zipdir url
  arch="$(arch_name)"
  zipdir="$OOB_DATA_DIR/tools/awscli"
  url="https://awscli.amazonaws.com/awscli-exe-linux-${arch}.zip"
  log "installing AWS CLI v2 into $zipdir"
  mkdir -p "$zipdir"
  if ! curl -fsSL -o "$zipdir/awscliv2.zip" "$url"; then
    warn "could not download AWS CLI v2; skipping"
    return 0
  fi
  unzip -q -o "$zipdir/awscliv2.zip" -d "$zipdir"
  "$zipdir/aws/install" --install-dir "$zipdir/install" --bin-dir "$OOB_BIN_DIR" --update >/dev/null 2>&1 \
    || warn "AWS CLI install script failed (the lab smoke tests need the aws CLI)"
  ok "aws CLI installed"
}

install_terraform() {
  if have terraform && [[ "$UPGRADE" -eq 0 ]]; then
    ok "terraform present: $(terraform version 2>/dev/null | head -1)"
    return 0
  fi
  local arch tfzip url sums expected
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) warn "unsupported architecture for terraform download"; return 0 ;;
  esac
  tfzip="$OOB_DATA_DIR/tools/terraform_${TERRAFORM_VERSION}_linux_${arch}.zip"
  url="https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_${arch}.zip"
  log "installing Terraform ${TERRAFORM_VERSION}"
  mkdir -p "$OOB_DATA_DIR/tools"
  if ! curl -fsSL -o "$tfzip" "$url"; then
    warn "could not download Terraform; skipping"
    return 0
  fi
  sums="$(curl -fsSL "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_SHA256SUMS" || true)"
  expected="$(awk -v f="terraform_${TERRAFORM_VERSION}_linux_${arch}.zip" '$2==f {print $1}' <<<"$sums")"
  if [[ -n "$expected" ]]; then
    if ! echo "${expected}  ${tfzip}" | sha256sum -c - >/dev/null 2>&1; then
      die "Terraform download checksum mismatch"
    fi
  else
    warn "could not fetch Terraform checksum; installing without verification"
  fi
  unzip -q -o "$tfzip" terraform -d "$OOB_DATA_DIR/tools"
  install -m 0755 "$OOB_DATA_DIR/tools/terraform" "$OOB_BIN_DIR/terraform"
  ok "terraform installed to $OOB_BIN_DIR/terraform"
}

install_uv_tools() {
  if ! have uv; then
    warn "uv not available; skipping sigma-cli and moto server installs"
    return 0
  fi
  log "installing/updating sigma-cli==${SIGMA_CLI_VERSION} and moto[server]==${MOTO_VERSION} via uv tool"
  uv tool install --quiet "sigma-cli==${SIGMA_CLI_VERSION}" 2>&1 | tail -2 || warn "sigma-cli install failed (optional)"
  uv tool install --quiet "moto[server]==${MOTO_VERSION}" 2>&1 | tail -2 || warn "moto server install failed (optional)"
}

install_cdk() {
  if ! have npm; then
    warn "npm not available; skipping aws-cdk install (optional)"
    return 0
  fi
  if [[ -x "$OOB_DATA_DIR/npm/bin/cdk" && "$UPGRADE" -eq 0 ]]; then
    ok "aws-cdk present: $("$OOB_DATA_DIR/npm/bin/cdk" --version 2>/dev/null || echo installed)"
    return 0
  fi
  log "installing aws-cdk@${CDK_VERSION} into $OOB_DATA_DIR/npm (this can take a minute)"
  if npm install --silent --no-fund --no-audit --prefix "$OOB_DATA_DIR/npm" --global "aws-cdk@${CDK_VERSION}" >>"$OOB_DATA_DIR/npm-install.log" 2>&1; then
    ok "aws-cdk installed"
  else
    warn "aws-cdk install failed; see $OOB_DATA_DIR/npm-install.log (optional)"
  fi
}

if [[ "$IMAGES_ONLY" -eq 0 && "$NO_TOOLS" -eq 0 ]]; then
  install_awscli
  install_terraform
  install_uv_tools
  install_cdk
fi

# --- pull container images ----------------------------------------------------------------
if [[ "$SKIP_IMAGES" -eq 0 ]]; then
  log "pulling container images"
  for img in "${PLANNED_IMAGES[@]}"; do
    if [[ "$PULL_ALWAYS" -eq 1 ]] || ! image_exists "$img"; then
      log "pulling $img"
      podman pull "$img" >/dev/null
      ok "pulled $img"
    else
      log "image already present: $img"
    fi
  done
else
  log "skipping container image pulls (--skip-images)"
fi

# --- VM cloud images (optional) -----------------------------------------------------------
if [[ "$WITH_VMS" -eq 1 ]]; then
  "$OOB_DIR/vms/download-vm-images.sh"
fi

if [[ "$IMAGES_ONLY" -eq 1 ]]; then
  log "images-only requested; done"
  exit 0
fi

# --- start + verify -----------------------------------------------------------------------
if [[ "$NO_START" -eq 0 ]]; then
  "$OOB_DIR/up.sh"
fi

if [[ "$NO_VERIFY" -eq 0 && "$NO_START" -eq 0 ]]; then
  "$OOB_DIR/verify.sh"
fi

cat <<EOF

Next steps:
  source playground/podman/env.sh
  playground/podman/gui.sh          # open the portal / consoles
  playground/podman/status.sh
  playground/podman/terraform-local.sh apply
  playground/podman/vms/up-vm.sh lab-ubuntu --image ubuntu-2404 --ssh-port 2222
EOF
