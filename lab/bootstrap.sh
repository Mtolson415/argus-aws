#!/usr/bin/env bash
# OOB lab host bootstrap. Executed once by cloud-init as root.
# Idempotent: safe to re-run.
set -euo pipefail

LOG_DIR=/var/log/oob
mkdir -p "$LOG_DIR" /opt/oob
exec > >(tee -a "$LOG_DIR/bootstrap.log") 2>&1

log() { echo "[bootstrap] $(date -u +%FT%TZ) $*"; }
log "starting"

export DEBIAN_FRONTEND=noninteractive

# --- packages ---------------------------------------------------------------
apt-get update -y
apt-get install -y --no-install-recommends \
  python3 openssl ca-certificates curl awscli

# --- SSM agent (management plane; the SG has no ingress rules) --------------
if ! systemctl is-active --quiet amazon-ssm-agent 2>/dev/null; then
  log "installing amazon-ssm-agent"
  curl -fsSL -o /tmp/amazon-ssm-agent.deb \
    https://s3.amazonaws.com/ec2-downloads-windows/SSMAgent/latest/debian_amd64/amazon-ssm-agent.deb
  dpkg -i /tmp/amazon-ssm-agent.deb || apt-get install -f -y
  systemctl enable --now amazon-ssm-agent
fi

# --- service account --------------------------------------------------------
id -u oob >/dev/null 2>&1 || useradd --system --home-dir /opt/oob --shell /usr/sbin/nologin oob

# --- internal PKI (OpenSSL CA + mTLS server/client certs) -------------------
bash /opt/oob/pki/gen-pki.sh
chown -R oob:oob /opt/oob /var/log/oob
chmod 750 /opt/oob /opt/oob/pki /opt/oob/pki/ca /opt/oob/pki/server /opt/oob/pki/client

# --- mock PiKVM service -----------------------------------------------------
install -m 0644 /opt/oob/mock-pikvm/mock-pikvm.service /etc/systemd/system/mock-pikvm.service
systemctl daemon-reload
systemctl enable --now mock-pikvm.service
sleep 2
systemctl is-active --quiet mock-pikvm.service || log "WARN: mock-pikvm.service is not active"

# --- CloudWatch agent: ship /var/log/oob/*.log to /aws/oob/lab-host --------
if ! command -v amazon-cloudwatch-agent-ctl >/dev/null 2>&1; then
  log "installing amazon-cloudwatch-agent"
  curl -fsSL -o /tmp/amazon-cloudwatch-agent.deb \
    https://amazoncloudwatch-agent.s3.amazonaws.com/ubuntu/amd64/latest/amazon-cloudwatch-agent.deb || true
  if [[ -s /tmp/amazon-cloudwatch-agent.deb ]]; then
    dpkg -i /tmp/amazon-cloudwatch-agent.deb || apt-get install -f -y || true
  fi
fi

if command -v amazon-cloudwatch-agent-ctl >/dev/null 2>&1; then
  amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s \
    -c file:/opt/oob/cloudwatch-agent/config.json || log "WARN: CloudWatch agent failed to start"
else
  log "WARN: CloudWatch agent not installed; logs remain local to the instance"
fi

# --- break-glass local account (password in SSM SecureString) ---------------
TOKEN=$(curl -fsS -X PUT "http://169.254.169.254/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 120")
REGION=$(curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" \
  http://169.254.169.254/latest/meta-data/placement/region)

if ! id -u oob-breakglass >/dev/null 2>&1; then
  if PW=$(AWS_DEFAULT_REGION="$REGION" aws ssm get-parameter \
      --name /oob/lab/breakglass-password --with-decryption \
      --query Parameter.Value --output text 2>/dev/null); then
    useradd -m -s /bin/bash oob-breakglass
    echo "oob-breakglass:${PW}" | chpasswd
    usermod -aG sudo oob-breakglass
    unset PW
    log "break-glass user created (password in SSM /oob/lab/breakglass-password)"
  else
    log "WARN: could not read /oob/lab/breakglass-password; skipping break-glass user"
  fi
fi

log "complete"
