#!/usr/bin/env bash
# Generates the lab internal CA and mTLS material under /opt/oob/pki.
# OpenSSL is the open-source stand-in for ACM Private CA; see docs/decisions.md
# (ADR-003) for the step-ca upgrade path (automated issuance/rotation).
set -euo pipefail

PKI_DIR=${PKI_DIR:-/opt/oob/pki}
DAYS=${DAYS:-365}

mkdir -p "$PKI_DIR"/{ca,server,client}

if [[ -f "$PKI_DIR/ca/ca.crt" && -f "$PKI_DIR/server/server.crt" && -f "$PKI_DIR/client/operator.crt" ]]; then
  echo "[pki] existing PKI found; skipping"
  exit 0
fi

umask 077

# --- Root CA -----------------------------------------------------------------
openssl genrsa -out "$PKI_DIR/ca/ca.key" 4096 2>/dev/null
openssl req -x509 -new -nodes -key "$PKI_DIR/ca/ca.key" -sha256 -days "$DAYS" \
  -out "$PKI_DIR/ca/ca.crt" \
  -subj "/C=US/O=OOB Lab/CN=OOB Lab Root CA" 2>/dev/null

# --- Server certificate (mock PiKVM, mTLS serverAuth) ------------------------
openssl genrsa -out "$PKI_DIR/server/server.key" 2048 2>/dev/null
openssl req -new -key "$PKI_DIR/server/server.key" \
  -out "$PKI_DIR/server/server.csr" \
  -subj "/C=US/O=OOB Lab/CN=mock-pikvm.internal" 2>/dev/null

cat > "$PKI_DIR/server/ext.cnf" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,DNS:mock-pikvm.internal,IP:127.0.0.1
EOF

openssl x509 -req -in "$PKI_DIR/server/server.csr" \
  -CA "$PKI_DIR/ca/ca.crt" -CAkey "$PKI_DIR/ca/ca.key" -CAcreateserial \
  -out "$PKI_DIR/server/server.crt" -days "$DAYS" -sha256 \
  -extfile "$PKI_DIR/server/ext.cnf" 2>/dev/null

# --- Operator client certificate (mTLS clientAuth) ---------------------------
openssl genrsa -out "$PKI_DIR/client/operator.key" 2048 2>/dev/null
openssl req -new -key "$PKI_DIR/client/operator.key" \
  -out "$PKI_DIR/client/operator.csr" \
  -subj "/C=US/O=OOB Lab/CN=operator" 2>/dev/null

cat > "$PKI_DIR/client/ext.cnf" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF

openssl x509 -req -in "$PKI_DIR/client/operator.csr" \
  -CA "$PKI_DIR/ca/ca.crt" -CAkey "$PKI_DIR/ca/ca.key" -CAcreateserial \
  -out "$PKI_DIR/client/operator.crt" -days "$DAYS" -sha256 \
  -extfile "$PKI_DIR/client/ext.cnf" 2>/dev/null

rm -f "$PKI_DIR"/server/*.csr "$PKI_DIR/server/ext.cnf" \
      "$PKI_DIR"/client/*.csr "$PKI_DIR/client/ext.cnf"

chmod 600 "$PKI_DIR/ca/ca.key" "$PKI_DIR/server/server.key" "$PKI_DIR/client/operator.key"

echo "[pki] generated CA, server (mock-pikvm), and client (operator) certificates in $PKI_DIR"
