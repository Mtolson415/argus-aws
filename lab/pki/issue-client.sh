#!/usr/bin/env bash
# Issue an additional mTLS client certificate signed by the lab internal CA.
# Usage (as root on the lab host): /opt/oob/pki/issue-client.sh alice
set -euo pipefail

NAME=${1:?usage: issue-client.sh <name>}
PKI_DIR=${PKI_DIR:-/opt/oob/pki}
DAYS=${DAYS:-180}

if [[ ! -f "$PKI_DIR/ca/ca.key" ]]; then
  echo "CA not initialised at $PKI_DIR (run gen-pki.sh first)" >&2
  exit 1
fi

umask 077
mkdir -p "$PKI_DIR/client"

openssl genrsa -out "$PKI_DIR/client/$NAME.key" 2048 2>/dev/null
openssl req -new -key "$PKI_DIR/client/$NAME.key" \
  -out "$PKI_DIR/client/$NAME.csr" \
  -subj "/C=US/O=OOB Lab/CN=$NAME" 2>/dev/null

cat > "$PKI_DIR/client/$NAME.ext.cnf" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF

openssl x509 -req -in "$PKI_DIR/client/$NAME.csr" \
  -CA "$PKI_DIR/ca/ca.crt" -CAkey "$PKI_DIR/ca/ca.key" -CAcreateserial \
  -out "$PKI_DIR/client/$NAME.crt" -days "$DAYS" -sha256 \
  -extfile "$PKI_DIR/client/$NAME.ext.cnf" 2>/dev/null

rm -f "$PKI_DIR/client/$NAME.csr" "$PKI_DIR/client/$NAME.ext.cnf"
chmod 600 "$PKI_DIR/client/$NAME.key"

echo "[pki] issued client certificate for CN=$NAME: $PKI_DIR/client/$NAME.crt"
