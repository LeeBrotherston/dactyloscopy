#!/usr/bin/env bash
# Generate the harvester CA and server certificate.
#
# The CA is baked into the browser client image so the browsers trust the
# harvester server without any certificate-error flags. The server certificate
# covers the names the clients use to reach it.
#
# Usage: ./gen-certs.sh [--force]
set -euo pipefail
cd "$(dirname "$0")"

CERTS=certs

if [[ -f "$CERTS/ca.crt" && -f "$CERTS/server.crt" && "${1:-}" != "--force" ]]; then
  echo "certificates already exist in $CERTS/ (use --force to regenerate)"
  exit 0
fi

mkdir -p "$CERTS"

# --- CA (self-signed, 10 years) ---
# Explicit SKI/AKI: OpenSSL 4.x no longer auto-adds them, and strict verifiers
# (Python ssl, Firefox) reject a self-signed CA without an Authority Key Id.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$CERTS/ca.key" -out "$CERTS/ca.crt" -days 3650 \
  -subj "/CN=dactyloscopy harvester CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -addext "authorityKeyIdentifier=keyid:always"

# --- server leaf (signed by the CA, 2 years) ---
openssl req -newkey rsa:2048 -nodes \
  -keyout "$CERTS/server.key" -out "$CERTS/server.csr" \
  -subj "/CN=harvester.local"

cat > "$CERTS/server.ext" <<EOF
subjectAltName=DNS:harvester.local,DNS:harvester-server,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
basicConstraints=CA:FALSE
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF

openssl x509 -req -in "$CERTS/server.csr" \
  -CA "$CERTS/ca.crt" -CAkey "$CERTS/ca.key" -CAcreateserial \
  -out "$CERTS/server.crt" -days 730 -extfile "$CERTS/server.ext"

rm -f "$CERTS/server.csr" "$CERTS/server.ext"

echo "wrote $CERTS/{ca.crt,ca.key,server.crt,server.key}"