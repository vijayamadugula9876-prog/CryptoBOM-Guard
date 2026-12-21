#!/bin/sh
# TEST USE ONLY: generates a weak self-signed RSA 1024 certificate and starts nginx.
set -eu

CERT_DIR="/etc/nginx/certs"
CERT_FILE="${CERT_DIR}/cert.pem"
KEY_FILE="${CERT_DIR}/key.pem"

mkdir -p "${CERT_DIR}"

if [ ! -f "${CERT_FILE}" ] || [ ! -f "${KEY_FILE}" ]; then
    echo "Generating weak self-signed RSA 1024 test certificate (TEST USE ONLY)..."
    openssl req -x509 \
        -newkey rsa:1024 \
        -sha256 \
        -nodes \
        -days 30 \
        -keyout "${KEY_FILE}" \
        -out "${CERT_FILE}" \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" \
        -addext "extendedKeyUsage=serverAuth"
    chmod 644 "${CERT_FILE}"
    chmod 600 "${KEY_FILE}"
fi

echo "OpenSSL: $(openssl version)"
if openssl list -tls-groups 2>/dev/null | grep -qi "X25519MLKEM768"; then
    echo "PQC group check: X25519MLKEM768 supported"
else
    echo "WARNING: X25519MLKEM768 not listed by openssl list -tls-groups" >&2
fi

nginx -t
exec nginx -g "daemon off;"
