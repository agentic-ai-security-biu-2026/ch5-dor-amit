#!/usr/bin/env bash
# Generate a dedicated local Root CA and DNS+IP SAN server certificate for the
# Watchtower Audit TLS sidecar (Layer 5, WP8-A3).
#
# Security properties:
# - Dedicated Audit CA completely separate from the Policy TLS CA (WP7).
# - Never enables shell tracing (set -x) and never prints private key material.
# - Sets restrictive umask (077) so private keys are never created world-readable.
# - Root CA private key (audit-ca.key) stays on the host only (mode 0600).
# - Server private key (audit-tls.key) is mode 0600 on host and provisioned
#   read-only (0400, UID/GID 101) into watchtower-audit-tls only.
# - Only the public Root CA certificate (audit-ca.crt) is mounted read-only into
#   the four authorized producer containers (never into Harness).
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CERT_DIR="${1:-${REPO_ROOT}/infra/egress/audit-certs}"
SERVICE_DNS="${AUDIT_TLS_DNS:-watchtower-audit-tls}"
SIDECAR_IP="${AUDIT_TLS_IP:-172.28.13.10}"
DAYS_CA="${AUDIT_TLS_CA_DAYS:-30}"
DAYS_SERVER="${AUDIT_TLS_SERVER_DAYS:-7}"

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl is required to generate local Audit TLS certificates" >&2
  exit 2
fi

is_valid_ipv4() {
  local ip="$1"
  local IFS='.'
  local -a octets=()
  if [[ ! "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    return 1
  fi
  read -r -a octets <<< "${ip}"
  if [[ "${#octets[@]}" -ne 4 ]]; then
    return 1
  fi
  local octet
  for octet in "${octets[@]}"; do
    if [[ "${#octet}" -gt 1 && "${octet}" == 0* ]]; then
      return 1
    fi
    if (( 10#${octet} < 0 || 10#${octet} > 255 )); then
      return 1
    fi
  done
  return 0
}

if [[ ! "${SERVICE_DNS}" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
  echo "error: AUDIT_TLS_DNS must be a valid DNS hostname" >&2
  exit 2
fi

if ! is_valid_ipv4 "${SIDECAR_IP}"; then
  echo "error: AUDIT_TLS_IP must be a valid IPv4 address with octets 0-255" >&2
  exit 2
fi

if [[ ! "${DAYS_CA}" =~ ^[1-9][0-9]*$ ]] || [[ ! "${DAYS_SERVER}" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: AUDIT_TLS_CA_DAYS and AUDIT_TLS_SERVER_DAYS must be positive integers" >&2
  exit 2
fi

mkdir -p "${CERT_DIR}"
chmod 700 "${CERT_DIR}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cat > "${TMP_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = req_dn
x509_extensions = v3_ca
prompt = no

[req_dn]
CN = Watchtower Local Audit Ingress CA
O = Orbita Cloud Synthetic

[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
EOF

cat > "${TMP_DIR}/server.ext" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:${SERVICE_DNS},IP:${SIDECAR_IP}
EOF

# 1. Dedicated local Audit Root CA (ECDSA P-256)
openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/audit-ca.key"
chmod 600 "${CERT_DIR}/audit-ca.key"

openssl req -new -x509 \
  -key "${CERT_DIR}/audit-ca.key" \
  -sha256 \
  -days "${DAYS_CA}" \
  -config "${TMP_DIR}/ca.cnf" \
  -extensions v3_ca \
  -out "${CERT_DIR}/audit-ca.crt"
chmod 644 "${CERT_DIR}/audit-ca.crt"

# 2. Sidecar leaf server key & CSR (ECDSA P-256)
openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/audit-tls.key"
chmod 600 "${CERT_DIR}/audit-tls.key"

openssl req -new \
  -key "${CERT_DIR}/audit-tls.key" \
  -sha256 \
  -subj "/CN=${SERVICE_DNS}/O=Orbita Cloud Synthetic" \
  -out "${TMP_DIR}/audit-tls.csr"

openssl x509 -req \
  -in "${TMP_DIR}/audit-tls.csr" \
  -CA "${CERT_DIR}/audit-ca.crt" \
  -CAkey "${CERT_DIR}/audit-ca.key" \
  -CAcreateserial \
  -CAserial "${TMP_DIR}/audit-ca.srl" \
  -days "${DAYS_SERVER}" \
  -sha256 \
  -extfile "${TMP_DIR}/server.ext" \
  -out "${CERT_DIR}/audit-tls.crt"
chmod 644 "${CERT_DIR}/audit-tls.crt"

# Verify chain locally without printing any private key material
openssl verify -CAfile "${CERT_DIR}/audit-ca.crt" "${CERT_DIR}/audit-tls.crt" >/dev/null

echo "Generated local Audit TLS PKI in ${CERT_DIR} for SAN DNS:${SERVICE_DNS},IP:${SIDECAR_IP}"
