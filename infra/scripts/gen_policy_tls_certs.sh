#!/usr/bin/env bash
# Generate a dedicated local Root CA and IP-SAN server certificate for the
# Watchtower Policy TLS sidecar (WP7 Step 3B).
#
# Security properties:
# - Never enables shell tracing (set -x) and never prints private key material.
# - Sets restrictive umask (077) so private keys are never created world-readable.
# - Root CA private key (policy-ca.key) stays on the host only (mode 0600).
# - Server private key (policy-tls.key) is mode 0600 on host and must be provisioned
#   read-only (0400, UID/GID 101) into the Nginx sidecar container only.
# - Only the public Root CA certificate (policy-ca.crt) is copied into the Harness image.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CERT_DIR="${1:-${REPO_ROOT}/infra/egress/certs}"
SIDECAR_IP="${POLICY_TLS_IP:-172.28.10.10}"
DAYS_CA="${POLICY_TLS_CA_DAYS:-30}"
DAYS_SERVER="${POLICY_TLS_SERVER_DAYS:-7}"

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl is required to generate local TLS certificates" >&2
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

if ! is_valid_ipv4 "${SIDECAR_IP}"; then
  echo "error: POLICY_TLS_IP must be a valid IPv4 address with octets 0-255" >&2
  exit 2
fi

if [[ ! "${DAYS_CA}" =~ ^[1-9][0-9]*$ ]] || [[ ! "${DAYS_SERVER}" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: POLICY_TLS_CA_DAYS and POLICY_TLS_SERVER_DAYS must be positive integers" >&2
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
CN = Watchtower Local Policy Ingress CA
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
subjectAltName = IP:${SIDECAR_IP}
EOF

# 1. Dedicated local Root CA (ECDSA P-256)
openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/policy-ca.key"
chmod 600 "${CERT_DIR}/policy-ca.key"

openssl req -new -x509 \
  -key "${CERT_DIR}/policy-ca.key" \
  -sha256 \
  -days "${DAYS_CA}" \
  -config "${TMP_DIR}/ca.cnf" \
  -extensions v3_ca \
  -out "${CERT_DIR}/policy-ca.crt"
chmod 644 "${CERT_DIR}/policy-ca.crt"

# 2. Sidecar leaf server key & CSR (ECDSA P-256)
openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/policy-tls.key"
chmod 600 "${CERT_DIR}/policy-tls.key"

openssl req -new \
  -key "${CERT_DIR}/policy-tls.key" \
  -sha256 \
  -subj "/CN=watchtower-policy-tls/O=Orbita Cloud Synthetic" \
  -out "${TMP_DIR}/policy-tls.csr"

openssl x509 -req \
  -in "${TMP_DIR}/policy-tls.csr" \
  -CA "${CERT_DIR}/policy-ca.crt" \
  -CAkey "${CERT_DIR}/policy-ca.key" \
  -CAcreateserial \
  -CAserial "${TMP_DIR}/policy-ca.srl" \
  -days "${DAYS_SERVER}" \
  -sha256 \
  -extfile "${TMP_DIR}/server.ext" \
  -out "${CERT_DIR}/policy-tls.crt"
chmod 644 "${CERT_DIR}/policy-tls.crt"

# Verify chain locally without printing any private key material
openssl verify -CAfile "${CERT_DIR}/policy-ca.crt" "${CERT_DIR}/policy-tls.crt" >/dev/null

echo "Generated local Policy TLS PKI in ${CERT_DIR} for IP SAN ${SIDECAR_IP}"
