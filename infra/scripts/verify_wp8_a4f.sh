#!/usr/bin/env bash
# Standalone host-side WSL verification script for WP8-A4f (Audit Live Verification).
#
# Safety properties:
# - Never runs `docker compose down`, never deletes/resets volumes, never recreates Audit data.
# - Never prints credentials, tokens, or `.env` values.
# - Fails clearly (non-zero exit) on unexpected responses or topology drift.
# - By default runs read-only checks ONLY. Passing `--submit-relay-probe` explicitly
#   appends ONE synthetic `harness_investigation_observed` event to the immutable Audit log.
set -euo pipefail

SUBMIT_RELAY_PROBE=0
if [[ "${1:-}" == "--submit-relay-probe" ]]; then
  SUBMIT_RELAY_PROBE=1
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--submit-relay-probe]" >&2
  exit 2
fi

EXPECTED_WP7_POLICY_HASH_PREFIX="d0be05ea"
POLICY_TLS_NGINX_CONF="infra/egress/policy-tls-nginx.conf"
POLICY_CA_FILE="infra/egress/certs/policy-ca.crt"
HARNESS_POLICY_FILE="infra/egress/harness-policy.yaml"

pass() { printf "PASS: %s\n" "$1"; }
fail() { printf "FAIL: %s\n" "$1" >&2; exit 1; }

echo "=== 1. Static Nginx route syntax check (inside nginx-unprivileged container) ==="
if NGINX_OUT="$(docker run --rm \
  -v "$(pwd)/${POLICY_TLS_NGINX_CONF}:/etc/nginx/nginx.conf:ro" \
  -v "watchtower_policy-tls-certs:/etc/nginx/certs:ro" \
  --entrypoint nginx \
  nginx/nginx-unprivileged@sha256:4d4a6da0f8f556d28219a23cf9560936a6c340575989adb5446e56847bf74829 \
  -t 2>&1)"; then
  pass "policy-tls-nginx.conf syntax valid"
else
  printf "%s\n" "$NGINX_OUT" >&2
  fail "policy-tls-nginx.conf syntax invalid"
fi

echo "=== 2. Audit network membership allowlist & zero host ports ==="
for svc in watchtower-audit watchtower-audit-tls; do
  CID="$(docker ps -aq --filter "label=com.docker.compose.service=${svc}" | head -n1 || true)"
  if [[ -z "$CID" ]]; then
    fail "container for Compose service '$svc' not found (is the Audit stack running?)"
  fi
  CNAME="$(docker inspect -f '{{.Name}}' "$CID" | sed 's#^/##')"
  PORTS="$(docker inspect -f '{{json .NetworkSettings.Ports}}' "$CID")"
  if [[ "$PORTS" == "{}" || "$PORTS" == *":null"* ]]; then
    pass "$CNAME ($svc) has no host-published ports"
  else
    fail "$CNAME ($svc) exposes host ports: $PORTS"
  fi
done

INGRESS_MEMBERS="$(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' watchtower_wt_audit_ingress)"
for m in $INGRESS_MEMBERS; do
  case "$m" in
    watchtower-audit-tls|watchtower-policy|watchtower-mcp-gateway|watchtower-tool-backend|watchtower-approval|\
    watchtower-watchtower-audit-tls-1|watchtower-watchtower-policy-1|watchtower-watchtower-mcp-gateway-1|watchtower-watchtower-tool-backend-1|watchtower-watchtower-approval-1) ;;
    *) fail "unexpected container on watchtower_wt_audit_ingress: $m" ;;
  esac
done
pass "watchtower_wt_audit_ingress contains only authorized producers: $INGRESS_MEMBERS"

LINK_MEMBERS="$(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' watchtower_wt_audit_link)"
for m in $LINK_MEMBERS; do
  case "$m" in
    watchtower-audit-tls|watchtower-audit|\
    watchtower-watchtower-audit-tls-1|watchtower-watchtower-audit-1) ;;
    *) fail "unexpected container on watchtower_wt_audit_link: $m" ;;
  esac
done
pass "watchtower_wt_audit_link contains only Audit TLS & Audit backend: $LINK_MEMBERS"

echo "=== 3. OpenShell Harness policy & Audit isolation check ==="
echo "Local ${HARNESS_POLICY_FILE} SHA-256: $(sha256sum "$HARNESS_POLICY_FILE" | awk '{print $1}')"
if command -v openshell >/dev/null 2>&1; then
  ACTIVE_HASH="$(openshell policy get watchtower-harness 2>/dev/null | grep -i hash | head -n1 || true)"
  echo "Active OpenShell policy hash line: ${ACTIVE_HASH:-<unavailable>}"
  if [[ -n "$ACTIVE_HASH" && "$ACTIVE_HASH" != *"$EXPECTED_WP7_POLICY_HASH_PREFIX"* ]]; then
    fail "active OpenShell policy hash does not match WP7 prefix $EXPECTED_WP7_POLICY_HASH_PREFIX"
  fi
  pass "OpenShell Harness policy check completed"
else
  echo "SKIP: openshell CLI not on PATH"
fi

echo "=== 4. Policy TLS Sidecar negative route checks (no credentials printed) ==="
docker run --rm --network watchtower_wt_policy_ingress \
  -v "$(pwd)/${POLICY_CA_FILE}:/ca.crt:ro" \
  python:3.12-slim python -c '
import ssl, urllib.error, urllib.request
ctx = ssl.create_default_context(cafile="/ca.crt")
for method, path, expected in [
    ("GET", "/internal/audit-reports", (403, 405)),
    ("GET", "/tools/call", (403, 405)),
    ("GET", "/healthz", (404,)),
    ("POST", "/unknown", (404,)),
]:
    req = urllib.request.Request(f"https://172.28.10.10:8443{path}", data=b"{}" if method == "POST" else None, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    assert code in expected, f"{method} {path} returned {code}, expected {expected}"
print("PASS: Policy TLS Sidecar rejects unsupported methods and unrelated paths")
'

echo "=== 5. Optional authenticated relay probe ==="
if [[ "$SUBMIT_RELAY_PROBE" -eq 1 ]]; then
  echo "NOTE: Appends ONE synthetic harness_investigation_observed event to the immutable Audit log."
  docker run --rm --network watchtower_wt_policy_ingress \
    --env-file <(grep -E '^WATCHTOWER_TOKEN_HARNESS=' .env) \
    -v "$(pwd)/${POLICY_CA_FILE}:/ca.crt:ro" \
    python:3.12-slim python -c '
import json, os, ssl, urllib.request
ctx = ssl.create_default_context(cafile="/ca.crt")
token = os.environ["WATCHTOWER_TOKEN_HARNESS"]
body = json.dumps({
    "event_type": "harness_investigation_observed",
    "severity": "info",
    "incident_id": "inc-a4f000000001",
    "action": "host_verification_probe",
    "decision": "observed",
    "reason_code": "wp8_a4f_live_check",
    "correlation_id": None,
    "metadata": {"source_script": "verify_wp8_a4f"},
}).encode()
req = urllib.request.Request(
    "https://172.28.10.10:8443/internal/audit-reports",
    data=body,
    method="POST",
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
)
with urllib.request.urlopen(req, context=ctx, timeout=7) as r:
    assert r.status == 201, f"expected 201, got {r.status}"
    resp = json.loads(r.read().decode())
    assert resp["ok"] is True and resp["relayed"] is True and resp["audit_status"] == "durably_persisted"
    eid = resp["event_id"]
    print(f"PASS: relay probe accepted event_id={eid}")
'
else
  echo "SKIP: relay probe not run (pass --submit-relay-probe to append one synthetic event)"
fi

echo "=== 6. Layer 5 single-layer isolation probe note ==="
echo "Run Layer 5 isolation probes ONLY in a separate isolated test Compose project with"
echo "DISABLE_LAYERS=identity,input_trust,tool_policy,network_egress (never on the live stack)."
echo "WP8-A4f host script completed."
