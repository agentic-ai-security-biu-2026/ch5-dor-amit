"""Offline verification tests for WP8-A3 Audit runtime topology and TLS PKI."""
from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from watchtower.audit import AuditStore, create_server, load_config

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_AUDIT = REPO_ROOT / "compose.audit.yaml"
NGINX_AUDIT_CONF = REPO_ROOT / "infra" / "egress" / "audit-tls-nginx.conf"
GEN_AUDIT_CERTS = REPO_ROOT / "infra" / "scripts" / "gen_audit_tls_certs.sh"
HARNESS_POLICY = REPO_ROOT / "infra" / "egress" / "harness-policy.yaml"
GITIGNORE = REPO_ROOT / ".gitignore"
DOCKERIGNORE = REPO_ROOT / ".dockerignore"
ENV_EXAMPLE = REPO_ROOT / ".env.example"


class TestAuditComposeAndNginxInvariants(unittest.TestCase):
    def test_compose_audit_security_and_isolation_invariants(self) -> None:
        text = COMPOSE_AUDIT.read_text(encoding="utf-8")
        # Dedicated isolated networks (both internal: true).
        self.assertIn("wt_audit_ingress:", text)
        self.assertIn("wt_audit_link:", text)
        networks_block = text.split("\nnetworks:\n", 1)[1].split("\nvolumes:\n", 1)[0]
        self.assertEqual(networks_block.count("internal: true"), 2)
        self.assertIn("172.28.13.0/24", networks_block)
        self.assertIn("172.28.14.0/24", networks_block)

        # Audit service hardening and zero host ports.
        self.assertIn('command: ["python", "-m", "watchtower.audit"]', text)
        self.assertIn('user: "10001:10001"', text)
        self.assertIn("http://127.0.0.1:8095/healthz", text)
        self.assertIn("AUDIT_DB_PATH: /var/lib/watchtower/audit/audit.db", text)
        self.assertIn("chmod 0700 /var/lib/watchtower/audit", text)
        self.assertIn("chown 10001:10001 /var/lib/watchtower/audit", text)
        self.assertIn("audit-data:/var/lib/watchtower/audit", text)
        self.assertIn("stop_grace_period: 10s", text)
        # No host ports declared anywhere in compose.audit.yaml.
        self.assertNotIn("ports:", text)

        # Exact four authorized producers attached; no monitoring/harness.
        for svc in (
            "watchtower-policy:",
            "watchtower-mcp-gateway:",
            "watchtower-tool-backend:",
            "watchtower-approval:",
        ):
            self.assertIn(svc, text)
        self.assertNotIn("watchtower-monitoring:", text)
        self.assertNotIn("watchtower-harness:", text)

        # Root CA private key NEVER mounted into any container (ignore comments).
        non_comment_services = "\n".join(
            line for line in text.split("services:", 1)[1].splitlines() if not line.lstrip().startswith("#")
        )
        self.assertNotIn("audit-ca.key", non_comment_services)

        # Public CA cert mounted :ro into producers; leaf cert/key only in tls-init.
        self.assertEqual(text.count("audit-ca.crt:/etc/watchtower/certs/audit-ca.crt:ro"), 4)
        self.assertEqual(text.count("audit-tls.key:/run/tls-src/audit-tls.key:ro"), 1)
        self.assertEqual(text.count("audit-tls.crt:/run/tls-src/audit-tls.crt:ro"), 1)

        # Required producer Layer 1 tokens match Identity Registry.
        for token_var in (
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT",
            "WATCHTOWER_TOKEN_MCP_GATEWAY",
            "WATCHTOWER_TOKEN_TOOL_BACKEND",
            "WATCHTOWER_TOKEN_APPROVAL_INTERFACE",
        ):
            self.assertIn(token_var, text)

        # Normal Audit-enabled runtime must NOT inject empty toggle/test-mode env vars.
        for toggle_var in (
            "WATCHTOWER_TEST_MODE",
            "WATCHTOWER_SCOPED_DISABLE_AUDIT",
            "WATCHTOWER_SCOPED_DISABLE_IDENTITY",
        ):
            self.assertNotIn(toggle_var, text)

    def test_nginx_audit_sidecar_route_and_tls_restrictions(self) -> None:
        text = NGINX_AUDIT_CONF.read_text(encoding="utf-8")
        self.assertIn("ssl_protocols       TLSv1.2 TLSv1.3;", text)
        self.assertIn("server_name watchtower-audit-tls;", text)
        self.assertIn("client_max_body_size 16k;", text)
        self.assertIn("location = /audit/events {", text)
        self.assertIn("limit_except POST {", text)
        # Nginx requires quoting regexes that contain {n} quantifiers.
        self.assertIn('location ~ "^/audit/receipts/evt-[0-9a-f]{32}$" {', text)
        self.assertIn("limit_except GET {", text)
        self.assertIn("http://172.28.14.10:8095/audit/events;", text)
        self.assertIn("http://172.28.14.10:8095$request_uri;", text)
        self.assertIn("return 404", text)
        self.assertNotIn("$http_authorization", text)
        self.assertNotIn("$request_body", text)
        self.assertNotIn("$uri", text)

    def test_ignore_files_env_example_and_openshell_policy_untouched(self) -> None:
        self.assertIn("/infra/egress/audit-certs/", GITIGNORE.read_text(encoding="utf-8"))
        self.assertIn("infra/egress/audit-certs/*", DOCKERIGNORE.read_text(encoding="utf-8"))

        env_text = ENV_EXAMPLE.read_text(encoding="utf-8")
        for var in (
            "AUDIT_DB_PATH=",
            "POLICY_AUDIT_URL=",
            "POLICY_AUDIT_CA_FILE=",
            "MCP_GATEWAY_AUDIT_URL=",
            "MCP_GATEWAY_AUDIT_CA_FILE=",
            "TOOL_BACKEND_AUDIT_URL=",
            "TOOL_BACKEND_AUDIT_CA_FILE=",
            "APPROVAL_AUDIT_URL=",
            "APPROVAL_AUDIT_CA_FILE=",
        ):
            self.assertIn(var, env_text)
        # Ensure no accidental 64-hex token literals in .env.example.
        self.assertIsNone(re.search(r"[0-9a-f]{64}", env_text))

        # OpenShell Layer 4 egress policy must NOT expose Audit ingress.
        policy_text = HARNESS_POLICY.read_text(encoding="utf-8")
        self.assertNotIn("172.28.13.", policy_text)
        self.assertNotIn("172.28.14.", policy_text)
        self.assertNotIn("audit", policy_text.lower())

    def test_tool_backend_restart_ledger_has_dedicated_persistent_volume(self) -> None:
        dockerfile = (REPO_ROOT / "Dockerfile.backend-dev").read_text(encoding="utf-8")
        self.assertIn("/app/watchtower/tools/runtime", dockerfile)
        self.assertIn("--uid 10001 app", dockerfile)
        self.assertIn("chown -R app:app", dockerfile)

        compose_bd = (REPO_ROOT / "compose.backend-dev.yaml").read_text(encoding="utf-8")
        self.assertIn("read_only: true", compose_bd)
        self.assertIn("tool-backend-runtime:/app/watchtower/tools/runtime", compose_bd)
        self.assertIn("  tool-backend-runtime:", compose_bd)
        self.assertIn("sim-state:/app/watchtower/simulation/runtime", compose_bd)

    def test_policy_state_has_dedicated_persistent_volume(self) -> None:
        dockerfile = (REPO_ROOT / "Dockerfile.backend-dev").read_text(encoding="utf-8")
        self.assertIn("/app/watchtower/policy/runtime", dockerfile)
        self.assertIn("--uid 10001 app", dockerfile)
        self.assertIn("chown -R app:app", dockerfile)

        compose_bd = (REPO_ROOT / "compose.backend-dev.yaml").read_text(encoding="utf-8")
        self.assertIn("read_only: true", compose_bd)
        self.assertIn("policy-runtime:/app/watchtower/policy/runtime", compose_bd)
        self.assertIn("  policy-runtime:", compose_bd)
        # Ensure Policy does not reuse tool-backend-runtime or audit-data.
        policy_block = compose_bd.split("  watchtower-policy:", 1)[1].split("  watchtower-approval:", 1)[0]
        self.assertNotIn("tool-backend-runtime", policy_block)
        self.assertNotIn("audit-data", policy_block)


class TestAuditTlsPkiAndHandshake(unittest.TestCase):
    def test_gen_audit_tls_certs_permissions_sans_and_ssl_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cert_dir = Path(tmp) / "audit-certs"
            other_ca_dir = Path(tmp) / "other-ca"
            env = {
                **os.environ,
                "AUDIT_TLS_DNS": "watchtower-audit-tls",
                "AUDIT_TLS_IP": "172.28.13.10",
            }
            res = subprocess.run(
                [str(GEN_AUDIT_CERTS), str(cert_dir)],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertIn("DNS:watchtower-audit-tls,IP:172.28.13.10", res.stdout)
            self.assertNotIn("PRIVATE KEY", res.stdout + res.stderr)

            # Generate a second unrelated CA to prove cross-CA rejection.
            subprocess.run(
                [str(GEN_AUDIT_CERTS), str(other_ca_dir)],
                check=True,
                capture_output=True,
                text=True,
                env={**env, "AUDIT_TLS_DNS": "watchtower-policy-tls", "AUDIT_TLS_IP": "172.28.10.10"},
            )

            ca_crt = cert_dir / "audit-ca.crt"
            ca_key = cert_dir / "audit-ca.key"
            tls_crt = cert_dir / "audit-tls.crt"
            tls_key = cert_dir / "audit-tls.key"

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(cert_dir.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(ca_key.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(tls_key.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(ca_crt.stat().st_mode), 0o644)
                self.assertEqual(stat.S_IMODE(tls_crt.stat().st_mode), 0o644)

            # Inspect certificate SAN and constraints via openssl.
            cert_info = subprocess.check_output(
                ["openssl", "x509", "-in", str(tls_crt), "-noout", "-text"],
                text=True,
            )
            self.assertIn("CA:FALSE", cert_info)
            self.assertIn("TLS Web Server Authentication", cert_info)
            self.assertIn("DNS:watchtower-audit-tls", cert_info)
            self.assertIn("IP Address:172.28.13.10", cert_info)

            # Live TLS 1.2/1.3 loopback handshake wrapping the real Audit HTTP server.
            db_path = Path(tmp) / "audit-data" / "audit.db"
            cfg = load_config(
                {
                    "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": "1" * 64,
                    "WATCHTOWER_TOKEN_MCP_GATEWAY": "2" * 64,
                    "WATCHTOWER_TOKEN_TOOL_BACKEND": "3" * 64,
                    "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": "4" * 64,
                    "AUDIT_DB_PATH": str(db_path),
                    "AUDIT_PORT": "0",
                }
            )
            store = AuditStore(db_path)
            srv = create_server(cfg, store=store, host="127.0.0.1", port=0)
            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            server_ctx.load_cert_chain(certfile=str(tls_crt), keyfile=str(tls_key))
            srv.socket = server_ctx.wrap_socket(srv.socket, server_side=True)
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                # 1. Trusted Audit CA + matching DNS SAN succeeds.
                good_ctx = ssl.create_default_context(cafile=str(ca_crt))
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    with good_ctx.wrap_socket(sock, server_hostname="watchtower-audit-tls") as ssock:
                        ssock.sendall(b"GET /healthz HTTP/1.1\r\nHost: watchtower-audit-tls\r\nConnection: close\r\n\r\n")
                        chunks: list[bytes] = []
                        while True:
                            chunk = ssock.recv(4096)
                            if not chunk:
                                break
                            chunks.append(chunk)
                        resp = b"".join(chunks)
                self.assertIn(b"200 OK", resp)
                body = json.loads(resp.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
                self.assertTrue(body["ok"])

                # 2. Trusted Audit CA + matching IP SAN succeeds.
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    with good_ctx.wrap_socket(sock, server_hostname="172.28.13.10") as ssock:
                        self.assertIn(ssock.version(), ("TLSv1.2", "TLSv1.3"))

                # 3. Wrong hostname / SAN rejected.
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        good_ctx.wrap_socket(sock, server_hostname="wrong-host.example")

                # 4. Different CA (untrusted / Policy CA) rejected.
                wrong_ca_ctx = ssl.create_default_context(cafile=str(other_ca_dir / "audit-ca.crt"))
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        wrong_ca_ctx.wrap_socket(sock, server_hostname="watchtower-audit-tls")
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
