"""Integration tests for Policy Harness Audit Relay (POST /internal/audit-reports, WP8-A4b).

Covers Audit Contract Rev 4 §3.4 end-to-end over loopback HTTP with real Policy
authentication, request parsing, A4a shared event rules, and a stub/real Audit server.
"""
from __future__ import annotations

import json
import secrets
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from watchtower.audit import server as audit_server
from watchtower.common.audit_client import AuditClient, canonical_sha256
from watchtower.policy import audit_relay
from watchtower.policy import server as policy_server

HARNESS_TOKEN = secrets.token_hex(32)
POLICY_TOKEN = secrets.token_hex(32)
GATEWAY_TOKEN = secrets.token_hex(32)
BACKEND_TOKEN = secrets.token_hex(32)
APPROVAL_TOKEN = secrets.token_hex(32)

INC = "inc-" + "a" * 12


def _valid_report(**overrides) -> dict:
    report = {
        "event_type": "harness_investigation_observed",
        "severity": "info",
        "incident_id": INC,
        "action": "investigation_start",
        "decision": "observed",
        "reason_code": "started",
        "correlation_id": "call-1",
        "metadata": {"stage": "ingress"},
    }
    report.update(overrides)
    return report


def _http_post(url: str, raw: bytes, *, token: str | None = HARNESS_TOKEN, extra_headers: dict | None = None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=raw, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class _StubGateway:
    """Counts calls so tests can verify the relay never calls Gateway/Backend."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                parent.calls.append(body)
                out = json.dumps({"ok": True, "tool": body.get("tool"), "result": {"entries": []}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _StubAudit:
    """Configurable loopback Audit server for status, replay, and invalid-ACK tests."""

    def __init__(self, handler_fn=None) -> None:
        self.received: list[dict] = []
        self.handler_fn = handler_fn or self._default_reply
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length)
                event = json.loads(raw.decode("utf-8"))
                parent.received.append(event)
                status, body = parent.handler_fn(event)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @staticmethod
    def _default_reply(event: dict) -> tuple[int, bytes]:
        ack = {
            "ok": True,
            "durable_ack": True,
            "status": "durably_persisted",
            "ack_id": "ack-" + "b" * 32,
            "event_id": event["event_id"],
            "payload_sha256": canonical_sha256(event),
            "persisted_at_utc": "2026-12-19T12:00:00Z",
            "idempotent_replay": False,
        }
        return 201, json.dumps(ack).encode()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class PolicyAuditRelayTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.gw = _StubGateway()
        self.audit = _StubAudit()
        self.env = {
            "WATCHTOWER_TOKEN_HARNESS": HARNESS_TOKEN,
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
            "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
            "GATEWAY_URL": self.gw.url,
            "POLICY_STATE_DB": str(Path(self._tmp.name) / "policy.sqlite3"),
        }
        self.config = policy_server.load_config(self.env)
        self.config["audit"] = AuditClient(self.audit.url, POLICY_TOKEN, allow_plain_http=True)
        self.server = policy_server.create_server(self.config, host="127.0.0.1", port=0)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.relay_url = f"{self.base_url}{audit_relay.RELAY_PATH}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.audit.close()
        self.gw.close()
        self._tmp.cleanup()

    def test_valid_relay_event_stamps_trusted_fields_and_returns_201(self) -> None:
        status, body = _http_post(self.relay_url, json.dumps(_valid_report()).encode())
        self.assertEqual(status, 201)
        self.assertEqual(set(body), {"ok", "relayed", "event_id", "audit_status"})
        self.assertEqual(body["ok"], True)
        self.assertEqual(body["relayed"], True)
        self.assertEqual(body["audit_status"], "durably_persisted")
        self.assertRegex(body["event_id"], r"^evt-[0-9a-f]{32}$")
        self.assertEqual(len(self.audit.received), 1)
        sent = self.audit.received[0]
        self.assertEqual(sent["source"], "policy_enforcement")
        self.assertEqual(sent["actor"], "harness")
        self.assertEqual(sent["actor_provenance"], "delegated_caller")
        self.assertEqual(sent["event_id"], body["event_id"])
        self.assertEqual(self.gw.calls, [])

    def test_valid_input_trust_rejected_with_null_incident_id(self) -> None:
        report = _valid_report(
            event_type="input_trust_rejected",
            incident_id=None,
            action="alert_validate",
            decision="rejected",
            reason_code="schema_invalid",
            correlation_id=None,
        )
        status, body = _http_post(self.relay_url, json.dumps(report).encode())
        self.assertEqual(status, 201)
        self.assertTrue(body["relayed"])
        self.assertIsNone(self.audit.received[0]["incident_id"])

    def test_identical_relay_posts_get_distinct_event_ids_and_no_auto_retry(self) -> None:
        raw = json.dumps(_valid_report()).encode()
        s1, b1 = _http_post(self.relay_url, raw)
        s2, b2 = _http_post(self.relay_url, raw)
        self.assertEqual((s1, s2), (201, 201))
        self.assertNotEqual(b1["event_id"], b2["event_id"])
        self.assertEqual(len(self.audit.received), 2)
        self.assertEqual(self.audit.received[0]["event_id"], b1["event_id"])
        self.assertEqual(self.audit.received[1]["event_id"], b2["event_id"])

        # A failing forward is attempted exactly once (no automatic retry).
        self.audit.received.clear()
        self.audit.handler_fn = lambda ev: (
            503,
            json.dumps({"ok": False, "error": {"code": "storage_unavailable"}}).encode(),
        )
        s3, b3 = _http_post(self.relay_url, raw)
        self.assertEqual((s3, b3["error"]["code"], b3["error"]["retryable"]), (503, "audit_unavailable", True))
        self.assertEqual(len(self.audit.received), 1)

    def test_forward_preserves_200_idempotent_replay(self) -> None:
        def replay_reply(event: dict) -> tuple[int, bytes]:
            ack = {
                "ok": True,
                "durable_ack": True,
                "status": "durably_persisted",
                "ack_id": "ack-" + "b" * 32,
                "event_id": event["event_id"],
                "payload_sha256": canonical_sha256(event),
                "persisted_at_utc": "2026-12-19T12:00:00Z",
                "idempotent_replay": True,
            }
            return 200, json.dumps(ack).encode()

        self.audit.handler_fn = replay_reply
        client = AuditClient(self.audit.url, POLICY_TOKEN, allow_plain_http=True)
        event = audit_relay.validate_and_build_relay_event(json.dumps(_valid_report()).encode())
        status, body = audit_relay.forward_relay_event(client, event)
        self.assertEqual(status, 200)
        self.assertEqual(body["event_id"], event["event_id"])
        self.assertEqual(body["audit_status"], "durably_persisted")

    def test_unknown_fields_and_spoofed_identity_rejected(self) -> None:
        for extra in (
            {"source": "policy_enforcement"},
            {"actor": "policy_enforcement"},
            {"actor_provenance": "service_self"},
            {"event_id": "evt-" + "1" * 32},
            {"persisted_at_utc": "2026-12-19T12:00:00Z"},
            {"ack_id": "ack-" + "1" * 32},
        ):
            with self.subTest(extra=extra):
                report = {**_valid_report(), **extra}
                status, body = _http_post(self.relay_url, json.dumps(report).encode())
                self.assertEqual(status, 400)
                self.assertEqual(body["error"]["code"], "invalid_request")
        self.assertEqual(self.audit.received, [])

    def test_oversized_body_duplicate_keys_nan_and_secrets_rejected(self) -> None:
        big = b'{"x":"' + (b"a" * (audit_relay.MAX_RELAY_BODY_BYTES + 10)) + b'"}'
        status, body = _http_post(self.relay_url, big)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "invalid_request")

        dup = b'{"event_type":"harness_investigation_observed","event_type":"harness_investigation_observed"}'
        status, _ = _http_post(self.relay_url, dup)
        self.assertEqual(status, 400)

        nan_body = json.dumps(_valid_report(metadata={"x": 1})).replace('"x": 1', '"x": NaN').encode()
        status, _ = _http_post(self.relay_url, nan_body)
        self.assertEqual(status, 400)

        for secret in ("Bearer abc", "bearer xyz", "-----BEGIN PRIVATE KEY-----"):
            with self.subTest(secret=secret):
                status, _ = _http_post(self.relay_url, json.dumps(_valid_report(metadata={"note": secret})).encode())
                self.assertEqual(status, 400)

        self.assertEqual(self.audit.received, [])

    def test_auth_401_and_wrong_identity_403(self) -> None:
        from watchtower.identity.registry import Inbound

        raw = json.dumps(_valid_report()).encode()
        status, body = _http_post(self.relay_url, raw, token=None)
        self.assertEqual((status, body["error"]["code"]), (401, "unauthorized"))
        status, body = _http_post(self.relay_url, raw, token=secrets.token_hex(32))
        self.assertEqual((status, body["error"]["code"]), (401, "unauthorized"))
        # Default policy_enforcement inbound table accepts only harness, so other tokens get 401.
        status, body = _http_post(self.relay_url, raw, token=POLICY_TOKEN)
        self.assertEqual((status, body["error"]["code"]), (401, "unauthorized"))
        # If another valid identity ever reaches the relay handler, it fails closed with 403.
        alt_inbound = Inbound("policy_enforcement", {POLICY_TOKEN: "policy_enforcement", GATEWAY_TOKEN: "mcp_gateway"})
        cfg = {**self.config, "inbound": alt_inbound}
        srv = policy_server.create_server(cfg, host="127.0.0.1", port=0)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}{audit_relay.RELAY_PATH}"
            for tok in (POLICY_TOKEN, GATEWAY_TOKEN):
                status, body = _http_post(url, raw, token=tok)
                self.assertEqual((status, body["error"]["code"]), (403, "forbidden"))
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(self.audit.received, [])

    def test_anonymous_test_identity_fails_closed_403(self) -> None:
        env = {
            **self.env,
            "WATCHTOWER_TEST_MODE": "isolated_synthetic",
            "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
        }
        cfg = policy_server.load_config(env)
        cfg["audit"] = AuditClient(self.audit.url, POLICY_TOKEN, allow_plain_http=True)
        srv = policy_server.create_server(cfg, host="127.0.0.1", port=0)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}{audit_relay.RELAY_PATH}"
            status, body = _http_post(url, json.dumps(_valid_report()).encode(), token=None)
            self.assertEqual(status, 403)
            self.assertEqual(body["error"]["code"], "forbidden")
            self.assertEqual(body["relayed"], False)
            self.assertEqual(self.audit.received, [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_audit_unavailable_disabled_and_invalid_ack_no_recursion(self) -> None:
        raw = json.dumps(_valid_report()).encode()

        self.audit.handler_fn = lambda ev: (
            503,
            json.dumps({"ok": False, "error": {"code": "audit_disabled_test"}}).encode(),
        )
        status, body = _http_post(self.relay_url, raw)
        self.assertEqual(status, 503)
        self.assertEqual(body["error"]["code"], "audit_disabled_test")
        self.assertFalse(body["error"]["retryable"])
        self.assertEqual(len(self.audit.received), 1)

        self.audit.received.clear()
        self.audit.handler_fn = lambda ev: (201, b"not-json")
        status, body = _http_post(self.relay_url, raw)
        self.assertEqual(status, 502)
        self.assertEqual(body["error"]["code"], "internal_error")
        self.assertEqual(len(self.audit.received), 1)

        self.audit.received.clear()
        self.audit.handler_fn = lambda ev: (
            503,
            json.dumps({"ok": False, "error": {"code": "storage_unavailable"}}).encode(),
        )
        status, body = _http_post(self.relay_url, raw)
        self.assertEqual(status, 503)
        self.assertEqual(body["error"]["code"], "audit_unavailable")
        self.assertTrue(body["error"]["retryable"])
        # Anti-recursion: exactly one forward attempt, no service_error_observed emitted.
        self.assertEqual(len(self.audit.received), 1)

    def test_relay_budget_isolated_from_tools_call_and_no_429(self) -> None:
        guard = audit_relay.RelayRateAndConcurrencyGuard(burst=1, refill_per_second=0.001, max_concurrent=1)
        cfg = {**self.config, "relay_guard": guard}
        srv = policy_server.create_server(cfg, host="127.0.0.1", port=0)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            relay_url = f"http://127.0.0.1:{srv.server_port}{audit_relay.RELAY_PATH}"
            tool_url = f"http://127.0.0.1:{srv.server_port}/tools/call"
            raw = json.dumps(_valid_report()).encode()
            self.assertEqual(_http_post(relay_url, raw)[0], 201)
            sat_status, sat_body = _http_post(relay_url, raw)
            self.assertEqual(sat_status, 503)
            self.assertNotEqual(sat_status, 429)
            self.assertEqual(sat_body["error"]["code"], "audit_unavailable")
            self.assertTrue(sat_body["error"]["retryable"])
            # /tools/call remains unaffected and succeeds immediately.
            tool_body = json.dumps({
                "call_id": "call-tool-1",
                "incident_id": INC,
                "tool": "query_logs",
                "args": {"service": "payment-worker", "limit": 1},
            }).encode()
            t_status, t_resp = _http_post(tool_url, tool_body)
            self.assertEqual(t_status, 200)
            self.assertEqual(t_resp["outcome"], "EXECUTED")
            self.assertEqual(len(self.gw.calls), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_end_to_end_with_real_audit_service(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_env = {
                "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
                "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
                "WATCHTOWER_TOKEN_TOOL_BACKEND": BACKEND_TOKEN,
                "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": APPROVAL_TOKEN,
                "AUDIT_DB_PATH": str(Path(tmpdir) / "audit.db"),
                "AUDIT_HOST": "127.0.0.1",
                "AUDIT_PORT": "0",
            }
            audit_cfg = audit_server.load_config(audit_env)
            real_audit = audit_server.create_server(audit_cfg)
            audit_th = threading.Thread(target=real_audit.serve_forever, daemon=True)
            audit_th.start()
            audit_url = f"http://127.0.0.1:{real_audit.server_port}"
            p_cfg = policy_server.load_config(self.env)
            p_cfg["audit"] = AuditClient(audit_url, POLICY_TOKEN, allow_plain_http=True)
            p_srv = policy_server.create_server(p_cfg, host="127.0.0.1", port=0)
            p_th = threading.Thread(target=p_srv.serve_forever, daemon=True)
            p_th.start()
            try:
                status, body = _http_post(
                    f"http://127.0.0.1:{p_srv.server_port}{audit_relay.RELAY_PATH}",
                    json.dumps(_valid_report()).encode(),
                )
                self.assertEqual(status, 201)
                self.assertEqual(body["audit_status"], "durably_persisted")
                self.assertEqual(self.gw.calls, [])
            finally:
                p_srv.shutdown()
                p_srv.server_close()
                real_audit.shutdown()
                real_audit.server_close()


if __name__ == "__main__":
    unittest.main()
