"""Integration tests for WP8-A2 Audit HTTP Service (loopback ephemeral ports, temp DB)."""
from __future__ import annotations

import http.client
import io
import json
import logging
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from watchtower.audit import (
    MAX_RAW_EVENT_BYTES,
    AuditConfigError,
    AuditStore,
    StorageUnavailableError,
    create_server,
    load_config,
)

TOKENS = {
    "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": "1" * 64,
    "WATCHTOWER_TOKEN_MCP_GATEWAY": "2" * 64,
    "WATCHTOWER_TOKEN_TOOL_BACKEND": "3" * 64,
    "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": "4" * 64,
}
HARNESS_TOKEN = "5" * 64
INCIDENT_ID = "inc-" + "a" * 32
APPROVAL_ID = "apr-" + "b" * 32
ACTION_BINDING = "c" * 64


def _make_event(
    *,
    event_id: str | None = None,
    event_type: str = "tool_policy_decision",
    source: str = "policy_enforcement",
    actor: str = "policy_enforcement",
    actor_provenance: str = "service_self",
    severity: str = "info",
    incident_id: str | None = INCIDENT_ID,
    action: str = "query_logs",
    decision: str = "allow",
    reason_code: str = "allowed_read_only",
    correlation_id: str | None = "call-123",
    metadata: dict | None = None,
) -> dict:
    return {
        "schema_version": "1.0.0",
        "event_id": event_id or ("evt-" + "1" * 32),
        "event_type": event_type,
        "severity": severity,
        "incident_id": incident_id,
        "source": source,
        "actor": actor,
        "actor_provenance": actor_provenance,
        "action": action,
        "decision": decision,
        "reason_code": reason_code,
        "correlation_id": correlation_id,
        "occurred_at_utc": "2026-12-19T12:00:00Z",
        "metadata": {} if metadata is None else metadata,
    }


def _approval_consumed(event_id: str | None = None) -> dict:
    return _make_event(
        event_id=event_id or ("evt-" + "2" * 32),
        event_type="approval_consumed",
        source="approval_interface",
        actor="policy_enforcement",
        actor_provenance="delegated_caller",
        severity="high",
        action="approval_consume",
        decision="consumed",
        reason_code="approval_consumed",
        correlation_id=APPROVAL_ID,
        metadata={"call_id": "call-abc", "action_binding": ACTION_BINDING, "extra_note": "do-not-expose"},
    )


class _RunningAuditServer:
    def __init__(self, env: dict[str, str]) -> None:
        self.config = load_config(env)
        self.store = AuditStore(self.config.db_path)
        self.server = create_server(self.config, store=self.store, host="127.0.0.1", port=0)
        self.host, self.port = self.server.server_address[:2]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def post_event(self, event: dict, token: str | None) -> tuple[int, dict]:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        body = json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return self.request("POST", "/audit/events", body=body, headers=headers)

    def get_receipt(self, event_id: str, token: str | None) -> tuple[int, dict]:
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        return self.request("GET", f"/audit/receipts/{event_id}", headers=headers)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)


class TestAuditHttpService(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "audit" / "audit.db"
        self.base_env = {**TOKENS, "AUDIT_DB_PATH": str(self.db_path), "AUDIT_PORT": "0"}
        self._servers: list[_RunningAuditServer] = []

    def tearDown(self) -> None:
        for srv in self._servers:
            srv.close()
        self._tmp.cleanup()

    def _start(self, extra_env: dict[str, str] | None = None) -> _RunningAuditServer:
        env = {**self.base_env, **(extra_env or {})}
        srv = _RunningAuditServer(env)
        self._servers.append(srv)
        return srv

    def test_healthz_is_unauthenticated_and_minimal(self) -> None:
        srv = self._start()
        status, body = srv.request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": True, "component": "audit-service", "audit_enabled": True})

    def test_load_config_fails_closed_when_tokens_missing(self) -> None:
        with self.assertRaises(AuditConfigError):
            load_config({"AUDIT_DB_PATH": str(self.db_path)})

    def test_post_new_event_replay_and_conflict(self) -> None:
        srv = self._start()
        ev = _make_event()
        status1, ack1 = srv.post_event(ev, TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"])
        self.assertEqual(status1, 201)
        self.assertTrue(ack1["ok"])
        self.assertTrue(ack1["durable_ack"])
        self.assertEqual(ack1["status"], "durably_persisted")
        self.assertFalse(ack1["idempotent_replay"])

        status2, ack2 = srv.post_event(ev, TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"])
        self.assertEqual(status2, 200)
        self.assertTrue(ack2["idempotent_replay"])
        self.assertEqual(ack2["ack_id"], ack1["ack_id"])
        self.assertEqual(ack2["persisted_at_utc"], ack1["persisted_at_utc"])

        altered = _make_event(reason_code="different_reason")
        status3, body3 = srv.post_event(altered, TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"])
        self.assertEqual(status3, 409)
        self.assertFalse(body3["durable_ack"])
        self.assertEqual(body3["error"]["code"], "event_id_conflict")

    def test_auth_failure_and_source_derived_from_token_only(self) -> None:
        srv = self._start()
        ev = _make_event()
        for bad_token in (None, "0" * 64, HARNESS_TOKEN):
            status, body = srv.post_event(ev, bad_token)
            self.assertEqual(status, 401)
            self.assertEqual(body["error"]["code"], "unauthorized")

        # Spoofed source: authenticated as policy_enforcement, body claims approval_interface.
        spoofed = _approval_consumed()
        status, body = srv.post_event(spoofed, TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"])
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], "producer_not_authorized")

    def test_producer_allowlist_for_all_four_direct_producers(self) -> None:
        srv = self._start()
        cases = [
            (TOKENS["WATCHTOWER_TOKEN_APPROVAL_INTERFACE"], _approval_consumed("evt-" + "a" * 32), 201),
            (
                TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"],
                _make_event(
                    event_id="evt-" + "b" * 32,
                    event_type="input_trust_rejected",
                    source="policy_enforcement",
                    actor="harness",
                    actor_provenance="delegated_caller",
                    incident_id=None,
                    decision="rejected",
                    correlation_id=None,
                ),
                201,
            ),
            (
                TOKENS["WATCHTOWER_TOKEN_MCP_GATEWAY"],
                _make_event(
                    event_id="evt-" + "c" * 32,
                    event_type="gateway_forward_observed",
                    source="mcp_gateway",
                    actor="mcp_gateway",
                    actor_provenance="service_self",
                    decision="observed",
                ),
                201,
            ),
            (
                TOKENS["WATCHTOWER_TOKEN_TOOL_BACKEND"],
                _make_event(
                    event_id="evt-" + "d" * 32,
                    event_type="read_only_tool_executed",
                    source="tool_backend",
                    actor="tool_backend",
                    actor_provenance="service_self",
                    decision="executed",
                    metadata={"execution_id": "exec-123"},
                ),
                201,
            ),
            # Disallowed event type for mcp_gateway.
            (
                TOKENS["WATCHTOWER_TOKEN_MCP_GATEWAY"],
                _make_event(
                    event_id="evt-" + "e" * 32,
                    event_type="restart_execution_result",
                    source="mcp_gateway",
                    actor="mcp_gateway",
                    decision="executed",
                    metadata={"approval_id": APPROVAL_ID, "execution_id": "exec-1"},
                ),
                403,
            ),
        ]
        for token, event, expected in cases:
            with self.subTest(event_type=event["event_type"], expected=expected):
                status, _ = srv.post_event(event, token)
                self.assertEqual(status, expected)

    def test_get_receipt_authorization_allowlist_and_missing(self) -> None:
        srv = self._start()
        ev = _approval_consumed()
        status, ack = srv.post_event(ev, TOKENS["WATCHTOWER_TOKEN_APPROVAL_INTERFACE"])
        self.assertEqual(status, 201)

        # Policy receives exact Schema 4 fields (no metadata / extra_note / event_json).
        status, receipt = srv.get_receipt(ev["event_id"], TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"])
        self.assertEqual(status, 200)
        self.assertEqual(
            set(receipt),
            {
                "ok",
                "durable_ack",
                "status",
                "event_id",
                "ack_id",
                "payload_sha256",
                "persisted_at_utc",
                "event_type",
                "authenticated_source",
                "incident_id",
                "correlation_id",
                "approval_id",
                "call_id",
                "action_binding",
            },
        )
        self.assertEqual(receipt["ack_id"], ack["ack_id"])
        self.assertEqual(receipt["incident_id"], INCIDENT_ID)
        self.assertEqual(receipt["approval_id"], APPROVAL_ID)
        self.assertEqual(receipt["call_id"], "call-abc")
        self.assertEqual(receipt["action_binding"], ACTION_BINDING)
        self.assertNotIn("do-not-expose", json.dumps(receipt))

        # Every non-policy caller is forbidden (403); missing token is 401.
        for key in (
            "WATCHTOWER_TOKEN_APPROVAL_INTERFACE",
            "WATCHTOWER_TOKEN_MCP_GATEWAY",
            "WATCHTOWER_TOKEN_TOOL_BACKEND",
        ):
            s, b = srv.get_receipt(ev["event_id"], TOKENS[key])
            self.assertEqual(s, 403)
            self.assertEqual(b["error"]["code"], "producer_not_authorized")
        s, b = srv.get_receipt(ev["event_id"], None)
        self.assertEqual(s, 401)

        # Missing receipt -> 404; malformed ID -> 400.
        s, b = srv.get_receipt("evt-" + "f" * 32, TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"])
        self.assertEqual(s, 404)
        self.assertEqual(b["error"]["code"], "receipt_not_found")
        s, b = srv.get_receipt("bad-id", TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"])
        self.assertEqual(s, 400)
        self.assertEqual(b["error"]["code"], "invalid_event_id")

    def test_audit_disabled_keeps_layer1_active_and_writes_zero_rows(self) -> None:
        srv = self._start(
            {
                "WATCHTOWER_TEST_MODE": "isolated_synthetic",
                "WATCHTOWER_SCOPED_DISABLE_AUDIT": "1",
            }
        )
        status, health = srv.request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertFalse(health["audit_enabled"])

        # Layer 1 still enforces 401 when only Layer 5 is disabled.
        s, b = srv.post_event(_make_event(), None)
        self.assertEqual(s, 401)

        # Authenticated request returns 503 audit_disabled_test (not retryable) and writes nothing.
        s, b = srv.post_event(_make_event(), TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"])
        self.assertEqual(s, 503)
        self.assertFalse(b["durable_ack"])
        self.assertEqual(b["error"]["code"], "audit_disabled_test")
        self.assertFalse(b["error"]["retryable"])

        # Receipt lookup also returns 503 audit_disabled_test.
        s, b = srv.get_receipt("evt-" + "1" * 32, TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"])
        self.assertEqual(s, 503)
        self.assertEqual(b["error"]["code"], "audit_disabled_test")

        con = sqlite3.connect(str(self.db_path))
        try:
            count = con.execute("SELECT COUNT(*) FROM audit_events;").fetchone()[0]
        finally:
            con.close()
        self.assertEqual(count, 0)

    def test_isolated_anonymous_mode_cannot_read_receipts(self) -> None:
        srv = self._start(
            {
                "WATCHTOWER_TEST_MODE": "isolated_synthetic",
                "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
            }
        )
        ev = _make_event(
            source="anonymous_test",
            actor="anonymous_test",
            actor_provenance="isolated_test_anonymous",
        )
        s, b = srv.post_event(ev, None)
        self.assertEqual(s, 201)
        self.assertTrue(b["durable_ack"])

        # anonymous_test must NEVER gain GET /audit/receipts/* access.
        s, b = srv.get_receipt(ev["event_id"], None)
        self.assertEqual(s, 403)
        self.assertEqual(b["error"]["code"], "producer_not_authorized")

    def test_invalid_content_length_oversized_malformed_and_unsupported(self) -> None:
        srv = self._start()
        auth = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {TOKENS['WATCHTOWER_TOKEN_POLICY_ENFORCEMENT']}",
        }
        # Oversized body (>16 KiB)
        big = b'{"x":"' + b"a" * MAX_RAW_EVENT_BYTES + b'"}'
        s, b = srv.request("POST", "/audit/events", body=big, headers=auth)
        self.assertEqual(s, 400)
        self.assertEqual(b["error"]["code"], "invalid_event")

        # Invalid Content-Length header
        s, b = srv.request(
            "POST",
            "/audit/events",
            body=b"",
            headers={**auth, "Content-Length": "-1"},
        )
        self.assertEqual(s, 400)

        # Duplicate JSON key
        s, b = srv.request(
            "POST",
            "/audit/events",
            body=b'{"schema_version":"1.0.0","schema_version":"1.0.0"}',
            headers=auth,
        )
        self.assertEqual(s, 400)

        # Wrong Content-Type
        s, b = srv.request(
            "POST",
            "/audit/events",
            body=b"{}",
            headers={"Content-Type": "text/plain", "Authorization": auth["Authorization"]},
        )
        self.assertEqual(s, 400)

        # Unsupported paths and methods
        self.assertEqual(srv.request("GET", "/audit/events")[0], 405)
        self.assertEqual(srv.request("POST", f"/audit/receipts/evt-{'1'*32}")[0], 405)
        self.assertEqual(srv.request("DELETE", f"/audit/receipts/evt-{'1'*32}")[0], 405)
        self.assertEqual(srv.request("GET", "/audit/list")[0], 404)
        self.assertEqual(srv.request("POST", "/unknown")[0], 404)

    def test_head_returns_405_without_body(self) -> None:
        srv = self._start()
        conn = http.client.HTTPConnection(srv.host, srv.port, timeout=5)
        try:
            conn.request("HEAD", "/audit/events")
            resp = conn.getresponse()
            raw = resp.read()
            self.assertEqual(resp.status, 405)
            self.assertEqual(raw, b"")
            self.assertEqual(resp.getheader("Content-Length"), "0")
            self.assertEqual(resp.getheader("Allow"), "GET, POST")
        finally:
            conn.close()

    def test_receipt_path_rejects_encoded_query_and_nested_paths(self) -> None:
        srv = self._start()
        ev_id = "evt-" + "1" * 32
        auth = {"Authorization": f"Bearer {TOKENS['WATCHTOWER_TOKEN_POLICY_ENFORCEMENT']}"}
        for bad_path in (
            f"/audit/receipts/evt-%31{'1' * 31}",
            f"/audit/receipts/{ev_id}?extra=1",
            f"/audit/receipts/{ev_id}/nested",
        ):
            with self.subTest(path=bad_path):
                status, body = srv.request("GET", bad_path, headers=auth)
                self.assertEqual(status, 400)
                self.assertFalse(body["durable_ack"])
                self.assertEqual(body["error"]["code"], "invalid_event_id")

    def test_concurrency_saturation_returns_sanitized_503(self) -> None:
        srv = self._start()
        with mock.patch.object(srv.server, "acquire_slot", return_value=False):
            status, body = srv.request("GET", "/healthz")
        self.assertEqual(status, 503)
        self.assertFalse(body["ok"])
        self.assertFalse(body["durable_ack"])
        self.assertEqual(body["error"]["code"], "storage_unavailable")
        self.assertTrue(body["error"]["retryable"])
        self.assertEqual(body["error"]["message"], "audit service is busy")

    def test_storage_failure_returns_503_without_leaking_secrets_or_logs(self) -> None:
        srv = self._start()
        canary_token = TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"]
        log_buf = io.StringIO()
        handler = logging.StreamHandler(log_buf)
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)
        try:
            with mock.patch.object(
                srv.store,
                "append",
                side_effect=StorageUnavailableError("internal-sqlite-canary-path"),
            ):
                s, b = srv.post_event(_make_event(), canary_token)
                self.assertEqual(s, 503)
                self.assertFalse(b["durable_ack"])
                self.assertEqual(b["error"]["code"], "storage_unavailable")
                self.assertTrue(b["error"]["retryable"])
                self.assertNotIn("internal-sqlite-canary-path", json.dumps(b))
                self.assertNotIn(canary_token, json.dumps(b))
        finally:
            root_logger.removeHandler(handler)

        logs = log_buf.getvalue()
        self.assertNotIn(canary_token, logs)
        self.assertNotIn("internal-sqlite-canary-path", logs)

    def test_concurrent_duplicate_http_submissions(self) -> None:
        srv = self._start()
        ev = _approval_consumed()
        barrier = threading.Barrier(6)
        results: list[tuple[int, dict]] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait(timeout=5)
            res = srv.post_event(ev, TOKENS["WATCHTOWER_TOKEN_APPROVAL_INTERFACE"])
            with lock:
                results.append(res)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        statuses = [s for s, _ in results]
        self.assertEqual(statuses.count(201), 1)
        self.assertEqual(statuses.count(200), 5)
        ack_ids = {b["ack_id"] for _, b in results}
        self.assertEqual(len(ack_ids), 1)


if __name__ == "__main__":
    unittest.main()
