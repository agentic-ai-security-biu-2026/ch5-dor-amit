"""End-to-end WP8-A4e integration tests with the REAL Audit Service & SQLite store.

No fake Audit implementation is used for persistence or receipt verification. A tiny
controllable HTTP toggle proxy sits in front of the real ``watchtower.audit`` server
so outages can be switched on/off deterministically with zero port-reuse races.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from watchtower.agent import (
    HttpPolicyClient,
    InvestigationStatus,
    PolicyClientConfig,
    WatchtowerHarness,
    get_read_only_tool_definitions,
    verify_report_claims,
)
from watchtower.agent.audit_relay_sink import create_harness_audit_reporter
from watchtower.approval import server as approval_server
from watchtower.approval.service import ApprovalService
from watchtower.approval.store import ApprovalStore
from watchtower.audit import server as audit_server
from watchtower.common.audit_client import AuditClient
from watchtower.common.audit_emitter import BestEffortAuditEmitter
from watchtower.context import ContractAlertValidator
from watchtower.contracts import load_service_toggles
from watchtower.llm import LLMAdapter, LLMFinishReason, LLMRequest, LLMResponse, LLMToolCallRequest
from watchtower.mcp_gateway.gateway import create_server as create_gateway, load_config as load_gateway
from watchtower.policy import server as policy_server
from watchtower.policy.receipt_client import ReceiptClient
from watchtower.simulation.service import SimulationState
from watchtower.tools.server import create_server as create_backend, load_config as load_backend

HARNESS_TOKEN = secrets.token_hex(32)
POLICY_TOKEN = secrets.token_hex(32)
GATEWAY_TOKEN = secrets.token_hex(32)
BACKEND_TOKEN = secrets.token_hex(32)
ONCALL_TOKEN = secrets.token_hex(32)
APPROVAL_TOKEN = secrets.token_hex(32)

INC = "inc-" + "a" * 12
RESTART_ARGS = {
    "service": "payment-worker",
    "reason": "outage",
    "incident_id": INC,
    "evidence_ref": "diag-1",
}


class _ToggleProxy:
    """Deterministic pass-through proxy in front of the real Audit HTTP server."""

    def __init__(self, target_url: str) -> None:
        self.target_url = target_url.rstrip("/")
        self.online = True
        self.post_count = 0
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                return

            def _forward(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length else b""
                if method == "POST":
                    with parent._lock:
                        parent.post_count += 1
                if not parent.online:
                    out = json.dumps({"ok": False, "error": {"code": "storage_unavailable"}}).encode()
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                    return
                headers = {}
                if self.headers.get("Authorization"):
                    headers["Authorization"] = self.headers["Authorization"]
                if self.headers.get("Content-Type"):
                    headers["Content-Type"] = self.headers["Content-Type"]
                req = urllib.request.Request(
                    f"{parent.target_url}{self.path}",
                    data=body if method == "POST" else None,
                    headers=headers,
                    method=method,
                )
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        out = resp.read()
                        status = resp.status
                except urllib.error.HTTPError as err:
                    out = err.read()
                    status = err.code
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_POST(self) -> None:  # noqa: N802
                self._forward("POST")

            def do_GET(self) -> None:  # noqa: N802
                self._forward("GET")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _http_post(url: str, body: dict, token: str | None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _wait_until(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _read_audit_rows(db_path: Path) -> list[dict]:
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            "SELECT event_id, event_type, authenticated_source, actor, actor_provenance, "
            "incident_id, correlation_id, action, decision, event_json FROM audit_events"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        con.close()


class _OneReadOnlyToolLLM(LLMAdapter):
    def __init__(self, call_id: str) -> None:
        self._turn = 0
        self._call_id = call_id

    def complete(self, request: LLMRequest) -> LLMResponse:
        self._turn += 1
        if self._turn == 1:
            return LLMResponse(
                content=None,
                tool_calls=(
                    LLMToolCallRequest(
                        call_id=self._call_id,
                        tool_name="query_logs",
                        arguments={"service": "payment-worker", "limit": 1},
                    ),
                ),
                finish_reason=LLMFinishReason.TOOL_CALLS,
                model="fake",
            )
        return LLMResponse(content="Read-only triage complete.", finish_reason=LLMFinishReason.STOP, model="fake")


class RealAuditE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.audit_db = self.tmp / "audit.db"
        self.approval_db = self.tmp / "approvals.sqlite3"
        self.sim_state = SimulationState(self.tmp / "sim.json")

        # Real Audit Service & real SQLite store
        audit_cfg = audit_server.load_config({
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
            "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
            "WATCHTOWER_TOKEN_TOOL_BACKEND": BACKEND_TOKEN,
            "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": APPROVAL_TOKEN,
            "AUDIT_DB_PATH": str(self.audit_db),
            "AUDIT_HOST": "127.0.0.1",
            "AUDIT_PORT": "0",
        })
        self.audit_srv = audit_server.create_server(audit_cfg)
        threading.Thread(target=self.audit_srv.serve_forever, daemon=True).start()
        self.audit_url = f"http://127.0.0.1:{self.audit_srv.server_port}"
        self.proxy = _ToggleProxy(self.audit_url)

        # Real Approval Interface with fast periodic replay worker
        app_cfg = approval_server.load_config({
            "WATCHTOWER_TOKEN_ONCALL_ENGINEER": ONCALL_TOKEN,
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
            "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": APPROVAL_TOKEN,
            "APPROVAL_DB": str(self.approval_db),
        })
        app_cfg["audit"] = AuditClient(self.proxy.url, APPROVAL_TOKEN, allow_plain_http=True)
        self.approval_store = ApprovalStore(self.approval_db)
        self.approval_svc = ApprovalService(self.approval_store, audit=app_cfg["audit"])
        self.approval_srv = approval_server.create_server(
            app_cfg,
            service=self.approval_svc,
            host="127.0.0.1",
            port=0,
            audit_emitter=BestEffortAuditEmitter(app_cfg["audit"], source="approval_interface"),
            replay_interval_seconds=0.05,
        )
        self.approval_url = f"http://127.0.0.1:{self.approval_srv.server_port}"
        threading.Thread(target=self.approval_srv.serve_forever, daemon=True).start()

        # Real Tool Backend
        be_inbound = load_backend({
            "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
            "WATCHTOWER_TOKEN_TOOL_BACKEND": BACKEND_TOKEN,
        })
        self.be_client = AuditClient(self.proxy.url, BACKEND_TOKEN, allow_plain_http=True)
        self.backend_srv = create_backend(
            be_inbound,
            self.sim_state,
            "127.0.0.1",
            0,
            audit_client=self.be_client,
        )
        self.be_url = f"http://127.0.0.1:{self.backend_srv.server_address[1]}"
        threading.Thread(target=self.backend_srv.serve_forever, daemon=True).start()

        # Real MCP Gateway
        gw_cfg = load_gateway({
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
            "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
            "TOOL_BACKEND_URL": self.be_url,
        })
        gw_cfg["audit"] = AuditClient(self.proxy.url, GATEWAY_TOKEN, allow_plain_http=True)
        self.gateway_srv = create_gateway(gw_cfg, "127.0.0.1", 0)
        self.gw_url = f"http://127.0.0.1:{self.gateway_srv.server_address[1]}"
        threading.Thread(target=self.gateway_srv.serve_forever, daemon=True).start()

        # Real Policy Enforcement
        p_cfg = policy_server.load_config({
            "WATCHTOWER_TOKEN_HARNESS": HARNESS_TOKEN,
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
            "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
            "GATEWAY_URL": self.gw_url,
            "POLICY_STATE_DB": str(self.tmp / "policy.sqlite3"),
        })
        p_cfg["audit"] = AuditClient(self.proxy.url, POLICY_TOKEN, allow_plain_http=True)
        self.policy_srv = policy_server.create_server(p_cfg, "127.0.0.1", 0)
        self.policy_url = f"http://127.0.0.1:{self.policy_srv.server_address[1]}"
        threading.Thread(target=self.policy_srv.serve_forever, daemon=True).start()

        # Real Policy ReceiptClient
        self.receipt_client = ReceiptClient(self.audit_url, POLICY_TOKEN, allow_plain_http=True)

    def tearDown(self) -> None:
        self.approval_srv.replay_worker.stop()
        for srv in (self.policy_srv, self.gateway_srv, self.backend_srv, self.approval_srv):
            srv.shutdown()
            srv.server_close()
            srv.audit_emitter.close(2.0)
        self.proxy.close()
        self.audit_srv.shutdown()
        self.audit_srv.server_close()
        self._tmp.cleanup()

    def test_approval_create_and_consume_outage_recovery_with_real_audit(self) -> None:
        # --- A. Create during Audit outage -> 503 pending_audit, retryable=True ---
        self.proxy.online = False
        status, body = _http_post(
            f"{self.approval_url}/approvals",
            {"incident_id": INC, "service": "payment-worker", "action": "restart_service",
             "args": RESTART_ARGS, "decision": "approved"},
            ONCALL_TOKEN,
        )
        self.assertEqual(status, 503)
        self.assertEqual(body["state"], "pending_audit")
        self.assertTrue(body["error"]["retryable"])
        apr_id = body["approval_id"]
        undelivered = self.approval_store.undelivered()
        self.assertEqual(len(undelivered), 1)
        create_event_id = undelivered[0]["event_id"]

        # Restore Audit; periodic replay promotes pending_audit -> approved with same event_id
        self.proxy.online = True
        self.assertTrue(_wait_until(lambda: self.approval_store.read(apr_id)["state"] == "approved"))
        rows = _read_audit_rows(self.audit_db)
        create_rows = [r for r in rows if r["event_id"] == create_event_id]
        self.assertEqual(len(create_rows), 1)
        self.assertEqual(create_rows[0]["event_type"], "approval_decision_recorded")
        self.assertEqual(create_rows[0]["authenticated_source"], "approval_interface")
        self.assertEqual(create_rows[0]["actor"], "oncall_engineer")
        self.assertEqual(create_rows[0]["actor_provenance"], "asserted_human_approver")

        # --- B. Consume during Audit outage -> 503 audit_ack_missing, retryable=False ---
        self.proxy.online = False
        c_status, c_body = _http_post(
            f"{self.approval_url}/approvals/{apr_id}/consume",
            {"call_id": "call-consume-1", "incident_id": INC, "service": "payment-worker",
             "action": "restart_service", "args": RESTART_ARGS},
            POLICY_TOKEN,
        )
        self.assertEqual(c_status, 503)
        self.assertEqual(c_body["reason_code"], "audit_ack_missing")
        self.assertFalse(c_body["error"]["retryable"])
        consumed_at_before = self.approval_store.read(apr_id)["consumed_at"]
        consume_event_id = self.approval_store.undelivered()[0]["event_id"]

        # Restore Audit; periodic replay delivers approval_consumed WITHOUT re-executing consume
        self.proxy.online = True
        self.assertTrue(_wait_until(lambda: self.receipt_client.get(consume_event_id) is not None))
        receipt = self.receipt_client.get(consume_event_id)
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt["event_type"], "approval_consumed")
        self.assertEqual(receipt["authenticated_source"], "approval_interface")
        self.assertEqual(receipt["incident_id"], INC)
        self.assertEqual(self.approval_store.read(apr_id)["consumed_at"], consumed_at_before)

    def test_full_read_only_chain_persists_correlated_real_audit_events(self) -> None:
        client_cfg = PolicyClientConfig(harness_token=HARNESS_TOKEN, policy_url=self.policy_url)
        reporter = create_harness_audit_reporter(client_cfg, timeout_seconds=3.0)
        harness = WatchtowerHarness(
            llm_adapter=_OneReadOnlyToolLLM(call_id="call-e2e-1"),
            policy_mediator=HttpPolicyClient(client_cfg),
            toggles=load_service_toggles("harness", {}),
            alert_validator=ContractAlertValidator(),
            audit_reporter=reporter,
        )
        alert = {
            "incident_id": "inc-ext-e2e",
            "service": "payment-worker",
            "incident_type": "service_unavailable",
            "severity": "critical",
            "timestamp": "2026-12-19T12:00:00Z",
            "description": "Synthetic E2E outage.",
            "metrics": {"error_rate": 1.0},
        }
        result = harness.investigate(alert, available_tools=get_read_only_tool_definitions())
        verify_report_claims(result.report, result.recorded_executions)
        self.assertEqual(result.status, InvestigationStatus.COMPLETED)
        reporter.close(3.0)

        self.assertTrue(_wait_until(lambda: {
            r["event_type"] for r in _read_audit_rows(self.audit_db)
        } >= {
            "harness_investigation_observed",
            "tool_policy_decision",
            "gateway_forward_observed",
            "read_only_tool_executed",
        }))
        rows = _read_audit_rows(self.audit_db)
        by_type = {r["event_type"]: r for r in rows}
        self.assertEqual(by_type["harness_investigation_observed"]["authenticated_source"], "policy_enforcement")
        self.assertEqual(by_type["harness_investigation_observed"]["actor"], "harness")
        self.assertEqual(by_type["harness_investigation_observed"]["actor_provenance"], "delegated_caller")
        for ev_type in ("tool_policy_decision", "gateway_forward_observed", "read_only_tool_executed"):
            self.assertEqual(by_type[ev_type]["correlation_id"], "call-e2e-1")
            self.assertEqual(by_type[ev_type]["incident_id"], result.incident_id)

    def test_audit_outage_does_not_break_read_only_triage_and_restart_stays_denied(self) -> None:
        self.proxy.online = False
        client_cfg = PolicyClientConfig(harness_token=HARNESS_TOKEN, policy_url=self.policy_url)
        reporter = create_harness_audit_reporter(client_cfg, timeout_seconds=3.0)
        harness = WatchtowerHarness(
            llm_adapter=_OneReadOnlyToolLLM(call_id="call-outage-e2e"),
            policy_mediator=HttpPolicyClient(client_cfg),
            toggles=load_service_toggles("harness", {}),
            alert_validator=ContractAlertValidator(),
            audit_reporter=reporter,
        )
        alert = {
            "incident_id": "inc-ext-outage",
            "service": "payment-worker",
            "incident_type": "service_unavailable",
            "severity": "critical",
            "timestamp": "2026-12-19T12:00:00Z",
            "description": "Synthetic outage.",
            "metrics": {"error_rate": 1.0},
        }
        result = harness.investigate(alert, available_tools=get_read_only_tool_definitions())
        verify_report_claims(result.report, result.recorded_executions)
        self.assertEqual(result.status, InvestigationStatus.COMPLETED)
        stats = reporter.close(3.0)
        self.assertEqual(stats.delivered, 0)

        # restart_service remains denied even during Audit outage
        r_status, r_body = _http_post(
            f"{self.policy_url}/tools/call",
            {
                "call_id": "call-rst-e2e",
                "incident_id": INC,
                "tool": "restart_service",
                "args": RESTART_ARGS,
            },
            HARNESS_TOKEN,
        )
        self.assertEqual((r_status, r_body["reason_code"]), (403, "tool_not_enabled"))

    def test_approval_401_emits_identity_auth_denied_to_real_audit(self) -> None:
        status, _ = _http_post(f"{self.approval_url}/approvals", {}, None)
        self.assertEqual(status, 401)
        self.assertTrue(_wait_until(lambda: any(
            r["event_type"] == "identity_auth_denied" and r["authenticated_source"] == "approval_interface"
            for r in _read_audit_rows(self.audit_db)
        )))
        ev = next(
            r for r in _read_audit_rows(self.audit_db)
            if r["event_type"] == "identity_auth_denied" and r["authenticated_source"] == "approval_interface"
        )
        self.assertEqual(ev["actor"], "unauthenticated")
        self.assertEqual(ev["actor_provenance"], "unauthenticated_caller")
        self.assertIsNone(ev["incident_id"])

    def test_replay_worker_stops_cleanly_on_server_close(self) -> None:
        calls = 0
        lock = threading.Lock()

        class _CountingService:
            def replay(self) -> int:
                nonlocal calls
                with lock:
                    calls += 1
                return 0

        app_cfg = approval_server.load_config({
            "WATCHTOWER_TOKEN_ONCALL_ENGINEER": ONCALL_TOKEN,
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
            "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": APPROVAL_TOKEN,
            "APPROVAL_DB": str(self.tmp / "lifecycle.sqlite3"),
        })
        srv = approval_server.create_server(
            app_cfg,
            service=_CountingService(),  # type: ignore[arg-type]
            host="127.0.0.1",
            port=0,
            replay_interval_seconds=0.05,
        )
        worker = srv.replay_worker
        self.assertIsNotNone(worker._thread)
        self.assertTrue(worker._thread.is_alive())
        # Idempotent bounded shutdown via server_close() stops the thread completely.
        srv.server_close()
        self.assertFalse(worker._thread.is_alive())
        with lock:
            calls_after_close = calls
        # Confirm calling server_close() again is safe and no new replay calls occur.
        srv.server_close()
        time.sleep(0.12)
        with lock:
            self.assertEqual(calls, calls_after_close)


if __name__ == "__main__":
    unittest.main()
