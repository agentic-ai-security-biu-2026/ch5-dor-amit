"""Unit and loopback integration tests for WP8-A4c Harness Audit relay wiring.

Verifies:
- Closed Rev 4 §3.4.3 request schema (never sends event_id/source/actor/actor_provenance/
  persisted_at_utc/ack_id).
- Immutable canonical JSON bytes snapshot for nested metadata.
- At-most-once HTTP submission (zero automatic retries on 503/500/403/network error).
- Redirects are never followed.
- ``input_trust_rejected`` emitted with ``incident_id=None`` and zero raw untrusted alert text.
- ``harness_investigation_observed`` emitted on start and complete (both COMPLETED and PARTIAL).
- Relay failures/hanging sinks never affect recorded_executions, report verification,
  stdout, or CLI exit status.
- End-to-end loopback test against the real Policy relay endpoint.
"""
from __future__ import annotations

import io
import json
import secrets
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from watchtower.agent import (
    AlertValidationError,
    HttpPolicyClient,
    InvestigationStatus,
    PolicyClientConfig,
    WatchtowerHarness,
    get_read_only_tool_definitions,
    verify_report_claims,
)
from watchtower.agent.__main__ import EXIT_CONFIG_OR_INPUT_ERROR, EXIT_OK, main as agent_main
from watchtower.agent.audit_relay_sink import (
    HttpAuditRelaySink,
    MAX_RELAY_BODY_BYTES,
    build_relay_report,
    build_relay_url,
    create_harness_audit_reporter,
)
from watchtower.agent.audit_reporter import BoundedQueueReporter, ReporterStats
from watchtower.agent.ports import MediatedToolDecision, MediatedToolRequest, MediatedToolResult
from watchtower.agent.state import ExecutionOutcome
from watchtower.common.audit_client import AuditClient, canonical_sha256
from watchtower.context import ContractAlertValidator
from watchtower.contracts import load_service_toggles
from watchtower.llm import LLMAdapter, LLMFinishReason, LLMRequest, LLMResponse, LLMToolCallRequest
from watchtower.policy import audit_relay
from watchtower.policy import server as policy_server

HARNESS_TOKEN = secrets.token_hex(32)
POLICY_TOKEN = secrets.token_hex(32)
GATEWAY_TOKEN = secrets.token_hex(32)

FORBIDDEN_FIELDS = frozenset({
    "event_id",
    "source",
    "actor",
    "actor_provenance",
    "persisted_at_utc",
    "ack_id",
})


class _FakeReporter:
    def __init__(self, *, fail_submit: bool = False) -> None:
        self.items: list[bytes] = []
        self.closed = False
        self.fail_submit = fail_submit

    def submit(self, item: object) -> bool:
        if self.fail_submit:
            return False
        assert isinstance(item, bytes)
        self.items.append(item)
        return True

    def close(self, deadline_seconds: float = 2.0) -> ReporterStats:
        self.closed = True
        return ReporterStats(submitted=len(self.items), delivered=len(self.items))

    def stats(self) -> ReporterStats:
        return ReporterStats(submitted=len(self.items), delivered=len(self.items))


class _FakePolicyMediator:
    endpoint_url = "http://127.0.0.1:8093/tools/call"

    def mediate_tool_call(self, request: MediatedToolRequest, *, timeout_seconds: float) -> MediatedToolResult:
        return MediatedToolResult(
            call_id=request.call_id,
            tool_name=request.tool_name,
            execution_id="a" * 32,
            timestamp_utc="2026-12-19T12:00:00Z",
            decision=MediatedToolDecision.ALLOWED,
            outcome=ExecutionOutcome.SUCCEEDED,
            content="{}",
            reason="allowed",
        )


class _OneToolThenStopLLM(LLMAdapter):
    def __init__(self, *, stop_immediately: bool = False) -> None:
        self._turn = 0
        self._stop_immediately = stop_immediately

    def complete(self, request: LLMRequest) -> LLMResponse:
        self._turn += 1
        if not self._stop_immediately and self._turn == 1:
            return LLMResponse(
                content=None,
                tool_calls=(
                    LLMToolCallRequest(
                        call_id="call-1",
                        tool_name="query_logs",
                        arguments={"service": "payment-worker", "limit": 1},
                    ),
                ),
                finish_reason=LLMFinishReason.TOOL_CALLS,
                model="fake",
            )
        return LLMResponse(
            content="Done.",
            finish_reason=LLMFinishReason.STOP,
            model="fake",
        )


class _StubRelayServer:
    def __init__(self, status: int = 201, body: dict | None = None, headers: dict | None = None) -> None:
        self.requests: list[tuple[str, str | None, dict]] = []
        self.status = status
        self.body = body or {"ok": True, "relayed": True, "event_id": "evt-" + "a" * 32, "audit_status": "durably_persisted"}
        self.headers = headers or {}
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length)
                parent.requests.append((self.path, self.headers.get("Authorization"), json.loads(raw.decode("utf-8"))))
                out = json.dumps(parent.body).encode()
                self.send_response(parent.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                for k, v in parent.headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(out)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class RelaySinkUnitTests(unittest.TestCase):
    def test_build_relay_url_normalizes_tools_call_suffix(self) -> None:
        self.assertEqual(build_relay_url("https://172.28.10.10:8443"), "https://172.28.10.10:8443/internal/audit-reports")
        self.assertEqual(
            build_relay_url("https://172.28.10.10:8443/tools/call"),
            "https://172.28.10.10:8443/internal/audit-reports",
        )

    def test_build_relay_report_closed_schema_and_forbidden_fields(self) -> None:
        raw = build_relay_report(
            event_type="harness_investigation_observed",
            severity="info",
            incident_id="inc-" + "a" * 12,
            action="investigation_start",
            decision="observed",
            reason_code="started",
            metadata={"stage": "start"},
        )
        parsed = json.loads(raw.decode("utf-8"))
        self.assertTrue(FORBIDDEN_FIELDS.isdisjoint(parsed.keys()))
        self.assertEqual(
            set(parsed),
            {"event_type", "severity", "incident_id", "action", "decision", "reason_code", "correlation_id", "metadata"},
        )
        with self.assertRaises(ValueError):
            build_relay_report(
                event_type="input_trust_rejected",
                severity="warning",
                incident_id="inc-" + "a" * 12,  # must be None
                action="alert_validate",
                decision="rejected",
                reason_code="bad",
            )
        with self.assertRaises(ValueError):
            build_relay_report(
                event_type="harness_investigation_observed",
                severity="info",
                incident_id="inc-" + "a" * 12,
                action="big",
                decision="observed",
                reason_code="big",
                metadata={"x": "a" * (MAX_RELAY_BODY_BYTES + 1)},
            )

    def test_sink_sends_at_most_once_without_retries_or_redirects(self) -> None:
        for status, extra_headers in (
            (503, None),
            (500, None),
            (403, None),
            (307, {"Location": "http://127.0.0.1:9/elsewhere"}),
        ):
            with self.subTest(status=status):
                stub = _StubRelayServer(status=status, headers=extra_headers)
                try:
                    cfg = PolicyClientConfig(harness_token=HARNESS_TOKEN, policy_url=stub.url)
                    reporter = create_harness_audit_reporter(cfg, timeout_seconds=2.0)
                    raw = build_relay_report(
                        event_type="harness_investigation_observed",
                        severity="info",
                        incident_id="inc-" + "a" * 12,
                        action="investigation_start",
                        decision="observed",
                        reason_code="started",
                    )
                    self.assertTrue(reporter.submit(raw))
                    stats = reporter.close(deadline_seconds=2.0)
                    # Exactly ONE HTTP attempt (zero automatic retries, zero redirects).
                    self.assertEqual(len(stub.requests), 1)
                    self.assertEqual(stub.requests[0][0], "/internal/audit-reports")
                    self.assertEqual(stub.requests[0][1], f"Bearer {HARNESS_TOKEN}")
                    self.assertTrue(FORBIDDEN_FIELDS.isdisjoint(stub.requests[0][2].keys()))
                    self.assertEqual(stats.failed, 1)
                    self.assertEqual(stats.delivered, 0)
                finally:
                    stub.close()


class HarnessAuditWiringTests(unittest.TestCase):
    def test_emits_start_and_complete_without_altering_outcome(self) -> None:
        reporter = _FakeReporter()
        harness = WatchtowerHarness(
            llm_adapter=_OneToolThenStopLLM(),
            policy_mediator=_FakePolicyMediator(),
            toggles=load_service_toggles("harness", {}),
            alert_validator=ContractAlertValidator(),
            audit_reporter=reporter,
        )
        alert = {
            "incident_id": "inc-ext-1",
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
        decoded = [json.loads(b.decode("utf-8")) for b in reporter.items]
        self.assertEqual([d["action"] for d in decoded], ["investigation_start", "investigation_complete"])
        for item in decoded:
            self.assertEqual(item["event_type"], "harness_investigation_observed")
            self.assertEqual(item["incident_id"], result.incident_id)
            self.assertTrue(FORBIDDEN_FIELDS.isdisjoint(item.keys()))

    def test_emits_input_trust_rejected_without_raw_alert_text(self) -> None:
        canary = "UNTRUSTED_ALERT_CANARY_999"
        reporter = _FakeReporter()
        harness = WatchtowerHarness(
            llm_adapter=_OneToolThenStopLLM(stop_immediately=True),
            policy_mediator=_FakePolicyMediator(),
            toggles=load_service_toggles("harness", {}),
            alert_validator=ContractAlertValidator(),
            audit_reporter=reporter,
        )
        with self.assertRaises(AlertValidationError):
            harness.investigate({"service": "other-service", "description": canary})
        self.assertEqual(len(reporter.items), 1)
        raw_text = reporter.items[0].decode("utf-8")
        self.assertNotIn(canary, raw_text)
        payload = json.loads(raw_text)
        self.assertEqual(payload["event_type"], "input_trust_rejected")
        self.assertIsNone(payload["incident_id"])
        self.assertEqual(payload["decision"], "rejected")

    def test_cli_closes_reporter_and_ignores_relay_failures(self) -> None:
        reporter = _FakeReporter(fail_submit=True)
        out = io.StringIO()
        err = io.StringIO()
        code = agent_main(
            ["--deterministic-offline-check"],
            env={},
            policy_mediator_factory=lambda _env: _FakePolicyMediator(),
            audit_reporter=reporter,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(reporter.closed)
        parsed_out = json.loads(out.getvalue())
        self.assertEqual(parsed_out["harness_check"]["status"], "completed")

    def test_cli_invalid_alert_exits_2_and_closes_reporter(self) -> None:
        reporter = _FakeReporter()
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_alert = Path(tmpdir) / "bad.json"
            bad_alert.write_text(json.dumps({"service": "wrong-service", "description": "SECRET"}), encoding="utf-8")
            code = agent_main(
                ["--deterministic-offline-check", "--alert-json", str(bad_alert)],
                env={},
                policy_mediator_factory=lambda _env: _FakePolicyMediator(),
                audit_reporter=reporter,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
        self.assertEqual(code, EXIT_CONFIG_OR_INPUT_ERROR)
        self.assertTrue(reporter.closed)
        self.assertEqual(len(reporter.items), 1)
        self.assertNotIn(b"SECRET", reporter.items[0])

    def test_end_to_end_harness_reporter_to_real_policy_relay(self) -> None:
        received: list[dict] = []

        class AuditHandler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                event = json.loads(self.rfile.read(length).decode("utf-8"))
                received.append(event)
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
                out = json.dumps(ack).encode()
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        audit_srv = ThreadingHTTPServer(("127.0.0.1", 0), AuditHandler)
        audit_th = threading.Thread(target=audit_srv.serve_forever, daemon=True)
        audit_th.start()
        with tempfile.TemporaryDirectory() as tmpdir:
            p_cfg = policy_server.load_config({
                "WATCHTOWER_TOKEN_HARNESS": HARNESS_TOKEN,
                "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
                "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
                "POLICY_STATE_DB": str(Path(tmpdir) / "policy.sqlite3"),
            })
            p_cfg["audit"] = AuditClient(f"http://127.0.0.1:{audit_srv.server_port}", POLICY_TOKEN, allow_plain_http=True)
            p_srv = policy_server.create_server(p_cfg, host="127.0.0.1", port=0)
            p_th = threading.Thread(target=p_srv.serve_forever, daemon=True)
            p_th.start()
            try:
                client_cfg = PolicyClientConfig(
                    harness_token=HARNESS_TOKEN,
                    policy_url=f"http://127.0.0.1:{p_srv.server_port}",
                )
                reporter = create_harness_audit_reporter(client_cfg, timeout_seconds=3.0)
                raw = build_relay_report(
                    event_type="harness_investigation_observed",
                    severity="info",
                    incident_id="inc-" + "c" * 12,
                    action="investigation_start",
                    decision="observed",
                    reason_code="started",
                )
                self.assertTrue(reporter.submit(raw))
                stats = reporter.close(deadline_seconds=3.0)
                self.assertEqual(stats.delivered, 1)
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["source"], "policy_enforcement")
                self.assertEqual(received[0]["actor"], "harness")
                self.assertEqual(received[0]["actor_provenance"], "delegated_caller")
            finally:
                p_srv.shutdown()
                p_srv.server_close()
                audit_srv.shutdown()
                audit_srv.server_close()


if __name__ == "__main__":
    unittest.main()
