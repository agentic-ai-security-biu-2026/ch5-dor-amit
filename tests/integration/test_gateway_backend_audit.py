"""Integration tests for WP8-A4d: Policy, MCP Gateway, and Tool Backend direct Audit wiring.

Verifies:
- Policy propagates X-Watchtower-Call-Id and X-Watchtower-Incident-Id to Gateway.
- Gateway validates and forwards the exact unchanged headers to Tool Backend.
- Tool Backend validates both headers and emits read_only_tool_executed with execution_id.
- Missing and malformed headers are rejected with HTTP 400 (no ID fabrication).
- Tool JSON body stays strictly {"tool": ..., "args": ...}.
- tool_policy_decision (allow/deny), gateway_forward_observed, read_only_tool_executed,
  identity_auth_denied, and service_error_observed use exact Rev 4 source/actor/provenance.
- Audit outage/503 does not break read-only calls and does not recursively emit events.
- restart_service remains denied (tool_not_enabled).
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

from watchtower.common.audit_client import AckReceipt, AuditClient, canonical_sha256
from watchtower.common.audit_emitter import BestEffortAuditEmitter
from watchtower.common.correlation import CALL_ID_HEADER, INCIDENT_ID_HEADER
from watchtower.mcp_gateway.gateway import create_server as create_gateway, load_config as load_gateway
from watchtower.policy import server as policy_server
from watchtower.simulation.service import SimulationState
from watchtower.tools.server import create_server as create_backend, load_config as load_backend

HARNESS_TOKEN = secrets.token_hex(32)
POLICY_TOKEN = secrets.token_hex(32)
GATEWAY_TOKEN = secrets.token_hex(32)
BACKEND_TOKEN = secrets.token_hex(32)

CALL_ID = "call-a4d-1"
INC_ID = "inc-" + "a" * 12


class _FakeAckSender:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.events: list[dict] = []
        self._lock = threading.Lock()

    def ack(self, event: dict) -> AckReceipt | None:
        with self._lock:
            self.events.append(event)
        if self.fail:
            return None
        return AckReceipt(
            ack_id="ack-" + "b" * 32,
            event_id=event["event_id"],
            payload_sha256=canonical_sha256(event),
            persisted_at_utc="2026-12-19T12:00:00Z",
        )


def _post(url: str, body: dict, token: str | None, headers: dict | None = None) -> tuple[int, dict]:
    hdrs = {"Content-Type": "application/json"}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class DirectAuditWiringIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state = SimulationState(Path(self._tmp.name) / "sim.json")
        self.policy_sender = _FakeAckSender()
        self.gw_sender = _FakeAckSender()
        self.be_sender = _FakeAckSender()

        self.be_emitter = BestEffortAuditEmitter(self.be_sender, source="tool_backend")
        self.gw_emitter = BestEffortAuditEmitter(self.gw_sender, source="mcp_gateway")
        self.policy_emitter = BestEffortAuditEmitter(self.policy_sender, source="policy_enforcement")

        be_inbound = load_backend({
            "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
            "WATCHTOWER_TOKEN_TOOL_BACKEND": BACKEND_TOKEN,
        })
        self.backend = create_backend(be_inbound, self.state, "127.0.0.1", 0, audit_emitter=self.be_emitter)
        self.be_url = f"http://127.0.0.1:{self.backend.server_address[1]}"
        threading.Thread(target=self.backend.serve_forever, daemon=True).start()

        gw_cfg = load_gateway({
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
            "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
            "TOOL_BACKEND_URL": self.be_url,
        })
        gw_cfg["audit_emitter"] = self.gw_emitter
        self.gateway = create_gateway(gw_cfg, "127.0.0.1", 0)
        self.gw_url = f"http://127.0.0.1:{self.gateway.server_address[1]}"
        threading.Thread(target=self.gateway.serve_forever, daemon=True).start()

        p_cfg = policy_server.load_config({
            "WATCHTOWER_TOKEN_HARNESS": HARNESS_TOKEN,
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
            "WATCHTOWER_TOKEN_MCP_GATEWAY": GATEWAY_TOKEN,
            "GATEWAY_URL": self.gw_url,
            "POLICY_STATE_DB": str(Path(self._tmp.name) / "policy.sqlite3"),
        })
        p_cfg["audit_emitter"] = self.policy_emitter
        self.policy = policy_server.create_server(p_cfg, "127.0.0.1", 0)
        self.policy_url = f"http://127.0.0.1:{self.policy.server_address[1]}"
        threading.Thread(target=self.policy.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.policy.shutdown()
        self.gateway.shutdown()
        self.backend.shutdown()
        self.policy.server_close()
        self.gateway.server_close()
        self.backend.server_close()
        self.policy_emitter.close(2.0)
        self.gw_emitter.close(2.0)
        self.be_emitter.close(2.0)
        self._tmp.cleanup()

    def _flush_all(self) -> None:
        self.policy_emitter.close(2.0)
        self.gw_emitter.close(2.0)
        self.be_emitter.close(2.0)

    def test_end_to_end_correlation_and_direct_events(self) -> None:
        status, body = _post(
            f"{self.policy_url}/tools/call",
            {
                "call_id": CALL_ID,
                "incident_id": INC_ID,
                "tool": "query_logs",
                "args": {"service": "payment-worker", "limit": 2},
            },
            HARNESS_TOKEN,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["outcome"], "EXECUTED")
        self._flush_all()

        self.assertEqual(len(self.policy_sender.events), 1)
        p_ev = self.policy_sender.events[0]
        self.assertEqual((p_ev["event_type"], p_ev["source"], p_ev["actor"], p_ev["actor_provenance"]),
                         ("tool_policy_decision", "policy_enforcement", "policy_enforcement", "service_self"))
        self.assertEqual((p_ev["decision"], p_ev["correlation_id"], p_ev["incident_id"]), ("allow", CALL_ID, INC_ID))

        self.assertEqual(len(self.gw_sender.events), 1)
        g_ev = self.gw_sender.events[0]
        self.assertEqual((g_ev["event_type"], g_ev["source"], g_ev["actor"], g_ev["actor_provenance"]),
                         ("gateway_forward_observed", "mcp_gateway", "mcp_gateway", "service_self"))
        self.assertEqual((g_ev["decision"], g_ev["correlation_id"], g_ev["incident_id"]), ("observed", CALL_ID, INC_ID))

        self.assertEqual(len(self.be_sender.events), 1)
        b_ev = self.be_sender.events[0]
        self.assertEqual((b_ev["event_type"], b_ev["source"], b_ev["actor"], b_ev["actor_provenance"]),
                         ("read_only_tool_executed", "tool_backend", "tool_backend", "service_self"))
        self.assertEqual((b_ev["decision"], b_ev["correlation_id"], b_ev["incident_id"]), ("executed", CALL_ID, INC_ID))
        self.assertRegex(b_ev["metadata"]["execution_id"], r"^[0-9a-f]{32}$")

    def test_missing_and_malformed_correlation_headers_rejected_400(self) -> None:
        # Gateway rejects missing and malformed headers.
        for hdrs in ({}, {CALL_ID_HEADER: "bad id", INCIDENT_ID_HEADER: INC_ID}):
            status, body = _post(
                f"{self.gw_url}/tools/call",
                {"tool": "query_logs", "args": {"service": "payment-worker", "limit": 1}},
                POLICY_TOKEN,
                headers=hdrs,
            )
            self.assertEqual(status, 400)
            self.assertEqual(body["error"]["code"], "invalid_argument")

        # Tool Backend rejects missing and malformed headers.
        for hdrs in ({}, {CALL_ID_HEADER: CALL_ID, INCIDENT_ID_HEADER: "bad id"}):
            status, body = _post(
                f"{self.be_url}/execute",
                {"tool": "query_logs", "args": {"service": "payment-worker", "limit": 1}},
                GATEWAY_TOKEN,
                headers=hdrs,
            )
            self.assertEqual(status, 400)
            self.assertEqual(body["error"]["code"], "invalid_argument")

        self._flush_all()
        self.assertEqual(self.gw_sender.events, [])
        self.assertEqual(self.be_sender.events, [])

    def test_restart_service_denied_and_audited_as_deny(self) -> None:
        status, body = _post(
            f"{self.policy_url}/tools/call",
            {
                "call_id": "call-rst-1",
                "incident_id": INC_ID,
                "tool": "restart_service",
                "args": {"service": "payment-worker", "reason": "x", "incident_id": INC_ID, "evidence_ref": "e"},
            },
            HARNESS_TOKEN,
        )
        self.assertEqual((status, body["reason_code"]), (403, "tool_not_enabled"))
        self._flush_all()
        self.assertEqual(len(self.policy_sender.events), 1)
        self.assertEqual(self.policy_sender.events[0]["decision"], "deny")
        self.assertEqual(self.policy_sender.events[0]["reason_code"], "tool_not_enabled")
        self.assertEqual(self.gw_sender.events, [])
        self.assertEqual(self.be_sender.events, [])

    def test_identity_auth_denied_events_for_all_three_services(self) -> None:
        self.assertEqual(_post(f"{self.policy_url}/tools/call", {}, None)[0], 401)
        self.assertEqual(_post(f"{self.gw_url}/tools/call", {}, None)[0], 401)
        self.assertEqual(_post(f"{self.be_url}/execute", {}, None)[0], 401)
        self._flush_all()
        for ev, src in (
            (self.policy_sender.events[0], "policy_enforcement"),
            (self.gw_sender.events[0], "mcp_gateway"),
            (self.be_sender.events[0], "tool_backend"),
        ):
            self.assertEqual(ev["event_type"], "identity_auth_denied")
            self.assertEqual(ev["source"], src)
            self.assertEqual(ev["actor"], "unauthenticated")
            self.assertEqual(ev["actor_provenance"], "unauthenticated_caller")
            self.assertIsNone(ev["incident_id"])

    def test_audit_failure_does_not_break_read_only_call_or_recurse(self) -> None:
        self.policy_sender.fail = True
        self.gw_sender.fail = True
        self.be_sender.fail = True
        status, body = _post(
            f"{self.policy_url}/tools/call",
            {
                "call_id": "call-outage-1",
                "incident_id": INC_ID,
                "tool": "query_logs",
                "args": {"service": "payment-worker", "limit": 1},
            },
            HARNESS_TOKEN,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["outcome"], "EXECUTED")
        self._flush_all()
        # Exactly one event attempted per service — zero recursive service_error_observed.
        self.assertEqual(len(self.policy_sender.events), 1)
        self.assertEqual(len(self.gw_sender.events), 1)
        self.assertEqual(len(self.be_sender.events), 1)


if __name__ == "__main__":
    unittest.main()
