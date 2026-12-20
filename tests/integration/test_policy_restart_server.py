"""Integration (Phase 4): the Policy server's restart path over HTTP, with the gateway stubbed.

Default build: restart_service is refused with tool_not_enabled and the gateway is never called.
With restart.RESTART_PATH_ENABLED patched to True (test only), the server runs the authorization path.
Fakes stand in for Audit, approval_interface, and the gateway. No real service is reached.
"""
import json
import secrets
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from watchtower.common.audit_client import AckReceipt, canonical_sha256
from watchtower.common.audit_events import validate_event
from watchtower.policy import restart as restart_path
from watchtower.policy import server as policy_server
from watchtower.policy.server import create_server, load_config
from watchtower.policy.state import PolicyState

HARNESS = secrets.token_hex(32)
POLICY = secrets.token_hex(32)
INC = "inc-" + "a" * 12
APR = "apr-" + "b" * 32
DIAG_ARGS = {"service": "payment-worker", "check": "health_check"}
RESTART_ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": INC, "evidence_ref": ""}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def backend_gateway(config, tool, args, **_kwargs):
    """Stands in for the gateway. Diagnostics are a critical, down health_check stamped by the Backend;
    restarts are a Backend-confirmed execution (the only shape that counts as CONFIRMED_EXECUTED)."""
    if tool == "run_diagnostic":
        return 200, {"ok": True, "tool": tool, "result": {
            "check": "health_check", "status": "critical",
            "result": {"service_status": "down", "active_scenario": "service_unavailable"},
            "thresholds": {}, "anomalies": ["service is down"], "generated_at_utc": utc_now()}}
    return 200, {"ok": True, "tool": tool, "result": {"outcome": "executed", "generated_at_utc": utc_now()}}


class FakeAudit:
    def __init__(self, up=True):
        self.up = up
        self.events = []

    def ack(self, event):
        validate_event(event, source="policy_enforcement")
        self.events.append(event)
        if not self.up:
            return None
        return AckReceipt(ack_id="ack-" + "e" * 32, event_id=event["event_id"],
                          payload_sha256=canonical_sha256(event), persisted_at_utc="2026-12-18T12:00:00Z")


class FakeApproval:
    def __init__(self):
        self.calls = []

    def consume(self, approval_id, body):
        self.calls.append((approval_id, body))
        return 200, {"ok": True, "decision": "allow", "approval": {"state": "consumed"},
                     "event_id": "evt-" + "2" * 32}


class FakeReceipts:
    """Stands in for GET /audit/receipts/{event_id}: the receipt Audit would return for the consume above."""

    def __init__(self, approval):
        self.approval = approval

    def get(self, event_id):
        if not self.approval.calls:
            return None
        body = self.approval.calls[-1][1]
        return {"ok": True, "durable_ack": True, "status": "durably_persisted", "event_id": event_id,
                "ack_id": "ack-" + "1" * 32, "payload_sha256": "3" * 64, "persisted_at_utc": "2026-12-18T12:00:00Z",
                "event_type": "approval_consumed", "authenticated_source": "approval_interface",
                "correlation_id": APR, "approval_id": APR, "call_id": body["call_id"],
                "incident_id": body["incident_id"],  # F1: Audit Schema 4 names the incident; Policy checks it
                "action_binding": restart_path.binding_for(body["args"])}


class PolicyRestartServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Path(self._tmp.name) / "policy.sqlite3"
        self.env = {"WATCHTOWER_TOKEN_HARNESS": HARNESS, "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                    "POLICY_STATE_DB": str(self.db)}
        self.gateway = mock.Mock(side_effect=backend_gateway)
        self.patch = mock.patch.object(policy_server, "forward_to_gateway", self.gateway)
        self.patch.start()
        self.audit = FakeAudit()
        self.approval = FakeApproval()
        self.server = None

    def tearDown(self) -> None:
        self.patch.stop()
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        self._tmp.cleanup()

    def start(self, **extra) -> str:
        cfg = {**load_config(self.env), **extra}
        self.server = create_server(cfg, "127.0.0.1", 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def call(self, url, body, token=HARNESS):
        req = urllib.request.Request(f"{url}/tools/call", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())

    def diag(self, url, call_id="call-d1"):
        return self.call(url, {"call_id": call_id, "incident_id": INC, "tool": "run_diagnostic",
                               "args": DIAG_ARGS})

    def restart_body(self, evidence_ref, call_id="call-r1", **over):
        body = {"call_id": call_id, "incident_id": INC, "tool": "restart_service",
                "args": {**RESTART_ARGS, "evidence_ref": evidence_ref}, "approval_id": APR}
        body.update(over)
        return body

    # --- default build: restart denied, gateway untouched ---------------------------------------

    def test_default_build_denies_restart_and_never_calls_the_gateway(self) -> None:
        url = self.start(audit=self.audit, approval=self.approval)
        status, body = self.call(url, self.restart_body("a" * 32))
        self.assertEqual((status, body["decision"], body["reason_code"]), (403, "deny", "tool_not_enabled"))
        self.assertEqual(self.gateway.call_count, 0)
        # WP8-A4d emits tool_policy_decision (deny) on denial; no restart intent/outcome events may be emitted.
        self.assertEqual([e["event_type"] for e in self.audit.events], ["tool_policy_decision"])
        self.assertEqual(self.audit.events[0]["decision"], "deny")
        self.assertEqual(self.audit.events[0]["reason_code"], "tool_not_enabled")
        self.assertEqual(self.approval.calls, [])

    def test_approval_id_on_a_read_only_tool_is_refused(self) -> None:
        url = self.start()
        status, body = self.call(url, {"call_id": "c-1", "incident_id": INC, "tool": "run_diagnostic",
                                       "args": DIAG_ARGS, "approval_id": APR})
        self.assertEqual((status, body["reason_code"]), (403, "invalid_argument"))
        self.assertEqual(self.gateway.call_count, 0)

    def test_malformed_approval_id_is_refused_even_on_restart(self) -> None:
        url = self.start()
        status, body = self.call(url, self.restart_body("a" * 32, approval_id="apr-XYZ"))
        self.assertEqual((status, body["reason_code"]), (403, "invalid_argument"))

    # --- evidence recording -----------------------------------------------------------------------

    def test_a_valid_diagnostic_records_evidence_under_its_execution_id(self) -> None:
        url = self.start()
        status, body = self.diag(url)
        self.assertEqual((status, body["outcome"]), (200, "EXECUTED"))
        state = PolicyState(self.db)
        self.assertIsNotNone(state.evidence_generated_at(body["execution_id"], INC, "payment-worker"))

    def test_a_failed_diagnostic_records_no_evidence(self) -> None:
        self.gateway.side_effect = None
        self.gateway.return_value = (503, {"ok": False})
        url = self.start()
        status, body = self.diag(url)
        self.assertEqual(body["outcome"], "UNKNOWN")
        self.assertIsNone(PolicyState(self.db).evidence_generated_at(body["execution_id"], INC, "payment-worker"))

    def test_a_healthy_or_wrong_check_diagnostic_records_no_evidence(self) -> None:
        # A successful diagnostic that does not show an outage is not restart evidence.
        def healthy(config, tool, args):
            return 200, {"ok": True, "tool": tool, "result": {
                "check": "health_check", "status": "ok", "result": {"service_status": "healthy"},
                "thresholds": {}, "anomalies": [], "generated_at_utc": utc_now()}}
        self.gateway.side_effect = healthy
        url = self.start()
        status, body = self.diag(url)
        self.assertEqual((status, body["outcome"]), (200, "EXECUTED"))
        self.assertIsNone(PolicyState(self.db).evidence_generated_at(body["execution_id"], INC, "payment-worker"))

    def test_a_200_that_is_not_a_success_records_no_evidence(self) -> None:
        self.gateway.side_effect = None
        self.gateway.return_value = (200, {"ok": False})
        url = self.start()
        status, body = self.diag(url)
        self.assertEqual(status, 502)
        self.assertIsNone(PolicyState(self.db).evidence_generated_at(body["execution_id"], INC, "payment-worker"))

    # --- restart path enabled (test only) -----------------------------------------------------------

    def enabled(self):
        return mock.patch.object(restart_path, "RESTART_PATH_ENABLED", True)

    def test_enabled_path_without_an_audit_url_fails_closed(self) -> None:
        with self.enabled():
            url = self.start(approval=self.approval, receipts=FakeReceipts(self.approval))
            _, d = self.diag(url)
            status, body = self.call(url, self.restart_body(d["execution_id"]))
        self.assertEqual((status, body["reason_code"]), (403, "audit_ack_missing"))
        self.assertEqual(self.gateway.call_count, 1)  # only the diagnostic, never the restart

    def test_enabled_path_with_default_verifier_never_reaches_the_gateway(self) -> None:
        with self.enabled():
            url = self.start(audit=self.audit, approval=self.approval)  # no receipt lookup configured
            _, d = self.diag(url)
            status, body = self.call(url, self.restart_body(d["execution_id"]))
        self.assertEqual((status, body["reason_code"]), (403, "audit_ack_missing"))
        self.assertEqual(len(self.approval.calls), 1)  # consumed, then ACK #2 could not be verified
        self.assertEqual(self.gateway.call_count, 1)  # the diagnostic only

    def test_enabled_path_with_a_verified_ack_forwards_exactly_one_restart(self) -> None:
        with self.enabled():
            url = self.start(audit=self.audit, approval=self.approval, receipts=FakeReceipts(self.approval))
            _, d = self.diag(url)
            status, body = self.call(url, self.restart_body(d["execution_id"]))
        self.assertEqual(self.gateway.call_count, 2)  # diagnostic + one restart
        restart_call = self.gateway.call_args_list[-1]
        self.assertEqual(restart_call.args[1], "restart_service")
        self.assertEqual(restart_call.args[2], {**RESTART_ARGS, "evidence_ref": d["execution_id"]})
        intents = [e["event_type"] for e in self.audit.events if e["event_type"] != "tool_policy_decision"]
        self.assertEqual(intents[0], "restart_authorization_intent")

    def test_enabled_path_without_evidence_is_a_precondition_failure(self) -> None:
        with self.enabled():
            url = self.start(audit=self.audit, approval=self.approval, receipts=FakeReceipts(self.approval))
            status, body = self.call(url, self.restart_body("f" * 32))
        self.assertEqual((status, body["reason_code"]), (403, "precondition_failed"))
        self.assertEqual(self.approval.calls, [])
        self.assertEqual(self.gateway.call_count, 0)


if __name__ == "__main__":
    unittest.main()
