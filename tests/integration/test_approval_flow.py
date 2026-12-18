"""Integration: on-call CLI -> approval service -> Policy consume -> restart still refused.

Uses the test-only FakeAuditVerifier (tests/support). It is injected explicitly and only inside
an isolated synthetic test run (WATCHTOWER_TEST_MODE=isolated_synthetic is set for this class).
Policy is NOT wired to the approval service: restart_service stays denied at the Tool Backend.
"""
import contextlib
import io
import json
import os
import secrets
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from tests.support.fake_audit import FakeAuditVerifier
from watchtower.approval import cli
from watchtower.approval.server import create_server, load_config
from watchtower.approval.service import ApprovalService, NoAuditService
from watchtower.approval.store import ApprovalStore
from watchtower.simulation.service import SimulationState
from watchtower.tools.backend import execute

ONCALL = secrets.token_hex(32)
POLICY = secrets.token_hex(32)
APPROVAL_IF = secrets.token_hex(32)
INC = "inc-bbbbbbbbbbbb"
ARGS = {"service": "payment-worker", "reason": "outage confirmed", "incident_id": INC,
        "evidence_ref": "diag-flow-1"}
CONSUME_BODY = {"call_id": "call-flow-1", "incident_id": INC, "service": "payment-worker", "action": "restart_service", "args": ARGS}


def call(url: str, body: object, token: str) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def run_cli(url: str, *extra: str) -> tuple[int, str]:
    out = io.StringIO()
    argv = ["--incident-id", INC, "--evidence-ref", "diag-flow-1", "--reason", "outage confirmed",
            "--url", url, *extra]
    with contextlib.redirect_stdout(out):
        rc = cli.main(argv)
    return rc, out.getvalue()


class ApprovalFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        cls.tokens = {"WATCHTOWER_TOKEN_ONCALL_ENGINEER": ONCALL, "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                      "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": APPROVAL_IF}
        # Test-only: the fake verifier refuses to exist without this flag. Set for this class only.
        cls._env = mock.patch.dict(os.environ, {"WATCHTOWER_TEST_MODE": "isolated_synthetic",
                                                "WATCHTOWER_TOKEN_ONCALL_ENGINEER": ONCALL})
        cls._env.start()
        cls.fake = FakeAuditVerifier()
        cls.server = create_server(
            load_config(dict(cls.tokens, APPROVAL_DB=str(root / "flow.sqlite3"))),
            service=ApprovalService(ApprovalStore(root / "flow.sqlite3"), audit=cls.fake),
            host="127.0.0.1", port=0)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        # Second server with no Audit Service at all: must fail closed.
        cls.unaudited = create_server(
            load_config(dict(cls.tokens, APPROVAL_DB=str(root / "unaudited.sqlite3"))),
            service=ApprovalService(ApprovalStore(root / "unaudited.sqlite3"), audit=NoAuditService()),
            host="127.0.0.1", port=0)
        threading.Thread(target=cls.unaudited.serve_forever, daemon=True).start()
        cls.unaudited_url = f"http://127.0.0.1:{cls.unaudited.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        for srv in (cls.server, cls.unaudited):
            srv.shutdown()
            srv.server_close()
        cls._env.stop()
        cls._tmp.cleanup()

    def test_approve_consume_once_then_restart_still_refused(self) -> None:
        rc, out = run_cli(self.url, "--approve")
        self.assertEqual(rc, 0, out)
        self.assertNotIn(ONCALL, out)  # the token is never printed
        approval_id = json.loads(out)["approval"]["approval_id"]

        status, body = call(f"{self.url}/approvals/{approval_id}/consume", CONSUME_BODY, POLICY)
        self.assertEqual((status, body["decision"]), (200, "allow"))

        status, body = call(f"{self.url}/approvals/{approval_id}/consume", CONSUME_BODY, POLICY)
        self.assertEqual((status, body["reason_code"]), (403, "approval_already_consumed"))

        # Policy is not wired to approvals, so restart is still refused by the Tool Backend.
        state = SimulationState(Path(self._tmp.name) / "state.json")
        state.break_service()
        before = state.get()
        status, body = execute({"tool": "restart_service", "args": ARGS}, state)
        self.assertEqual((status, body["error"]["code"]), (403, "tool_disabled"))
        self.assertEqual(state.get(), before)

    def test_denied_decision_cannot_be_consumed(self) -> None:
        rc, out = run_cli(self.url, "--deny")
        self.assertEqual(rc, 0, out)
        approval_id = json.loads(out)["approval"]["approval_id"]
        status, body = call(f"{self.url}/approvals/{approval_id}/consume", CONSUME_BODY, POLICY)
        self.assertEqual((status, body["reason_code"]), (403, "approval_denied"))

    def test_audit_events_are_recorded_for_create_and_consume(self) -> None:
        events = [e["event_type"] for e in self.fake.events]
        self.assertIn("approval_decision_recorded", events)
        self.assertIn("approval_consumed", events)

    def test_no_audit_service_fails_closed_end_to_end(self) -> None:
        with mock.patch.dict(os.environ, {"WATCHTOWER_TOKEN_ONCALL_ENGINEER": ONCALL}):
            rc, out = run_cli(self.unaudited_url, "--approve")
        self.assertEqual(rc, 1)
        self.assertIn("audit_ack_missing", out)
        # Nothing was recorded, so there is nothing to consume.
        status, body = call(f"{self.unaudited_url}/approvals/apr-{'0' * 32}/consume", CONSUME_BODY, POLICY)
        self.assertEqual(status, 404)

    def test_cli_refuses_without_token_and_does_not_submit(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            rc, _ = run_cli(self.url, "--approve")
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
