"""Integration: Approval Interface over real HTTP, with per-identity tokens (WP6 identity rules).

Checks route-level identity rules (401 unknown, 403 wrong route), the fail-closed consume without an
Audit ACK, consume success with an injected ACK, the identity-disabled test mode (anonymous traffic
cannot create or consume approvals), and that restart_service is still denied on both the Policy
and Tool Backend paths.
"""
import json
import secrets
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from watchtower.approval.server import create_server, load_config
from watchtower.approval.service import ApprovalService
from watchtower.approval.store import ApprovalStore
from watchtower.policy.engine import decide
from watchtower.simulation.service import SimulationState
from watchtower.tools.backend import execute

ONCALL = secrets.token_hex(32)
POLICY = secrets.token_hex(32)
HARNESS = secrets.token_hex(32)  # not an approval-interface caller: must be rejected
APPROVAL_IF = secrets.token_hex(32)  # approval_interface's own outbound token (audit client)
ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": "inc-aaaaaaaaaaaa", "evidence_ref": "diag-1"}
DECIDE = {"incident_id": "inc-aaaaaaaaaaaa", "service": "payment-worker", "action": "restart_service",
          "args": ARGS, "decision": "approved"}
REQUEST = {"call_id": "call-1", "incident_id": "inc-aaaaaaaaaaaa", "service": "payment-worker", "action": "restart_service", "args": ARGS}


class AckAlways:
    """Test-only verifier that acknowledges every event with a well-formed receipt."""

    def ack(self, event: dict):
        from watchtower.approval.audit_client import AckReceipt, canonical_sha256
        from watchtower.approval.events import validate_event
        validate_event(event)
        return AckReceipt(ack_id="ack-" + "d" * 32, event_id=event["event_id"],
                          payload_sha256=canonical_sha256(event), persisted_at_utc="2026-12-18T12:00:00Z")


def call(url: str, body: object, token: str | None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def serve(server) -> None:
    threading.Thread(target=server.serve_forever, daemon=True).start()


class ApprovalHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        env = {"WATCHTOWER_TOKEN_ONCALL_ENGINEER": ONCALL, "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
               "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": APPROVAL_IF,
               "APPROVAL_DB": str(root / "approvals.sqlite3")}
        cls.config = load_config(env)
        # Default server: no Audit Service, so consume must fail closed.
        cls.server = create_server(cls.config, host="127.0.0.1", port=0)
        serve(cls.server)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        # Second server on the same database with an injected ACK, to test a successful consume.
        cls.acked = create_server(cls.config, service=ApprovalService(ApprovalStore(cls.config["db_path"]),
                                                                       audit=AckAlways()),
                                  host="127.0.0.1", port=0)
        serve(cls.acked)
        cls.acked_base = f"http://127.0.0.1:{cls.acked.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        for srv in (cls.server, cls.acked):
            srv.shutdown()
            srv.server_close()
        cls._tmp.cleanup()

    def create(self, token: str | None = ONCALL, body: dict = DECIDE) -> tuple[int, dict]:
        # Creates go to the acked server: without an Audit ACK, create fails closed (see below).
        return call(f"{self.acked_base}/approvals", body, token)

    def test_create_without_audit_ack_fails_closed(self) -> None:
        status, body = call(f"{self.base}/approvals", DECIDE, ONCALL)
        self.assertEqual((status, body["reason_code"]), (503, "audit_ack_missing"))

    # --- identity on routes -------------------------------------------------------
    def test_missing_or_unknown_identity_is_401(self) -> None:
        for token in (None, HARNESS, "0" * 64):
            status, body = self.create(token)
            self.assertEqual(status, 401, token)
            self.assertEqual(body["reason_code"], "unauthorized")

    def test_valid_identity_on_wrong_route_is_403(self) -> None:
        status, body = self.create(POLICY)  # policy_enforcement may check/consume, not decide
        self.assertEqual(status, 403)
        self.assertEqual(body["reason_code"], "forbidden")

    def test_oncall_records_a_decision_attributed_to_the_identity(self) -> None:
        status, body = self.create(ONCALL)
        self.assertEqual(status, 201)
        self.assertEqual(body["approval"]["approver"], "oncall_engineer")
        self.assertEqual(body["approval"]["state"], "approved")

    def test_oncall_cannot_check_or_consume(self) -> None:
        _, created = self.create(ONCALL)
        apr = created["approval"]["approval_id"]
        self.assertEqual(call(f"{self.base}/approvals/{apr}/check", REQUEST, ONCALL)[0], 403)
        self.assertEqual(call(f"{self.base}/approvals/{apr}/consume", REQUEST, ONCALL)[0], 403)

    # --- policy check and consume ----------------------------------------------------
    def test_policy_check_is_valid_and_does_not_consume(self) -> None:
        _, created = self.create(ONCALL)
        apr = created["approval"]["approval_id"]
        status, body = call(f"{self.base}/approvals/{apr}/check", REQUEST, POLICY)
        self.assertEqual((status, body["valid"]), (200, True))
        self.assertEqual(call(f"{self.base}/approvals/{apr}/check", REQUEST, POLICY)[1]["valid"], True)

    def test_consume_without_audit_ack_fails_closed_over_http(self) -> None:
        _, created = self.create(ONCALL)
        apr = created["approval"]["approval_id"]
        status, body = call(f"{self.base}/approvals/{apr}/consume", REQUEST, POLICY)
        self.assertEqual((status, body["reason_code"]), (503, "audit_ack_missing"))
        # consume committed before the failed ACK: the approval is consumed, so check is not valid
        self.assertEqual(call(f"{self.base}/approvals/{apr}/check", REQUEST, POLICY)[1]["reason_code"],
                         "approval_already_consumed")

    def test_consume_with_ack_succeeds_once_over_http(self) -> None:
        _, created = self.create(ONCALL)
        apr = created["approval"]["approval_id"]
        status, body = call(f"{self.acked_base}/approvals/{apr}/consume", REQUEST, POLICY)
        self.assertEqual((status, body["approval"]["state"]), (200, "consumed"))
        status, body = call(f"{self.acked_base}/approvals/{apr}/consume", REQUEST, POLICY)
        self.assertEqual((status, body["reason_code"]), (403, "approval_already_consumed"))

    def test_denied_decision_over_http_cannot_be_consumed(self) -> None:
        _, created = self.create(ONCALL, {**DECIDE, "decision": "denied"})
        apr = created["approval"]["approval_id"]
        status, body = call(f"{self.acked_base}/approvals/{apr}/consume", REQUEST, POLICY)
        self.assertEqual((status, body["reason_code"]), (403, "approval_denied"))

    def test_unknown_route_and_bad_json(self) -> None:
        self.assertEqual(call(f"{self.base}/nope", {}, ONCALL)[0], 404)
        req = urllib.request.Request(f"{self.base}/approvals", data=b"not json", method="POST",
                                     headers={"Authorization": f"Bearer {ONCALL}"})
        try:
            urllib.request.urlopen(req, timeout=5)
            self.fail("expected 400")
        except urllib.error.HTTPError as err:
            self.assertEqual(err.code, 400)

    # --- identity-disabled test mode -----------------------------------------------------
    def test_identity_disabled_anonymous_cannot_create_or_consume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {"WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1", "WATCHTOWER_TEST_MODE": "isolated_synthetic",
                   "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": APPROVAL_IF,
                   "APPROVAL_DB": str(Path(tmp) / "approvals.sqlite3")}
            cfg = load_config(env)
            server = create_server(cfg, host="127.0.0.1", port=0)
            serve(server)
            try:
                base = f"http://127.0.0.1:{server.server_address[1]}"
                status, body = call(f"{base}/approvals", DECIDE, None)
                self.assertEqual((status, body["reason_code"]), (403, "forbidden"))
                self.assertEqual(ApprovalStore(cfg["db_path"]).read("apr-" + "0" * 32), None)
                status, body = call(f"{base}/approvals/apr-{'0' * 32}/consume", REQUEST, None)
                self.assertEqual(status, 403)
            finally:
                server.shutdown()
                server.server_close()

    def test_service_refuses_to_start_without_all_three_tokens(self) -> None:
        from watchtower.approval.server import ConfigError
        with self.assertRaises(ConfigError):
            load_config({"WATCHTOWER_TOKEN_ONCALL_ENGINEER": ONCALL})
        with self.assertRaises(ConfigError):
            load_config({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY})
        with self.assertRaises(ConfigError):
            load_config({"WATCHTOWER_TOKEN_ONCALL_ENGINEER": ONCALL,
                         "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY})


class RestartStillDeniedTests(unittest.TestCase):
    """Approval exists and is valid, but restart_service stays denied: Policy is not wired to approvals."""

    def test_policy_denies_restart_even_with_valid_approval_present(self) -> None:
        restart = {"call_id": "call-1", "incident_id": "inc-aaaaaaaaaaaa", "tool": "restart_service", "args": ARGS}
        verdict = decide(restart)
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.reason_code, "tool_not_enabled")

    def test_tool_backend_still_refuses_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = SimulationState(Path(tmp) / "state.json")
            before = state.get()
            status, body = execute({"tool": "restart_service", "args": ARGS}, state)
            self.assertEqual((status, body["error"]["code"]), (403, "tool_disabled"))
            self.assertEqual(state.get(), before)


if __name__ == "__main__":
    unittest.main()
