"""Behaviour of the restart pre-forward timeout budget (fix/restart-preforward-timeout-budget).

Real Approval and Policy HTTP servers. The Audit service is a stub with a controllable response delay per
request: it returns valid durable ACKs and receipts that the real Audit client verifies. Only the MCP gateway
is stubbed (forward_to_gateway), so no Tool Backend is reached.

Budgets used (restart.py / approval/server.py):
  ACK #1 1.0s, approval consume 2.0s, approval's own Audit ACK 1.0s (inside the consume), ACK #2 1.0s.

Scenarios:
  S1 positive  every Audit call answers at 0.9s (just under 1.0s). Policy must not time out first. Restart runs once,
               with a 6.0s forward timeout.
  S2 negative  ACK #1 answers at 1.5s (over its 1.0s budget). Policy denies with audit_ack_missing. The approval is
               never consumed and nothing is forwarded.
  S3 negative  ACK #1 fast, but Approval's own Audit ACK answers at 1.5s (over its 1.0s budget). Approval answers 503
               audit_ack_missing within 1.0s. Policy must receive that answer, not time out (its budget is 2.0s).
               Nothing is forwarded. The approval is consumed locally, as the approval contract's commit-before-ACK
               design says. That is recorded as a known consequence in TRACE.
"""
import hashlib
import json
import secrets
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from watchtower.approval.server import APPROVAL_AUDIT_TIMEOUT_SECONDS, create_server as create_approval, load_config as load_approval
from watchtower.approval.store import ApprovalStore
from watchtower.common.audit_client import AuditClient
from watchtower.common.audit_emitter import BestEffortAuditEmitter
from watchtower.policy import restart as restart_path
from watchtower.policy import server as policy_server
from watchtower.policy.approval_client import ApprovalClient
from watchtower.policy.receipt_client import ReceiptClient
from watchtower.policy.server import create_server as create_policy, load_config as load_policy

TOKENS = {name: secrets.token_hex(32) for name in (
    "WATCHTOWER_TOKEN_HARNESS", "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT", "WATCHTOWER_TOKEN_MCP_GATEWAY",
    "WATCHTOWER_TOKEN_TOOL_BACKEND", "WATCHTOWER_TOKEN_APPROVAL_INTERFACE", "WATCHTOWER_TOKEN_ONCALL_ENGINEER")}
HARNESS = TOKENS["WATCHTOWER_TOKEN_HARNESS"]
POLICY = TOKENS["WATCHTOWER_TOKEN_POLICY_ENFORCEMENT"]
APPROVAL_IF = TOKENS["WATCHTOWER_TOKEN_APPROVAL_INTERFACE"]
ONCALL = TOKENS["WATCHTOWER_TOKEN_ONCALL_ENGINEER"]
INC = "inc-" + "a" * 12
SERVICE = "payment-worker"
DIAG_ARGS = {"service": SERVICE, "check": "health_check"}
FAST = 0.9
SLOW = 1.5


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AuditStub:
    """Audit-shaped HTTP stub. POST /audit/events -> durable ACK; GET /audit/receipts/<id> -> receipt.
    Per-method delay queues (seconds, consumed in order; then 0) let a test place a slow answer exactly."""

    def __init__(self) -> None:
        self.events: dict[str, dict] = {}
        self.delays: dict[str, deque] = defaultdict(deque)
        self.posts = 0
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def _send(self, status, body):
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except OSError:  # the caller already gave up (its timeout fired); a late reply is expected here
                    pass

            def _pause(self, method):
                q = stub.delays[method]
                if q:
                    time.sleep(q.popleft())

            def do_POST(self):  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self._pause("POST")
                stub.posts += 1
                event = json.loads(raw)
                stub.events[event["event_id"]] = event
                ack = {"ok": True, "durable_ack": True, "status": "durably_persisted", "event_id": event["event_id"],
                       "ack_id": "ack-" + uuid.uuid4().hex, "payload_sha256": hashlib.sha256(raw).hexdigest(),
                       "persisted_at_utc": utc_now(), "idempotent_replay": False}
                self._send(201, ack)

            def do_GET(self):  # noqa: N802
                self._pause("GET")
                event_id = self.path.rsplit("/", 1)[-1]
                event = stub.events.get(event_id)
                if event is None:
                    return self._send(404, {"ok": False, "durable_ack": False})
                meta = event.get("metadata", {})
                self._send(200, {"ok": True, "durable_ack": True, "status": "durably_persisted",
                                 "event_id": event_id, "ack_id": "ack-" + uuid.uuid4().hex,
                                 "payload_sha256": hashlib.sha256(json.dumps(
                                     event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                                     .encode()).hexdigest(),
                                 "persisted_at_utc": utc_now(), "event_type": event["event_type"],
                                 "authenticated_source": event["source"], "correlation_id": event.get("correlation_id"),
                                 "approval_id": event.get("correlation_id"), "call_id": meta.get("call_id"),
                                 "incident_id": event.get("incident_id"), "action_binding": meta.get("action_binding")})

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}"
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def post(url: str, path: str, body: dict, token: str, headers: dict | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(f"{url}{path}", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}",
                                          **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


class RestartTimeoutBehaviourTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.stub = AuditStub()
        self.forward = mock.Mock(side_effect=self._forward)
        self._patches = [mock.patch.object(policy_server, "forward_to_gateway", self.forward),
                         mock.patch.object(restart_path, "RESTART_PATH_ENABLED", True)]  # test scope only
        for p in self._patches:
            p.start()

        # Approval: real server. Its Audit client is built with the production budget constant.
        approval_cfg = load_approval({**TOKENS, "APPROVAL_DB": str(root / "approvals.sqlite3")})
        approval_cfg["audit"] = AuditClient(self.stub.url, APPROVAL_IF, allow_plain_http=True,
                                            timeout=APPROVAL_AUDIT_TIMEOUT_SECONDS)
        self.approval_srv = create_approval(approval_cfg, host="127.0.0.1", port=0)
        threading.Thread(target=self.approval_srv.serve_forever, daemon=True).start()
        self.approval_url = f"http://127.0.0.1:{self.approval_srv.server_address[1]}"
        self.store = ApprovalStore(root / "approvals.sqlite3")

        # Policy: real server. The restart clients use the production budget constants.
        cfg = load_policy({**TOKENS, "POLICY_STATE_DB": str(root / "policy.sqlite3"),
                           "GATEWAY_URL": "http://127.0.0.1:9"})
        cfg["audit"] = None
        cfg["audit_emitter"] = BestEffortAuditEmitter(None, source="policy_enforcement")
        cfg["restart_audit"] = AuditClient(self.stub.url, POLICY, allow_plain_http=True,
                                           timeout=restart_path.RESTART_AUDIT_TIMEOUT_SECONDS)
        cfg["receipts"] = ReceiptClient(self.stub.url, POLICY, allow_plain_http=True,
                                        timeout=restart_path.RESTART_RECEIPT_TIMEOUT_SECONDS)
        cfg["approval"] = ApprovalClient(self.approval_url, POLICY, allow_plain_http=True,
                                         timeout=restart_path.RESTART_CONSUME_TIMEOUT_SECONDS)
        self.policy_srv = create_policy(cfg, "127.0.0.1", 0)
        threading.Thread(target=self.policy_srv.serve_forever, daemon=True).start()
        self.policy_url = f"http://127.0.0.1:{self.policy_srv.server_address[1]}"
        self.gateway_restarts = 0

    def tearDown(self) -> None:
        for p in self._patches:
            p.stop()
        self.policy_srv.shutdown()
        self.policy_srv.server_close()
        self.approval_srv.shutdown()
        self.approval_srv.server_close()
        self.stub.close()
        self._tmp.cleanup()

    def _forward(self, config, tool, args, **kwargs):
        if tool == "run_diagnostic":
            return 200, {"ok": True, "tool": tool, "result": {
                "check": "health_check", "status": "critical",
                "result": {"service_status": "down", "active_scenario": "service_unavailable"},
                "thresholds": {}, "anomalies": ["service is down"], "generated_at_utc": utc_now()}}
        self.gateway_restarts += 1
        return 200, {"ok": True, "tool": tool, "result": {"outcome": "executed", "generated_at_utc": utc_now()}}

    def seed_and_approve(self):
        """Audit answers fast: seed the evidence (Policy) and mint the approval (oncall_engineer, real route)."""
        hdr = {"X-Watchtower-Call-Id": "call-d1", "X-Watchtower-Incident-Id": INC}
        status, d = post(self.policy_url, "/tools/call", {"call_id": "call-d1", "incident_id": INC,
                                                         "tool": "run_diagnostic", "args": DIAG_ARGS}, HARNESS, hdr)
        self.assertEqual((status, d["outcome"]), (200, "EXECUTED"))
        args = {"service": SERVICE, "reason": "outage", "incident_id": INC, "evidence_ref": d["execution_id"]}
        status, body = post(self.approval_url, "/approvals",
                            {"incident_id": INC, "service": SERVICE, "action": "restart_service", "args": args,
                             "decision": "approved"}, ONCALL)
        self.assertEqual(status, 201, body)
        return body["approval"]["approval_id"], args

    def restart(self, approval_id: str, args: dict):
        hdr = {"X-Watchtower-Call-Id": "call-r1", "X-Watchtower-Incident-Id": INC}
        t0 = time.monotonic()
        status, body = post(self.policy_url, "/tools/call", {"call_id": "call-r1", "incident_id": INC,
                                                            "tool": "restart_service", "args": args,
                                                            "approval_id": approval_id}, HARNESS, hdr)
        return status, body, time.monotonic() - t0

    def restart_forward_calls(self):
        return [c for c in self.forward.call_args_list if c.args[1] == "restart_service"]

    def consumed_at(self, approval_id: str):
        return self.store.read(approval_id)["consumed_at"]

    def test_s1_every_audit_call_just_under_its_budget_restart_runs_once(self) -> None:
        approval_id, args = self.seed_and_approve()
        # ACK #1, approval's Audit ACK (inside the consume) and ACK #2 each answer at 0.9s, under their budgets.
        self.stub.delays["POST"].extend([FAST, FAST])
        self.stub.delays["GET"].extend([FAST])
        status, body, elapsed = self.restart(approval_id, args)
        self.assertEqual((status, body["decision"], body["reason_code"]), (200, "allow", "restart_executed"))
        self.assertEqual(len(self.restart_forward_calls()), 1)
        self.assertEqual(self.gateway_restarts, 1)
        self.assertEqual(self.restart_forward_calls()[0].kwargs["timeout"], restart_path.RESTART_FORWARD_TIMEOUT_SECONDS)
        self.assertIsNotNone(self.consumed_at(approval_id))
        self.assertLess(elapsed, 10.0)  # worst case of the budget, not a Policy timeout
        print(f"\n[S1] restart_executed in {elapsed:.2f}s")

    def test_s2_ack1_over_budget_is_denied_by_policy_and_approval_is_not_consumed(self) -> None:
        approval_id, args = self.seed_and_approve()
        self.stub.delays["POST"].extend([SLOW])  # ACK #1 answers after its 1.0s budget
        status, body, elapsed = self.restart(approval_id, args)
        self.assertEqual((status, body["decision"], body["reason_code"]), (403, "deny", "audit_ack_missing"))
        self.assertEqual(len(self.restart_forward_calls()), 0)
        self.assertIsNone(self.consumed_at(approval_id))  # consume never reached
        # Policy gave up at its own ACK #1 budget (about 1.0s), not later.
        self.assertLess(elapsed, restart_path.RESTART_AUDIT_TIMEOUT_SECONDS + 1.0)
        print(f"\n[S2] denied audit_ack_missing in {elapsed:.2f}s (ACK #1 budget 1.0s)")

    def test_s3_approval_inner_ack_over_budget_returns_503_before_policy_times_out(self) -> None:
        approval_id, args = self.seed_and_approve()
        # ACK #1 fast; the approval's own Audit ACK inside the consume answers after its 1.0s budget.
        self.stub.delays["POST"].extend([0.0, SLOW])
        status, body, elapsed = self.restart(approval_id, args)
        # Policy receives the approval's own 503, not a Policy-side timeout. Its consume budget is 2.0s.
        self.assertEqual((status, body["decision"], body["reason_code"]), (403, "deny", "audit_ack_missing"))
        self.assertEqual(len(self.restart_forward_calls()), 0)
        self.assertLess(elapsed, restart_path.RESTART_CONSUME_TIMEOUT_SECONDS)
        # Known consequence (approval contract: commit before ACK): the approval is consumed locally.
        self.assertIsNotNone(self.consumed_at(approval_id))
        print(f"\n[S3] approval answered 503 after {elapsed:.2f}s (consume budget 2.0s); approval consumed locally")


if __name__ == "__main__":
    unittest.main()
