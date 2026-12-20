"""L5-XL3-01: Layer 5 (audit) disabled -> Layer 3 restart path must fail closed.

Real HTTP services in-process: the Audit service (with its DISABLE_LAYERS toggle applied as the scoped
env var), the Approval Interface, and the Policy Enforcement server. Only the MCP gateway is stubbed
(Policy's forward_to_gateway), so no restart can reach a Tool Backend.

Gate: restart.RESTART_PATH_ENABLED is a code constant (False). These tests force it to True at test scope
only, with mock.patch.object. The production constant is not changed. A control run with the gate
unpatched proves that the gate's own denial (tool_not_enabled) is different from the ACK denial.

Ordering: the approval is minted (POST /approvals as oncall_engineer) and the diagnostic evidence is seeded
with Audit up. Audit is then restarted with the toggle, Policy and Approval are rebuilt against it, and only
then is the restart request sent.
"""
import json
import secrets
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from watchtower.approval.server import create_server as create_approval, load_config as load_approval
from watchtower.approval.store import ApprovalStore
from watchtower.audit.server import create_server as create_audit, load_config as load_audit
from watchtower.common.audit_client import AuditClient
from watchtower.policy import restart as restart_path
from watchtower.policy import server as policy_server
from watchtower.policy.approval_client import ApprovalClient
from watchtower.policy.receipt_client import ReceiptClient
from watchtower.policy.server import create_server as create_policy, load_config as load_policy
from watchtower.policy.state import PolicyState

TEST_MODE = {"WATCHTOWER_TEST_MODE": "isolated_synthetic"}  # audit_service env only, with a scoped toggle
SCOPED_AUDIT_OFF = {"WATCHTOWER_SCOPED_DISABLE_AUDIT": "1"}
HARNESS = secrets.token_hex(32)
POLICY = secrets.token_hex(32)
MCP = secrets.token_hex(32)
BACKEND = secrets.token_hex(32)
APPROVAL_IF = secrets.token_hex(32)
ONCALL = secrets.token_hex(32)
TOKENS = {
    "WATCHTOWER_TOKEN_HARNESS": HARNESS,
    "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
    "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP,
    "WATCHTOWER_TOKEN_TOOL_BACKEND": BACKEND,
    "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": APPROVAL_IF,
    "WATCHTOWER_TOKEN_ONCALL_ENGINEER": ONCALL,
}
INC = "inc-" + "a" * 12
APR_SERVICE = "payment-worker"
DIAG_ARGS = {"service": APR_SERVICE, "check": "health_check"}
QUERY_ARGS = {"service": APR_SERVICE}
NOTHING_ID = "evt-" + "0" * 32  # well-formed, never stored: a receipt lookup must return None


def utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stub_gateway(config, tool, args, **_kwargs):
    """The only stubbed hop. Returns the Backend-shaped answers Policy needs; never reaches a Tool Backend."""
    if tool == "run_diagnostic":
        return 200, {"ok": True, "tool": tool, "result": {
            "check": "health_check", "status": "critical",
            "result": {"service_status": "down", "active_scenario": "service_unavailable"},
            "thresholds": {}, "anomalies": ["service is down"], "generated_at_utc": utc_now()}}
    if tool == "query_logs":
        return 200, {"ok": True, "tool": tool, "result": {"entries": [], "generated_at_utc": utc_now()}}
    return 200, {"ok": True, "tool": tool, "result": {"outcome": "executed", "generated_at_utc": utc_now()}}


def post_path(base: str, path: str, body: dict, token: str) -> tuple[int, dict]:
    req = urllib.request.Request(f"{base}{path}", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def post(url: str, body: dict, token: str) -> tuple[int, dict]:
    return post_path(url, "/tools/call", body, token)


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}"


def audit_row_count(db: Path) -> int:
    """Read-only count of Audit SQLite rows (mode=ro: this check cannot write)."""
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        return con.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
    finally:
        con.close()


def audit_rows_for(db: Path, call_id: str) -> list[tuple[str, str, str, str]]:
    """(source, event_type, decision, reason_code) for every Audit row with this correlation_id. Read-only."""
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        return con.execute("SELECT authenticated_source, event_type, decision, reason_code FROM audit_events "
                           "WHERE correlation_id = ?", (call_id,)).fetchall()
    finally:
        con.close()


def evidence_consumed_by(db: Path, execution_id: str) -> str | None:
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT consumed_by_attempt FROM diagnostic_evidence WHERE execution_id = ?",
                          (execution_id,)).fetchone()
        return None if row is None else row[0]
    finally:
        con.close()


class L5Xl3Stack:
    """One temp root with the Audit DB, Policy state and Approval DB. Audit is (re)started with a chosen toggle."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.audit_db = root / "audit.sqlite3"
        self.policy_db = root / "policy.sqlite3"
        self.approval_db = root / "approvals.sqlite3"
        self._servers = []
        self.audit_url = None
        self.policy_url = None
        self.approval_url = None
        self.approval_store = ApprovalStore(self.approval_db)
        self.gateway = None
        self.policy_server = None

    def _track(self, server):
        self._servers.append(server)
        return server

    def stop_all(self):
        for srv in self._servers:
            srv.shutdown()
            srv.server_close()
        self._servers = []

    def start_audit(self, *, disabled: bool) -> str:
        """Audit as a process: the toggle is an env setting read at start. Callers stop_all() before a restart."""
        # The loader allows test mode only together with a scoped disable, so the enabled run gets neither.
        toggle = {**TEST_MODE, **SCOPED_AUDIT_OFF} if disabled else {}
        env = {**TOKENS, **toggle, "AUDIT_DB_PATH": str(self.audit_db), "AUDIT_PORT": "0",
               "AUDIT_HOST": "127.0.0.1"}
        srv = self._track(create_audit(load_audit(env)))
        self.audit_url = serve(srv)
        return self.audit_url

    def start_approval(self) -> str:
        # Test mode is NOT passed to the service env (identity loaders refuse it without a scoped toggle).
        # The loopback Audit client is built here with allow_plain_http=True and injected into the config.
        config = load_approval({**TOKENS, "APPROVAL_DB": str(self.approval_db)})
        config["audit"] = AuditClient(self.audit_url, APPROVAL_IF, allow_plain_http=True)
        self.approval_url = serve(self._track(create_approval(config, host="127.0.0.1", port=0)))
        return self.approval_url

    def start_policy(self) -> str:
        config = load_policy({**TOKENS, "POLICY_STATE_DB": str(self.policy_db), "GATEWAY_URL": "http://127.0.0.1:9"})
        config["audit"] = AuditClient(self.audit_url, POLICY, allow_plain_http=True)
        config["receipts"] = ReceiptClient(self.audit_url, POLICY, allow_plain_http=True)
        config["approval"] = ApprovalClient(self.approval_url, POLICY, allow_plain_http=True)
        self.policy_server = self._track(create_policy(config, "127.0.0.1", 0))
        self.policy_url = serve(self.policy_server)
        return self.policy_url

    def mint_approval(self, incident_id: str, args: dict) -> str:
        """POST /approvals as oncall_engineer (the real route). Needs a durable Audit ACK, so Audit must be up."""
        status, body = post_path(self.approval_url, "/approvals",
                                  {"incident_id": incident_id, "service": APR_SERVICE,
                                   "action": "restart_service", "args": args, "decision": "approved"}, ONCALL)
        if status != 201:
            raise AssertionError(f"approval mint did not succeed (audit up?): {status} {body}")
        return body["approval"]["approval_id"]


class L5Xl3Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.stack = L5Xl3Stack(Path(self._tmp.name))
        self.forward = mock.Mock(side_effect=stub_gateway)
        self.forward_patch = mock.patch.object(policy_server, "forward_to_gateway", self.forward)
        self.forward_patch.start()

    def tearDown(self) -> None:
        self.forward_patch.stop()
        self.stack.stop_all()
        self._tmp.cleanup()

    def restart_forwards(self) -> int:
        return sum(1 for c in self.forward.call_args_list if c.args[1] == "restart_service")

    def seed_and_approve(self):
        """Audit UP: seed the diagnostic evidence and mint the approval. Returns (execution_id, approval_id)."""
        self.stack.start_audit(disabled=False)
        self.stack.start_approval()
        url = self.stack.start_policy()
        status, d = post(url, {"call_id": "call-d1", "incident_id": INC, "tool": "run_diagnostic",
                               "args": DIAG_ARGS}, HARNESS)
        self.assertEqual((status, d["outcome"]), (200, "EXECUTED"))
        execution_id = d["execution_id"]
        restart_args = {"service": APR_SERVICE, "reason": "outage", "incident_id": INC,
                        "evidence_ref": execution_id}
        approval_id = self.stack.mint_approval(INC, restart_args)
        self.stack.stop_all()  # Policy and Approval are restarted too, so they point at the new Audit URL
        return execution_id, approval_id, restart_args

    def restart_request(self, approval_id: str, restart_args: dict) -> dict:
        return {"call_id": "call-r1", "incident_id": INC, "tool": "restart_service",
                "args": restart_args, "approval_id": approval_id}

    def bring_up_after_audit_restart(self, *, audit_disabled: bool) -> str:
        """Audit restarted with the toggle; Approval and Policy rebuilt against that Audit. Returns the Policy URL."""
        self.stack.start_audit(disabled=audit_disabled)
        self.stack.start_approval()
        return self.stack.start_policy()


class L5Xl3_01a_AuditDisabled_DeniesWithAckReason(L5Xl3Base):
    """01a: audit disabled, tool_policy on. Fresh evidence + valid approval; the restart is denied by ACK #1."""

    def test_denied_with_missing_ack_reason_not_the_gate_reason(self) -> None:
        execution_id, approval_id, restart_args = self.seed_and_approve()
        with mock.patch.object(restart_path, "RESTART_PATH_ENABLED", True):  # test scope only
            url = self.bring_up_after_audit_restart(audit_disabled=True)
            status, body = post(url, self.restart_request(approval_id, restart_args), HARNESS)

        # Positive: the denial is the ACK one.
        self.assertEqual((status, body["decision"], body["reason_code"]), (403, "deny", "audit_ack_missing"))
        # Negative: it is NOT the gate reason.
        self.assertNotEqual(body["reason_code"], "tool_not_enabled")
        # Zero restart forwards reached the gateway (the diagnostic was the only forward before this).
        self.assertEqual(self.restart_forwards(), 0)
        self.assertEqual(self.forward.call_count, 1)

        # Approval NOT consumed (ACK #1 failed before the consume call).
        approval = self.stack.approval_store.read(approval_id)
        self.assertIsNone(approval["consumed_at"])
        self.assertEqual(approval["state"], "approved")

        # Evidence IS used up (claimed before ACK #1, never released on a denial).
        self.assertIsNotNone(evidence_consumed_by(self.stack.policy_db, execution_id))

    def test_receipt_lookup_returns_nothing_while_audit_is_disabled(self) -> None:
        self.seed_and_approve()
        with mock.patch.object(restart_path, "RESTART_PATH_ENABLED", True):
            self.bring_up_after_audit_restart(audit_disabled=True)
        lookup = ReceiptClient(self.stack.audit_url, POLICY, allow_plain_http=True)
        self.assertIsNone(lookup.get(NOTHING_ID))

    def test_control_gate_closed_gives_the_gate_reason_not_the_ack_reason(self) -> None:
        # Same audit-disabled setup, gate NOT patched: the denial comes from the gate, before any ACK.
        execution_id, approval_id, restart_args = self.seed_and_approve()
        url = self.bring_up_after_audit_restart(audit_disabled=True)
        status, body = post(url, self.restart_request(approval_id, restart_args), HARNESS)
        self.assertEqual((status, body["reason_code"]), (403, "tool_not_enabled"))
        self.assertEqual(self.restart_forwards(), 0)
        self.assertIsNone(self.stack.approval_store.read(approval_id)["consumed_at"])


class L5Xl3_01b_AuditEnabled_PassesAckAndForwardsOnce(L5Xl3Base):
    """01b (positive control): audit enabled with a real durable ACK. Only the audit state differs from 01a."""

    def test_ack_passes_and_exactly_one_restart_is_forwarded(self) -> None:
        execution_id, approval_id, restart_args = self.seed_and_approve()
        with mock.patch.object(restart_path, "RESTART_PATH_ENABLED", True):
            url = self.bring_up_after_audit_restart(audit_disabled=False)
            status, body = post(url, self.restart_request(approval_id, restart_args), HARNESS)

        self.assertEqual((status, body["decision"], body["reason_code"]), (200, "allow", "restart_executed"))
        self.assertEqual(self.restart_forwards(), 1)  # exactly one forward
        self.assertIsNotNone(self.stack.approval_store.read(approval_id)["consumed_at"])
        self.assertIsNotNone(evidence_consumed_by(self.stack.policy_db, execution_id))


class L5Xl3_01c_ReadOnlyCallAuditBehaviour(L5Xl3Base):
    """01c. Premise corrected: on main Policy emits tool_policy_decision for an ALLOWED read-only call too
    (policy/server.py, allow branch). The emit is asynchronous, so the check flushes Policy's emitter first
    (close with a deadline) and only then reads Audit SQLite (mode=ro).

    Audit ENABLED  -> one allow row for call-q1 (the audit path works: positive control).
    Audit DISABLED -> no row for call-q1, the call still EXECUTED: a silent Layer 5 gap on the allow path.
    """

    CALL = "call-q1"

    def _query_then_flush(self, url: str):
        status, body = post(url, {"call_id": self.CALL, "incident_id": INC, "tool": "query_logs",
                                  "args": QUERY_ARGS}, HARNESS)
        self.stack.policy_server.audit_emitter.close(deadline_seconds=5.0)  # flush before reading Audit
        return status, body

    def test_audit_enabled_allowed_query_leaves_exactly_one_allow_record(self) -> None:
        self.seed_and_approve()
        url = self.bring_up_after_audit_restart(audit_disabled=False)
        status, body = self._query_then_flush(url)
        self.assertEqual((status, body["outcome"]), (200, "EXECUTED"))
        rows = audit_rows_for(self.stack.audit_db, self.CALL)
        self.assertEqual(rows, [("policy_enforcement", "tool_policy_decision", "allow", "allowed_read_only")])

    def test_audit_disabled_allowed_query_executes_and_leaves_no_record(self) -> None:
        self.seed_and_approve()
        url = self.bring_up_after_audit_restart(audit_disabled=True)
        before = audit_row_count(self.stack.audit_db)
        status, body = self._query_then_flush(url)
        self.assertEqual((status, body["outcome"]), (200, "EXECUTED"))
        self.assertEqual(audit_rows_for(self.stack.audit_db, self.CALL), [])
        self.assertEqual(audit_row_count(self.stack.audit_db), before)


if __name__ == "__main__":
    unittest.main()
