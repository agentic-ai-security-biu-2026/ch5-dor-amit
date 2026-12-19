"""Unit (Phase 4, isolated): the Policy restart authorization logic in watchtower/policy/restart.py.

This tests the module alone, with fakes for Audit, approval, and the gateway. It does not test the
server. The server is not wired to this path yet: RESTART_PATH_ENABLED is False in the code, and these
tests patch nothing about it.

Covers the agreed MVP semantics (PROPOSED defaults, not frozen):
  - outage evidence: health_check, critical, service_status down, bound to incident and service, freshness
    measured from the Backend-generated time (never Policy's record time, never caller text);
  - cooldown starts only at a Backend-CONFIRMED execution (not on attempt, denial, or confirmed failure);
  - an UNKNOWN outcome blocks all restarts until an explicit reconciliation; the timer never clears it.
Negative and boundary cases: malformed/missing approval_id, extra or wrong args, incident mismatch,
missing/stale/future/mis-typed evidence, cooldown boundary, ACK #1 and ACK #2 failures, timeouts (UNKNOWN,
never retried), and forwards that raise (left open, so they block).
"""
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from watchtower.approval.service import binding_for as approval_binding_for
from watchtower.common.audit_client import AckReceipt, canonical_sha256
from watchtower.common.audit_events import validate_event
from watchtower.policy import restart as R
from watchtower.policy.restart import RestartDeps, UnavailableReceiptLookup, authorize_restart, binding_for
from watchtower.policy.state import CONFIRMED_EXECUTED, CONFIRMED_FAILED, NOT_EXECUTED, PolicyState

INC = "inc-" + "a" * 12
APR = "apr-" + "b" * 32
EVIDENCE = "c" * 32
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": INC, "evidence_ref": EVIDENCE}
CONSUMED_EVT = "evt-" + "2" * 32
SVC = "payment-worker"


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def outage_envelope(generated: str | None = None, *, check="health_check", status="critical",
                    service_status="down", ok=True) -> dict:
    """A run_diagnostic success envelope as the Backend returns it, with its own generated_at_utc."""
    diag = {"check": check, "status": status, "result": {"service_status": service_status, "active_scenario": None},
            "thresholds": {}, "anomalies": ["service is down"] if status == "critical" else []}
    if generated is not None:
        diag["generated_at_utc"] = generated
    return {"ok": ok, "tool": "run_diagnostic", "result": diag}


def restart_envelope(outcome: str, completed: str | None) -> dict:
    result = {"outcome": outcome}
    if completed is not None:
        result["generated_at_utc"] = completed
    return {"ok": True, "tool": "restart_service", "result": result}


class RecordingAudit:
    def __init__(self, up: bool = True, log=None) -> None:
        self.up = up
        self.events: list[dict] = []
        self.log = log if log is not None else []

    def ack(self, event: dict):
        validate_event(event, source="policy_enforcement")
        self.events.append(event)
        self.log.append(("audit", event["event_type"]))
        if not self.up:
            return None
        return AckReceipt(ack_id="ack-" + "e" * 32, event_id=event["event_id"],
                          payload_sha256=canonical_sha256(event), persisted_at_utc=iso(NOW))


class FakeApproval:
    def __init__(self, status=200, body=None, log=None) -> None:
        self.status = status
        self.body = body
        self.calls: list[tuple[str, dict]] = []
        self.log = log if log is not None else []

    def consume(self, approval_id, body):
        self.calls.append((approval_id, body))
        self.log.append(("approval", approval_id))
        if self.body is not None:
            return self.status, self.body
        return 200, {"ok": True, "decision": "allow", "approval": {"state": "consumed"},
                     "event_id": CONSUMED_EVT}


class FakeReceipts:
    """Stands in for GET /audit/receipts/{event_id}. By default it returns the receipt Audit would return for the
    approval_consumed event that the approval fake produced, with the binding computed from the args Policy sent.
    `tamper` edits that receipt; `missing` makes the lookup return None (404, 5xx, timeout)."""

    def __init__(self, approval: "FakeApproval") -> None:
        self.approval = approval
        self.calls: list[str] = []
        self.tamper: dict = {}
        self.missing = False

    def get(self, event_id: str):
        self.calls.append(event_id)
        if self.missing or not self.approval.calls:
            return None
        body = self.approval.calls[-1][1]
        receipt = {"ok": True, "durable_ack": True, "status": "durably_persisted", "event_id": event_id,
                   "ack_id": "ack-" + "1" * 32, "payload_sha256": "3" * 64, "persisted_at_utc": iso(NOW),
                   "event_type": "approval_consumed", "authenticated_source": "approval_interface",
                   "correlation_id": APR, "approval_id": APR, "call_id": body["call_id"],
                   "incident_id": body["incident_id"], "action_binding": binding_for(body["args"])}
        receipt.update(self.tamper)
        return receipt


class Forward:
    def __init__(self, status=200, envelope=None, raises: Exception | None = None, log=None) -> None:
        self.status = status
        self.envelope = envelope if envelope is not None else restart_envelope("executed", iso(NOW))
        self.raises = raises
        self.calls: list[tuple[str, dict]] = []
        self.log = log if log is not None else []

    def __call__(self, tool, args):
        self.calls.append((tool, args))
        self.log.append(("forward", tool))
        if self.raises is not None:
            raise self.raises
        return self.status, self.envelope


class RestartTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state = PolicyState(Path(self._tmp.name) / "policy.sqlite3")
        self.log: list[tuple[str, str]] = []
        self.audit = RecordingAudit(log=self.log)
        self.approval = FakeApproval(log=self.log)
        self.receipts = FakeReceipts(self.approval)
        self.forward = Forward(log=self.log)
        self.now = NOW
        self.record(EVIDENCE, NOW - timedelta(minutes=2))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def record(self, ref: str, generated: datetime, incident: str = INC, service: str = SVC,
               recorded: datetime | None = None) -> None:
        self.state.record_evidence(ref, incident, service, "health_check", iso(generated),
                                   iso(recorded or NOW))

    def deps(self, receipts=None) -> RestartDeps:
        return RestartDeps(state=self.state, audit=self.audit, approval=self.approval,
                           receipts=receipts or self.receipts, forward=self.forward,
                           clock=lambda: self.now)

    def payload(self, **overrides) -> dict:
        body = {"call_id": "call-1", "incident_id": INC, "tool": "restart_service", "args": dict(ARGS),
                "approval_id": APR}
        body.update(overrides)
        return body

    def assert_denied(self, result, reason: str) -> None:
        status, body, decision, got = result
        self.assertEqual((status, decision, got), (403, "deny", reason), body)
        self.assertEqual(self.forward.calls, [])

    def confirmed_restart(self, ref: str, completed: datetime, attempt: str = "prior") -> None:
        self.state.record_restart_started(attempt, "call-0", SVC, iso(completed - timedelta(seconds=1)))
        self.state.record_restart_outcome(attempt, CONFIRMED_EXECUTED, iso(completed))

    # --- gating and step 1 ---------------------------------------------------------------

    def test_path_is_disabled_in_code(self) -> None:
        self.assertIs(R.RESTART_PATH_ENABLED, False)

    def test_proposed_defaults_are_the_agreed_values(self) -> None:
        self.assertEqual(R.EVIDENCE_MAX_AGE, timedelta(minutes=10))
        self.assertEqual(R.RESTART_COOLDOWN, timedelta(minutes=30))

    def test_missing_or_malformed_approval_id_is_denied_before_anything(self) -> None:
        for bad in (None, "", "apr-XYZ", "APR-" + "b" * 32, "apr-" + "b" * 31):
            with self.subTest(bad=bad):
                body = self.payload()
                if bad is None:
                    del body["approval_id"]
                else:
                    body["approval_id"] = bad
                self.assert_denied(authorize_restart(body, self.deps()), "approval_missing")
        self.assertEqual(self.log, [])

    def test_args_must_be_exact_and_bound_to_the_incident(self) -> None:
        cases = {
            "extra arg": {**ARGS, "shell": "rm -rf /"},
            "missing arg": {k: v for k, v in ARGS.items() if k != "reason"},
            "wrong service": {**ARGS, "service": "auth-worker"},
            "evidence not an execution id": {**ARGS, "evidence_ref": "diag-1"},
            "incident mismatch": {**ARGS, "incident_id": "inc-" + "9" * 12},
            "reason too long": {**ARGS, "reason": "x" * 301},
        }
        for name, args in cases.items():
            with self.subTest(name):
                self.assert_denied(authorize_restart(self.payload(args=args), self.deps()), "invalid_argument")
        self.assertEqual(self.log, [])

    # --- outage evidence: definition --------------------------------------------------------

    def test_valid_outage_evidence_returns_the_backend_time(self) -> None:
        args = {"service": SVC, "check": "health_check"}
        self.assertEqual(R.diagnostic_outage_evidence(args, 200, outage_envelope(iso(NOW))), iso(NOW))

    def test_only_a_critical_down_health_check_counts_as_outage_evidence(self) -> None:
        args = {"service": SVC, "check": "health_check"}
        bad = {
            "resource_usage check": (args | {"check": "resource_usage"}, outage_envelope(iso(NOW), check="resource_usage")),
            "warning, not critical": (args, outage_envelope(iso(NOW), status="warning")),
            "service healthy": (args, outage_envelope(iso(NOW), service_status="healthy")),
            "ok false": (args, outage_envelope(iso(NOW), ok=False)),
            "wrong service in args": (args | {"service": "auth-worker"}, outage_envelope(iso(NOW))),
            "no generated_at_utc": (args, outage_envelope(None)),
            "not ISO-Z": (args, outage_envelope("2026-12-18 12:00:00")),
            "offset form": (args, outage_envelope("2026-12-18T12:00:00+00:00")),
            "non-string time": (args, outage_envelope(1767096000)),
        }
        for name, (req, env) in bad.items():
            with self.subTest(name):
                self.assertIsNone(R.diagnostic_outage_evidence(req, 200, env))

    def test_non_200_outage_result_is_not_evidence(self) -> None:
        args = {"service": SVC, "check": "health_check"}
        for status in (403, 409, 502, 503):
            with self.subTest(status=status):
                self.assertIsNone(R.diagnostic_outage_evidence(args, status, outage_envelope(iso(NOW))))

    def test_policy_stores_only_a_valid_outage_result_as_evidence(self) -> None:
        # The record path in server.py calls diagnostic_outage_evidence before record_evidence. Here we
        # check the rule itself: a non-outage result yields None, so nothing is recorded.
        args = {"service": SVC, "check": "error_rate", "window_minutes": 5}
        self.assertIsNone(R.diagnostic_outage_evidence(args, 200, outage_envelope(iso(NOW), check="error_rate")))

    # --- step 2: preconditions -----------------------------------------------------------

    def test_no_recorded_evidence_is_a_precondition_failure(self) -> None:
        self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": "e" * 32}), self.deps()),
                           "precondition_failed")

    def test_evidence_for_another_incident_or_service_does_not_count(self) -> None:
        self.record("f" * 32, NOW, incident="inc-" + "7" * 12)
        self.record("0" * 32, NOW, service="auth-worker")
        for ref in ("f" * 32, "0" * 32):
            with self.subTest(ref=ref):
                self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": ref}), self.deps()),
                                   "precondition_failed")

    def test_freshness_uses_the_backend_time_not_the_record_time(self) -> None:
        # Policy recorded it just now, but the Backend stamped it 11 minutes ago: stale.
        self.record("a" * 32, NOW - timedelta(minutes=11), recorded=NOW)
        self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": "a" * 32}), self.deps()),
                           "precondition_failed")

    def test_evidence_age_boundary(self) -> None:
        self.record("a" * 32, NOW - R.EVIDENCE_MAX_AGE)               # exactly at the limit: allowed
        self.record("b" * 32, NOW - R.EVIDENCE_MAX_AGE - timedelta(seconds=1))  # over: denied
        ok = authorize_restart(self.payload(args={**ARGS, "evidence_ref": "a" * 32}), self.deps())
        self.assertEqual(ok[2], "allow", ok)
        self.forward.calls.clear()
        self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": "b" * 32}), self.deps()),
                           "precondition_failed")

    def test_future_backend_time_is_denied(self) -> None:
        self.record("e" * 32, NOW + timedelta(seconds=1))
        self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": "e" * 32}), self.deps()),
                           "precondition_failed")

    # --- step 2c: cooldown starts only at a Backend-confirmed execution ------------------------

    def test_cooldown_blocks_until_30_minutes_after_the_confirmed_completion(self) -> None:
        self.confirmed_restart(EVIDENCE, NOW - timedelta(minutes=5))  # Backend confirmed 5 min ago
        self.assert_denied(authorize_restart(self.payload(), self.deps()), "precondition_failed")
        self.now = NOW + timedelta(minutes=20)  # 25 min after confirmation: still blocked
        self.record("9" * 32, self.now - timedelta(minutes=1))
        self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": "9" * 32}), self.deps()),
                           "precondition_failed")
        self.now = NOW + timedelta(minutes=25)  # exactly 30 min after confirmation: allowed
        self.record("8" * 32, self.now - timedelta(minutes=1))
        status, body, decision, reason = authorize_restart(
            self.payload(args={**ARGS, "evidence_ref": "8" * 32}), self.deps())
        self.assertEqual((decision, reason), ("allow", "restart_executed"))

    def test_an_attempt_alone_does_not_start_the_cooldown(self) -> None:
        # Attempt written, outcome never recorded: that is UNKNOWN and blocks (tested below), but it must
        # not be read as a cooldown start. Use a confirmed failure to show the cooldown is not started.
        self.state.record_restart_started("failed-1", "call-0", SVC, iso(NOW - timedelta(minutes=1)))
        self.state.record_restart_outcome("failed-1", CONFIRMED_FAILED)
        self.assertIsNone(self.state.last_confirmed_restart(SVC))
        self.assertEqual(authorize_restart(self.payload(), self.deps())[2], "allow")

    def test_a_denial_does_not_start_the_cooldown(self) -> None:
        self.state.record_restart_started("denied-1", "call-0", SVC, iso(NOW - timedelta(minutes=1)))
        self.state.record_restart_outcome("denied-1", NOT_EXECUTED)
        self.assertIsNone(self.state.last_confirmed_restart(SVC))

    # --- UNKNOWN: blocks indefinitely until reconciled ----------------------------------------

    def test_open_attempt_blocks_all_restarts_and_the_timer_never_clears_it(self) -> None:
        self.state.record_restart_started("lost-1", "call-0", SVC, iso(NOW - timedelta(days=30)))  # never resolved
        self.assert_denied(authorize_restart(self.payload(), self.deps()), "precondition_failed")
        self.assertTrue(self.state.restart_blocked_by_unknown(SVC))

    def test_backend_unknown_outcome_blocks_later_restarts(self) -> None:
        self.forward = Forward(status=503, envelope={"ok": False}, log=self.log)
        self.assertEqual(authorize_restart(self.payload(), self.deps())[3], "restart_unknown")
        self.forward.calls.clear()
        self.record("7" * 32, NOW - timedelta(minutes=1))
        self.now = NOW + timedelta(hours=2)  # long after: still blocked
        self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": "7" * 32}), self.deps()),
                           "precondition_failed")

    def test_reconciliation_clears_the_unknown_block_only_by_explicit_resolution(self) -> None:
        self.state.record_restart_started("lost-2", "call-0", SVC, iso(NOW - timedelta(minutes=5)))
        self.assertTrue(self.state.restart_blocked_by_unknown(SVC))
        self.state.reconcile("lost-2", CONFIRMED_FAILED, "operator-1", iso(NOW))
        self.assertFalse(self.state.restart_blocked_by_unknown(SVC))
        self.assertIsNone(self.state.last_confirmed_restart(SVC))  # a failure starts no cooldown

    def test_reconciling_to_confirmed_execution_starts_the_cooldown_at_backend_time(self) -> None:
        self.state.record_restart_started("lost-3", "call-0", SVC, iso(NOW - timedelta(minutes=5)))
        self.state.reconcile("lost-3", CONFIRMED_EXECUTED, "operator-1", iso(NOW),
                             backend_completed_at=iso(NOW - timedelta(minutes=3)))
        self.assertEqual(self.state.last_confirmed_restart(SVC), iso(NOW - timedelta(minutes=3)))

    def test_reconcile_refuses_a_non_unknown_attempt_and_missing_facts(self) -> None:
        self.state.record_restart_started("done-1", "call-0", SVC, iso(NOW))
        self.state.record_restart_outcome("done-1", NOT_EXECUTED)
        with self.assertRaises(RuntimeError):
            self.state.reconcile("done-1", CONFIRMED_FAILED, "operator-1", iso(NOW))
        self.state.record_restart_started("lost-4", "call-0", SVC, iso(NOW))
        with self.assertRaises(ValueError):
            self.state.reconcile("lost-4", CONFIRMED_EXECUTED, "operator-1", iso(NOW))  # no completion time
        with self.assertRaises(ValueError):
            self.state.reconcile("lost-4", CONFIRMED_FAILED, "", iso(NOW))  # no operator

    # --- step 3: ACK #1 ------------------------------------------------------------------

    def test_ack1_missing_stops_before_the_approval_is_consumed(self) -> None:
        self.audit.up = False
        self.assert_denied(authorize_restart(self.payload(), self.deps()), "audit_ack_missing")
        self.assertEqual(self.approval.calls, [])

    def test_ack1_is_restart_authorization_intent_bound_to_approval_and_binding(self) -> None:
        authorize_restart(self.payload(), self.deps())
        intent = self.audit.events[0]
        self.assertEqual(intent["event_type"], "restart_authorization_intent")
        self.assertEqual(intent["actor"], "policy_enforcement")
        self.assertEqual(intent["actor_provenance"], "service_self")
        self.assertEqual(intent["correlation_id"], "call-1")
        self.assertEqual(intent["metadata"]["approval_id"], APR)
        self.assertEqual(intent["metadata"]["action_binding"], binding_for(ARGS))

    # --- steps 4-5: consume and ACK #2 --------------------------------------------------------

    def test_order_is_intent_then_consume_then_forward(self) -> None:
        self.assertEqual(authorize_restart(self.payload(), self.deps())[2], "allow")
        self.assertEqual(self.log, [("audit", "restart_authorization_intent"), ("approval", APR),
                                    ("forward", "restart_service"), ("audit", "policy_restart_outcome_observed")])

    def test_approval_refusal_is_denied_and_nothing_is_forwarded(self) -> None:
        self.approval.status = 403
        self.approval.body = {"ok": False, "reason_code": "approval_already_consumed"}
        status, body, decision, reason = authorize_restart(self.payload(), self.deps())
        self.assertEqual((status, reason), (403, "approval_already_consumed"))
        self.assertEqual(self.forward.calls, [])

    def test_consume_without_a_receipt_is_denied(self) -> None:
        self.approval.body = {"ok": True, "decision": "allow", "approval": {}}
        self.assert_denied(authorize_restart(self.payload(), self.deps()), "audit_ack_missing")

    def test_default_lookup_fails_closed_so_restart_cannot_reach_the_gateway(self) -> None:
        # Production default with no Audit URL configured: ACK #2 cannot be verified.
        self.assert_denied(authorize_restart(self.payload(), self.deps(UnavailableReceiptLookup())),
                           "audit_ack_missing")
        self.assertIsNone(self.state.last_confirmed_restart(SVC))

    def test_the_lookup_uses_the_event_id_the_approval_returned(self) -> None:
        authorize_restart(self.payload(), self.deps())
        self.assertEqual(self.receipts.calls, [CONSUMED_EVT])

    def test_a_valid_receipt_with_the_recomputed_binding_allows_the_restart(self) -> None:
        self.assertEqual(authorize_restart(self.payload(), self.deps())[3], "restart_executed")

    def fresh_state(self) -> None:
        """Single-use evidence: each scenario in a loop gets its own state and its own unused evidence."""
        self.state = PolicyState(Path(self._tmp.name) / f"state-{self.id()}-{uuid.uuid4().hex}.sqlite3")
        self.record(EVIDENCE, NOW - timedelta(minutes=2))

    def test_every_binding_field_is_checked_against_policy_side_values(self) -> None:
        # Each tampered receipt field must deny (audit_ack_missing) and forward nothing.
        cases = [
            ("event_type", "approval_decision_recorded"),
            ("authenticated_source", "policy_enforcement"),
            ("authenticated_source", "harness"),
            ("correlation_id", "apr-" + "c" * 32),
            ("approval_id", "apr-" + "c" * 32),
            ("call_id", "call-other"),
            ("incident_id", "inc-" + "f" * 12),   # F1: receipt names a different incident than Policy's
            ("incident_id", None),                 # F1: receipt without incident_id
            ("action_binding", "0" * 64),
            ("action_binding", binding_for({**ARGS, "reason": "something else"})),
            ("event_id", "evt-" + "9" * 32),
            ("ok", False),
            ("durable_ack", False),
            ("status", "pending_audit"),
            ("ack_id", "ack-XYZ"),
            ("payload_sha256", "abc"),
            ("persisted_at_utc", "2026-12-18 12:00:00"),
        ]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                self.fresh_state()
                self.receipts.tamper = {field: value}
                self.forward.calls.clear()
                self.assert_denied(authorize_restart(self.payload(), self.deps()), "audit_ack_missing")
                self.receipts.tamper = {}

    def test_f1_receipt_incident_must_equal_policy_trusted_incident_and_nothing_is_forwarded(self) -> None:
        # Audit contract Rev 4 §4.2 check 6: the receipt's incident_id is compared with Policy's own incident.
        # A receipt that is otherwise a perfect match but names another incident must not allow the restart.
        self.fresh_state()
        self.receipts.tamper = {"incident_id": "inc-" + "e" * 12}
        self.forward.calls.clear()
        self.assert_denied(authorize_restart(self.payload(), self.deps()), "audit_ack_missing")
        self.assertEqual(self.forward.calls, [])
        self.receipts.tamper = {}
        self.fresh_state()
        self.forward.calls.clear()
        status, _body, decision, _reason = authorize_restart(self.payload(), self.deps())
        self.assertEqual(decision, "allow")
        self.assertEqual(len(self.forward.calls), 1)

    def test_a_receipt_that_is_not_found_denies(self) -> None:
        self.receipts.missing = True
        self.assert_denied(authorize_restart(self.payload(), self.deps()), "audit_ack_missing")

    def test_a_malformed_relayed_event_id_is_denied_without_any_lookup(self) -> None:
        for bad in ("evt-../../x", "evt-" + "A" * 32, "", None, "evt-" + "a" * 32 + "\n"):
            with self.subTest(bad=bad):
                self.fresh_state()
                self.approval.body = {"ok": True, "decision": "allow", "event_id": bad}
                self.assert_denied(authorize_restart(self.payload(), self.deps()), "audit_ack_missing")
        self.assertEqual(self.receipts.calls, [])

    def test_a_relayed_binding_is_ignored_policy_recomputes_its_own(self) -> None:
        self.approval.body = {"ok": True, "decision": "allow", "event_id": CONSUMED_EVT,
                              "action_binding": "f" * 64, "approval": {"action_binding": "f" * 64}}
        self.assertEqual(authorize_restart(self.payload(), self.deps())[3], "restart_executed")

    def test_a_rejecting_lookup_denies(self) -> None:
        class Rejecting(FakeReceipts):
            def get(self, event_id):
                return {"ok": False}
        self.assert_denied(authorize_restart(self.payload(), self.deps(Rejecting(self.approval))), "audit_ack_missing")

    # --- single-use evidence (F3): a failed or UNKNOWN attempt cannot be retried on the same diagnostic ----

    def test_a_failed_attempt_cannot_be_retried_with_the_same_stale_evidence(self) -> None:
        self.forward = Forward(envelope=restart_envelope("failed", iso(NOW)), log=self.log)
        self.assertEqual(authorize_restart(self.payload(), self.deps())[3], "restart_failed")
        self.forward.calls.clear()
        # Same evidence, still inside the 10-minute window, and no cooldown after a failure. Still denied.
        self.assert_denied(authorize_restart(self.payload(call_id="call-2"), self.deps()), "precondition_failed")

    def test_an_unknown_attempt_cannot_be_retried_with_the_same_evidence(self) -> None:
        self.forward = Forward(status=503, envelope={"ok": False}, log=self.log)
        self.assertEqual(authorize_restart(self.payload(), self.deps())[3], "restart_unknown")
        self.forward.calls.clear()
        self.assert_denied(authorize_restart(self.payload(call_id="call-2"), self.deps()), "precondition_failed")

    def test_a_denied_attempt_also_uses_up_the_evidence(self) -> None:
        self.audit.up = False  # ACK #1 missing: no forward, but the evidence was claimed
        self.assert_denied(authorize_restart(self.payload(), self.deps()), "audit_ack_missing")
        self.audit.up = True
        self.assert_denied(authorize_restart(self.payload(call_id="call-2"), self.deps()), "precondition_failed")

    def test_a_new_diagnostic_allows_a_retry_after_a_failure(self) -> None:
        self.forward = Forward(envelope=restart_envelope("failed", iso(NOW)), log=self.log)
        authorize_restart(self.payload(), self.deps())
        self.forward = Forward(log=self.log)  # the retry now succeeds
        self.record("d" * 32, NOW - timedelta(minutes=1))
        status, body, decision, reason = authorize_restart(
            self.payload(call_id="call-2", args={**ARGS, "evidence_ref": "d" * 32}), self.deps())
        self.assertEqual((decision, reason), ("allow", "restart_executed"))

    def test_evidence_is_claimed_at_most_once_at_the_state_level(self) -> None:
        self.state.claim_evidence("att-1", EVIDENCE, INC, SVC)
        with self.assertRaises(R.EvidenceAlreadyUsed):
            self.state.claim_evidence("att-2", EVIDENCE, INC, SVC)

    # --- step 6: attempt, forward, outcome ----------------------------------------------------

    def test_verified_path_forwards_once_and_records_the_confirmed_completion(self) -> None:
        status, body, decision, reason = authorize_restart(self.payload(), self.deps())
        self.assertEqual((decision, reason), ("allow", "restart_executed"))
        self.assertEqual(self.forward.calls, [("restart_service", ARGS)])
        self.assertEqual(self.state.last_confirmed_restart(SVC), iso(NOW))

    def test_forward_timeout_is_unknown_and_never_retried(self) -> None:
        self.forward = Forward(status=503, envelope={"ok": False}, log=self.log)
        status, body, decision, reason = authorize_restart(self.payload(), self.deps())
        self.assertEqual(reason, "restart_unknown")
        self.assertEqual(len(self.forward.calls), 1)  # no automatic retry
        self.assertTrue(self.state.restart_blocked_by_unknown(SVC))
        outcome = next(e for e in self.audit.events if e["event_type"] == "policy_restart_outcome_observed")
        self.assertEqual(outcome["decision"], "unknown")

    def test_forward_exception_is_not_swallowed_and_leaves_the_attempt_open(self) -> None:
        self.forward = Forward(raises=OSError("connection reset"), log=self.log)
        with self.assertRaises(OSError):
            authorize_restart(self.payload(), self.deps())
        self.assertEqual(len(self.forward.calls), 1)  # still one call, no retry
        self.assertTrue(self.state.restart_blocked_by_unknown(SVC))

    def test_backend_confirmed_failure_is_recorded_as_failed_not_executed(self) -> None:
        self.forward = Forward(envelope=restart_envelope("failed", iso(NOW)), log=self.log)
        status, body, decision, reason = authorize_restart(self.payload(), self.deps())
        self.assertEqual(reason, "restart_failed")
        self.assertIsNone(self.state.last_confirmed_restart(SVC))
        self.assertFalse(self.state.restart_blocked_by_unknown(SVC))
        outcome = next(e for e in self.audit.events if e["event_type"] == "policy_restart_outcome_observed")
        self.assertEqual(outcome["decision"], "failed")

    def test_outcome_event_failure_does_not_change_the_answer(self) -> None:
        class OutcomeDown(RecordingAudit):
            def ack(self, event):
                if event["event_type"] == "policy_restart_outcome_observed":
                    return None
                return super().ack(event)
        self.audit = OutcomeDown(log=self.log)
        self.assertEqual(authorize_restart(self.payload(), self.deps())[3], "restart_executed")


class RestartOutcomeTests(unittest.TestCase):
    def test_only_a_backend_answer_with_proof_is_confirmed(self) -> None:
        self.assertEqual(R.restart_outcome(200, restart_envelope("executed", iso(NOW))), (CONFIRMED_EXECUTED, iso(NOW)))
        self.assertEqual(R.restart_outcome(200, restart_envelope("failed", iso(NOW))), (CONFIRMED_FAILED, iso(NOW)))

    def test_a_200_without_proof_or_with_an_unknown_answer_is_unknown(self) -> None:
        unknown = [
            restart_envelope("executed", None),
            restart_envelope("executed", "2026-12-18 12:00:00"),
            restart_envelope("maybe", iso(NOW)),
            {"ok": False, "result": {"outcome": "executed", "generated_at_utc": iso(NOW)}},
            {"ok": True, "result": "executed"},
            {"ok": True},
        ]
        for env in unknown:
            with self.subTest(env=env):
                self.assertEqual(R.restart_outcome(200, env)[0], "UNKNOWN")

    def test_client_errors_are_not_executed_and_server_errors_are_unknown(self) -> None:
        for status in (400, 403, 404, 409):
            with self.subTest(status=status):
                self.assertEqual(R.restart_outcome(status, {"ok": False}), (NOT_EXECUTED, None))
        for status in (500, 502, 503, 504):
            with self.subTest(status=status):
                self.assertEqual(R.restart_outcome(status, {"ok": False})[0], "UNKNOWN")


class ContractCrossChecks(unittest.TestCase):
    def test_binding_matches_the_approval_contract_binding(self) -> None:
        self.assertEqual(binding_for(ARGS), approval_binding_for(ARGS))

    def test_policy_may_not_emit_approval_types(self) -> None:
        from watchtower.common.audit_events import EventError, build_event
        with self.assertRaises(EventError):
            build_event(source="policy_enforcement", event_type="approval_consumed", severity="high",
                        incident_id=INC, actor="policy_enforcement", actor_provenance="service_self",
                        action="restart_service", decision="consumed", reason_code="x",
                        correlation_id="call-1", occurred_at_utc=None, metadata={})


if __name__ == "__main__":
    unittest.main()
