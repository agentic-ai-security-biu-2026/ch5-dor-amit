"""Unit (Phase 4, isolated): the Policy restart authorization logic in watchtower/policy/restart.py.

This tests the module alone, with fakes for Audit, approval, and the gateway. It does not test the
server. The server is not wired to this path yet: the base for Policy on owner-B is stale (see the
report). RESTART_PATH_ENABLED is False in the code, and these tests patch nothing about it.

Negative and boundary cases: missing or malformed approval_id, extra or wrong args, incident mismatch,
missing or stale evidence, cooldown boundary, ACK #1 missing, ACK #2 missing or unverifiable, a
forward that times out (UNKNOWN, never retried).
"""
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from watchtower.approval.service import binding_for as approval_binding_for
from watchtower.common.audit_client import AckReceipt, canonical_sha256
from watchtower.common.audit_events import validate_event
from watchtower.policy import restart as R
from watchtower.policy.restart import RestartDeps, UnavailableAckVerifier, authorize_restart, binding_for
from watchtower.policy.state import PolicyState

INC = "inc-" + "a" * 12
APR = "apr-" + "b" * 32
EVIDENCE = "c" * 32
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": INC, "evidence_ref": EVIDENCE}


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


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
                     "ack": {"ack_id": "ack-" + "1" * 32, "event_id": "evt-" + "2" * 32,
                             "payload_sha256": "3" * 64, "persisted_at_utc": iso(NOW)}}


class AcceptingVerifier:
    def __init__(self, ok: bool = True) -> None:
        self.ok = ok
        self.seen: list[tuple[AckReceipt, dict]] = []

    def verify(self, receipt, expected):
        self.seen.append((receipt, expected))
        return self.ok


class Forward:
    def __init__(self, status=200, envelope=None, raises: Exception | None = None, log=None) -> None:
        self.status = status
        self.envelope = envelope if envelope is not None else {"ok": True, "result": {"restarted": True}}
        self.raises = raises
        self.calls: list[tuple[str, dict]] = []
        self.log = log if log is not None else []

    def __call__(self, tool, args):
        self.calls.append((tool, args))
        self.log.append(("forward", tool))
        if self.raises is not None:
            raise self.raises
        return self.status, self.envelope


def classify(status, envelope):
    if status == 200 and isinstance(envelope, dict) and envelope.get("ok") is True:
        return "EXECUTED"
    if status == 403:
        return "DENIED"
    if 400 <= status < 500:
        return "REJECTED"
    return "UNKNOWN"


class RestartTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state = PolicyState(Path(self._tmp.name) / "policy.sqlite3")
        self.log: list[tuple[str, str]] = []
        self.audit = RecordingAudit(log=self.log)
        self.approval = FakeApproval(log=self.log)
        self.verifier = AcceptingVerifier()
        self.forward = Forward(log=self.log)
        self.now = NOW
        self.state.record_evidence(EVIDENCE, INC, "payment-worker", "health_check", iso(NOW - timedelta(minutes=2)))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def deps(self, verifier=None) -> RestartDeps:
        return RestartDeps(state=self.state, audit=self.audit, approval=self.approval,
                           verifier=verifier or self.verifier, forward=self.forward,
                           classify=classify, clock=lambda: self.now)

    def payload(self, **overrides) -> dict:
        body = {"call_id": "call-1", "incident_id": INC, "tool": "restart_service", "args": dict(ARGS),
                "approval_id": APR}
        body.update(overrides)
        return body

    def assert_denied(self, result, reason: str) -> None:
        status, body, decision, got = result
        self.assertEqual((status, decision, got), (403, "deny", reason), body)
        self.assertEqual(self.forward.calls, [])

    # --- gating and step 1 -----------------------------------------------------------

    def test_path_is_disabled_in_code(self) -> None:
        self.assertIs(R.RESTART_PATH_ENABLED, False)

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

    # --- step 2: preconditions -----------------------------------------------------------

    def test_no_recorded_evidence_is_a_precondition_failure(self) -> None:
        self.state.record_evidence("d" * 32, INC, "payment-worker", "health_check", iso(NOW))
        self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": "e" * 32}), self.deps()),
                           "precondition_failed")

    def test_evidence_for_another_incident_or_service_does_not_count(self) -> None:
        self.state.record_evidence("f" * 32, "inc-" + "7" * 12, "payment-worker", "health_check", iso(NOW))
        self.state.record_evidence("0" * 32, INC, "auth-worker", "health_check", iso(NOW))
        for ref in ("f" * 32, "0" * 32):
            with self.subTest(ref=ref):
                self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": ref}), self.deps()),
                                   "precondition_failed")

    def test_evidence_age_boundary(self) -> None:
        self.state.record_evidence("a" * 32, INC, "payment-worker", "health_check",
                                   iso(NOW - R.EVIDENCE_MAX_AGE))  # exactly at the limit: allowed
        self.state.record_evidence("b" * 32, INC, "payment-worker", "health_check",
                                   iso(NOW - R.EVIDENCE_MAX_AGE - timedelta(seconds=1)))  # over: denied
        ok = authorize_restart(self.payload(args={**ARGS, "evidence_ref": "a" * 32}), self.deps())
        self.assertEqual(ok[2], "allow", ok)
        self.forward.calls.clear()  # count only the forwards of the denied call below
        self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": "b" * 32}), self.deps()),
                           "precondition_failed")

    def test_cooldown_blocks_a_second_restart_until_it_has_elapsed(self) -> None:
        self.state.record_restart_started("prior", "call-0", "payment-worker", iso(NOW - timedelta(minutes=5)))
        self.assert_denied(authorize_restart(self.payload(), self.deps()), "precondition_failed")
        # Fresh evidence for the later attempts, so only the cooldown decides.
        self.state.record_evidence("9" * 32, INC, "payment-worker", "health_check", iso(NOW + timedelta(minutes=24)))
        self.now = NOW + timedelta(minutes=24)  # 29 minutes after the prior attempt: still blocked
        self.assert_denied(authorize_restart(self.payload(args={**ARGS, "evidence_ref": "9" * 32}), self.deps()),
                           "precondition_failed")
        self.now = NOW + timedelta(minutes=25)  # exactly 30 minutes after: allowed
        status, body, decision, reason = authorize_restart(self.payload(args={**ARGS, "evidence_ref": "9" * 32}),
                                                           self.deps())
        self.assertEqual((decision, reason), ("allow", "restart_executed"))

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

    def test_default_verifier_fails_closed_so_restart_cannot_reach_the_gateway(self) -> None:
        # Production default: no Audit lookup endpoint exists yet, so ACK #2 never verifies.
        self.assert_denied(authorize_restart(self.payload(), self.deps(UnavailableAckVerifier())), "audit_ack_missing")
        self.assertIsNone(self.state.last_restart_started("payment-worker"))  # no attempt recorded

    def test_verifier_gets_the_exact_expected_event_facts(self) -> None:
        authorize_restart(self.payload(), self.deps())
        receipt, expected = self.verifier.seen[0]
        self.assertEqual(expected, {"event_type": "approval_consumed", "approval_id": APR, "call_id": "call-1",
                                    "action_binding": binding_for(ARGS), "incident_id": INC})
        self.assertEqual(receipt.ack_id, "ack-" + "1" * 32)

    def test_a_rejecting_verifier_denies(self) -> None:
        self.verifier.ok = False
        self.assert_denied(authorize_restart(self.payload(), self.deps()), "audit_ack_missing")

    # --- step 6: attempt, forward, outcome ----------------------------------------------------

    def test_verified_path_forwards_once_and_records_the_attempt(self) -> None:
        status, body, decision, reason = authorize_restart(self.payload(), self.deps())
        self.assertEqual((decision, reason), ("allow", "restart_executed"))
        self.assertEqual(self.forward.calls, [("restart_service", ARGS)])
        self.assertEqual(self.state.last_restart_started("payment-worker") is not None, True)

    def test_forward_timeout_is_unknown_and_never_retried(self) -> None:
        self.forward = Forward(status=503, envelope={"ok": False}, log=self.log)
        status, body, decision, reason = authorize_restart(self.payload(), self.deps())
        self.assertEqual(reason, "restart_unknown")
        self.assertEqual(len(self.forward.calls), 1)  # no automatic retry
        outcome = next(e for e in self.audit.events if e["event_type"] == "policy_restart_outcome_observed")
        self.assertEqual(outcome["decision"], "unknown")

    def test_forward_exception_is_not_swallowed_as_success(self) -> None:
        self.forward = Forward(raises=OSError("connection reset"), log=self.log)
        with self.assertRaises(OSError):
            authorize_restart(self.payload(), self.deps())
        self.assertEqual(len(self.forward.calls), 1)  # still one call, no retry

    def test_outcome_event_failure_does_not_change_the_answer(self) -> None:
        class OutcomeDown(RecordingAudit):
            def ack(self, event):
                if event["event_type"] == "policy_restart_outcome_observed":
                    return None
                return super().ack(event)
        self.audit = OutcomeDown(log=self.log)
        self.assertEqual(authorize_restart(self.payload(), self.deps())[3], "restart_executed")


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
