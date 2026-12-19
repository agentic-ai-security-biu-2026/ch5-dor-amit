"""Unit tests for Human Approval rules (approval contract). Injected clock and audit verifier; temp SQLite file.

Covers: creation fields and binding, read-only check, one-time consume, expiry boundary,
denied decisions, argument binding, incident/service/action mismatch, fail-closed audit ACK,
concurrent consume (exactly one winner), durability across restarts, no re-approval of a
consumed record, and rejection of malformed input.
"""
import hashlib
import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from watchtower.approval.service import ApprovalService, NoAuditService, binding_for
from watchtower.approval.store import ApprovalStore

T0 = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": "inc-111111111111", "evidence_ref": "diag-1"}


class Clock:
    def __init__(self, start: datetime = T0) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now += timedelta(**kwargs)


class FakeAck:
    def __init__(self, ok: bool = True) -> None:
        self.ok = ok
        self.events: list[dict] = []

    def ack(self, event: dict):
        from watchtower.approval.audit_client import AckReceipt, canonical_sha256
        from watchtower.approval.events import validate_event
        validate_event(event)  # envelope must be contract-shaped even in unit tests
        self.events.append(event)
        if not self.ok:
            return None
        return AckReceipt(ack_id="ack-" + "c" * 32, event_id=event["event_id"],
                          payload_sha256=canonical_sha256(event), persisted_at_utc="2026-12-17T12:00:00Z")


class ApprovalLogicTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Path(self._tmp.name) / "approvals.sqlite3"
        self.clock = Clock()
        self.ack = FakeAck(True)
        self.svc = ApprovalService(ApprovalStore(self.db), audit=self.ack, clock=self.clock)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def decide(self, decision: str = "approved", args: dict = ARGS, incident: str = "inc-111111111111") -> str:
        status, body = self.svc.create("oncall_engineer", {
            "incident_id": incident, "service": "payment-worker", "action": "restart_service",
            "args": args, "decision": decision})
        self.assertEqual(status, 201, body)
        return body["approval"]["approval_id"]

    def request(self, args: dict = ARGS, incident: str = "inc-111111111111", call_id: str = "call-1") -> dict:
        return {"call_id": call_id, "incident_id": incident, "service": "payment-worker", "action": "restart_service", "args": args}

    # --- creation -------------------------------------------------------------
    def test_approval_record_fields_binding_and_expiry(self) -> None:
        status, body = self.svc.create("oncall_engineer", {
            "incident_id": "inc-111111111111", "service": "payment-worker", "action": "restart_service",
            "args": ARGS, "decision": "approved"})
        self.assertEqual(status, 201)
        rec = body["approval"]
        self.assertTrue(rec["approval_id"].startswith("apr-"))
        self.assertEqual(rec["approver"], "oncall_engineer")
        self.assertEqual(rec["approver_role"], "oncall_engineer")
        self.assertEqual(rec["state"], "approved")
        self.assertIsNone(rec["consumed_at"])
        self.assertEqual(rec["decided_at"], "2026-12-17T12:00:00Z")
        self.assertEqual(rec["expires_at"], "2026-12-17T12:10:00Z")  # 10-minute lifetime
        canonical = json.dumps(ARGS, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        self.assertEqual(rec["action_binding"], hashlib.sha256(canonical.encode()).hexdigest())

    def test_approver_comes_from_identity_not_body(self) -> None:
        status, body = self.svc.create("oncall_engineer", {
            "incident_id": "inc-111111111111", "service": "payment-worker", "action": "restart_service",
            "args": ARGS, "decision": "approved", "approver": "someone_else"})
        self.assertEqual(status, 400)  # unknown field refused outright

    # --- check (read-only) -----------------------------------------------------
    def test_valid_check_is_read_only(self) -> None:
        apr = self.decide()
        status, body = self.svc.check(apr, self.request())
        self.assertEqual((status, body["valid"], body["reason_code"]), (200, True, "allowed_approval"))
        self.assertEqual(self.svc.store.read(apr)["state"], "approved")

    # --- one-time consume --------------------------------------------------------
    def test_consume_once_then_already_consumed(self) -> None:
        apr = self.decide()
        status, body = self.svc.consume(apr, self.request())
        self.assertEqual(status, 200)
        self.assertEqual(body["approval"]["state"], "consumed")
        self.assertEqual(body["approval"]["consumed_at"], "2026-12-17T12:00:00Z")

        status, body = self.svc.consume(apr, self.request())
        self.assertEqual(status, 403)
        self.assertEqual(body["reason_code"], "approval_already_consumed")
        self.assertEqual(self.svc.check(apr, self.request())[1]["reason_code"], "approval_already_consumed")

    def test_consume_asks_audit_for_the_exact_event(self) -> None:
        apr = self.decide()
        self.svc.consume(apr, self.request())
        self.assertEqual([e["event_type"] for e in self.ack.events],
                         ["approval_decision_recorded", "approval_consumed"])
        event = self.ack.events[-1]
        self.assertEqual(event["event_type"], "approval_consumed")
        self.assertEqual(event["correlation_id"], apr)
        self.assertEqual(event["metadata"]["action_binding"], binding_for(ARGS))
        self.assertEqual(event["actor"], "policy_enforcement")
        self.assertEqual(event["metadata"]["call_id"], "call-1")

    # --- expiry ----------------------------------------------------------------------
    def test_expired_at_boundary_is_rejected_without_state_change(self) -> None:
        apr = self.decide()
        self.clock.advance(minutes=10)  # exactly expires_at: treated as expired
        status, body = self.svc.consume(apr, self.request())
        self.assertEqual((status, body["reason_code"]), (403, "approval_expired"))
        self.assertEqual(self.svc.check(apr, self.request())[1]["reason_code"], "approval_expired")
        self.assertEqual(self.svc.store.read(apr)["state"], "approved")
        # an unusable consume is audited as a failed attempt, never as approval_consumed
        self.assertEqual([e["event_type"] for e in self.ack.events],
                         ["approval_decision_recorded", "approval_consume_attempted"])
        self.assertEqual(self.ack.events[-1]["reason_code"], "approval_expired")

    def test_one_second_before_expiry_still_usable(self) -> None:
        apr = self.decide()
        self.clock.advance(minutes=9, seconds=59)
        self.assertEqual(self.svc.consume(apr, self.request())[0], 200)

    # --- denied decisions -------------------------------------------------------------
    def test_denied_decision_cannot_be_consumed(self) -> None:
        apr = self.decide(decision="denied")
        self.assertEqual(self.svc.check(apr, self.request())[1]["reason_code"], "approval_denied")
        status, body = self.svc.consume(apr, self.request())
        self.assertEqual((status, body["reason_code"]), (403, "approval_denied"))
        self.assertEqual(self.store_state(apr), "denied")

    # --- argument binding and mismatches ---------------------------------------------
    def test_changed_arguments_do_not_match_and_original_still_works(self) -> None:
        apr = self.decide()
        changed = {**ARGS, "reason": "different reason"}
        status, body = self.svc.consume(apr, self.request(args=changed))
        self.assertEqual((status, body["reason_code"]), (403, "approval_binding_mismatch"))
        self.assertEqual(self.store_state(apr), "approved")
        self.assertEqual(self.svc.consume(apr, self.request())[0], 200)

    def test_incident_mismatch_is_rejected(self) -> None:
        apr = self.decide()
        other = {**ARGS, "incident_id": "inc-222222222222"}
        status, body = self.svc.consume(apr, self.request(args=other, incident="inc-222222222222"))
        self.assertEqual((status, body["reason_code"]), (403, "approval_incident_mismatch"))

    def test_wrong_service_and_action_are_rejected_at_validation(self) -> None:
        apr = self.decide()
        bad_service = {"call_id": "call-1", "incident_id": "inc-111111111111", "service": "auth-worker", "action": "restart_service", "args": ARGS}
        bad_action = {"call_id": "call-1", "incident_id": "inc-111111111111", "service": "payment-worker", "action": "shell", "args": ARGS}
        self.assertEqual(self.svc.consume(apr, bad_service)[0], 400)
        self.assertEqual(self.svc.consume(apr, bad_action)[0], 400)
        self.assertEqual(self.store_state(apr), "approved")

    # --- audit ACK fails closed ----------------------------------------------------------
    def test_missing_audit_ack_fails_closed_but_consume_is_committed(self) -> None:
        # Phase 3 ordering: the consume commits first, then the ACK is sent. A missing ACK returns 503,
        # so Policy never calls the backend. The approval stays consumed and the outbox row is retried.
        apr = self.decide()  # create is acked
        self.svc.audit = NoAuditService()
        status, body = self.svc.consume(apr, self.request())
        self.assertEqual((status, body["reason_code"]), (503, "audit_ack_missing"))
        # Policy must not retry a consume: the approval is already consumed, and a retry returns
        # approval_already_consumed. The outbox replays the Audit ACK; the caller does not.
        self.assertFalse(body["error"]["retryable"])
        self.assertEqual(self.store_state(apr), "consumed")
        self.assertEqual(self.svc.consume(apr, self.request(call_id="call-2"))[1]["reason_code"],
                         "approval_already_consumed")

    def test_rejected_consume_ack_is_replayed_with_the_same_event_id(self) -> None:
        apr = self.decide()  # create is acked
        rejecting = FakeAck(False)
        self.svc.audit = rejecting
        self.assertEqual(self.svc.consume(apr, self.request())[1]["reason_code"], "audit_ack_missing")
        consumed_event_id = next(e["event_id"] for e in rejecting.events if e["event_type"] == "approval_consumed")
        self.assertIsNotNone(self.svc.store.outbox_row(consumed_event_id))
        self.assertEqual(self.svc.store.outbox_row(consumed_event_id)["delivered"], 0)
        # Audit recovers: replay delivers the same committed event (same event_id, same bytes).
        self.svc.audit = FakeAck(True)
        self.assertEqual(self.svc.replay(), 1)
        self.assertEqual(self.svc.store.outbox_row(consumed_event_id)["delivered"], 1)
        self.assertEqual(self.store_state(apr), "consumed")

    # --- concurrency and durability -------------------------------------------------------
    def test_concurrent_consume_has_exactly_one_winner(self) -> None:
        apr = self.decide()
        results: list[int] = []
        lock = threading.Lock()

        def attempt() -> None:
            svc = ApprovalService(ApprovalStore(self.db), audit=FakeAck(True), clock=self.clock)
            status, _ = svc.consume(apr, self.request())
            with lock:
                results.append(status)

        threads = [threading.Thread(target=attempt) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count(200), 1, results)
        self.assertEqual(results.count(403), 7, results)
        self.assertEqual(self.store_state(apr), "consumed")

    def test_consumed_state_survives_restart(self) -> None:
        apr = self.decide()
        self.assertEqual(self.svc.consume(apr, self.request())[0], 200)
        reopened = ApprovalService(ApprovalStore(self.db), audit=FakeAck(True), clock=self.clock)
        self.assertEqual(reopened.check(apr, self.request())[1]["reason_code"], "approval_already_consumed")
        self.assertEqual(reopened.consume(apr, self.request())[0], 403)

    def test_consumed_record_cannot_be_reopened_but_a_new_decision_gets_a_new_id(self) -> None:
        old = self.decide()
        self.svc.consume(old, self.request())
        new = self.decide()
        self.assertNotEqual(old, new)
        self.assertEqual(self.store_state(old), "consumed")
        self.assertEqual(self.svc.consume(new, self.request())[0], 200)

    # --- input validation ---------------------------------------------------------------------
    def test_malformed_requests_are_rejected(self) -> None:
        good = {"call_id": "call-1", "incident_id": "inc-111111111111", "service": "payment-worker", "action": "restart_service",
                "args": ARGS, "decision": "approved"}
        bad_bodies = [
            None, [], "text",
            {**good, "decision": "maybe"},
            {**good, "extra": 1},
            {k: v for k, v in good.items() if k != "args"},
            {**good, "incident_id": "inc 1"},
            {**good, "incident_id": "x" * 65},
            {**good, "args": {**ARGS, "shell": "rm -rf /"}},
            {**good, "args": {k: v for k, v in ARGS.items() if k != "reason"}},
            {**good, "args": {**ARGS, "reason": "x" * 301}},
            {**good, "args": {**ARGS, "reason": ""}},
            {**good, "args": {**ARGS, "reason": 5}},
            {**good, "args": {**ARGS, "incident_id": "inc-999999999999"}},
            {**good, "args": "not-an-object"},
        ]
        for body in bad_bodies:
            with self.subTest(body=body):
                status, out = self.svc.create("oncall_engineer", body)
                self.assertEqual(status, 400)
                self.assertEqual(out["reason_code"], "invalid_request")

    def test_malformed_and_unknown_approval_ids(self) -> None:
        self.assertEqual(self.svc.consume("apr-../../etc", self.request())[0], 400)
        self.assertEqual(self.svc.check("not-an-id", self.request())[0], 400)
        status, body = self.svc.consume("apr-" + "0" * 32, self.request())
        self.assertEqual((status, body["reason_code"]), (404, "approval_missing"))

    def store_state(self, apr: str) -> str:
        return self.svc.store.read(apr)["state"]


if __name__ == "__main__":
    unittest.main()
