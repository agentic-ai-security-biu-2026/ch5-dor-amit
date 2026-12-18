"""Unit (Phase 3): commit-before-ACK ordering, the audit_outbox, replay, and lock discipline.

Covers the crash windows the audit contract (sections 6, 8.3, 8.4) names:
  - a consume that commits and then loses its ACK stays consumed, and replay delivers it later;
  - a create that loses its ACK stays pending_audit, is not usable, and is promoted by replay;
  - replay reuses the committed event_id and bytes (idempotent for Audit);
  - no HTTP call to Audit is made while the SQLite write lock is held;
  - an approval database from before Phase 3 is migrated without losing rows.
"""
import json
import os
import secrets
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from watchtower.approval.audit_client import AckReceipt, canonical_sha256
from watchtower.approval.events import validate_event
from watchtower.approval.service import ApprovalService, binding_for
from watchtower.approval.store import ApprovalStore
from tests.support.fake_audit import FakeAuditVerifier

INC = "inc-" + "a" * 12
ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": INC, "evidence_ref": "diag-1"}
DECIDE = {"incident_id": INC, "service": "payment-worker", "action": "restart_service",
          "args": ARGS, "decision": "approved"}


class Switchable:
    """Verifier whose answer can be changed between calls. Records every event it was asked to ack."""

    def __init__(self, up: bool = True, lock_probe: str | None = None) -> None:
        self.up = up
        self.events: list[dict] = []
        self.lock_probe = lock_probe  # path of the database: checked for a held write lock during ack
        self.lock_held_during_ack: list[bool] = []

    def ack(self, event: dict):
        validate_event(event)
        self.events.append(json.loads(json.dumps(event)))
        if self.lock_probe is not None:
            self.lock_held_during_ack.append(_write_lock_is_held(self.lock_probe))
        if not self.up:
            return None
        return AckReceipt(ack_id="ack-" + "f" * 32, event_id=event["event_id"],
                          payload_sha256=canonical_sha256(event), persisted_at_utc="2026-12-18T12:00:00Z")


def _write_lock_is_held(path: str) -> bool:
    con = sqlite3.connect(path, timeout=0.05, isolation_level=None)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute("ROLLBACK")
        return False
    except sqlite3.OperationalError:
        return True
    finally:
        con.close()


class OutboxTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self._tmp.name) / "a.sqlite3")
        self.store = ApprovalStore(self.db)
        self.now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        self.audit = Switchable(up=True, lock_probe=self.db)
        self.svc = ApprovalService(self.store, audit=self.audit, clock=lambda: self.now)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def create(self, decision="approved"):
        return self.svc.create("oncall_engineer", {**DECIDE, "decision": decision})

    def request(self, call_id="call-1") -> dict:
        return {"call_id": call_id, "incident_id": INC, "service": "payment-worker",
                "action": "restart_service", "args": ARGS}

    def state(self, apr: str) -> str:
        return self.store.read(apr)["state"]

    # --- create ----------------------------------------------------------------------

    def test_create_with_ack_is_approved_and_outbox_is_delivered(self) -> None:
        status, body = self.create()
        self.assertEqual(status, 201)
        self.assertEqual(body["approval"]["state"], "approved")
        row = self.store.outbox_row(self.audit.events[0]["event_id"])
        self.assertEqual(row["delivered"], 1)
        self.assertEqual(row["ack_id"], "ack-" + "f" * 32)

    def test_create_without_ack_stays_pending_and_is_not_consumable(self) -> None:
        self.audit.up = False
        status, body = self.create()
        self.assertEqual((status, body["reason_code"], body["state"]), (503, "audit_ack_missing", "pending_audit"))
        apr = body["approval_id"]
        self.assertEqual(self.state(apr), "pending_audit")
        self.assertEqual(self.svc.check(apr, self.request())[1]["reason_code"], "approval_audit_pending")
        status, out = self.svc.consume(apr, self.request())
        self.assertEqual((status, out["reason_code"]), (403, "approval_audit_pending"))
        self.assertEqual(self.state(apr), "pending_audit")  # not consumed

    def test_replay_promotes_a_pending_create_once_audit_recovers(self) -> None:
        self.audit.up = False
        _, body = self.create()
        apr = body["approval_id"]
        self.audit.up = True
        self.assertEqual(self.svc.replay(), 1)
        self.assertEqual(self.state(apr), "approved")
        self.assertEqual(self.svc.replay(), 0)  # nothing left to deliver

    def test_denied_create_is_promoted_to_denied_and_cannot_be_consumed(self) -> None:
        self.audit.up = False
        _, body = self.create(decision="denied")
        apr = body["approval_id"]
        self.audit.up = True
        self.svc.replay()
        self.assertEqual(self.state(apr), "denied")
        self.assertEqual(self.svc.consume(apr, self.request())[1]["reason_code"], "approval_denied")

    # --- consume ---------------------------------------------------------------------

    def test_consume_commits_before_ack_and_returns_the_raw_event_id(self) -> None:
        _, body = self.create()
        apr = body["approval"]["approval_id"]
        status, out = self.svc.consume(apr, self.request())
        self.assertEqual(status, 200)
        self.assertEqual(out["event_id"], self.audit.events[-1]["event_id"])
        self.assertNotIn("ack", out)  # the relayed receipt is no longer returned to Policy

    def test_lost_consume_ack_stays_consumed_and_replay_delivers_the_same_event(self) -> None:
        _, body = self.create()
        apr = body["approval"]["approval_id"]
        self.audit.up = False
        status, out = self.svc.consume(apr, self.request())
        self.assertEqual((status, out["reason_code"]), (503, "audit_ack_missing"))
        self.assertEqual(self.state(apr), "consumed")  # committed; Policy must not forward

        consumed = [e for e in self.audit.events if e["event_type"] == "approval_consumed"]
        self.assertEqual(len(consumed), 1)  # one attempt so far, and it was not ACKed
        row = next(r for r in self.store.undelivered())
        self.assertEqual(row["event_type"], "approval_consumed")
        self.assertEqual(row["event_id"], consumed[0]["event_id"])

        self.audit.up = True
        self.assertEqual(self.svc.replay(), 1)
        redelivered = [e for e in self.audit.events if e["event_type"] == "approval_consumed"]
        self.assertEqual(len(redelivered), 2)
        self.assertEqual(redelivered[0], redelivered[1])  # identical bytes, identical event_id
        self.assertEqual(self.store.undelivered(), [])

    def test_outbox_payload_hash_matches_the_delivered_bytes(self) -> None:
        _, body = self.create()
        self.svc.consume(body["approval"]["approval_id"], self.request())
        row = self.store.outbox_row(self.audit.events[-1]["event_id"])
        self.assertEqual(row["payload_sha256"], canonical_sha256(json.loads(row["payload_json"])))

    def test_failed_attempt_is_outboxed_and_does_not_change_state(self) -> None:
        _, body = self.create()
        apr = body["approval"]["approval_id"]
        self.svc.consume(apr, self.request())
        status, out = self.svc.consume(apr, self.request(call_id="call-9"))  # replay of a consumed approval
        self.assertEqual((status, out["reason_code"]), (403, "approval_already_consumed"))
        self.assertTrue(out["attempt_audit_recorded"])
        self.assertEqual(self.audit.events[-1]["event_type"], "approval_consume_attempted")
        self.assertEqual(self.state(apr), "consumed")

    # --- lock discipline ----------------------------------------------------------------

    def test_lock_probe_detects_a_held_write_lock(self) -> None:
        # Control: the probe used above must really see a held lock, or the test above proves nothing.
        with self.store.write():
            self.assertTrue(_write_lock_is_held(self.db))
        self.assertFalse(_write_lock_is_held(self.db))

    def test_no_audit_call_is_made_while_the_write_lock_is_held(self) -> None:
        _, body = self.create()
        self.svc.consume(body["approval"]["approval_id"], self.request())
        self.assertTrue(self.audit.lock_held_during_ack)  # the probe ran
        self.assertEqual(set(self.audit.lock_held_during_ack), {False})


class MigrationTests(unittest.TestCase):
    def test_pre_phase3_database_keeps_its_rows_and_gains_pending_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "old.sqlite3")
            con = sqlite3.connect(db)
            con.executescript("""
                CREATE TABLE approvals (
                    approval_id TEXT PRIMARY KEY, approver TEXT NOT NULL, approver_role TEXT NOT NULL,
                    incident_id TEXT NOT NULL, service TEXT NOT NULL, action TEXT NOT NULL,
                    action_binding TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK (decision IN ('approved', 'denied')),
                    state TEXT NOT NULL CHECK (state IN ('approved', 'denied', 'consumed')),
                    decided_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT);
                INSERT INTO approvals VALUES ('apr-""" + "1" * 32 + """', 'oncall_engineer', 'oncall_engineer',
                    'inc-""" + "a" * 12 + """', 'payment-worker', 'restart_service', 'x', 'approved', 'approved',
                    '2026-12-18T11:00:00Z', '2026-12-18T11:10:00Z', NULL);
            """)
            con.commit()
            con.close()
            store = ApprovalStore(db)  # migrates
            self.assertEqual(store.read("apr-" + "1" * 32)["state"], "approved")
            con = store._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                con.execute("UPDATE approvals SET state = 'consumed' WHERE 1=0")  # table accepts the new schema
                con.execute("ROLLBACK")
                sql = con.execute("SELECT sql FROM sqlite_master WHERE name='approvals'").fetchone()[0]
            finally:
                con.close()
            self.assertIn("pending_audit", sql)


if __name__ == "__main__":
    unittest.main()
