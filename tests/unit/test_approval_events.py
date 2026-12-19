"""Unit (Phase 2): approval audit envelopes, catalog event names, call_id, failed-attempt audit,
the receipt-only ACK rule, and the Audit transport configuration.

Negative and boundary cases are included on purpose: wrong event names, bad IDs, non-canonical
incident IDs, forbidden provenance, sensitive metadata keys, and verifiers that return a bare True.
"""
import os
import secrets
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from watchtower.approval.audit_client import AckReceipt, AuditClient
from watchtower.approval.events import EventError, build_event, validate_event
from watchtower.approval.server import ConfigError, load_config
from watchtower.approval.service import ApprovalService, binding_for
from watchtower.approval.store import ApprovalStore
from tests.support.fake_audit import FakeAuditVerifier

INC = "inc-" + "a" * 12
APR = "apr-" + "b" * 32
ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": INC, "evidence_ref": "diag-1"}
TOKENS = {
    "WATCHTOWER_TOKEN_ONCALL_ENGINEER": secrets.token_hex(32),
    "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": secrets.token_hex(32),
    "WATCHTOWER_TOKEN_APPROVAL_INTERFACE": secrets.token_hex(32),
}


def base_event(**overrides) -> dict:
    kwargs = dict(event_type="approval_consumed", severity="high", incident_id=INC,
                  actor="policy_enforcement", actor_provenance="delegated_caller",
                  action="restart_service", decision="consumed", reason_code="approval_consumed",
                  correlation_id=APR, occurred_at_utc="2026-12-18T12:00:00Z",
                  metadata={"action_binding": "c" * 64, "call_id": "call-1"})
    kwargs.update(overrides)
    return build_event(**kwargs)


class EnvelopeTests(unittest.TestCase):
    def test_valid_consumed_event_has_contract_fields(self) -> None:
        event = base_event()
        self.assertEqual(set(event), {"schema_version", "event_id", "event_type", "severity", "incident_id",
                                      "source", "actor", "actor_provenance", "action", "decision",
                                      "reason_code", "correlation_id", "occurred_at_utc", "metadata"})
        self.assertEqual(event["schema_version"], "1.0.0")
        self.assertRegex(event["event_id"], r"^evt-[0-9a-f]{32}$")
        self.assertEqual(event["source"], "approval_interface")

    def test_event_ids_are_unique_per_event(self) -> None:
        self.assertNotEqual(base_event()["event_id"], base_event()["event_id"])

    def test_names_outside_the_catalog_are_refused(self) -> None:
        for name in ("approval_create", "approval_consume", "approval_decision", "restart_authorization_intent"):
            with self.subTest(name), self.assertRaises(EventError):
                base_event(event_type=name)

    def test_non_canonical_incident_id_is_refused(self) -> None:
        for bad in ("inc-1", "inc-flow-1", "INC-" + "a" * 12, "inc-" + "a" * 65, "inc-" + "g" * 12, None):
            with self.subTest(bad=bad):
                if bad is None:
                    with self.assertRaises(EventError):  # approval_consumed requires non-null incident_id (Rev 4 §3.2)
                        base_event(incident_id=None)
                else:
                    with self.assertRaises(EventError):
                        base_event(incident_id=bad)

    def test_source_other_than_approval_interface_is_refused(self) -> None:
        event = base_event()
        event["source"] = "policy_enforcement"
        with self.assertRaises(EventError):
            validate_event(event)

    def test_asserted_human_approver_only_for_decision_by_oncall(self) -> None:
        ok = base_event(event_type="approval_decision_recorded", severity="info", actor="oncall_engineer",
                        actor_provenance="asserted_human_approver", decision="approved",
                        reason_code="human_approved", correlation_id=APR, metadata={"action_binding": "c" * 64})
        self.assertEqual(ok["actor"], "oncall_engineer")
        with self.assertRaises(EventError):  # human provenance on a consume event
            base_event(actor="oncall_engineer", actor_provenance="asserted_human_approver")
        with self.assertRaises(EventError):  # wrong actor for human provenance
            base_event(event_type="approval_decision_recorded", actor="policy_enforcement",
                       actor_provenance="asserted_human_approver", correlation_id=APR)
        with self.assertRaises(EventError):  # human provenance needs an apr- correlation id
            base_event(event_type="approval_decision_recorded", actor="oncall_engineer",
                       actor_provenance="asserted_human_approver", correlation_id="call-1")

    def test_delegated_caller_must_be_policy_enforcement(self) -> None:
        with self.assertRaises(EventError):
            base_event(actor="mcp_gateway")
        with self.assertRaises(EventError):
            base_event(actor="approval_interface")  # not distinct from source

    def test_forbidden_provenance_values_are_refused(self) -> None:
        for prov in ("service_self", "unauthenticated_caller", "isolated_test_anonymous"):
            with self.subTest(prov), self.assertRaises(EventError):
                base_event(actor_provenance=prov)

    def test_metadata_limits_and_sensitive_keys(self) -> None:
        with self.assertRaises(EventError):
            base_event(metadata={"api_key_hint": "x"})            # sensitive substring
        with self.assertRaises(EventError):
            base_event(metadata={"Bad-Key": "x"})                 # key pattern
        with self.assertRaises(EventError):
            base_event(metadata={"nested": {"a": 1}})            # scalars only
        with self.assertRaises(EventError):
            base_event(metadata={"f": float("nan"), "action_binding": "c" * 64, "call_id": "call-1"})
        base_event(metadata={"f": 1.5, "action_binding": "c" * 64, "call_id": "call-1"})  # finite float allowed (Rev 4 §2.2)
        with self.assertRaises(EventError):
            base_event(metadata={"s": "x" * 257})                 # string cap
        with self.assertRaises(EventError):
            base_event(metadata={f"k{i}": i for i in range(17)})  # max 16 keys
        base_event(metadata={"action_binding": "c" * 64, "call_id": "call-1", **{f"k{i}": i for i in range(14)}})  # boundary: 16 is allowed


class ServiceAuditTests(unittest.TestCase):
    """Service-level behaviour with a verifier that records events (test-only fake)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.store = ApprovalStore(Path(self._tmp.name) / "a.sqlite3")
        self.now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        self.fake = self._fake()
        self.svc = ApprovalService(self.store, audit=self.fake, clock=lambda: self.now)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _fake(self):
        with mock.patch.dict(os.environ, {"WATCHTOWER_TEST_MODE": "isolated_synthetic"}):
            return FakeAuditVerifier()

    def decide(self, decision="approved") -> str:
        status, body = self.svc.create("oncall_engineer", {
            "incident_id": INC, "service": "payment-worker", "action": "restart_service",
            "args": ARGS, "decision": decision})
        self.assertEqual(status, 201, body)
        return body["approval"]["approval_id"]

    def request(self, call_id="call-1", incident=INC, args=ARGS) -> dict:
        return {"call_id": call_id, "incident_id": incident, "service": "payment-worker",
                "action": "restart_service", "args": args}

    def test_create_emits_decision_recorded_with_human_provenance(self) -> None:
        apr = self.decide()
        event = self.fake.events[0]
        self.assertEqual(event["event_type"], "approval_decision_recorded")
        self.assertEqual(event["actor"], "oncall_engineer")
        self.assertEqual(event["actor_provenance"], "asserted_human_approver")
        self.assertEqual(event["correlation_id"], apr)
        self.assertEqual(event["metadata"]["action_binding"], binding_for(ARGS))

    def test_successful_consume_carries_call_id_and_binding(self) -> None:
        apr = self.decide()
        status, _ = self.svc.consume(apr, self.request(call_id="call-42"))
        self.assertEqual(status, 200)
        event = self.fake.events[-1]
        self.assertEqual(event["event_type"], "approval_consumed")
        self.assertEqual(event["metadata"]["call_id"], "call-42")
        self.assertEqual(event["metadata"]["action_binding"], binding_for(ARGS))

    def test_failed_consume_is_audited_as_attempt_with_the_real_reason(self) -> None:
        apr = self.decide()
        self.svc.consume(apr, self.request())
        status, body = self.svc.consume(apr, self.request(call_id="call-2"))  # replay
        self.assertEqual((status, body["reason_code"]), (403, "approval_already_consumed"))
        attempt = self.fake.events[-1]
        self.assertEqual(attempt["event_type"], "approval_consume_attempted")
        self.assertEqual(attempt["reason_code"], "approval_already_consumed")
        self.assertEqual(attempt["metadata"]["call_id"], "call-2")
        self.assertEqual(attempt["actor"], "policy_enforcement")
        self.assertTrue(body["attempt_audit_recorded"])

    def test_failed_attempt_stays_denied_when_audit_does_not_record_it(self) -> None:
        apr = self.decide()
        self.svc.audit = type("Down", (), {"ack": lambda self, e: None})()
        status, body = self.svc.consume(apr, self.request(incident="inc-" + "e" * 12, args={
            **ARGS, "incident_id": "inc-" + "e" * 12}))
        self.assertEqual(status, 403)
        self.assertEqual(body["reason_code"], "approval_incident_mismatch")
        self.assertFalse(body["attempt_audit_recorded"])
        self.assertEqual(self.store.read(apr)["state"], "approved")

    def test_consume_requires_call_id(self) -> None:
        apr = self.decide()
        body = self.request()
        del body["call_id"]
        self.assertEqual(self.svc.consume(apr, body)[0], 400)
        self.assertEqual(self.svc.consume(apr, {**body, "call_id": "bad id!"})[0], 400)
        self.assertEqual(self.store.read(apr)["state"], "approved")

    def test_canonical_incident_id_is_required_at_create(self) -> None:
        status, body = self.svc.create("oncall_engineer", {
            "incident_id": "inc-1", "service": "payment-worker", "action": "restart_service",
            "args": {**ARGS, "incident_id": "inc-1"}, "decision": "approved"})
        self.assertEqual(status, 400)
        self.assertEqual(body["reason_code"], "invalid_request")

    def test_verifier_returning_bare_true_is_not_an_ack(self) -> None:
        class BareTrue:
            def ack(self, event):
                return True
        self.svc.audit = BareTrue()
        status, body = self.svc.create("oncall_engineer", {
            "incident_id": INC, "service": "payment-worker", "action": "restart_service",
            "args": ARGS, "decision": "approved"})
        self.assertEqual((status, body["reason_code"]), (503, "audit_ack_missing"))
        # Commit-first: the decision row exists but is pending_audit, so it is not usable.
        con = self.store._connect()
        try:
            state = con.execute("SELECT state FROM approvals").fetchone()[0]
        finally:
            con.close()
        self.assertEqual(state, "pending_audit")

    def test_verifier_raising_is_a_missing_ack(self) -> None:
        class Raises:
            def ack(self, event):
                raise RuntimeError("boom")
        self.svc.audit = Raises()
        status, body = self.svc.create("oncall_engineer", {
            "incident_id": INC, "service": "payment-worker", "action": "restart_service",
            "args": ARGS, "decision": "denied"})
        self.assertEqual((status, body["reason_code"]), (503, "audit_ack_missing"))


class TransportConfigTests(unittest.TestCase):
    def cfg(self, **env):
        return load_config({**TOKENS, **env})

    def test_https_audit_url_is_the_real_client(self) -> None:
        cfg = self.cfg(APPROVAL_AUDIT_URL="https://audit.example.invalid")
        self.assertIsInstance(cfg["audit"], AuditClient)
        self.assertEqual(cfg["audit"].url, "https://audit.example.invalid/audit/events")

    def test_plain_http_refused_outside_isolated_test_mode(self) -> None:
        with self.assertRaises(ConfigError):
            self.cfg(APPROVAL_AUDIT_URL="http://127.0.0.1:9")

    def test_plain_http_refused_for_non_loopback_even_in_test_mode(self) -> None:
        with self.assertRaises(ConfigError):
            self.cfg(APPROVAL_AUDIT_URL="http://audit.example.invalid",
                     WATCHTOWER_TEST_MODE="isolated_synthetic")

    def test_plain_http_allowed_only_on_loopback_in_isolated_test_mode(self) -> None:
        # Test mode needs a scoped toggle to load at all (Rev 6); identity is the one used here.
        cfg = self.cfg(APPROVAL_AUDIT_URL="http://127.0.0.1:9", WATCHTOWER_TEST_MODE="isolated_synthetic",
                       WATCHTOWER_SCOPED_DISABLE_IDENTITY="1")
        self.assertIsInstance(cfg["audit"], AuditClient)

    def test_ca_file_is_passed_through_as_an_option(self) -> None:
        cfg = self.cfg(APPROVAL_AUDIT_URL="https://audit.example.invalid", APPROVAL_AUDIT_CA_FILE="")
        self.assertIsInstance(cfg["audit"], AuditClient)  # empty means system trust store


if __name__ == "__main__":
    unittest.main()
