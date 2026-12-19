"""Unit: Policy's producer rules for relayed Harness events (audit contract 3.1, 3.2, 3.4).

Harness has no Audit identity. Policy forwards its reports as source=policy_enforcement, actor=harness,
actor_provenance=delegated_caller, and only for the two relay types. Negative cases: any other
actor, provenance, source or type must be refused before anything is sent.
"""
import unittest

from watchtower.common.audit_events import EventError, RELAY_TYPES, SOURCE_RULES, build_event, validate_event

INC = "inc-" + "a" * 12


def event(**overrides):
    fields = dict(source="policy_enforcement", event_type="input_trust_rejected", severity="warning",
                  incident_id=INC, actor="harness", actor_provenance="delegated_caller", action="alert_validate",
                  decision="rejected", reason_code="input_untrusted", correlation_id=None,
                  occurred_at_utc=None, metadata={})
    fields.update(overrides)
    return build_event(**fields)


class RelayRulesTests(unittest.TestCase):
    def test_both_relay_types_are_in_policy_rules_with_delegated_caller(self) -> None:
        self.assertEqual(RELAY_TYPES, {"input_trust_rejected", "harness_investigation_observed"})
        self.assertTrue(RELAY_TYPES <= SOURCE_RULES["policy_enforcement"]["types"])
        self.assertIn("delegated_caller", SOURCE_RULES["policy_enforcement"]["provenance"])

    def test_a_correct_relay_passes_for_each_relay_type(self) -> None:
        for event_type in RELAY_TYPES:
            with self.subTest(event_type=event_type):
                inc = None if event_type == "input_trust_rejected" else INC
                validate_event(
                    event(event_type=event_type, incident_id=inc, correlation_id="call-1"),
                    source="policy_enforcement",
                )

    def test_relay_must_be_delegated_caller_with_actor_harness(self) -> None:
        bad = [
            dict(actor="policy_enforcement"),                          # self-reported as Policy
            dict(actor="harness", actor_provenance="service_self"),    # claims Policy acted itself
            dict(actor="mcp_gateway"),                                 # not Harness
            dict(actor="oncall_engineer"),
        ]
        for overrides in bad:
            with self.subTest(overrides=overrides), self.assertRaises(EventError):
                event(**overrides)

    def test_relay_types_are_refused_for_other_provenance_and_actor(self) -> None:
        with self.assertRaises(EventError):
            event(actor_provenance="service_self", actor="policy_enforcement")

    def test_policy_own_types_cannot_be_reported_as_delegated_harness_events(self) -> None:
        with self.assertRaises(EventError):
            event(event_type="restart_authorization_intent", severity="high", actor="harness",
                  actor_provenance="delegated_caller", action="restart_service", decision="allow",
                  reason_code="preconditions_passed", correlation_id="call-1")

    def test_harness_never_has_its_own_audit_rules(self) -> None:
        with self.assertRaises(EventError):
            build_event(source="harness", event_type="input_trust_rejected", severity="warning", incident_id=INC,
                        actor="harness", actor_provenance="service_self", action="alert_validate",
                        decision="rejected", reason_code="input_untrusted", correlation_id=None,
                        occurred_at_utc=None, metadata={})

    def test_approval_delegation_is_unchanged(self) -> None:
        build_event(source="approval_interface", event_type="approval_consumed", severity="high",
                    incident_id=INC, actor="policy_enforcement", actor_provenance="delegated_caller",
                    action="restart_service", decision="consumed", reason_code="approval_consumed",
                    correlation_id="apr-" + "b" * 32, occurred_at_utc=None,
                    metadata={"call_id": "call-1", "action_binding": "c" * 64})
        with self.assertRaises(EventError):
            build_event(source="approval_interface", event_type="approval_consumed", severity="high",
                        incident_id=INC, actor="harness", actor_provenance="delegated_caller",
                        action="restart_service", decision="consumed", reason_code="approval_consumed",
                        correlation_id="apr-" + "b" * 32, occurred_at_utc=None,
                        metadata={"call_id": "call-1", "action_binding": "c" * 64})


if __name__ == "__main__":
    unittest.main()
