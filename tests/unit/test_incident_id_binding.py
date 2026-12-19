"""Canonical incident_id is checked the same way at every Owner B validation point.

Canonical form: inc-<12-64 lowercase hex>, matched with fullmatch. A trailing newline must be refused: with
re.match and a '$' anchor, 'inc-...\\n' used to pass.
"""
import unittest

from watchtower.approval.service import ValidationError, _validate_common
from watchtower.common.audit_events import EventError, build_event
from watchtower.policy import restart as R

GOOD = ["inc-" + "a" * 12, "inc-" + "0" * 64, "inc-" + "f9e8d7c6b5a4"]
BAD = [
    "inc-" + "a" * 12 + "\n",       # trailing newline (the match/$ bug)
    "inc-" + "a" * 12 + "\r\n",
    "\ninc-" + "a" * 12,             # leading newline
    "INC-" + "a" * 12,              # wrong prefix case
    "inc-" + "A" * 12,              # uppercase hex
    "inc-" + "a" * 11,              # too short
    "inc-" + "a" * 65,              # too long
    "inc-" + "g" * 12,              # not hex
    "abc-123",                      # external-style id, not canonical internal
    "inc_" + "a" * 12,
    "",
]


def _outcome_event(incident_id: str) -> dict:
    return build_event(
        source="policy_enforcement", event_type="policy_restart_outcome_observed", severity="info",
        incident_id=incident_id, actor="policy_enforcement", actor_provenance="service_self",
        action="restart_service", decision="rejected", reason_code="restart_not_executed",
        correlation_id="call-1", occurred_at_utc="2026-12-19T10:00:00Z",
        metadata={"approval_id": "apr-" + "b" * 32})


def _approval_incident_refused(incident_id: str) -> bool:
    """True only when approval refuses the incident itself. Args are checked after the incident, so a valid
    incident still fails later (args are empty here) with a different message; that is not a refusal of it."""
    body = {"incident_id": incident_id, "service": "payment-worker", "action": "restart_service", "args": {}}
    try:
        _validate_common(body)
    except ValidationError as err:
        return str(err).startswith("incident_id must be canonical")
    return False


class IncidentIdBindingTests(unittest.TestCase):
    def test_canonical_ids_are_accepted_by_audit_events(self) -> None:
        for incident in GOOD:
            with self.subTest(incident=incident):
                self.assertEqual(_outcome_event(incident)["incident_id"], incident)

    def test_malformed_ids_are_refused_by_audit_events(self) -> None:
        for incident in BAD:
            with self.subTest(incident=repr(incident)):
                with self.assertRaises(EventError):
                    _outcome_event(incident)

    def test_malformed_ids_are_denied_by_restart_before_any_dependency_is_used(self) -> None:
        # deps=None: the incident check runs before any dependency, so a refusal here proves the check itself.
        for incident in BAD:
            with self.subTest(incident=repr(incident)):
                payload = {"approval_id": "apr-" + "a" * 32, "incident_id": incident,
                           "call_id": "call-1", "args": {}}
                status, _body, decision, reason = R.authorize_restart(payload, None)
                self.assertEqual((status, decision, reason), (403, "deny", "invalid_argument"))

    def test_canonical_ids_match_the_restart_incident_pattern(self) -> None:
        for incident in GOOD:
            with self.subTest(incident=incident):
                self.assertIsNotNone(R.INCIDENT_RE.fullmatch(incident))

    def test_malformed_ids_are_refused_by_approval_validation(self) -> None:
        for incident in BAD:
            with self.subTest(incident=repr(incident)):
                self.assertTrue(_approval_incident_refused(incident))

    def test_canonical_ids_are_not_refused_as_incidents_by_approval(self) -> None:
        for incident in GOOD:
            with self.subTest(incident=incident):
                self.assertFalse(_approval_incident_refused(incident))

    def test_all_three_points_agree_on_the_same_set(self) -> None:
        for incident in GOOD + BAD:
            with self.subTest(incident=repr(incident)):
                restart_ok = R.INCIDENT_RE.fullmatch(incident) is not None
                try:
                    _outcome_event(incident)
                    audit_ok = True
                except EventError:
                    audit_ok = False
                approval_ok = not _approval_incident_refused(incident)
                self.assertEqual((restart_ok, audit_ok, approval_ok), (incident in GOOD,) * 3)


if __name__ == "__main__":
    unittest.main()
