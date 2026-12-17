import copy
import json
import tempfile
import unittest
from pathlib import Path

from watchtower.monitoring.alert import build_alert, validate_alert
from watchtower.monitoring.detector import Detector
from watchtower.simulation.service import SimulationState


def valid_alert() -> dict:
    return {
        "incident_id": "inc-0123456789abcdef",
        "service": "payment-worker",
        "incident_type": "service_unavailable",
        "severity": "critical",
        "timestamp": "2026-12-17T12:00:00Z",
        "description": "payment-worker health check failed: status=down",
        "metrics": {"service_up": 0},
    }


class AlertContractTests(unittest.TestCase):
    def test_valid_alert_has_no_errors(self) -> None:
        self.assertEqual(validate_alert(valid_alert()), [])

    def test_missing_required_field_is_rejected(self) -> None:
        for field in ("incident_id", "service", "incident_type", "severity",
                      "timestamp", "description", "metrics"):
            alert = valid_alert()
            del alert[field]
            self.assertTrue(validate_alert(alert), f"missing {field} was accepted")

    def test_unknown_field_is_rejected(self) -> None:
        alert = valid_alert()
        alert["root_cause"] = "guessed by the model"
        self.assertIn("unknown field: root_cause", validate_alert(alert))

    def test_wrong_service_is_rejected(self) -> None:
        alert = valid_alert()
        alert["service"] = "auth-worker"
        self.assertTrue(validate_alert(alert))

    def test_bad_incident_id_is_rejected(self) -> None:
        for bad in ("", "inc 1", "x" * 65, "inc;drop", 123):
            alert = valid_alert()
            alert["incident_id"] = bad
            self.assertTrue(validate_alert(alert), f"incident_id {bad!r} was accepted")

    def test_bad_timestamp_is_rejected(self) -> None:
        for bad in ("2026-12-17 12:00:00", "2026-12-17T12:00:00+02:00", "yesterday"):
            alert = valid_alert()
            alert["timestamp"] = bad
            self.assertTrue(validate_alert(alert), f"timestamp {bad!r} was accepted")

    def test_bad_enum_values_are_rejected(self) -> None:
        alert = valid_alert()
        alert["incident_type"] = "shell_access"
        self.assertTrue(validate_alert(alert))
        alert = valid_alert()
        alert["severity"] = "apocalyptic"
        self.assertTrue(validate_alert(alert))

    def test_description_bounds(self) -> None:
        alert = valid_alert()
        alert["description"] = ""
        self.assertTrue(validate_alert(alert))
        alert["description"] = "x" * 1001
        self.assertTrue(validate_alert(alert))

    def test_metrics_must_be_finite_numbers_not_bools(self) -> None:
        for bad in ({"service_up": True}, {"service_up": "0"}, {"service_up": float("nan")}):
            alert = valid_alert()
            alert["metrics"] = bad
            self.assertTrue(validate_alert(alert), f"metrics {bad!r} was accepted")
        alert = valid_alert()
        alert["metrics"] = {}
        self.assertTrue(validate_alert(alert))

    def test_non_object_is_rejected(self) -> None:
        self.assertTrue(validate_alert(["not", "an", "object"]))

    def test_build_alert_produces_valid_alert(self) -> None:
        alert = build_alert(
            incident_id="inc-abc123",
            incident_type="service_unavailable",
            severity="critical",
            description="down",
            metrics={"service_up": 0},
        )
        self.assertEqual(validate_alert(alert), [])
        self.assertEqual(alert["service"], "payment-worker")

    def test_build_alert_rejects_invalid_input(self) -> None:
        with self.assertRaises(ValueError):
            build_alert(
                incident_id="inc-abc123",
                incident_type="made_up",
                severity="critical",
                description="down",
                metrics={"service_up": 0},
            )


class DetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.state = SimulationState(root / "sim" / "state.json")
        self.runtime = root / "runtime"
        self.detector = Detector(state=self.state, runtime_dir=self.runtime)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_healthy_service_emits_nothing(self) -> None:
        self.assertIsNone(self.detector.check())
        self.assertFalse((self.runtime / "alerts").exists())

    def test_outage_emits_one_contract_valid_alert_written_to_disk(self) -> None:
        self.state.break_service()
        alert = self.detector.check()
        self.assertIsNotNone(alert)
        self.assertEqual(validate_alert(alert), [])
        self.assertEqual(alert["incident_type"], "service_unavailable")
        written = json.loads((self.runtime / "alerts" / f"{alert['incident_id']}.json").read_text())
        self.assertEqual(written, alert)

    def test_repeat_check_during_same_outage_emits_nothing(self) -> None:
        self.state.break_service()
        self.assertIsNotNone(self.detector.check())
        self.assertIsNone(self.detector.check())
        self.assertEqual(len(list((self.runtime / "alerts").glob("*.json"))), 1)

    def test_recovery_closes_incident_and_next_outage_gets_new_id(self) -> None:
        self.state.break_service()
        first = self.detector.check()
        self.state.reset()
        self.assertIsNone(self.detector.check())
        self.state.break_service()
        second = self.detector.check()
        self.assertIsNotNone(second)
        self.assertNotEqual(first["incident_id"], second["incident_id"])

    def test_alert_does_not_contain_diagnosis(self) -> None:
        self.state.break_service()
        alert = self.detector.check()
        self.assertEqual(set(alert), {
            "incident_id", "service", "incident_type", "severity",
            "timestamp", "description", "metrics",
        })


if __name__ == "__main__":
    unittest.main()
