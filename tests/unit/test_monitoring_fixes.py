"""Unit: Monitoring fixes. Reactivation after reset, non-finite metrics, atomic alert writes."""
import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from watchtower.monitoring import detector as detector_mod
from watchtower.monitoring.detector import Detector, write_json_atomic
from watchtower.monitoring.rules import evaluate
from watchtower.simulation import scenarios
from watchtower.simulation.service import SimulationState


def strict_load(path: Path) -> dict:
    """Parse JSON the way a strict consumer would: NaN and Infinity are errors."""
    def refuse(token):
        raise ValueError(f"non-finite JSON constant {token}")
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=refuse)


class MonitoringFixTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.state = SimulationState(root / "state.json")
        self.runtime = root / "runtime"
        self.detector = Detector(self.state, runtime_dir=self.runtime)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def alerts(self) -> list[Path]:
        return sorted((self.runtime / "alerts").glob("*.json")) if (self.runtime / "alerts").exists() else []

    # --- reactivation after reset (the monitoring bug) -----------------------------------
    def test_reactivating_the_same_scenario_between_checks_raises_a_new_alert(self) -> None:
        first = scenarios.activate(self.state, "high_error_rate")
        alert1 = self.detector.check()
        self.assertEqual(alert1["incident_type"], "high_error_rate")
        # Reset and reactivate the same scenario between two monitor checks (the 5 s loop misses it).
        scenarios.reset(self.state)
        second = scenarios.activate(self.state, "high_error_rate")
        self.assertNotEqual(first["activation"], second["activation"])
        alert2 = self.detector.check()
        self.assertIsNotNone(alert2, "a new activation of the same scenario must raise a new alert")
        self.assertNotEqual(alert1["incident_id"], alert2["incident_id"])
        self.assertEqual(len(self.alerts()), 2)

    def test_break_service_reactivation_between_checks_raises_a_new_alert(self) -> None:
        self.state.break_service()
        self.assertIsNotNone(self.detector.check())
        self.state.reset()
        self.state.break_service()
        self.assertIsNotNone(self.detector.check())

    def test_same_activation_checked_repeatedly_still_emits_one_alert(self) -> None:
        scenarios.activate(self.state, "high_latency")
        self.assertIsNotNone(self.detector.check())
        for _ in range(3):
            self.assertIsNone(self.detector.check())
        self.assertEqual(len(self.alerts()), 1)

    def test_reset_closes_the_incident_and_reactivation_is_a_new_one(self) -> None:
        scenarios.activate(self.state, "resource_pressure")
        self.detector.check()
        scenarios.reset(self.state)
        self.assertIsNone(self.detector.check())
        scenarios.activate(self.state, "resource_pressure")
        self.assertIsNotNone(self.detector.check())

    def test_activation_counter_survives_resets(self) -> None:
        scenarios.activate(self.state, "high_latency")
        scenarios.reset(self.state)
        scenarios.reset(self.state)
        seq_before = self.state.get()["activation_seq"]
        scenarios.activate(self.state, "high_latency")
        self.assertEqual(self.state.get()["activation_seq"], seq_before + 1)

    def test_legacy_monitor_state_without_activation_still_dedupes_by_type(self) -> None:
        scenarios.activate(self.state, "high_error_rate")
        self.runtime.mkdir(parents=True, exist_ok=True)
        (self.runtime / "monitor_state.json").write_text(
            json.dumps({"open_incident": "inc-legacy", "open_type": "high_error_rate"}), encoding="utf-8")
        self.assertIsNone(self.detector.check())  # same type, no activation recorded: same incident

    # --- non-finite metrics ------------------------------------------------------------------
    def test_non_finite_metrics_are_ignored_by_the_rules(self) -> None:
        healthy = {"status": "healthy", "metrics": {"error_rate": 0.001, "p95_latency_ms": 180,
                                                    "cpu_fraction": 0.2, "memory_fraction": 0.4}}
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=bad):
                snap = {"status": "healthy", "metrics": {**healthy["metrics"], "error_rate": bad}}
                self.assertIsNone(evaluate(snap))
                snap = {"status": "healthy", "metrics": {**healthy["metrics"], "cpu_fraction": bad,
                                                         "memory_fraction": 0.95}}
                finding = evaluate(snap)
                self.assertEqual(finding.incident_type, "resource_pressure")
                self.assertTrue(all(math.isfinite(v) for v in finding.metrics.values()))
                self.assertNotIn("cpu_fraction", finding.metrics)

    def test_infinite_metric_does_not_crash_the_cycle_or_write_invalid_json(self) -> None:
        self.state.save({**self.state.get(), "metrics": {**self.state.get()["metrics"],
                                                         "error_rate": float("inf")}})
        self.assertIsNone(self.detector.check())  # ignored, no exception
        self.assertEqual(self.alerts(), [])

    def test_down_service_with_nan_metric_still_alerts_with_finite_metrics(self) -> None:
        scenarios.activate(self.state, "service_unavailable")
        self.state.save({**self.state.get(), "metrics": {**self.state.get()["metrics"],
                                                         "p95_latency_ms": float("nan")}})
        alert = self.detector.check()
        self.assertEqual(alert["incident_type"], "service_unavailable")
        strict_load(self.alerts()[0])  # would raise if NaN or Infinity were written

    # --- atomic alert writes --------------------------------------------------------------
    def test_interrupted_alert_write_leaves_no_partial_alert(self) -> None:
        scenarios.activate(self.state, "high_error_rate")
        with mock.patch.object(detector_mod.os, "replace", side_effect=OSError("disk gone")):
            with self.assertRaises(OSError):
                self.detector.check()
        self.assertEqual(self.alerts(), [])
        leftovers = list((self.runtime / "alerts").glob("*.tmp")) if (self.runtime / "alerts").exists() else []
        self.assertEqual(leftovers, [])

    def test_failed_json_serialisation_leaves_no_partial_file(self) -> None:
        target = self.runtime / "alerts" / "inc-x.json"
        with mock.patch.object(detector_mod.json, "dump", side_effect=RuntimeError("stop midway")):
            with self.assertRaises(RuntimeError):
                write_json_atomic(target, {"a": 1})
        self.assertFalse(target.exists())
        self.assertEqual(list(target.parent.glob("*.tmp")), [])

    def test_failed_replace_keeps_the_previous_complete_file(self) -> None:
        target = self.runtime / "monitor_state.json"
        write_json_atomic(target, {"v": 1})
        with mock.patch.object(detector_mod.os, "replace", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                write_json_atomic(target, {"v": 2})
        self.assertEqual(strict_load(target), {"v": 1})
        self.assertEqual(list(target.parent.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
