"""Unit tests for the Scenario Controller (simulation state only, no Monitoring)."""
import json
import tempfile
import unittest
from pathlib import Path

from watchtower.simulation.scenarios import SCENARIOS, ScenarioError, activate, list_scenarios, reset
from watchtower.simulation.service import BASELINE_METRICS, STATUS_DOWN, STATUS_HEALTHY, SimulationState

NOW = "2026-12-17T12:00:00Z"
ALL_NAMES = ("service_unavailable", "high_error_rate", "high_latency", "resource_pressure")


class ScenarioControllerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state = SimulationState(Path(self._tmp.name) / "state.json")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_all_four_scenarios_are_registered_with_matching_names(self) -> None:
        self.assertEqual(tuple(SCENARIOS), ALL_NAMES)
        self.assertEqual([s["name"] for s in list_scenarios()], list(ALL_NAMES))

    def test_activate_sets_status_metrics_logs_and_marker(self) -> None:
        data = activate(self.state, "high_error_rate", NOW)
        self.assertEqual(data["status"], STATUS_HEALTHY)
        self.assertEqual(data["active_scenario"], "high_error_rate")
        self.assertEqual(data["metrics"]["error_rate"], 0.35)
        self.assertEqual(data["metrics"]["p95_latency_ms"], BASELINE_METRICS["p95_latency_ms"])
        self.assertTrue(any(line["level"] == "ERROR" for line in data["logs"]))
        self.assertEqual(self.state.get(), data)  # persisted, not only returned

    def test_service_unavailable_marks_status_down(self) -> None:
        self.assertEqual(activate(self.state, "service_unavailable", NOW)["status"], STATUS_DOWN)

    def test_each_scenario_changes_only_its_own_metrics(self) -> None:
        expected_changes = {
            "high_error_rate": {"error_rate"},
            "high_latency": {"p95_latency_ms"},
            "resource_pressure": {"cpu_fraction", "memory_fraction"},
            "service_unavailable": {"cpu_fraction", "error_rate"},
        }
        for name in ALL_NAMES:
            with self.subTest(scenario=name):
                metrics = activate(self.state, name, NOW)["metrics"]
                changed = {k for k in BASELINE_METRICS if metrics[k] != BASELINE_METRICS[k]}
                self.assertEqual(changed, expected_changes[name])

    def test_activation_content_is_deterministic_but_each_activation_is_new(self) -> None:
        # Same scenario and timestamp give the same content, but every activation gets its own id,
        # so the monitor can tell a reactivation from the incident it already reported.
        first = activate(self.state, "high_latency", NOW)
        second = activate(self.state, "high_latency", NOW)
        strip = lambda d: {k: v for k, v in d.items() if k not in ("activation", "activation_seq")}
        self.assertEqual(strip(first), strip(second))
        self.assertNotEqual(first["activation"], second["activation"])
        self.assertEqual(second["activation_seq"], first["activation_seq"] + 1)

    def test_switching_scenarios_does_not_mix_leftovers(self) -> None:
        activate(self.state, "resource_pressure", NOW)
        data = activate(self.state, "high_latency", NOW)
        self.assertEqual(data["metrics"]["cpu_fraction"], BASELINE_METRICS["cpu_fraction"])
        self.assertEqual(data["metrics"]["memory_fraction"], BASELINE_METRICS["memory_fraction"])
        self.assertEqual(data["active_scenario"], "high_latency")
        self.assertFalse(any("cpu usage" in line["message"] for line in data["logs"]))

    def test_switching_from_down_to_another_scenario_clears_down(self) -> None:
        activate(self.state, "service_unavailable", NOW)
        self.assertEqual(activate(self.state, "high_error_rate", NOW)["status"], STATUS_HEALTHY)

    def test_reset_returns_to_baseline_without_marker(self) -> None:
        activate(self.state, "high_latency", NOW)
        data = reset(self.state, NOW)
        self.assertIsNone(data["active_scenario"])
        self.assertEqual(data["metrics"], BASELINE_METRICS)
        self.assertEqual(data["status"], STATUS_HEALTHY)

    def test_unknown_scenario_is_refused_and_state_is_unchanged(self) -> None:
        before = self.state.get()
        for bad in ("", "High_Latency", "shell", "service-unavailable", "../etc/passwd"):
            with self.subTest(name=bad), self.assertRaises(ScenarioError):
                activate(self.state, bad, NOW)
        self.assertEqual(self.state.get(), before)

    def test_state_file_stays_valid_json_after_each_scenario(self) -> None:
        for name in ALL_NAMES:
            activate(self.state, name, NOW)
            json.loads(self.state.state_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
