"""End-to-end scenarios: activate via the simulation CLI, detect via Monitoring, check the alert.

Covers all four incident types (Service Unavailable, High Error Rate, High Latency,
Resource Pressure). Uses temp directories so the real runtime folders are never touched.
"""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from watchtower.monitoring.alert import validate_alert
from watchtower.monitoring.detector import Detector
from watchtower.simulation.cli import main as simulation_main
from watchtower.simulation.service import SimulationState

EXPECTED = {
    "service_unavailable": ("critical", {"service_up": 0}),
    "high_error_rate": ("high", {"error_rate": 0.35}),
    "high_latency": ("medium", {"p95_latency_ms": 4200.0}),
    "resource_pressure": ("high", {"cpu_fraction": 0.97, "memory_fraction": 0.93}),
}


class AllScenariosTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.state_file = root / "sim" / "state.json"
        self.runtime = root / "runtime"
        self.detector = Detector(state=SimulationState(self.state_file), runtime_dir=self.runtime)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _cli(self, *args: str) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            code = simulation_main([*args, "--state-file", str(self.state_file)])
        return code, buf.getvalue()

    def _activate(self, name: str) -> None:
        code, _ = self._cli("activate", name)
        self.assertEqual(code, 0)

    def test_each_scenario_is_detected_once_with_a_contract_valid_alert(self) -> None:
        for name, (severity, metrics) in EXPECTED.items():
            with self.subTest(scenario=name):
                self._activate(name)
                alert = self.detector.check()
                self.assertIsNotNone(alert, f"{name} was not detected")
                self.assertEqual(validate_alert(alert), [])
                self.assertEqual(alert["incident_type"], name)
                self.assertEqual(alert["severity"], severity)
                self.assertEqual(alert["service"], "payment-worker")
                self.assertEqual(alert["metrics"], metrics)
                written = self.runtime / "alerts" / f"{alert['incident_id']}.json"
                self.assertEqual(json.loads(written.read_text(encoding="utf-8")), alert)

                self.assertIsNone(self.detector.check(), "repeat check during the same incident alerted again")
                self._cli("reset")
                self.assertIsNone(self.detector.check(), "reset did not clear the incident")

    def test_switching_scenarios_without_reset_raises_a_new_alert(self) -> None:
        self._activate("high_error_rate")
        first = self.detector.check()
        self.assertEqual(first["incident_type"], "high_error_rate")

        self._activate("high_latency")
        second = self.detector.check()
        self.assertIsNotNone(second)
        self.assertEqual(second["incident_type"], "high_latency")
        self.assertNotEqual(first["incident_id"], second["incident_id"])

    def test_list_command_names_all_four_scenarios(self) -> None:
        code, out = self._cli("list")
        self.assertEqual(code, 0)
        self.assertEqual([s["name"] for s in json.loads(out)], list(EXPECTED))

    def test_unknown_scenario_exits_2_and_leaves_state_alone(self) -> None:
        self._activate("high_latency")
        before = json.loads(self.state_file.read_text(encoding="utf-8"))
        code, _ = self._cli("activate", "shell")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(self.state_file.read_text(encoding="utf-8")), before)

    def test_activate_without_name_is_a_usage_error(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf), self.assertRaises(SystemExit) as ctx:
            simulation_main(["activate", "--state-file", str(self.state_file)])
        self.assertEqual(ctx.exception.code, 2)

    def test_legacy_break_still_detected_as_service_unavailable(self) -> None:
        code, _ = self._cli("break")
        self.assertEqual(code, 0)
        self.assertEqual(self.detector.check()["incident_type"], "service_unavailable")


if __name__ == "__main__":
    unittest.main()
