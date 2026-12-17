"""End-to-end WP1 scenario: Service Unavailable.

Break the simulated payment-worker, confirm Monitoring detects it and writes an
alert that matches the draft Alert contract, then reset and confirm recovery.
Uses temp directories so it never touches the real runtime folders.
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


class ServiceUnavailableScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.state_file = root / "sim" / "state.json"
        self.runtime = root / "runtime"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_sim_cli(self, command: str) -> dict:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = simulation_main([command, "--state-file", str(self.state_file)])
        self.assertEqual(code, 0)
        return json.loads(buf.getvalue())

    def test_break_is_detected_and_alert_matches_contract(self) -> None:
        self.assertEqual(self._run_sim_cli("break")["status"], "down")

        detector = Detector(state=SimulationState(self.state_file), runtime_dir=self.runtime)
        alert = detector.check()

        self.assertIsNotNone(alert, "Monitoring did not detect the outage")
        self.assertEqual(validate_alert(alert), [])
        self.assertEqual(alert["service"], "payment-worker")
        self.assertEqual(alert["incident_type"], "service_unavailable")
        self.assertEqual(alert["metrics"], {"service_up": 0})

        written = self.runtime / "alerts" / f"{alert['incident_id']}.json"
        self.assertEqual(json.loads(written.read_text(encoding="utf-8")), alert)

    def test_reset_recovers_and_is_not_alerted(self) -> None:
        detector = Detector(state=SimulationState(self.state_file), runtime_dir=self.runtime)
        self._run_sim_cli("break")
        self.assertIsNotNone(detector.check())
        self.assertEqual(self._run_sim_cli("reset")["status"], "healthy")
        self.assertIsNone(detector.check())


if __name__ == "__main__":
    unittest.main()
