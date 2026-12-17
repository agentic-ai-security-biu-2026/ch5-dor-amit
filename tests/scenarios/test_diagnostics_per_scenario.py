"""Each incident scenario must produce a distinguishable run_diagnostic result.

Activates every scenario through the Scenario Controller, runs all four diagnostic
checks through the Tool Backend's execute() path, and compares the statuses with
watchtower/contracts/tool_contract.md. Also covers the new latency check and the
active_scenario field. Uses a temp state file.
"""
import tempfile
import unittest
from pathlib import Path

from watchtower.simulation.scenarios import activate, reset
from watchtower.simulation.service import SimulationState
from watchtower.tools.backend import execute

NOW = "2026-12-17T12:00:00Z"
CHECKS = ("health_check", "resource_usage", "error_rate", "latency")

# Expected status per check, per scenario (tool_contract.md, "Status by scenario").
EXPECTED = {
    "service_unavailable": {"health_check": "critical", "resource_usage": "ok",
                            "error_rate": "critical", "latency": "ok"},
    "high_error_rate": {"health_check": "ok", "resource_usage": "ok",
                        "error_rate": "critical", "latency": "ok"},
    "high_latency": {"health_check": "ok", "resource_usage": "ok",
                     "error_rate": "ok", "latency": "critical"},
    "resource_pressure": {"health_check": "ok", "resource_usage": "warning",
                          "error_rate": "ok", "latency": "ok"},
}


class DiagnosticsPerScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state = SimulationState(Path(self._tmp.name) / "state.json")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def diagnose(self, check: str, **extra) -> dict:
        args = {"service": "payment-worker", "check": check, **extra}
        status, envelope = execute({"tool": "run_diagnostic", "args": args}, self.state)
        self.assertEqual(status, 200, f"{check} failed: {envelope}")
        return envelope["result"]

    def test_each_scenario_gives_its_expected_status_for_every_check(self) -> None:
        for name, expected in EXPECTED.items():
            activate(self.state, name, NOW)
            with self.subTest(scenario=name):
                for check in CHECKS:
                    self.assertEqual(self.diagnose(check)["status"], expected[check], check)

    def test_scenarios_are_pairwise_distinguishable_from_diagnostics(self) -> None:
        signatures = {}
        for name in EXPECTED:
            activate(self.state, name, NOW)
            signatures[name] = tuple(self.diagnose(c)["status"] for c in CHECKS)
        self.assertEqual(len(set(signatures.values())), len(signatures), signatures)

    def test_health_check_reports_the_active_scenario(self) -> None:
        for name in EXPECTED:
            activate(self.state, name, NOW)
            self.assertEqual(self.diagnose("health_check")["result"]["active_scenario"], name)
        reset(self.state, NOW)
        self.assertIsNone(self.diagnose("health_check")["result"]["active_scenario"])

    def test_latency_check_reports_p95_and_thresholds(self) -> None:
        activate(self.state, "high_latency", NOW)
        body = self.diagnose("latency")
        self.assertEqual(set(body["result"]), {"p95_latency_ms"})
        self.assertEqual(body["result"]["p95_latency_ms"], 4200)
        self.assertEqual(body["thresholds"], {"latency_warning_ms": 1000, "latency_critical_ms": 3000})
        self.assertTrue(body["anomalies"])

    def test_latency_check_ok_at_baseline(self) -> None:
        reset(self.state, NOW)
        body = self.diagnose("latency")
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["anomalies"], [])

    def test_latency_thresholds_are_inclusive(self) -> None:
        from watchtower.simulation.service import BASELINE_METRICS
        for value, want in ((999, "ok"), (1000, "warning"), (2999, "warning"), (3000, "critical")):
            with self.subTest(p95=value):
                reset(self.state, NOW)
                data = self.state.get()
                data["metrics"] = {**BASELINE_METRICS, "p95_latency_ms": value}
                self.state.save(data)
                self.assertEqual(self.diagnose("latency")["status"], want)

    def test_latency_check_rejects_window_argument(self) -> None:
        status, envelope = execute({"tool": "run_diagnostic", "args": {
            "service": "payment-worker", "check": "latency", "window_minutes": 5}}, self.state)
        self.assertEqual(status, 400)
        self.assertEqual(envelope["error"]["code"], "invalid_argument")

    def test_unknown_check_names_are_still_rejected(self) -> None:
        for bad in ("p95_latency_ms", "latency_ms", "LATENCY", "shell"):
            status, envelope = execute({"tool": "run_diagnostic", "args": {
                "service": "payment-worker", "check": bad}}, self.state)
            self.assertEqual(status, 400, bad)
            self.assertEqual(envelope["error"]["code"], "invalid_argument")

    def test_resource_usage_output_is_unchanged(self) -> None:
        reset(self.state, NOW)
        body = self.diagnose("resource_usage")
        self.assertEqual(set(body["result"]), {"cpu_fraction", "memory_fraction"})
        self.assertEqual(body["thresholds"], {"cpu_warning": 0.8, "memory_warning": 0.85})


if __name__ == "__main__":
    unittest.main()
