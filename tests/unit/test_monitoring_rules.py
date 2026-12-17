"""Unit tests for Monitoring detection rules: thresholds, boundaries, priority, bad input."""
import unittest

from watchtower.monitoring.rules import (
    CPU_THRESHOLD,
    ERROR_RATE_THRESHOLD,
    MEMORY_THRESHOLD,
    P95_LATENCY_THRESHOLD_MS,
    evaluate,
)
from watchtower.simulation.service import BASELINE_METRICS, STATUS_DOWN, STATUS_HEALTHY


def snap(status: str = STATUS_HEALTHY, **metrics) -> dict:
    merged = dict(BASELINE_METRICS)
    merged.update(metrics)
    return {"status": status, "metrics": merged}


class RuleTests(unittest.TestCase):
    def test_healthy_baseline_raises_nothing(self) -> None:
        self.assertIsNone(evaluate(snap()))

    def test_error_rate_threshold_is_inclusive(self) -> None:
        self.assertIsNone(evaluate(snap(error_rate=ERROR_RATE_THRESHOLD - 0.001)))
        finding = evaluate(snap(error_rate=ERROR_RATE_THRESHOLD))
        self.assertEqual(finding.incident_type, "high_error_rate")
        self.assertEqual(finding.severity, "high")

    def test_latency_threshold_is_inclusive(self) -> None:
        self.assertIsNone(evaluate(snap(p95_latency_ms=P95_LATENCY_THRESHOLD_MS - 1)))
        finding = evaluate(snap(p95_latency_ms=P95_LATENCY_THRESHOLD_MS))
        self.assertEqual(finding.incident_type, "high_latency")
        self.assertEqual(finding.severity, "medium")

    def test_cpu_or_memory_alone_triggers_resource_pressure(self) -> None:
        self.assertIsNone(evaluate(snap(cpu_fraction=CPU_THRESHOLD - 0.01)))
        self.assertEqual(evaluate(snap(cpu_fraction=CPU_THRESHOLD)).incident_type, "resource_pressure")
        self.assertEqual(evaluate(snap(memory_fraction=MEMORY_THRESHOLD)).incident_type, "resource_pressure")

    def test_resource_finding_reports_the_values_it_saw(self) -> None:
        finding = evaluate(snap(cpu_fraction=0.97, memory_fraction=0.93))
        self.assertEqual(finding.metrics, {"cpu_fraction": 0.97, "memory_fraction": 0.93})

    def test_down_status_wins_over_metric_conditions(self) -> None:
        finding = evaluate(snap(STATUS_DOWN, error_rate=1.0, cpu_fraction=0.99))
        self.assertEqual(finding.incident_type, "service_unavailable")
        self.assertEqual(finding.severity, "critical")

    def test_error_rate_wins_over_latency_and_resources(self) -> None:
        finding = evaluate(snap(error_rate=0.5, p95_latency_ms=5000, cpu_fraction=0.99))
        self.assertEqual(finding.incident_type, "high_error_rate")

    def test_latency_wins_over_resources(self) -> None:
        finding = evaluate(snap(p95_latency_ms=5000, cpu_fraction=0.99))
        self.assertEqual(finding.incident_type, "high_latency")

    def test_missing_or_non_numeric_metrics_are_ignored_not_crashing(self) -> None:
        bad = {"status": STATUS_HEALTHY, "metrics": {"error_rate": "0.9", "p95_latency_ms": True,
                                                     "cpu_fraction": None}}
        self.assertIsNone(evaluate(bad))
        self.assertIsNone(evaluate({"status": STATUS_HEALTHY, "metrics": {}}))

    def test_unknown_status_is_not_treated_as_down(self) -> None:
        self.assertIsNone(evaluate({"status": "weird", "metrics": dict(BASELINE_METRICS)}))


if __name__ == "__main__":
    unittest.main()
