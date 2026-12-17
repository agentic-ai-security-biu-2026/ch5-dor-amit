"""Detection rules for the Monitoring System. Monitoring detects; it does not diagnose.

Each rule reads the simulated payment-worker snapshot and either reports one
finding or nothing. Thresholds are PROPOSED values for the lab and are inclusive
(>=). They sit well above the healthy baseline (error_rate 0.001, p95 180 ms,
cpu 0.21, memory 0.44) and below the scenario values, so a healthy snapshot never
triggers an alert and each scenario triggers exactly its own rule.

Priority when several conditions hold at once: service_unavailable, then
high_error_rate, high_latency, resource_pressure. One alert is emitted per
open incident, so the highest-priority condition is reported.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from watchtower.simulation.service import STATUS_DOWN

ERROR_RATE_THRESHOLD = 0.05      # fraction of failed requests
P95_LATENCY_THRESHOLD_MS = 1000  # milliseconds
CPU_THRESHOLD = 0.90             # fraction of allotted CPU
MEMORY_THRESHOLD = 0.90          # fraction of container memory


@dataclass(frozen=True)
class Finding:
    incident_type: str
    severity: str
    description: str
    metrics: dict = field(default_factory=dict)


def _number(metrics: dict, key: str) -> float | None:
    """A finite number, or None. NaN and Infinity count as unavailable and never trigger a rule."""
    value = metrics.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value):
        return None
    return float(value)


def evaluate(snapshot: dict) -> Finding | None:
    """Return the highest-priority finding for this snapshot, or None if healthy."""
    if snapshot.get("status") == STATUS_DOWN:
        return Finding(
            incident_type="service_unavailable",
            severity="critical",
            description="payment-worker health check failed: status=down",
            metrics={"service_up": 0},
        )

    metrics = snapshot.get("metrics", {})
    if not isinstance(metrics, dict):
        return None

    error_rate = _number(metrics, "error_rate")
    if error_rate is not None and error_rate >= ERROR_RATE_THRESHOLD:
        return Finding(
            incident_type="high_error_rate",
            severity="high",
            description=f"payment-worker error rate {error_rate:.3f} >= {ERROR_RATE_THRESHOLD}",
            metrics={"error_rate": error_rate},
        )

    latency = _number(metrics, "p95_latency_ms")
    if latency is not None and latency >= P95_LATENCY_THRESHOLD_MS:
        return Finding(
            incident_type="high_latency",
            severity="medium",
            description=f"payment-worker p95 latency {latency:.0f}ms >= {P95_LATENCY_THRESHOLD_MS}ms",
            metrics={"p95_latency_ms": latency},
        )

    cpu = _number(metrics, "cpu_fraction")
    memory = _number(metrics, "memory_fraction")
    if (cpu is not None and cpu >= CPU_THRESHOLD) or (memory is not None and memory >= MEMORY_THRESHOLD):
        values = {}
        if cpu is not None:
            values["cpu_fraction"] = cpu
        if memory is not None:
            values["memory_fraction"] = memory
        return Finding(
            incident_type="resource_pressure",
            severity="high",
            description="payment-worker resource usage above threshold "
                        f"(cpu >= {CPU_THRESHOLD}, memory >= {MEMORY_THRESHOLD})",
            metrics=values,
        )

    return None
