"""Scenario Controller: deterministic activation and reset of simulated incidents.

Each scenario starts from the healthy baseline and then applies a fixed set of
status, metric, and log changes. Activating a scenario therefore replaces any
scenario that was active before; scenarios never mix. The same scenario with the
same timestamp always produces the same state.

The controller writes only the simulated payment-worker state. It never touches
Harness, Policy, Tool Backend, or restart logic, and it does not change any
audit history (there is none in this module).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType

from .service import STATUS_DOWN, STATUS_HEALTHY, SimulationState


class ScenarioError(ValueError):
    pass


@dataclass(frozen=True)
class Scenario:
    name: str  # equals the incident_type that Monitoring reports
    description: str
    status: str
    metric_overrides: MappingProxyType = field(default_factory=lambda: MappingProxyType({}))
    logs: tuple[tuple[str, str], ...] = ()  # (level, message) pairs


SCENARIOS: MappingProxyType = MappingProxyType({
    s.name: s for s in (
        Scenario(
            name="service_unavailable",
            description="payment-worker stops responding; health probe fails",
            status=STATUS_DOWN,
            metric_overrides=MappingProxyType({"cpu_fraction": 0.05, "error_rate": 1.0}),
            logs=(
                ("ERROR", "payment-worker not responding to health probe"),
                ("ERROR", "payment-worker timeout contacting ledger-svc"),
            ),
        ),
        Scenario(
            name="high_error_rate",
            description="a large share of payment requests fail with 5xx",
            status=STATUS_HEALTHY,
            metric_overrides=MappingProxyType({"error_rate": 0.35}),
            logs=(
                ("ERROR", "HTTP 500 on POST /v1/charges"),
                ("ERROR", "HTTP 502 from ledger-svc"),
                ("WARN", "error rate 35% over the last 5 minutes"),
            ),
        ),
        Scenario(
            name="high_latency",
            description="payment requests become slow; p95 latency far above target",
            status=STATUS_HEALTHY,
            metric_overrides=MappingProxyType({"p95_latency_ms": 4200}),
            logs=(
                ("WARN", "request p95 latency 4200ms above target"),
                ("WARN", "upstream ledger-svc slow response 3900ms"),
            ),
        ),
        Scenario(
            name="resource_pressure",
            description="payment-worker CPU and memory close to their limits",
            status=STATUS_HEALTHY,
            metric_overrides=MappingProxyType({"cpu_fraction": 0.97, "memory_fraction": 0.93}),
            logs=(
                ("WARN", "cpu usage 97% for the last 5 minutes"),
                ("WARN", "memory usage 93% of container limit"),
            ),
        ),
    )
})


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def list_scenarios() -> list[dict]:
    return [{"name": s.name, "description": s.description} for s in SCENARIOS.values()]


def activate(state: SimulationState, name: str, now: str | None = None) -> dict:
    """Reset to baseline, then apply the named scenario. Returns the new state."""
    if name not in SCENARIOS:
        raise ScenarioError(f"unknown scenario {name!r}; expected one of {tuple(SCENARIOS)}")
    scenario = SCENARIOS[name]
    when = now or _utc_now()

    data = state.reset(when)  # starts from the healthy baseline, so no leftovers from earlier scenarios
    seq = int(data.get("activation_seq", 0)) + 1
    data["activation_seq"] = seq
    data["activation"] = f"{seq}@{when}"  # new for every activation, even of the same scenario
    data["status"] = scenario.status
    data["active_scenario"] = scenario.name
    data["updated_at"] = when
    data["metrics"].update(scenario.metric_overrides)
    for level, message in scenario.logs:
        data["logs"].append({"timestamp": when, "level": level, "message": message})
    return state.save(data)


def reset(state: SimulationState, now: str | None = None) -> dict:
    """Return to the healthy baseline with no active scenario."""
    return state.reset(now or _utc_now())
