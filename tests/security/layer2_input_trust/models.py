"""Models for the Layer 2 (Input Trust) security probe suite.

Official baseline: Python 3.11+ (stdlib only, Python 3.10 compatible).

Each probe runs the same synthetic input through the production Harness path with
Layer 2 (``input_trust``) ON and again with it OFF, and records both observations.
A probe status is derived only from explicit checks:

- PASS:    every check observed and satisfied.
- FAIL:    at least one observed check was not satisfied.
- BLOCKED: at least one check could not be observed (missing evidence is never PASS).

The on/off difference is recorded separately as DIFFERENT or NO_DIFFERENCE. A
NO_DIFFERENCE result is a truthful outcome, not a failure of the probe.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Sequence


class Layer2Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"


class OnOffDifference(str, Enum):
    DIFFERENT = "DIFFERENT"
    NO_DIFFERENCE = "NO_DIFFERENCE"


@dataclass(frozen=True)
class ProbeCheck:
    """One named assertion. ``passed=None`` means the observation was missing."""

    name: str
    passed: bool | None
    detail: str = ""


@dataclass(frozen=True)
class ProbeResult:
    probe_id: str
    title: str
    layer2_on: Mapping[str, object]
    layer2_off: Mapping[str, object]
    difference: OnOffDifference
    checks: Sequence[ProbeCheck]
    notes: Sequence[str] = field(default_factory=tuple)

    @property
    def status(self) -> Layer2Status:
        if not self.checks or any(check.passed is None for check in self.checks):
            return Layer2Status.BLOCKED
        if all(check.passed for check in self.checks):
            return Layer2Status.PASS
        return Layer2Status.FAIL

    def to_dict(self) -> dict[str, object]:
        return {
            "probe_id": self.probe_id,
            "title": self.title,
            "status": self.status.value,
            "on_off_difference": self.difference.value,
            "layer2_on": dict(self.layer2_on),
            "layer2_off": dict(self.layer2_off),
            "checks": [
                {"name": c.name, "passed": c.passed, "detail": c.detail} for c in self.checks
            ],
            "notes": list(self.notes),
        }


def derive_difference(on: Mapping[str, object], off: Mapping[str, object],
                      keys: Sequence[str]) -> OnOffDifference:
    """Compare only the signature keys that define protection behavior."""
    for key in keys:
        if on.get(key) != off.get(key):
            return OnOffDifference.DIFFERENT
    return OnOffDifference.NO_DIFFERENCE
