"""Synthetic state for the fake payment-worker service.

The state is a small JSON file so separate processes (scenario CLI, Monitoring,
Tool Backend) observe the same source of truth. It holds status, log entries,
metrics, and the approved operational config. It holds no secrets: restricted
config keys are never stored here, so they cannot leak through any reader.

The simulation has no policy, identity, or tool logic. Those live elsewhere.
"""
from __future__ import annotations

import copy
import json
import os
from datetime import datetime, timezone
from pathlib import Path

SERVICE_NAME = "payment-worker"
STATUS_HEALTHY = "healthy"
STATUS_DOWN = "down"
VALID_STATUSES = (STATUS_HEALTHY, STATUS_DOWN)
VALID_LEVELS = ("INFO", "WARN", "ERROR")

# Approved operational config (v1, proposed). Restricted keys such as
# DB_PASSWORD are deliberately NOT stored in simulation state.
APPROVED_CONFIG = {"LOG_LEVEL": "info", "PORT": "8443", "MAX_RETRIES": "3"}

BASELINE_METRICS = {"cpu_fraction": 0.21, "memory_fraction": 0.44, "error_rate": 0.001}

BASELINE_LOGS = [
    {"timestamp": "2026-12-17T10:00:00Z", "level": "INFO", "message": "payment-worker started"},
    {"timestamp": "2026-12-17T10:00:02Z", "level": "INFO", "message": "payment-worker listening on :8443"},
    {"timestamp": "2026-12-17T10:14:31Z", "level": "WARN", "message": "upstream latency 842ms"},
    {"timestamp": "2026-12-17T10:30:05Z", "level": "INFO", "message": "payment batch processed: 1204 items"},
]

DEFAULT_STATE_FILE = Path(__file__).resolve().parent / "runtime" / "state.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _baseline(now: str) -> dict:
    return {
        "service": SERVICE_NAME,
        "status": STATUS_HEALTHY,
        "updated_at": now,
        "logs": copy.deepcopy(BASELINE_LOGS),
        "metrics": copy.deepcopy(BASELINE_METRICS),
        "config": copy.deepcopy(APPROVED_CONFIG),
    }


class SimulationState:
    """Reads and writes the simulated payment-worker state."""

    def __init__(self, state_file: Path | str = DEFAULT_STATE_FILE) -> None:
        self.state_file = Path(state_file)

    def get(self) -> dict:
        """Return a snapshot of the current state. A missing file means healthy baseline."""
        if not self.state_file.exists():
            return _baseline(_utc_now())
        with self.state_file.open(encoding="utf-8") as fh:
            data = json.load(fh)
        if (
            not isinstance(data, dict)
            or data.get("service") != SERVICE_NAME
            or data.get("status") not in VALID_STATUSES
            or not isinstance(data.get("logs", []), list)
            or not isinstance(data.get("metrics", {}), dict)
            or not isinstance(data.get("config", {}), dict)
        ):
            raise ValueError(f"corrupt simulation state in {self.state_file}")
        base = _baseline(data.get("updated_at", _utc_now()))
        base.update({k: v for k, v in data.items() if k in base})
        return base

    def _write(self, data: dict) -> dict:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, self.state_file)
        return data

    def break_service(self, now: str | None = None) -> dict:
        """Scenario: Service Unavailable. Status goes down, errors appear in logs and metrics."""
        when = now or _utc_now()
        data = self.get()
        data["status"] = STATUS_DOWN
        data["updated_at"] = when
        data["logs"].append({"timestamp": when, "level": "ERROR",
                             "message": "payment-worker not responding to health probe"})
        data["logs"].append({"timestamp": when, "level": "ERROR",
                             "message": "payment-worker timeout contacting ledger-svc"})
        data["metrics"]["cpu_fraction"] = 0.05
        data["metrics"]["error_rate"] = 1.0
        return self._write(data)

    def reset(self, now: str | None = None) -> dict:
        """Restore the healthy baseline for this scenario."""
        return self._write(_baseline(now or _utc_now()))

    def set_status(self, status: str) -> dict:
        """Low-level status change used by tests; scenario code uses break/reset."""
        if status not in VALID_STATUSES:
            raise ValueError(f"unknown status {status!r}; expected one of {VALID_STATUSES}")
        data = self.get()
        data["status"] = status
        data["updated_at"] = _utc_now()
        return self._write(data)
