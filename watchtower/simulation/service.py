"""Synthetic state for the fake payment-worker service.

WP1 scope: a single status value that can be broken and reset. The state is a
small JSON file so separate processes (the break/reset CLI and the Monitoring
check) observe the same state. No tools, policy, or identity live here.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

SERVICE_NAME = "payment-worker"
STATUS_HEALTHY = "healthy"
STATUS_DOWN = "down"
VALID_STATUSES = (STATUS_HEALTHY, STATUS_DOWN)

DEFAULT_STATE_FILE = Path(__file__).resolve().parent / "runtime" / "state.json"


class SimulationState:
    """Reads and writes the simulated service status."""

    def __init__(self, state_file: Path | str = DEFAULT_STATE_FILE) -> None:
        self.state_file = Path(state_file)

    def _now(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _default(self) -> dict:
        return {"service": SERVICE_NAME, "status": STATUS_HEALTHY, "updated_at": self._now()}

    def get(self) -> dict:
        """Return the current state. A missing state file means healthy."""
        if not self.state_file.exists():
            return self._default()
        with self.state_file.open(encoding="utf-8") as fh:
            data = json.load(fh)
        if data.get("service") != SERVICE_NAME or data.get("status") not in VALID_STATUSES:
            raise ValueError(f"corrupt simulation state in {self.state_file}")
        return data

    def set_status(self, status: str) -> dict:
        if status not in VALID_STATUSES:
            raise ValueError(f"unknown status {status!r}; expected one of {VALID_STATUSES}")
        data = {"service": SERVICE_NAME, "status": status, "updated_at": self._now()}
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, self.state_file)
        return data

    def break_service(self) -> dict:
        """Scenario: Service Unavailable. The service stops responding."""
        return self.set_status(STATUS_DOWN)

    def reset(self) -> dict:
        return self.set_status(STATUS_HEALTHY)
