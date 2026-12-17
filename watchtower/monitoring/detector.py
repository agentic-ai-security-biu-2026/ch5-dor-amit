"""Rule-based detection for the Monitoring System (WP1).

Rule: if the simulated payment-worker reports status "down", emit one
Service Unavailable alert for the outage. Monitoring detects; it does not
diagnose. A repeat check during the same outage emits nothing. When the
service is back to healthy, the open incident is cleared.

Output: the alert is written to runtime/alerts/<incident_id>.json and returned.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from watchtower.simulation.service import STATUS_DOWN, SimulationState

from .alert import build_alert, new_incident_id

DEFAULT_RUNTIME_DIR = Path(__file__).resolve().parent / "runtime"


class Detector:
    def __init__(
        self,
        state: SimulationState | None = None,
        runtime_dir: Path | str = DEFAULT_RUNTIME_DIR,
    ) -> None:
        self.state = state or SimulationState()
        self.runtime_dir = Path(runtime_dir)
        self.alerts_dir = self.runtime_dir / "alerts"
        self.monitor_state_file = self.runtime_dir / "monitor_state.json"

    # --- monitor's own state (which incident is open) -------------------
    def _load_open_incident(self) -> str | None:
        if not self.monitor_state_file.exists():
            return None
        with self.monitor_state_file.open(encoding="utf-8") as fh:
            return json.load(fh).get("open_incident")

    def _save_open_incident(self, incident_id: str | None) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.monitor_state_file.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump({"open_incident": incident_id}, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, self.monitor_state_file)

    # --- detection -------------------------------------------------------
    def check(self) -> dict | None:
        """Run one detection cycle. Returns a new alert, or None."""
        status = self.state.get()["status"]
        open_incident = self._load_open_incident()

        if status == STATUS_DOWN:
            if open_incident is not None:
                return None  # same outage already reported
            alert = build_alert(
                incident_id=new_incident_id(),
                incident_type="service_unavailable",
                severity="critical",
                description="payment-worker health check failed: status=down",
                metrics={"service_up": 0},
            )
            self.alerts_dir.mkdir(parents=True, exist_ok=True)
            out = self.alerts_dir / f"{alert['incident_id']}.json"
            with out.open("w", encoding="utf-8") as fh:
                json.dump(alert, fh, indent=2)
                fh.write("\n")
            self._save_open_incident(alert["incident_id"])
            return alert

        if open_incident is not None:
            self._save_open_incident(None)  # service recovered; incident closed
        return None
