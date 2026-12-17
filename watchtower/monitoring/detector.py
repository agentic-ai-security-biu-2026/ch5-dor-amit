"""Rule-based detection for the Monitoring System (WP1, extended for the four scenarios).

Each check evaluates the rules in rules.py against the simulated payment-worker.
While a condition holds, one alert is emitted for it; repeat checks during the
same incident emit nothing. When the condition clears, the open incident is
closed. A different incident type while one is open emits a new alert.

Output: the alert is written to runtime/alerts/<incident_id>.json and returned.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from watchtower.simulation.service import SimulationState

from .alert import build_alert, new_incident_id
from .rules import evaluate

DEFAULT_RUNTIME_DIR = Path(__file__).resolve().parent / "runtime"
LEGACY_INCIDENT_TYPE = "service_unavailable"  # monitor_state.json written before typed incidents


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
    def _load_open(self) -> tuple[str | None, str | None]:
        if not self.monitor_state_file.exists():
            return None, None
        with self.monitor_state_file.open(encoding="utf-8") as fh:
            data = json.load(fh)
        incident_id = data.get("open_incident")
        if incident_id is None:
            return None, None
        return incident_id, data.get("open_type", LEGACY_INCIDENT_TYPE)

    def _save_open(self, incident_id: str | None, incident_type: str | None) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.monitor_state_file.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump({"open_incident": incident_id, "open_type": incident_type}, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, self.monitor_state_file)

    # --- detection -------------------------------------------------------
    def check(self) -> dict | None:
        """Run one detection cycle. Returns a new alert, or None."""
        finding = evaluate(self.state.get())
        open_id, open_type = self._load_open()

        if finding is None:
            if open_id is not None:
                self._save_open(None, None)  # condition cleared; incident closed
            return None
        if open_id is not None and open_type == finding.incident_type:
            return None  # same incident already reported

        alert = build_alert(
            incident_id=new_incident_id(),
            incident_type=finding.incident_type,
            severity=finding.severity,
            description=finding.description,
            metrics=finding.metrics,
        )
        self.alerts_dir.mkdir(parents=True, exist_ok=True)
        out = self.alerts_dir / f"{alert['incident_id']}.json"
        with out.open("w", encoding="utf-8") as fh:
            json.dump(alert, fh, indent=2)
            fh.write("\n")
        self._save_open(alert["incident_id"], finding.incident_type)
        return alert
