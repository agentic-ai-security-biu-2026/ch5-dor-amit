"""Rule-based detection for the Monitoring System (WP1, extended for the four scenarios).

Each check evaluates the rules in rules.py against the simulated payment-worker.
An incident is one activation of one scenario. While the same activation keeps the same
condition, repeat checks emit nothing. When the condition clears, the open incident is
closed. A new activation, even of the same scenario, is a new incident and gets a new alert.
A different incident type while one is open also emits a new alert.

Output: the alert is written atomically to runtime/alerts/<incident_id>.json and returned.
Non-finite metric values (NaN, Infinity) are logged and ignored; they never reach an alert.
"""
from __future__ import annotations

import json
import logging
import math
import os
import tempfile
from pathlib import Path

from watchtower.simulation.service import SimulationState

from .alert import build_alert, new_incident_id
from .rules import evaluate

DEFAULT_RUNTIME_DIR = Path(__file__).resolve().parent / "runtime"
LEGACY_INCIDENT_TYPE = "service_unavailable"  # monitor_state.json written before typed incidents
LOG = logging.getLogger("watchtower.monitoring")


def write_json_atomic(path: Path, data: dict) -> None:
    """Write JSON so that a reader sees either the old file or the complete new one, never a partial.

    The data goes to a temporary file in the same directory, is flushed and fsynced, and then
    replaces the target with os.replace (atomic on the same filesystem). On any failure the
    temporary file is removed and the target is left as it was.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, allow_nan=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise


def non_finite_metrics(snapshot: dict) -> list[str]:
    metrics = snapshot.get("metrics", {})
    if not isinstance(metrics, dict):
        return []
    return sorted(k for k, v in metrics.items()
                  if isinstance(v, float) and not math.isfinite(v))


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
    def _load_open(self) -> tuple[str | None, str | None, str | None]:
        if not self.monitor_state_file.exists():
            return None, None, None
        with self.monitor_state_file.open(encoding="utf-8") as fh:
            data = json.load(fh)
        incident_id = data.get("open_incident")
        if incident_id is None:
            return None, None, None
        return (incident_id, data.get("open_type", LEGACY_INCIDENT_TYPE), data.get("open_activation"))

    def _save_open(self, incident_id: str | None, incident_type: str | None,
                   activation: str | None) -> None:
        write_json_atomic(self.monitor_state_file, {
            "open_incident": incident_id,
            "open_type": incident_type,
            "open_activation": activation,
        })

    # --- detection -------------------------------------------------------
    def check(self) -> dict | None:
        """Run one detection cycle. Returns a new alert, or None."""
        snapshot = self.state.get()
        bad = non_finite_metrics(snapshot)
        if bad:
            LOG.warning("ignoring non-finite metric(s): %s", ", ".join(bad))
        finding = evaluate(snapshot)
        open_id, open_type, open_activation = self._load_open()

        if finding is None:
            if open_id is not None:
                self._save_open(None, None, None)  # condition cleared; incident closed
            return None
        activation = snapshot.get("activation")
        # Same incident: same type AND the same activation. Legacy monitor state without an
        # activation is matched on type only, as before.
        same_activation = open_activation is None or open_activation == activation
        if open_id is not None and open_type == finding.incident_type and same_activation:
            return None

        alert = build_alert(
            incident_id=new_incident_id(),
            incident_type=finding.incident_type,
            severity=finding.severity,
            description=finding.description,
            metrics=finding.metrics,
        )
        write_json_atomic(self.alerts_dir / f"{alert['incident_id']}.json", alert)
        self._save_open(alert["incident_id"], finding.incident_type, activation)
        return alert
