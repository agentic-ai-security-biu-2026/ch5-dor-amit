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

BASELINE_METRICS = {"cpu_fraction": 0.21, "memory_fraction": 0.44, "error_rate": 0.001,
                    "p95_latency_ms": 180}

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
        "active_scenario": None,
        # Identity of the current activation. activation_seq counts every activation since the
        # state was first written and survives resets, so reactivating the same scenario gets a
        # new activation id. The monitor uses this to tell a new incident from the same one.
        "activation_seq": 0,
        "activation": None,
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

    def save(self, data: dict) -> dict:
        """Write a full state snapshot atomically and durably.

        The temp file is flushed and fsynced before os.replace, so a crash leaves either the old or the
        new complete snapshot. The directory is fsynced after the rename where the platform allows it
        (POSIX). On Windows a directory cannot be fsynced, so rename durability is not guaranteed there.
        """
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.state_file)
        # Directory fsync makes the rename itself durable on POSIX. On Windows, os.open()
        # on a directory raises OSError, so this block is a NO-OP there: the rename is
        # NOT directory-fsynced. Only the file contents (fsynced above) are durable on
        # Windows. Do not read this as full rename durability on Windows deployments.
        try:
            dir_fd = os.open(self.state_file.parent, os.O_RDONLY)
        except OSError:
            return data  # e.g. Windows: no directory handle; the file itself was fsynced above
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)
        return data

    def break_service(self, now: str | None = None) -> dict:
        """Legacy entry point for the Service Unavailable scenario. Prefer the Scenario Controller."""
        from .scenarios import activate
        return activate(self, "service_unavailable", now)

    def reset(self, now: str | None = None) -> dict:
        """Restore the healthy baseline (no active scenario). Keeps the activation counter."""
        data = _baseline(now or _utc_now())
        data["activation_seq"] = self._carried_activation_seq()
        return self.save(data)

    def _carried_activation_seq(self) -> int:
        try:
            return int(self.get().get("activation_seq", 0)) if self.state_file.exists() else 0
        except (ValueError, OSError, TypeError):
            # Unreadable state: restart the counter. The activation id also carries a timestamp,
            # so an unreadable file cannot make a new activation look like an old one.
            return 0

    def set_status(self, status: str) -> dict:
        """Low-level status change used by tests; scenario code uses break/reset."""
        if status not in VALID_STATUSES:
            raise ValueError(f"unknown status {status!r}; expected one of {VALID_STATUSES}")
        data = self.get()
        data["status"] = status
        data["updated_at"] = _utc_now()
        return self.save(data)
