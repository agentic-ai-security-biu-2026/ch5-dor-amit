"""The restart effect with its ledger protocol (Owner B, Phase 5). NOT registered in the tool table.

restart_service in backend.py is still the disabled stub: TOOLS maps it to a function that refuses. This
module holds the protocol only, so it can be tested now. Nothing calls perform_restart in this build.
"""
from __future__ import annotations

from datetime import datetime, timezone

from watchtower.simulation.service import STATUS_HEALTHY, SimulationState

from .ledger import RestartLedger


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def perform_restart(execution_id: str, approval_id: str, state: SimulationState, ledger: RestartLedger,
                    *, service: str = "payment-worker") -> str:
    """Intent -> effect -> result. Returns 'executed' or 'failed'. Raises only if the ledger itself fails."""
    ledger.write_intent(execution_id, approval_id, service, _now())
    try:
        current = state.get()
        current["status"] = STATUS_HEALTHY
        current["updated_at"] = _now()
        state.save(current)
    except Exception:  # noqa: BLE001 - any effect failure is recorded as failed, not swallowed
        ledger.write_result(execution_id, "failed", _now())
        return "failed"
    ledger.write_result(execution_id, "executed", _now())
    return "executed"
