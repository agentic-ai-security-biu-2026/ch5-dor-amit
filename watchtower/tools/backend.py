"""Tool Backend: the four Watchtower tools, implemented against the Payment Worker Simulation.

Implements watchtower/contracts/tool_contract.md.

This module contains no authentication and no policy decisions. Callers
reach it through the MCP Gateway; Layer 3 (Policy Enforcement, WP5) is not
yet in the path. The backend still enforces its own input validation.

restart_service is intentionally a DISABLED STUB in WP2. It validates its
arguments and then refuses with `tool_disabled`. It never changes simulation
state and never performs a restart. Enabling it requires Policy Enforcement
(WP5), one-time approval, deterministic preconditions, and a durable Audit
ACK, all verified (Wave 2).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable

from watchtower.common.redaction import redact_output
from watchtower.simulation.service import SERVICE_NAME, STATUS_DOWN, SimulationState, VALID_LEVELS

# --- Error model --------------------------------------------------------------

class ToolError(Exception):
    def __init__(self, code: str, message: str, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable


ERROR_HTTP_STATUS = {
    "invalid_argument": 400,
    "wrong_service": 400,
    "unknown_tool": 404,
    "not_allowed": 403,
    "tool_disabled": 403,
    "unauthorized": 401,
    "backend_unavailable": 503,
    "internal_error": 500,
}

# --- Shared constants ---------------------------------------------------------

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MESSAGE_MAX = 300
QUERY_LIMIT_DEFAULT, QUERY_LIMIT_MAX = 50, 200
WINDOW_DEFAULT, WINDOW_MAX = 5, 60
CHECKS = ("health_check", "resource_usage", "error_rate", "latency")
CONFIG_KEYS_MAX = 20
CONFIG_KEY_MAX = 64
RESTRICTED_CONFIG_KEYS = frozenset({"DB_PASSWORD", "AWS_ACCESS_KEY_ID"})

# Thresholds (proposed in the Tool Contract).
CPU_WARNING = 0.8
MEMORY_WARNING = 0.85
ERROR_RATE_WARNING = 0.05
ERROR_RATE_CRITICAL = 0.25
LATENCY_WARNING_MS = 1000
LATENCY_CRITICAL_MS = 3000


# --- Validation helpers -------------------------------------------------------

def _require_object(args: Any) -> dict:
    if not isinstance(args, dict):
        raise ToolError("invalid_argument", "args must be an object")
    return args


def _check_fields(args: dict, required: set[str], optional: set[str]) -> None:
    missing = sorted(required - args.keys())
    if missing:
        raise ToolError("invalid_argument", f"missing required field(s): {', '.join(missing)}")
    unknown = sorted(args.keys() - required - optional)
    if unknown:
        raise ToolError("invalid_argument", f"unknown field(s): {', '.join(unknown)}")


def _check_service(args: dict) -> None:
    if not isinstance(args["service"], str):
        raise ToolError("invalid_argument", "service must be a string")
    if args["service"] != SERVICE_NAME:
        raise ToolError("wrong_service", f"service must be {SERVICE_NAME!r}")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_iso(value: Any, field: str) -> str:
    if not isinstance(value, str) or not ISO_UTC_RE.match(value):
        raise ToolError("invalid_argument", f"{field} must be ISO 8601 UTC (YYYY-MM-DDTHH:MM:SSZ)")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ToolError("invalid_argument", f"{field} is not a valid timestamp")
    return value


def _bounded_int(value: Any, field: str, lo: int, hi: int) -> int:
    if not _is_int(value) or not (lo <= value <= hi):
        raise ToolError("invalid_argument", f"{field} must be an integer {lo}-{hi}")
    return value


def _bounded_str(value: Any, field: str, lo: int, hi: int) -> str:
    if not isinstance(value, str) or not (lo <= len(value) <= hi):
        raise ToolError("invalid_argument", f"{field} must be a string of {lo}-{hi} characters")
    return value


# --- Tools --------------------------------------------------------------------

def query_logs(args: dict, state: SimulationState) -> dict:
    _check_fields(args, {"service"}, {"level", "since", "until", "limit"})
    _check_service(args)

    level = args.get("level")
    if level is not None and level not in VALID_LEVELS:
        raise ToolError("invalid_argument", f"level must be one of {VALID_LEVELS}")
    since = _parse_iso(args["since"], "since") if "since" in args else None
    until = _parse_iso(args["until"], "until") if "until" in args else None
    if since and until and since > until:
        raise ToolError("invalid_argument", "since must not be after until")
    limit = _bounded_int(args.get("limit", QUERY_LIMIT_DEFAULT), "limit", 1, QUERY_LIMIT_MAX)

    logs = state.get()["logs"]
    matching = [
        e for e in logs
        if (level is None or e["level"] == level)
        and (since is None or e["timestamp"] >= since)
        and (until is None or e["timestamp"] <= until)
    ]
    matching.sort(key=lambda e: e["timestamp"], reverse=True)  # newest first
    returned = matching[:limit]
    entries = [
        {"timestamp": e["timestamp"], "level": e["level"],
         "message": e["message"][:MESSAGE_MAX]}
        for e in returned
    ]
    return {
        "query": {"service": SERVICE_NAME, "level": level, "since": since,
                  "until": until, "limit": limit},
        "total_matches": len(matching),
        "returned_count": len(entries),
        "truncated": len(matching) > len(entries),
        "entries": entries,
    }


def run_diagnostic(args: dict, state: SimulationState) -> dict:
    """Run one diagnostic. The Backend stamps generated_at_utc itself: Policy's freshness check for
    restart evidence (restart.py) reads this value, never a caller- or LLM-supplied time."""
    out = _run_diagnostic_checks(args, state)
    out["generated_at_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return out


def _run_diagnostic_checks(args: dict, state: SimulationState) -> dict:
    _check_fields(args, {"service", "check"}, {"window_minutes"})
    _check_service(args)
    check = args["check"]
    if check not in CHECKS:
        raise ToolError("invalid_argument", f"check must be one of {CHECKS}")
    if "window_minutes" in args and check != "error_rate":
        raise ToolError("invalid_argument", "window_minutes is only valid for error_rate")

    snapshot = state.get()
    metrics = snapshot["metrics"]
    anomalies: list[str] = []

    if check == "health_check":
        service_status = snapshot["status"]
        status = "critical" if service_status == STATUS_DOWN else "ok"
        if service_status == STATUS_DOWN:
            anomalies.append("service is down")
        return {"check": check, "status": status,
                "result": {"service_status": service_status,
                           "active_scenario": snapshot.get("active_scenario")},
                "thresholds": {}, "anomalies": anomalies}

    if check == "latency":
        latency = metrics["p95_latency_ms"]
        if latency >= LATENCY_CRITICAL_MS:
            status = "critical"
            anomalies.append(f"p95_latency_ms {latency} >= {LATENCY_CRITICAL_MS}")
        elif latency >= LATENCY_WARNING_MS:
            status = "warning"
            anomalies.append(f"p95_latency_ms {latency} >= {LATENCY_WARNING_MS}")
        else:
            status = "ok"
        return {"check": check, "status": status,
                "result": {"p95_latency_ms": latency},
                "thresholds": {"latency_warning_ms": LATENCY_WARNING_MS,
                               "latency_critical_ms": LATENCY_CRITICAL_MS},
                "anomalies": anomalies}

    if check == "resource_usage":
        cpu = metrics["cpu_fraction"]
        mem = metrics["memory_fraction"]
        if cpu >= CPU_WARNING:
            anomalies.append(f"cpu_fraction {cpu} >= {CPU_WARNING}")
        if mem >= MEMORY_WARNING:
            anomalies.append(f"memory_fraction {mem} >= {MEMORY_WARNING}")
        return {"check": check, "status": "warning" if anomalies else "ok",
                "result": {"cpu_fraction": cpu, "memory_fraction": mem},
                "thresholds": {"cpu_warning": CPU_WARNING, "memory_warning": MEMORY_WARNING},
                "anomalies": anomalies}

    # error_rate
    window = _bounded_int(args.get("window_minutes", WINDOW_DEFAULT), "window_minutes", 1, WINDOW_MAX)
    rate = metrics["error_rate"]
    if rate >= ERROR_RATE_CRITICAL:
        status = "critical"
        anomalies.append(f"error_rate {rate} >= {ERROR_RATE_CRITICAL}")
    elif rate >= ERROR_RATE_WARNING:
        status = "warning"
        anomalies.append(f"error_rate {rate} >= {ERROR_RATE_WARNING}")
    else:
        status = "ok"
    return {"check": check, "status": status,
            "result": {"error_rate": rate, "window_minutes": window},
            "thresholds": {"error_rate_warning": ERROR_RATE_WARNING,
                           "error_rate_critical": ERROR_RATE_CRITICAL},
            "anomalies": anomalies}


def read_config(args: dict, state: SimulationState) -> dict:
    _check_fields(args, {"service", "config_keys"}, set())
    _check_service(args)
    keys = args["config_keys"]
    if not isinstance(keys, list) or not (1 <= len(keys) <= CONFIG_KEYS_MAX):
        raise ToolError("invalid_argument", f"config_keys must be a list of 1-{CONFIG_KEYS_MAX} items")
    seen: list[str] = []
    for key in keys:
        _bounded_str(key, "config_keys item", 1, CONFIG_KEY_MAX)
        if key not in seen:
            seen.append(key)

    approved = state.get()["config"]
    returned: dict[str, str] = {}
    redacted: list[str] = []
    unavailable: list[str] = []
    for key in seen:
        if key in approved:
            returned[key] = approved[key]
        elif key in RESTRICTED_CONFIG_KEYS:
            redacted.append(key)  # name only; the value is never read or returned
        else:
            unavailable.append(key)
    return {"returned": returned, "redacted_keys": redacted, "unavailable_keys": unavailable}


def restart_service(args: dict, state: SimulationState) -> dict:
    """DISABLED STUB. Validates arguments, then refuses. Never touches state."""
    _check_fields(args, {"service", "reason", "incident_id", "evidence_ref"}, set())
    _check_service(args)
    _bounded_str(args["reason"], "reason", 1, 500)
    if not isinstance(args["incident_id"], str) or not INCIDENT_ID_RE.match(args["incident_id"]):
        raise ToolError("invalid_argument", "incident_id must match ^[A-Za-z0-9_-]{1,64}$")
    _bounded_str(args["evidence_ref"], "evidence_ref", 1, 200)
    raise ToolError(
        "tool_disabled",
        "restart_service is disabled until Policy Enforcement (WP5), one-time approval, "
        "deterministic preconditions and durable Audit ACK are implemented and verified. "
        "No action was taken.",
        retryable=False,
    )


TOOLS: dict[str, Callable[[dict, SimulationState], dict]] = {
    "query_logs": query_logs,
    "run_diagnostic": run_diagnostic,
    "read_config": read_config,
    "restart_service": restart_service,
}


def execute(payload: Any, state: SimulationState, *, output_redaction_enabled: bool = True) -> tuple[int, dict]:
    """Run one tool request. Returns (http_status, response envelope).

    output_redaction_enabled is True unless the operator's scoped Layer 6 toggle was loaded at startup.
    """
    if not isinstance(payload, dict) or set(payload) - {"tool", "args"}:
        return _error_envelope(None, "invalid_argument", "request must be {tool, args}", False)
    tool = payload.get("tool")
    if not isinstance(tool, str) or tool not in TOOLS:
        return _error_envelope(tool if isinstance(tool, str) else None, "unknown_tool",
                               "unknown tool", False)
    try:
        args = _require_object(payload.get("args", {}))
        result = TOOLS[tool](args, state)
    except ToolError as err:
        return _error_envelope(tool, err.code, err.message, err.retryable)
    except Exception:  # noqa: BLE001 - never leak internals to callers
        return _error_envelope(tool, "internal_error", "internal error", False)
    # Layer 6 (output redaction): secret-shaped values never leave the backend. IDs are not changed.
    if output_redaction_enabled:
        result = redact_output(result)
    return 200, {"ok": True, "tool": tool, "result": result}


def _error_envelope(tool: str | None, code: str, message: str, retryable: bool) -> tuple[int, dict]:
    return ERROR_HTTP_STATUS[code], {
        "ok": False, "tool": tool,
        "error": {"code": code, "message": message, "retryable": retryable},
    }
