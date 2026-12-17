"""Policy decision engine for the basic read-only path (WP5).

Implements docs/contracts/policy_contract.md (watchtower/contracts/policy_contract.md, DRAFT).

Pure function: no network, no state. Default is deny. Every restart_service
request is denied in this stage because Wave 2 (approval, preconditions,
durable Audit ACK) is not implemented.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from watchtower.simulation.service import SERVICE_NAME

INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
REQUEST_FIELDS = frozenset({"incident_id", "tool", "args"})

# Read-only tools and the argument names each may use (mirrors Tool Contract v1).
READ_ONLY_TOOL_ARGS: dict[str, frozenset[str]] = {
    "query_logs": frozenset({"service", "level", "since", "until", "limit"}),
    "run_diagnostic": frozenset({"service", "check", "window_minutes"}),
    "read_config": frozenset({"service", "config_keys"}),
}
SENSITIVE_TOOLS = frozenset({"restart_service"})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason_code: str
    message: str
    tool: str | None

    @property
    def decision(self) -> str:
        return "allow" if self.allowed else "deny"


def _deny(code: str, message: str, tool: str | None) -> Decision:
    return Decision(False, code, message, tool)


def decide(payload: Any) -> Decision:
    """Decide one request. Returns allow only for the read-only path."""
    if (
        not isinstance(payload, dict)
        or set(payload) != REQUEST_FIELDS
    ):
        return _deny("invalid_request", "request must be {incident_id, tool, args}", None)

    tool = payload["tool"] if isinstance(payload["tool"], str) else None
    incident_id = payload["incident_id"]
    if not isinstance(incident_id, str) or not INCIDENT_ID_RE.match(incident_id):
        return _deny("invalid_argument", "incident_id must match ^[A-Za-z0-9_-]{1,64}$", tool)

    if tool in SENSITIVE_TOOLS:
        return _deny("tool_not_enabled",
                     "restart_service is not enabled: Wave 2 approval and Audit ACK are not implemented",
                     tool)
    if tool not in READ_ONLY_TOOL_ARGS:
        return _deny("unknown_tool", "tool is not on the Watchtower allowlist", tool)

    args = payload["args"]
    if not isinstance(args, dict):
        return _deny("invalid_request", "args must be an object", tool)
    unknown = sorted(set(args) - READ_ONLY_TOOL_ARGS[tool])
    if unknown:
        return _deny("invalid_argument", f"unknown argument(s) for {tool}: {', '.join(unknown)}", tool)
    if "service" in args and args["service"] != SERVICE_NAME:
        return _deny("wrong_service", f"service must be {SERVICE_NAME!r}", tool)
    if "service" not in args:
        return _deny("wrong_service", f"service is required and must be {SERVICE_NAME!r}", tool)

    return Decision(True, "allowed_read_only", "allowed by read-only policy", tool)
