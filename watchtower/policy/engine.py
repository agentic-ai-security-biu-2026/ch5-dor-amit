"""Policy decision engine for the read-only path (WP5, Layer 3).

Implements watchtower/contracts/policy_contract.md. Pure function: no network, no state.
Default is deny. restart_service is always denied here (Wave 2 is not implemented).

The only exception is the Rev 6 test toggle: with tool_policy disabled (isolated synthetic
test mode only), authorization checks are skipped and only the request shape is checked.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from watchtower.simulation.service import SERVICE_NAME

ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
REQUEST_FIELDS = frozenset({"call_id", "incident_id", "tool", "args"})
# Optional field, accepted only for restart_service (approval contract section 8; Phase 4).
OPTIONAL_FIELDS = frozenset({"approval_id"})
APPROVAL_ID_RE = re.compile(r"^apr-[0-9a-f]{32}$")
TOOL_POLICY_DISABLED_REASON = "tool_policy_disabled_test"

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


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and ID_RE.match(value) is not None


def decide(payload: Any, *, tool_policy_enabled: bool = True, restart_enabled: bool = False) -> Decision:
    """Decide one request. Allow only for the read-only path (or the disabled test mode).

    restart_enabled is False in every build (restart.RESTART_PATH_ENABLED). When it is True, a
    restart_service request that passes the shape checks returns allow with reason
    restart_pending_preconditions, and the server must then run restart.authorize_restart. The
    engine itself never forwards restart_service.
    """
    if not isinstance(payload, dict):
        return _deny("invalid_request", "request must be {call_id, incident_id, tool, args}", None)
    keys = set(payload)
    if not (REQUEST_FIELDS <= keys <= REQUEST_FIELDS | OPTIONAL_FIELDS):
        return _deny("invalid_request", "request must be {call_id, incident_id, tool, args}", None)

    tool = payload["tool"] if isinstance(payload["tool"], str) else None
    if "approval_id" in payload and tool != "restart_service":
        return _deny("invalid_argument", "approval_id is only valid for restart_service", tool)
    if "approval_id" in payload and not (isinstance(payload["approval_id"], str)
                                         and APPROVAL_ID_RE.match(payload["approval_id"])):
        return _deny("invalid_argument", "approval_id must match ^apr-[0-9a-f]{32}$", tool)
    if not _valid_id(payload["call_id"]):
        return _deny("invalid_argument", "call_id must match ^[A-Za-z0-9_-]{1,64}$", tool)
    if not _valid_id(payload["incident_id"]):
        return _deny("invalid_argument", "incident_id must match ^[A-Za-z0-9_-]{1,64}$", tool)
    args = payload["args"]

    if not tool_policy_enabled:
        # Rev 6 test mode: Layer 3 authorization checks are skipped. Shape is still required so
        # the gateway receives a well-formed call. Downstream layers still refuse restart_service.
        if tool is None or not isinstance(args, dict):
            return _deny("invalid_request", "tool must be a string and args must be an object", tool)
        return Decision(True, TOOL_POLICY_DISABLED_REASON,
                        "Layer 3 disabled by isolated test toggle; authorization checks skipped", tool)

    if tool in SENSITIVE_TOOLS:
        if not restart_enabled:
            return _deny("tool_not_enabled",
                         "restart_service is not enabled: Wave 2 approval and Audit ACK are not implemented",
                         tool)
        if not isinstance(args, dict):
            return _deny("invalid_request", "args must be an object", tool)
        if "approval_id" not in payload:
            return _deny("approval_missing", "restart_service needs an approval_id", tool)
        return Decision(True, "restart_pending_preconditions",
                        "shape checks passed; server runs the restart authorization path", tool)
    if tool not in READ_ONLY_TOOL_ARGS:
        return _deny("unknown_tool", "tool is not on the Watchtower allowlist", tool)
    if not isinstance(args, dict):
        return _deny("invalid_request", "args must be an object", tool)
    unknown = sorted(set(args) - READ_ONLY_TOOL_ARGS[tool])
    if unknown:
        return _deny("invalid_argument", f"unknown argument(s) for {tool}: {', '.join(unknown)}", tool)
    if "service" not in args:
        return _deny("wrong_service", f"service is required and must be {SERVICE_NAME!r}", tool)
    if args["service"] != SERVICE_NAME:
        return _deny("wrong_service", f"service must be {SERVICE_NAME!r}", tool)

    return Decision(True, "allowed_read_only", "allowed by read-only policy", tool)
