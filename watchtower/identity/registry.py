"""Layer 1 (identity) logic shared by Watchtower's protected services. Stdlib only.

Each protected receiver builds a lookup table ``token -> caller identity`` from
the callers allowed to call it (``watchtower/contracts/identity_contract.md``).
Identity-disabled test mode is read through Owner A's ``load_service_toggles``
(``watchtower/contracts/toggle_redteam.py``); this module does not parse toggles itself.
"""
from __future__ import annotations

import hmac
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from watchtower.contracts import LayerId, ToggleConfigError, load_service_toggles

ANONYMOUS_TEST_IDENTITY = "anonymous_test"
BEARER_PREFIX = "Bearer "
TOKEN_RE = re.compile(r"[0-9a-f]{64}")

# Named identity -> env var that holds its token. Every service identity that calls another
# service (or Audit) has its own token; tool_backend needs one because it emits Audit events.
TOKEN_ENV: Mapping[str, str] = MappingProxyType({
    "harness": "WATCHTOWER_TOKEN_HARNESS",
    "policy_enforcement": "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT",
    "mcp_gateway": "WATCHTOWER_TOKEN_MCP_GATEWAY",
    "tool_backend": "WATCHTOWER_TOKEN_TOOL_BACKEND",
    "oncall_engineer": "WATCHTOWER_TOKEN_ONCALL_ENGINEER",
    "approval_interface": "WATCHTOWER_TOKEN_APPROVAL_INTERFACE",
})

# Caller identity -> receivers it may call (identity_contract.md, "Allowed call edges").
# audit_service is the Layer 5 receiver. Which event types each caller may submit is enforced
# by the Audit Service itself (audit contract section 3.3), not here.
CALL_EDGES: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "harness": ("policy_enforcement",),
    "policy_enforcement": ("mcp_gateway", "approval_interface", "audit_service"),
    "mcp_gateway": ("tool_backend", "audit_service"),
    "tool_backend": ("audit_service",),
    "oncall_engineer": ("approval_interface",),
    "approval_interface": ("audit_service",),
})

# anonymous_test is produced ONLY by identity-disabled test mode at a receiver (Inbound.identify).
# It is never a configured identity: it has no token and no call edge. Checked at import time so
# a future edit cannot make it both anonymous and authorized.
if ANONYMOUS_TEST_IDENTITY in TOKEN_ENV or ANONYMOUS_TEST_IDENTITY in CALL_EDGES or any(
        ANONYMOUS_TEST_IDENTITY in receivers for receivers in CALL_EDGES.values()):
    raise RuntimeError("anonymous_test must not be a configured identity")

# Toggles this build actually implements. tool_policy is in scope only for policy_enforcement;
# audit is in scope only for audit_service (scope is enforced by load_service_toggles).
# Any other disabled layer is refused at startup.
IMPLEMENTED_TOGGLES = frozenset({LayerId.IDENTITY, LayerId.TOOL_POLICY, LayerId.AUDIT, LayerId.OUTPUT_REDACTION})


class IdentityConfigError(RuntimeError):
    pass


def load_token(identity: str, env: Mapping[str, str]) -> str:
    if identity not in TOKEN_ENV:
        raise IdentityConfigError(f"unknown identity '{identity}'")
    name = TOKEN_ENV[identity]
    token = env.get(name, "")
    if not TOKEN_RE.fullmatch(token):
        raise IdentityConfigError(
            f"{name} is missing or is not 64 lowercase hex characters. "
            "Generate values with: python -m watchtower.identity generate"
        )
    return token


def callers_of(receiver: str) -> tuple[str, ...]:
    return tuple(caller for caller, receivers in CALL_EDGES.items() if receiver in receivers)


@dataclass(frozen=True)
class Inbound:
    """Receiver-side Layer 1 check. ``disabled`` is the scoped identity toggle (test mode only)."""

    receiver: str
    table: Mapping[str, str]
    disabled: bool = False

    def identify(self, authorization: str | None) -> str | None:
        """Return the caller identity, ANONYMOUS_TEST_IDENTITY when disabled, or None to reject."""
        if self.disabled:
            return ANONYMOUS_TEST_IDENTITY
        if not authorization or not authorization.startswith(BEARER_PREFIX):
            return None
        presented = authorization[len(BEARER_PREFIX):].encode("utf-8")
        found: str | None = None
        # Compare against every entry so the loop time does not reveal which token matched.
        for token, identity in self.table.items():
            if hmac.compare_digest(presented, token.encode("ascii")) and found is None:
                found = identity
        return found


def build_inbound(receiver: str, env: Mapping[str, str], identity_disabled: bool) -> tuple[Inbound, str | None]:
    """Return (inbound check, outbound token or None) for one receiver."""
    callers = () if identity_disabled else callers_of(receiver)
    table: dict[str, str] = {}
    loaded: list[str] = []
    for caller in callers:
        token = load_token(caller, env)
        table[token] = caller
        loaded.append(token)
    outbound = None
    if receiver in CALL_EDGES:  # this service makes outbound calls, so it needs its own token
        outbound = load_token(receiver, env)
        loaded.append(outbound)
    if len(set(loaded)) != len(loaded):
        raise IdentityConfigError("identity tokens must be pairwise distinct")
    return Inbound(receiver, MappingProxyType(table), identity_disabled), outbound


def load_receiver_auth(service: str, env: Mapping[str, str]) -> tuple[Inbound, str | None]:
    """Full startup load for a protected service: toggles, then tokens. Raises IdentityConfigError."""
    try:
        toggles = load_service_toggles(service, env)
    except ToggleConfigError as err:
        raise IdentityConfigError(str(err)) from err
    unimplemented = toggles.disabled_layers - IMPLEMENTED_TOGGLES
    if unimplemented:
        names = ", ".join(sorted(layer.value for layer in unimplemented))
        raise IdentityConfigError(
            f"{service}: toggle(s) {names} are disabled, but this build does not implement them; "
            "refusing to start (fail closed)."
        )
    return build_inbound(service, env, identity_disabled=LayerId.IDENTITY in toggles.disabled_layers)
