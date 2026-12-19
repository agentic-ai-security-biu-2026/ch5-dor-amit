"""Shared HTTP correlation headers and validators (WP8-A4d).

Policy Enforcement is the authoritative source of correlation context:
- Policy validates ``call_id`` and ``incident_id`` at ingress and attaches both
  headers when forwarding to MCP Gateway.
- MCP Gateway validates and forwards the exact unchanged header values to Tool Backend.
- Tool Backend validates both headers before executing any tool.
- Downstream services never fabricate or silently regenerate missing/malformed IDs.

The tool-call JSON schema (``{"tool": ..., "args": ...}``) is unchanged.
"""
from __future__ import annotations

import re
from collections.abc import Mapping

CALL_ID_HEADER = "X-Watchtower-Call-Id"
INCIDENT_ID_HEADER = "X-Watchtower-Incident-Id"

# Matches Policy's ID_RE and Audit's CORRELATION_ID_RE (ASCII-anchored, no trailing newline).
CORRELATION_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")

# Canonical internal incident_id pattern required by Audit Contract Rev 4 §2.2.
CANONICAL_AUDIT_INCIDENT_RE = re.compile(r"\Ainc-[0-9a-f]{12,64}\Z")


class CorrelationError(ValueError):
    """Missing or malformed correlation header (HTTP 400)."""


def validate_correlation_id(value: object, *, header_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise CorrelationError(f"missing required header {header_name}")
    if CORRELATION_ID_RE.fullmatch(value) is None:
        raise CorrelationError(f"malformed header {header_name}")
    return value


def _single_header(headers: Mapping[str, str], header_name: str) -> str | None:
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        values = get_all(header_name)
        if not values:
            return None
        if len(values) > 1:
            raise CorrelationError(f"duplicate header {header_name}")
        return values[0]
    return headers.get(header_name)


def extract_correlation_headers(headers: Mapping[str, str]) -> tuple[str, str]:
    """Extract and validate ``(call_id, incident_id)`` from inbound HTTP headers.

    Raises ``CorrelationError`` if either header is missing, empty, duplicated, or malformed.
    """
    call_id = validate_correlation_id(_single_header(headers, CALL_ID_HEADER), header_name=CALL_ID_HEADER)
    incident_id = validate_correlation_id(_single_header(headers, INCIDENT_ID_HEADER), header_name=INCIDENT_ID_HEADER)
    return call_id, incident_id


def correlation_headers(call_id: str, incident_id: str) -> dict[str, str]:
    """Build validated outbound correlation headers without mutating JSON payloads."""
    return {
        CALL_ID_HEADER: validate_correlation_id(call_id, header_name=CALL_ID_HEADER),
        INCIDENT_ID_HEADER: validate_correlation_id(incident_id, header_name=INCIDENT_ID_HEADER),
    }


def canonical_audit_incident_id(incident_id: str | None) -> str | None:
    """Return ``incident_id`` when canonical for Audit Rev 4 (``inc-<12-64 hex>``), else ``None``.

    Preserves Rev 4 Audit validation without weakening it for Wave 1 callers that pass
    non-canonical IDs (e.g., ``inc-1``) at Policy ingress.
    """
    if isinstance(incident_id, str) and CANONICAL_AUDIT_INCIDENT_RE.fullmatch(incident_id) is not None:
        return incident_id
    return None
