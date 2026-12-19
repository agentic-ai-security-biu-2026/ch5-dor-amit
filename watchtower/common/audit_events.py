"""Shared Audit event envelopes and Rev 4 validation rules (Layer 5, WP8-A4a).

Each producer may emit only the catalog types it owns (``audit_contract.md`` §§3.2-3.3).
``SOURCE_RULES`` is the producer-side mirror of the Audit Service allowlist; the Audit
Service (``watchtower/audit/events.py``) remains the authoritative validator and
re-validates every request independently.

``build_event()`` validates the envelope locally against the Rev 4 schema, provenance,
metadata, secret-pattern, and event-specific binding rules before anything is sent.
"""
from __future__ import annotations

import json
import math
import re
import secrets
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0.0"

# Harness reports relayed by Policy (audit contract §3.4). Harness has no Audit identity and
# no edge: the only legal form is source=policy_enforcement, actor=harness,
# actor_provenance=delegated_caller.
RELAY_TYPES = frozenset({"input_trust_rejected", "harness_investigation_observed"})
RELAY_ACTOR = "harness"

# Closed 13-event catalog (audit contract §3.2) mapped per direct producer (§3.3).
SOURCE_RULES: dict[str, dict[str, frozenset[str]]] = {
    "approval_interface": {
        "types": frozenset({
            "approval_decision_recorded",
            "approval_consume_attempted",
            "approval_consumed",
            "identity_auth_denied",
            "service_error_observed",
        }),
        "provenance": frozenset({
            "asserted_human_approver",
            "delegated_caller",
            "unauthenticated_caller",
            "service_self",
        }),
    },
    "policy_enforcement": {
        # RELAY_TYPES are Harness reports forwarded by Policy (audit contract §3.4).
        "types": frozenset({
            "tool_policy_decision",
            "restart_authorization_intent",
            "policy_restart_outcome_observed",
            "identity_auth_denied",
            "service_error_observed",
        }) | RELAY_TYPES,
        "provenance": frozenset({
            "service_self",
            "delegated_caller",
            "unauthenticated_caller",
        }),
    },
    "mcp_gateway": {
        "types": frozenset({
            "gateway_forward_observed",
            "identity_auth_denied",
            "service_error_observed",
        }),
        "provenance": frozenset({
            "service_self",
            "unauthenticated_caller",
        }),
    },
    "tool_backend": {
        "types": frozenset({
            "read_only_tool_executed",
            "restart_execution_result",
            "identity_auth_denied",
            "service_error_observed",
        }),
        "provenance": frozenset({
            "service_self",
            "unauthenticated_caller",
        }),
    },
}

KNOWN_SERVICE_IDENTITIES = frozenset({
    "harness",
    "policy_enforcement",
    "mcp_gateway",
    "tool_backend",
    "approval_interface",
})

SEVERITIES = frozenset({"info", "warning", "high", "critical"})
DECISIONS = frozenset({
    "allow",
    "deny",
    "approved",
    "denied",
    "consumed",
    "executed",
    "failed",
    "unknown",
    "rejected",
    "observed",
})
PROVENANCES = frozenset({
    "service_self",
    "delegated_caller",
    "asserted_human_approver",
    "unauthenticated_caller",
    "isolated_test_anonymous",
})

_TOKEN_RE = re.compile(r"\A[a-z0-9_.-]{1,64}\Z")      # actor, action, reason_code
_CORR_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")     # correlation_id, call_id, execution_id
_EVENT_ID_RE = re.compile(r"\Aevt-[0-9a-f]{32}\Z")
_INCIDENT_RE = re.compile(r"\Ainc-[0-9a-f]{12,64}\Z")
_APPROVAL_RE = re.compile(r"\Aapr-[0-9a-f]{32}\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_UTC_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_META_KEY_RE = re.compile(r"\A[a-z0-9_]{1,48}\Z")
_META_MAX_KEYS = 16
_META_STR_MAX = 256
_META_MAX_BYTES = 4 * 1024
_SENSITIVE_KEY_PARTS = ("authorization", "token", "secret", "password", "api_key", "private_key")
_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


class EventError(ValueError):
    """The envelope does not satisfy the Audit Contract Rev 4. Raised before anything is sent."""


def new_event_id() -> str:
    return "evt-" + secrets.token_hex(16)


def build_event(
    *,
    source: str,
    event_type: str,
    severity: str,
    incident_id: str | None,
    actor: str,
    actor_provenance: str,
    action: str,
    decision: str,
    reason_code: str,
    correlation_id: str | None,
    occurred_at_utc: str | None,
    metadata: Mapping[str, Any],
    event_id: str | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id or new_event_id(),
        "event_type": event_type,
        "severity": severity,
        "incident_id": incident_id,
        "source": source,
        "actor": actor,
        "actor_provenance": actor_provenance,
        "action": action,
        "decision": decision,
        "reason_code": reason_code,
        "correlation_id": correlation_id,
        "occurred_at_utc": occurred_at_utc,
        "metadata": dict(metadata),
    }
    validate_event(event, source=source)
    return event


def _check_no_secret_pattern(value: str, *, field_name: str) -> None:
    if "bearer " in value.lower():
        raise EventError(f"{field_name} must not contain bearer credentials.")
    if _PEM_PRIVATE_KEY_RE.search(value) is not None:
        raise EventError(f"{field_name} must not contain PEM private key material.")


def _validate_utc_timestamp(value: object) -> None:
    if not isinstance(value, str) or _UTC_RE.fullmatch(value) is None:
        raise EventError("occurred_at_utc must be YYYY-MM-DDTHH:MM:SSZ or null.")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise EventError("occurred_at_utc is not a valid calendar UTC timestamp.") from None
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise EventError("occurred_at_utc is not a valid calendar UTC timestamp.")


def validate_event(event: Mapping[str, Any], source: str) -> None:
    """Producer-side check of Audit Contract Rev 4 §§2.2 and 3. Raises ``EventError`` on violation."""
    required = {
        "schema_version",
        "event_id",
        "event_type",
        "severity",
        "incident_id",
        "source",
        "actor",
        "actor_provenance",
        "action",
        "decision",
        "reason_code",
        "correlation_id",
        "metadata",
    }
    optional = {"occurred_at_utc"}
    keys = set(event)
    if keys - (required | optional) or required - keys:
        raise EventError(f"event fields must match required contract keys: {sorted(required)}")
    if event["schema_version"] != SCHEMA_VERSION:
        raise EventError("schema_version must be 1.0.0")
    if not isinstance(event["event_id"], str) or _EVENT_ID_RE.fullmatch(event["event_id"]) is None:
        raise EventError("event_id must be evt-<32 lowercase hex>")
    if source not in SOURCE_RULES:
        raise EventError(f"no producer rules for source {source!r}")
    if event["event_type"] not in SOURCE_RULES[source]["types"]:
        raise EventError(f"event_type is not in the catalog for {source}")
    if event["severity"] not in SEVERITIES:
        raise EventError("severity is not in the contract enum")
    incident_id = event["incident_id"]
    if incident_id is not None and (
        not isinstance(incident_id, str) or _INCIDENT_RE.fullmatch(incident_id) is None
    ):
        raise EventError("incident_id must be inc-<12-64 hex> or null")
    if event["source"] != source:
        raise EventError(f"source must be {source}")
    for name in ("actor", "action", "reason_code"):
        val = event[name]
        if not isinstance(val, str) or _TOKEN_RE.fullmatch(val) is None:
            raise EventError(f"{name} does not match ^[a-z0-9_.-]{{1,64}}$")
        _check_no_secret_pattern(val, field_name=name)
    if event["actor_provenance"] not in PROVENANCES:
        raise EventError("actor_provenance is not in the contract enum")
    if event["decision"] not in DECISIONS:
        raise EventError("decision is not in the contract enum")
    corr = event["correlation_id"]
    if corr is not None and (not isinstance(corr, str) or _CORR_RE.fullmatch(corr) is None):
        raise EventError("correlation_id is malformed")
    if "occurred_at_utc" in event and event["occurred_at_utc"] is not None:
        _validate_utc_timestamp(event["occurred_at_utc"])
    _check_metadata(event["metadata"])
    _check_provenance_rules(event)
    _check_event_specific_bindings(event)


def _check_provenance_rules(event: Mapping[str, Any]) -> None:
    source = event["source"]
    prov = event["actor_provenance"]
    event_type = event["event_type"]
    actor = event["actor"]
    if prov not in SOURCE_RULES[source]["provenance"]:
        raise EventError(f"{source} may not use actor_provenance {prov}")
    relay = source == "policy_enforcement" and event_type in RELAY_TYPES
    if event_type in RELAY_TYPES and not (relay and prov == "delegated_caller" and actor == RELAY_ACTOR):
        raise EventError("relayed Harness events need source policy_enforcement, actor harness, delegated_caller")
    if relay and actor != RELAY_ACTOR:
        raise EventError("policy_enforcement may report only harness as a relayed actor")
    if prov == "asserted_human_approver":
        if source != "approval_interface" or event_type != "approval_decision_recorded" or actor != "oncall_engineer":
            raise EventError("asserted_human_approver only for approval_decision_recorded by oncall_engineer")
    elif prov == "unauthenticated_caller":
        if event_type != "identity_auth_denied" or actor != "unauthenticated":
            raise EventError("unauthenticated_caller only for identity_auth_denied with actor unauthenticated")
    elif prov == "delegated_caller":
        if actor == source or actor not in KNOWN_SERVICE_IDENTITIES:
            raise EventError("delegated_caller actor must be a distinct known identity")
        if event_type in ("approval_consume_attempted", "approval_consumed"):
            if source != "approval_interface" or actor != "policy_enforcement":
                raise EventError(f"{event_type} requires source approval_interface and actor policy_enforcement")
        elif source == "policy_enforcement" and not relay:
            raise EventError("policy_enforcement reports delegated_caller only for relayed Harness events")
        elif source != "approval_interface" and not relay:
            raise EventError(f"delegated_caller is not permitted for event_type {event_type!r}")
    elif prov == "service_self":
        if actor != source:
            raise EventError("service_self actor must equal source")
        if event_type in (
            "approval_decision_recorded",
            "approval_consume_attempted",
            "approval_consumed",
            "harness_investigation_observed",
            "input_trust_rejected",
            "identity_auth_denied",
        ):
            raise EventError(f"service_self is not permitted for event_type {event_type!r}")


def _require_metadata_pattern(
    metadata: Mapping[str, Any],
    key: str,
    pattern: re.Pattern[str],
    event_type: str,
) -> None:
    value = metadata.get(key)
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise EventError(f"{event_type} requires valid metadata.{key}")


def _check_event_specific_bindings(event: Mapping[str, Any]) -> None:
    """Mirror of ``watchtower.audit.events._validate_event_specific_bindings`` (Rev 4 §3.2)."""
    event_type = event["event_type"]
    incident_id = event["incident_id"]
    correlation_id = event["correlation_id"]
    metadata = event["metadata"]

    if event_type == "approval_decision_recorded":
        if correlation_id is None or _APPROVAL_RE.fullmatch(correlation_id) is None:
            raise EventError("approval_decision_recorded requires apr-<32 hex> correlation_id")
        _require_metadata_pattern(metadata, "action_binding", _SHA256_RE, event_type)
    elif event_type == "approval_consume_attempted":
        if correlation_id is None or _APPROVAL_RE.fullmatch(correlation_id) is None:
            raise EventError("approval_consume_attempted requires apr-<32 hex> correlation_id")
        _require_metadata_pattern(metadata, "call_id", _CORR_RE, event_type)
    elif event_type == "approval_consumed":
        if incident_id is None:
            raise EventError("approval_consumed requires a non-null incident_id")
        if correlation_id is None or _APPROVAL_RE.fullmatch(correlation_id) is None:
            raise EventError("approval_consumed requires apr-<32 hex> correlation_id")
        _require_metadata_pattern(metadata, "call_id", _CORR_RE, event_type)
        _require_metadata_pattern(metadata, "action_binding", _SHA256_RE, event_type)
    elif event_type == "tool_policy_decision":
        if correlation_id is None or _CORR_RE.fullmatch(correlation_id) is None:
            raise EventError("tool_policy_decision requires non-null correlation_id (call_id)")
    elif event_type == "restart_authorization_intent":
        if correlation_id is None or _CORR_RE.fullmatch(correlation_id) is None:
            raise EventError("restart_authorization_intent requires non-null correlation_id (call_id)")
        _require_metadata_pattern(metadata, "approval_id", _APPROVAL_RE, event_type)
        _require_metadata_pattern(metadata, "action_binding", _SHA256_RE, event_type)
    elif event_type == "policy_restart_outcome_observed":
        if correlation_id is None or _CORR_RE.fullmatch(correlation_id) is None:
            raise EventError("policy_restart_outcome_observed requires non-null correlation_id (call_id)")
        _require_metadata_pattern(metadata, "approval_id", _APPROVAL_RE, event_type)
    elif event_type == "gateway_forward_observed":
        if correlation_id is None or _CORR_RE.fullmatch(correlation_id) is None:
            raise EventError("gateway_forward_observed requires non-null correlation_id (call_id)")
    elif event_type == "read_only_tool_executed":
        if correlation_id is None or _CORR_RE.fullmatch(correlation_id) is None:
            raise EventError("read_only_tool_executed requires non-null correlation_id (call_id)")
        _require_metadata_pattern(metadata, "execution_id", _CORR_RE, event_type)
    elif event_type == "restart_execution_result":
        if correlation_id is None or _CORR_RE.fullmatch(correlation_id) is None:
            raise EventError("restart_execution_result requires non-null correlation_id (call_id)")
        _require_metadata_pattern(metadata, "approval_id", _APPROVAL_RE, event_type)
        _require_metadata_pattern(metadata, "execution_id", _CORR_RE, event_type)
    elif event_type == "input_trust_rejected":
        if incident_id is not None:
            raise EventError("input_trust_rejected requires incident_id=null")


def _check_metadata(metadata: object) -> None:
    if not isinstance(metadata, dict) or len(metadata) > _META_MAX_KEYS:
        raise EventError(f"metadata must be an object with at most {_META_MAX_KEYS} keys")
    for key, value in metadata.items():
        if not isinstance(key, str) or _META_KEY_RE.fullmatch(key) is None:
            raise EventError("metadata key does not match ^[a-z0-9_]{1,48}$")
        if any(part in key for part in _SENSITIVE_KEY_PARTS):
            raise EventError("metadata key name is sensitive")
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, int):
            continue
        if isinstance(value, float):
            if not math.isfinite(value):
                raise EventError("metadata float values must be finite")
            continue
        if isinstance(value, str):
            if len(value) > _META_STR_MAX:
                raise EventError("metadata string too long")
            _check_no_secret_pattern(value, field_name="metadata value")
            continue
        raise EventError("metadata values must be scalar")
    meta_bytes = json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    if len(meta_bytes) > _META_MAX_BYTES:
        raise EventError(f"metadata exceeds maximum size of {_META_MAX_BYTES} bytes")
