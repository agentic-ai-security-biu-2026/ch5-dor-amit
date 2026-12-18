"""Audit event envelopes emitted by approval_interface (audit contract sections 2.2 and 3).

Only the three approval event types in the contract catalog (section 3.2) are produced here:
  approval_decision_recorded  (actor oncall_engineer, asserted_human_approver)
  approval_consume_attempted  (failed consume; actor policy_enforcement, delegated_caller)
  approval_consumed           (successful consume; actor policy_enforcement, delegated_caller)

build_event() validates the envelope locally against the contract's regexes before it is sent, so a
bad envelope fails here instead of at the Audit Service. The Audit Service re-validates everything.
"""
from __future__ import annotations

import re
import secrets

SCHEMA_VERSION = "1.0.0"
SOURCE = "approval_interface"

EVENT_TYPES = frozenset({"approval_decision_recorded", "approval_consume_attempted", "approval_consumed"})
SEVERITIES = frozenset({"info", "warning", "high", "critical"})
DECISIONS = frozenset({"allow", "deny", "approved", "denied", "consumed", "executed", "failed",
                       "unknown", "rejected", "observed"})
PROVENANCES = frozenset({"service_self", "delegated_caller", "asserted_human_approver",
                         "unauthenticated_caller", "isolated_test_anonymous"})

_TOKEN_RE = re.compile(r"^[a-z0-9_.-]{1,64}$")          # actor, action, reason_code
_CORR_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")         # correlation_id
_EVENT_ID_RE = re.compile(r"^evt-[0-9a-f]{32}$")
_INCIDENT_RE = re.compile(r"^inc-[0-9a-f]{12,64}$")
_APPROVAL_RE = re.compile(r"^apr-[0-9a-f]{32}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_META_KEY_RE = re.compile(r"^[a-z0-9_]{1,48}$")
_META_MAX_KEYS = 16
_META_STR_MAX = 256
_SENSITIVE_KEY_PARTS = ("authorization", "token", "secret", "password", "api_key", "private_key")


class EventError(ValueError):
    """The envelope does not satisfy the audit contract. Raised before anything is sent."""


def new_event_id() -> str:
    return "evt-" + secrets.token_hex(16)


def build_event(*, event_type: str, severity: str, incident_id: str, actor: str,
                actor_provenance: str, action: str, decision: str, reason_code: str,
                correlation_id: str, occurred_at_utc: str, metadata: dict,
                event_id: str | None = None) -> dict:
    event = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id or new_event_id(),
        "event_type": event_type,
        "severity": severity,
        "incident_id": incident_id,
        "source": SOURCE,
        "actor": actor,
        "actor_provenance": actor_provenance,
        "action": action,
        "decision": decision,
        "reason_code": reason_code,
        "correlation_id": correlation_id,
        "occurred_at_utc": occurred_at_utc,
        "metadata": dict(metadata),
    }
    validate_event(event)
    return event


def validate_event(event: dict) -> None:
    """Producer-side check of audit contract section 2.2. Raises EventError on any violation."""
    required = {"schema_version", "event_id", "event_type", "severity", "incident_id", "source", "actor",
                "actor_provenance", "action", "decision", "reason_code", "correlation_id",
                "occurred_at_utc", "metadata"}
    if set(event) != required:
        raise EventError(f"event fields must be exactly {sorted(required)}")
    if event["schema_version"] != SCHEMA_VERSION:
        raise EventError("schema_version must be 1.0.0")
    if not _EVENT_ID_RE.match(event["event_id"]):
        raise EventError("event_id must be evt-<32 lowercase hex>")
    if event["event_type"] not in EVENT_TYPES:
        raise EventError("event_type is not an approval_interface catalog type")
    if event["severity"] not in SEVERITIES:
        raise EventError("severity is not in the contract enum")
    if event["incident_id"] is not None and not _INCIDENT_RE.match(event["incident_id"]):
        raise EventError("incident_id must be inc-<12-64 hex>")
    if event["source"] != SOURCE:
        raise EventError("source must be approval_interface")
    for name in ("actor", "action", "reason_code"):
        if not isinstance(event[name], str) or not _TOKEN_RE.match(event[name]):
            raise EventError(f"{name} does not match ^[a-z0-9_.-]{{1,64}}$")
    if event["actor_provenance"] not in PROVENANCES:
        raise EventError("actor_provenance is not in the contract enum")
    if event["decision"] not in DECISIONS:
        raise EventError("decision is not in the contract enum")
    corr = event["correlation_id"]
    if corr is not None and not (isinstance(corr, str) and _CORR_RE.match(corr)):
        raise EventError("correlation_id is malformed")
    occurred = event["occurred_at_utc"]
    if occurred is not None and not (isinstance(occurred, str) and _UTC_RE.match(occurred)):
        raise EventError("occurred_at_utc must be a UTC timestamp or null")
    _check_provenance_rules(event)
    _check_metadata(event["metadata"])


def _check_provenance_rules(event: dict) -> None:
    # Audit contract section 3.1 (the approval-side subset this build can produce).
    prov, event_type, actor = event["actor_provenance"], event["event_type"], event["actor"]
    if prov == "asserted_human_approver":
        if event_type != "approval_decision_recorded" or actor != "oncall_engineer":
            raise EventError("asserted_human_approver only for approval_decision_recorded by oncall_engineer")
        if not (isinstance(event["correlation_id"], str) and _APPROVAL_RE.match(event["correlation_id"])):
            raise EventError("asserted_human_approver needs an apr- correlation_id")
    elif prov == "delegated_caller":
        if actor == SOURCE or actor == "":
            raise EventError("delegated_caller actor must be a distinct known identity")
        if actor != "policy_enforcement":
            raise EventError("approval_interface only reports policy_enforcement as delegated_caller")
    else:
        raise EventError("approval_interface emits only asserted_human_approver or delegated_caller")


def _check_metadata(metadata: object) -> None:
    if not isinstance(metadata, dict) or len(metadata) > _META_MAX_KEYS:
        raise EventError(f"metadata must be an object with at most {_META_MAX_KEYS} keys")
    for key, value in metadata.items():
        if not _META_KEY_RE.match(key):
            raise EventError("metadata key does not match ^[a-z0-9_]{1,48}$")
        if any(part in key for part in _SENSITIVE_KEY_PARTS):
            raise EventError("metadata key name is sensitive")
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, int):
            continue
        if isinstance(value, float):
            raise EventError("metadata floats are not used by approval events")
        if isinstance(value, str):
            if len(value) > _META_STR_MAX:
                raise EventError("metadata string too long")
            continue
        raise EventError("metadata values must be scalar")
