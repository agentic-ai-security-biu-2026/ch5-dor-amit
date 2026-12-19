"""Audit event envelopes emitted by approval_interface (audit contract sections 2.2 and 3).

Each producer may emit only the catalog types it owns (audit contract 3.2, 3.3). SOURCE_RULES is
the producer-side mirror of that allowlist. The Audit Service enforces the same rule on its side.

build_event() validates the envelope locally against the contract's regexes before it is sent, so a
bad envelope fails here instead of at the Audit Service. The Audit Service re-validates everything.
"""
from __future__ import annotations

import re
import secrets

SCHEMA_VERSION = "1.0.0"

# Producer -> catalog types it may emit, and the provenance it may use (audit contract 3.1-3.3).
# Harness reports relayed by Policy (audit contract 3.4). Harness has no Audit identity and no edge: the only
# legal form is source=policy_enforcement, actor=harness, actor_provenance=delegated_caller.
RELAY_TYPES = frozenset({"input_trust_rejected", "harness_investigation_observed"})
RELAY_ACTOR = "harness"

SOURCE_RULES = {
    "approval_interface": {
        "types": frozenset({"approval_decision_recorded", "approval_consume_attempted", "approval_consumed"}),
        "provenance": frozenset({"asserted_human_approver", "delegated_caller"}),
    },
    "policy_enforcement": {
        # RELAY_TYPES are Harness reports that Policy forwards (audit contract 3.4). Policy's own types are service_self.
        "types": frozenset({"restart_authorization_intent", "policy_restart_outcome_observed",
                            "tool_policy_decision"}) | RELAY_TYPES,
        "provenance": frozenset({"service_self", "delegated_caller"}),
    },
}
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


def build_event(*, source: str, event_type: str, severity: str, incident_id: str, actor: str,
                actor_provenance: str, action: str, decision: str, reason_code: str,
                correlation_id: str, occurred_at_utc: str, metadata: dict,
                event_id: str | None = None) -> dict:
    event = {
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


def validate_event(event: dict, source: str) -> None:
    """Producer-side check of audit contract section 2.2 for one producer. Raises EventError on any violation."""
    required = {"schema_version", "event_id", "event_type", "severity", "incident_id", "source", "actor",
                "actor_provenance", "action", "decision", "reason_code", "correlation_id",
                "occurred_at_utc", "metadata"}
    if set(event) != required:
        raise EventError(f"event fields must be exactly {sorted(required)}")
    if event["schema_version"] != SCHEMA_VERSION:
        raise EventError("schema_version must be 1.0.0")
    if not _EVENT_ID_RE.match(event["event_id"]):
        raise EventError("event_id must be evt-<32 lowercase hex>")
    if source not in SOURCE_RULES:
        raise EventError(f"no producer rules for source {source!r}")
    if event["event_type"] not in SOURCE_RULES[source]["types"]:
        raise EventError(f"event_type is not in the catalog for {source}")
    if event["severity"] not in SEVERITIES:
        raise EventError("severity is not in the contract enum")
    if event["incident_id"] is not None and not _INCIDENT_RE.fullmatch(event["incident_id"]):
        raise EventError("incident_id must be inc-<12-64 hex>")
    if event["source"] != source:
        raise EventError(f"source must be {source}")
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
    # Audit contract section 3.1 (the subset each producer in SOURCE_RULES may use).
    source = event["source"]
    prov, event_type, actor = event["actor_provenance"], event["event_type"], event["actor"]
    if prov not in SOURCE_RULES[source]["provenance"]:
        raise EventError(f"{source} may not use actor_provenance {prov}")
    relay = (source == "policy_enforcement" and event_type in RELAY_TYPES)
    if event_type in RELAY_TYPES and not (relay and prov == "delegated_caller" and actor == RELAY_ACTOR):
        raise EventError("relayed Harness events need source policy_enforcement, actor harness, delegated_caller")
    if relay and actor != RELAY_ACTOR:
        raise EventError("policy_enforcement may report only harness as a relayed actor")
    if prov == "asserted_human_approver":
        if event_type != "approval_decision_recorded" or actor != "oncall_engineer":
            raise EventError("asserted_human_approver only for approval_decision_recorded by oncall_engineer")
        if not (isinstance(event["correlation_id"], str) and _APPROVAL_RE.match(event["correlation_id"])):
            raise EventError("asserted_human_approver needs an apr- correlation_id")
    elif prov == "delegated_caller":
        if actor == source or actor == "":
            raise EventError("delegated_caller actor must be a distinct known identity")
        if source == "approval_interface" and actor != "policy_enforcement":
            raise EventError("approval_interface only reports policy_enforcement as delegated_caller")
        if source == "policy_enforcement" and not relay:
            raise EventError("policy_enforcement reports delegated_caller only for relayed Harness events")
    elif prov == "service_self":
        if actor != source:
            raise EventError("service_self actor must equal source")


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
