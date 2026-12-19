"""Audit domain models, strict JSON parsing, and Rev 4 validation (Layer 5, WP8-A1).

Implements ``watchtower/contracts/audit_contract.md`` (Revision 4) §§2-4 without
any HTTP or transport dependencies. Callers supply ``authenticated_source``
independently of the request payload; body ``source`` is never trusted on its own.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any

SCHEMA_VERSION = "1.0.0"
ANONYMOUS_TEST_IDENTITY = "anonymous_test"

MAX_RAW_EVENT_BYTES = 16 * 1024  # 16 KiB
MAX_METADATA_BYTES = 4 * 1024  # 4 KiB
MAX_METADATA_KEYS = 16
MAX_METADATA_STRING_LEN = 256

# Exact compiled validation patterns (ASCII-anchored via \Z or fullmatch).
EVENT_ID_RE = re.compile(r"\Aevt-[0-9a-f]{32}\Z")
ACK_ID_RE = re.compile(r"\Aack-[0-9a-f]{32}\Z")
INCIDENT_ID_RE = re.compile(r"\Ainc-[0-9a-f]{12,64}\Z")
APPROVAL_ID_RE = re.compile(r"\Aapr-[0-9a-f]{32}\Z")
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
ACTOR_ACTION_REASON_RE = re.compile(r"\A[a-z0-9_.-]{1,64}\Z")
CORRELATION_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
METADATA_KEY_RE = re.compile(r"\A[a-z0-9_]{1,48}\Z")
UTC_TIMESTAMP_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")

_SENSITIVE_KEY_PARTS = (
    "authorization",
    "token",
    "secret",
    "password",
    "api_key",
    "private_key",
)
_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

SEVERITIES: frozenset[str] = frozenset({"info", "warning", "high", "critical"})
DECISIONS: frozenset[str] = frozenset(
    {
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
    }
)
ACTOR_PROVENANCES: frozenset[str] = frozenset(
    {
        "service_self",
        "delegated_caller",
        "asserted_human_approver",
        "unauthenticated_caller",
        "isolated_test_anonymous",
    }
)

# Closed 13-event catalog (§3.2).
EVENT_TYPES: frozenset[str] = frozenset(
    {
        "approval_decision_recorded",
        "approval_consume_attempted",
        "approval_consumed",
        "tool_policy_decision",
        "restart_authorization_intent",
        "policy_restart_outcome_observed",
        "gateway_forward_observed",
        "read_only_tool_executed",
        "restart_execution_result",
        "harness_investigation_observed",
        "input_trust_rejected",
        "identity_auth_denied",
        "service_error_observed",
    }
)

# Direct producer allowlist (§3.3). Harness is explicitly NOT a direct producer.
PRODUCER_ALLOWLIST: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "approval_interface": frozenset(
            {
                "approval_decision_recorded",
                "approval_consume_attempted",
                "approval_consumed",
                "identity_auth_denied",
                "service_error_observed",
            }
        ),
        "policy_enforcement": frozenset(
            {
                "tool_policy_decision",
                "restart_authorization_intent",
                "policy_restart_outcome_observed",
                "harness_investigation_observed",
                "input_trust_rejected",
                "identity_auth_denied",
                "service_error_observed",
            }
        ),
        "mcp_gateway": frozenset(
            {
                "gateway_forward_observed",
                "identity_auth_denied",
                "service_error_observed",
            }
        ),
        "tool_backend": frozenset(
            {
                "read_only_tool_executed",
                "restart_execution_result",
                "identity_auth_denied",
                "service_error_observed",
            }
        ),
    }
)

KNOWN_SERVICE_IDENTITIES: frozenset[str] = frozenset(
    {
        "harness",
        "policy_enforcement",
        "mcp_gateway",
        "tool_backend",
        "approval_interface",
    }
)

REQUIRED_REQUEST_FIELDS: frozenset[str] = frozenset(
    {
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
)
OPTIONAL_REQUEST_FIELDS: frozenset[str] = frozenset({"occurred_at_utc"})
ALLOWED_REQUEST_FIELDS: frozenset[str] = REQUIRED_REQUEST_FIELDS | OPTIONAL_REQUEST_FIELDS


class AuditError(Exception):
    """Base error for Audit domain and storage failures (always carries a code)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class InvalidEventError(AuditError):
    """Request JSON, schema, provenance, or secret check failed (HTTP 400)."""

    def __init__(self, message: str) -> None:
        super().__init__("invalid_event", message)


class InvalidEventIdError(AuditError):
    """Path/lookup event_id syntax is invalid (HTTP 400)."""

    def __init__(self, message: str = "event_id must match ^evt-[0-9a-f]{32}$.") -> None:
        super().__init__("invalid_event_id", message)


class ProducerNotAuthorizedError(AuditError):
    """Caller identity or source/event_type allowlist rejected (HTTP 403)."""

    def __init__(self, message: str) -> None:
        super().__init__("producer_not_authorized", message)


class EventIdConflictError(AuditError):
    """event_id already committed with a different payload_sha256 (HTTP 409)."""

    def __init__(self, message: str = "event_id already committed with a different payload.") -> None:
        super().__init__("event_id_conflict", message)


class StorageUnavailableError(AuditError):
    """SQLite durability check, schema check, or transaction failed (HTTP 503)."""

    def __init__(self, message: str) -> None:
        super().__init__("storage_unavailable", message)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise InvalidEventError("JSON payload must not contain duplicate object keys.")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise InvalidEventError("JSON payload must not contain NaN or Infinity.")


def parse_strict_json_object(raw: bytes | str, *, max_bytes: int = MAX_RAW_EVENT_BYTES) -> dict[str, Any]:
    """Decode and strictly parse a bounded UTF-8 JSON object per Rev 4 §2.1."""
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise InvalidEventError(f"Request body exceeds maximum size of {max_bytes} bytes.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise InvalidEventError("Request body must be valid UTF-8.") from None
    elif isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError:
            raise InvalidEventError("Request body must not contain unpaired surrogates.") from None
        if len(encoded) > max_bytes:
            raise InvalidEventError(f"Request body exceeds maximum size of {max_bytes} bytes.")
        text = raw
    else:
        raise InvalidEventError("Request body must be UTF-8 JSON bytes or string.")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except InvalidEventError:
        raise
    except (ValueError, TypeError):
        raise InvalidEventError("Request body is not valid JSON.") from None

    if not isinstance(parsed, dict):
        raise InvalidEventError("Request body must be a JSON object.")
    return parsed


def canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    """Serialize per Audit Contract Rev 4 §2.1 (exact bytes hashed for payload_sha256)."""
    try:
        encoded = json.dumps(
            dict(obj),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        raise InvalidEventError("Payload cannot be serialized as canonical UTF-8 JSON.") from None
    return encoded


def compute_payload_sha256(canonical_bytes: bytes) -> str:
    """Return lowercase 64-hex SHA-256 digest of canonical request bytes."""
    return hashlib.sha256(canonical_bytes).hexdigest()


def validate_event_id(event_id: object) -> str:
    if not isinstance(event_id, str) or EVENT_ID_RE.fullmatch(event_id) is None:
        raise InvalidEventIdError()
    return event_id


def _validate_utc_timestamp(value: object, *, field_name: str) -> str:
    if not isinstance(value, str) or UTC_TIMESTAMP_RE.fullmatch(value) is None:
        raise InvalidEventError(f"{field_name} must be YYYY-MM-DDTHH:MM:SSZ or null.")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise InvalidEventError(f"{field_name} is not a valid calendar UTC timestamp.") from None
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise InvalidEventError(f"{field_name} is not a valid calendar UTC timestamp.")
    return value


def _check_no_secret_pattern(value: str, *, field_name: str) -> None:
    if "bearer " in value.lower():
        raise InvalidEventError(f"{field_name} must not contain bearer credentials.")
    if _PEM_PRIVATE_KEY_RE.search(value) is not None:
        raise InvalidEventError(f"{field_name} must not contain PEM private key material.")


def _validate_metadata(metadata: object) -> tuple[dict[str, Any], bytes]:
    if not isinstance(metadata, dict):
        raise InvalidEventError("metadata must be a JSON object.")
    if len(metadata) > MAX_METADATA_KEYS:
        raise InvalidEventError(f"metadata must contain at most {MAX_METADATA_KEYS} keys.")

    clean: dict[str, Any] = {}
    for key, value in metadata.items():
        if not isinstance(key, str) or METADATA_KEY_RE.fullmatch(key) is None:
            raise InvalidEventError("metadata keys must match ^[a-z0-9_]{1,48}$.")
        if any(part in key for part in _SENSITIVE_KEY_PARTS):
            raise InvalidEventError("metadata contains a forbidden sensitive key name.")
        if value is None or isinstance(value, bool):
            clean[key] = value
        elif isinstance(value, int):
            clean[key] = value
        elif isinstance(value, float):
            if not math.isfinite(value):
                raise InvalidEventError("metadata float values must be finite.")
            clean[key] = value
        elif isinstance(value, str):
            if len(value) > MAX_METADATA_STRING_LEN:
                raise InvalidEventError(
                    f"metadata string values must be at most {MAX_METADATA_STRING_LEN} characters."
                )
            _check_no_secret_pattern(value, field_name="metadata value")
            clean[key] = value
        else:
            raise InvalidEventError("metadata values must be scalar (string, number, bool, null).")

    meta_bytes = canonical_json_bytes(clean)
    if len(meta_bytes) > MAX_METADATA_BYTES:
        raise InvalidEventError(f"metadata exceeds maximum size of {MAX_METADATA_BYTES} bytes.")
    return clean, meta_bytes


def _extract_optional_str(metadata: Mapping[str, Any], key: str) -> str | None:
    value = metadata.get(key)
    return value if isinstance(value, str) else None


@dataclass(frozen=True)
class ValidatedAuditEvent:
    """Validated Event Submission Request bound to an independently authenticated caller."""

    schema_version: str
    event_id: str
    event_type: str
    severity: str
    incident_id: str | None
    source: str
    authenticated_source: str
    actor: str
    actor_provenance: str
    action: str
    decision: str
    reason_code: str
    correlation_id: str | None
    occurred_at_utc: str | None
    metadata_json: str
    canonical_bytes: bytes
    payload_sha256: str
    # Non-secret receipt binding summary (Rev 4 §2.5 / §4.2).
    approval_id: str | None
    call_id: str | None
    action_binding: str | None


@dataclass(frozen=True)
class DurableAck:
    """Server receipt returned only after COMMIT succeeds (Rev 4 §2.4)."""

    ack_id: str
    event_id: str
    payload_sha256: str
    persisted_at_utc: str
    idempotent_replay: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "durable_ack": True,
            "status": "durably_persisted",
            "ack_id": self.ack_id,
            "event_id": self.event_id,
            "payload_sha256": self.payload_sha256,
            "persisted_at_utc": self.persisted_at_utc,
            "idempotent_replay": self.idempotent_replay,
        }


@dataclass(frozen=True)
class AuditReceipt:
    """Minimal read-only receipt for Policy ACK #2 verification (Rev 4 §2.5 / §4.2)."""

    event_id: str
    ack_id: str
    payload_sha256: str
    persisted_at_utc: str
    event_type: str
    authenticated_source: str
    incident_id: str | None
    correlation_id: str | None
    approval_id: str | None
    call_id: str | None
    action_binding: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "durable_ack": True,
            "status": "durably_persisted",
            "event_id": self.event_id,
            "ack_id": self.ack_id,
            "payload_sha256": self.payload_sha256,
            "persisted_at_utc": self.persisted_at_utc,
            "event_type": self.event_type,
            "authenticated_source": self.authenticated_source,
            "incident_id": self.incident_id,
            "correlation_id": self.correlation_id,
            "approval_id": self.approval_id,
            "call_id": self.call_id,
            "action_binding": self.action_binding,
        }


def _require_metadata_pattern(
    metadata: Mapping[str, Any],
    key: str,
    pattern: re.Pattern[str],
    event_type: str,
) -> None:
    value = metadata.get(key)
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise InvalidEventError(f"{event_type} requires valid metadata.{key}.")


def _validate_event_specific_bindings(
    *,
    event_type: str,
    incident_id: str | None,
    correlation_id: str | None,
    metadata: Mapping[str, Any],
) -> None:
    """Enforce required correlation_id / metadata bindings from Audit Contract Rev 4 §3.2."""
    if event_type == "approval_decision_recorded":
        if correlation_id is None or APPROVAL_ID_RE.fullmatch(correlation_id) is None:
            raise InvalidEventError(
                "approval_decision_recorded requires correlation_id matching ^apr-[0-9a-f]{32}$."
            )
        _require_metadata_pattern(metadata, "action_binding", SHA256_HEX_RE, event_type)
    elif event_type == "approval_consume_attempted":
        if correlation_id is None or APPROVAL_ID_RE.fullmatch(correlation_id) is None:
            raise InvalidEventError(
                "approval_consume_attempted requires correlation_id matching ^apr-[0-9a-f]{32}$."
            )
        _require_metadata_pattern(metadata, "call_id", CORRELATION_ID_RE, event_type)
    elif event_type == "approval_consumed":
        if incident_id is None:
            raise InvalidEventError("approval_consumed requires a non-null incident_id.")
        if correlation_id is None or APPROVAL_ID_RE.fullmatch(correlation_id) is None:
            raise InvalidEventError(
                "approval_consumed requires correlation_id matching ^apr-[0-9a-f]{32}$."
            )
        _require_metadata_pattern(metadata, "call_id", CORRELATION_ID_RE, event_type)
        _require_metadata_pattern(metadata, "action_binding", SHA256_HEX_RE, event_type)
    elif event_type == "tool_policy_decision":
        if correlation_id is None or CORRELATION_ID_RE.fullmatch(correlation_id) is None:
            raise InvalidEventError("tool_policy_decision requires non-null correlation_id (call_id).")
    elif event_type == "restart_authorization_intent":
        if correlation_id is None or CORRELATION_ID_RE.fullmatch(correlation_id) is None:
            raise InvalidEventError(
                "restart_authorization_intent requires non-null correlation_id (call_id)."
            )
        _require_metadata_pattern(metadata, "approval_id", APPROVAL_ID_RE, event_type)
        _require_metadata_pattern(metadata, "action_binding", SHA256_HEX_RE, event_type)
    elif event_type == "policy_restart_outcome_observed":
        if correlation_id is None or CORRELATION_ID_RE.fullmatch(correlation_id) is None:
            raise InvalidEventError(
                "policy_restart_outcome_observed requires non-null correlation_id (call_id)."
            )
        _require_metadata_pattern(metadata, "approval_id", APPROVAL_ID_RE, event_type)
    elif event_type == "gateway_forward_observed":
        if correlation_id is None or CORRELATION_ID_RE.fullmatch(correlation_id) is None:
            raise InvalidEventError("gateway_forward_observed requires non-null correlation_id (call_id).")
    elif event_type == "read_only_tool_executed":
        if correlation_id is None or CORRELATION_ID_RE.fullmatch(correlation_id) is None:
            raise InvalidEventError("read_only_tool_executed requires non-null correlation_id (call_id).")
        _require_metadata_pattern(metadata, "execution_id", CORRELATION_ID_RE, event_type)
    elif event_type == "restart_execution_result":
        if correlation_id is None or CORRELATION_ID_RE.fullmatch(correlation_id) is None:
            raise InvalidEventError("restart_execution_result requires non-null correlation_id (call_id).")
        _require_metadata_pattern(metadata, "approval_id", APPROVAL_ID_RE, event_type)
        _require_metadata_pattern(metadata, "execution_id", CORRELATION_ID_RE, event_type)
    elif event_type == "input_trust_rejected":
        if incident_id is not None:
            raise InvalidEventError("input_trust_rejected requires incident_id=null.")


def _validate_authorization_and_provenance(
    *,
    authenticated_source: str,
    body_source: str,
    event_type: str,
    actor: str,
    actor_provenance: str,
    incident_id: str | None,
    correlation_id: str | None,
    metadata: Mapping[str, Any],
    identity_disabled_test_mode: bool,
) -> None:
    if body_source != authenticated_source:
        raise ProducerNotAuthorizedError("Request source does not match authenticated caller identity.")

    if actor_provenance == "isolated_test_anonymous":
        if not identity_disabled_test_mode or authenticated_source != ANONYMOUS_TEST_IDENTITY:
            raise ProducerNotAuthorizedError(
                "isolated_test_anonymous is permitted only when Layer 1 is disabled in isolated test mode."
            )
        # F4: still enforce event-specific correlation_id / metadata bindings.
        _validate_event_specific_bindings(
            event_type=event_type,
            incident_id=incident_id,
            correlation_id=correlation_id,
            metadata=metadata,
        )
        return

    if authenticated_source == ANONYMOUS_TEST_IDENTITY:
        if not identity_disabled_test_mode:
            raise ProducerNotAuthorizedError("anonymous_test is not authorized when Layer 1 is active.")
        raise InvalidEventError("anonymous_test must use actor_provenance='isolated_test_anonymous'.")

    allowed_types = PRODUCER_ALLOWLIST.get(authenticated_source)
    if allowed_types is None or event_type not in allowed_types:
        raise ProducerNotAuthorizedError(
            "Authenticated caller is not authorized to emit this event_type."
        )

    if actor_provenance == "asserted_human_approver":
        if (
            authenticated_source != "approval_interface"
            or event_type != "approval_decision_recorded"
            or actor != "oncall_engineer"
        ):
            raise InvalidEventError(
                "asserted_human_approver is allowed only for approval_interface approval_decision_recorded by oncall_engineer."
            )
    elif actor_provenance == "unauthenticated_caller":
        if event_type != "identity_auth_denied" or actor != "unauthenticated":
            raise InvalidEventError(
                "unauthenticated_caller is allowed only for identity_auth_denied with actor='unauthenticated'."
            )
    elif actor_provenance == "delegated_caller":
        if actor == authenticated_source or actor not in KNOWN_SERVICE_IDENTITIES:
            raise InvalidEventError("delegated_caller actor must be a distinct known service identity.")
        if event_type in ("approval_consume_attempted", "approval_consumed"):
            if authenticated_source != "approval_interface" or actor != "policy_enforcement":
                raise InvalidEventError(
                    f"{event_type} requires source='approval_interface' and actor='policy_enforcement'."
                )
        elif event_type in ("harness_investigation_observed", "input_trust_rejected"):
            if authenticated_source != "policy_enforcement" or actor != "harness":
                raise InvalidEventError(
                    f"{event_type} requires source='policy_enforcement' and actor='harness'."
                )
        else:
            raise InvalidEventError(f"delegated_caller is not permitted for event_type '{event_type}'.")
    elif actor_provenance == "service_self":
        if actor != authenticated_source:
            raise InvalidEventError("service_self requires actor to equal source.")
        if event_type in (
            "approval_decision_recorded",
            "approval_consume_attempted",
            "approval_consumed",
            "harness_investigation_observed",
            "input_trust_rejected",
            "identity_auth_denied",
        ):
            raise InvalidEventError(f"service_self is not permitted for event_type '{event_type}'.")

    _validate_event_specific_bindings(
        event_type=event_type,
        incident_id=incident_id,
        correlation_id=correlation_id,
        metadata=metadata,
    )


def _extract_receipt_bindings(
    event_type: str,
    correlation_id: str | None,
    metadata: Mapping[str, Any],
) -> tuple[str | None, str | None, str | None]:
    approval_id: str | None = None
    call_id: str | None = None
    action_binding: str | None = None

    if correlation_id is not None and APPROVAL_ID_RE.fullmatch(correlation_id):
        approval_id = correlation_id
    else:
        meta_apr = _extract_optional_str(metadata, "approval_id")
        if meta_apr is not None and APPROVAL_ID_RE.fullmatch(meta_apr):
            approval_id = meta_apr

    meta_call = _extract_optional_str(metadata, "call_id")
    if meta_call is not None and CORRELATION_ID_RE.fullmatch(meta_call):
        call_id = meta_call
    elif event_type not in (
        "approval_decision_recorded",
        "approval_consume_attempted",
        "approval_consumed",
        "input_trust_rejected",
    ) and correlation_id is not None and APPROVAL_ID_RE.fullmatch(correlation_id) is None:
        call_id = correlation_id

    meta_binding = _extract_optional_str(metadata, "action_binding")
    if meta_binding is not None and SHA256_HEX_RE.fullmatch(meta_binding):
        action_binding = meta_binding

    return approval_id, call_id, action_binding


def validate_event_request(
    payload: Mapping[str, Any],
    *,
    authenticated_source: str,
    identity_disabled_test_mode: bool = False,
) -> ValidatedAuditEvent:
    """Validate an Event Submission Request dict against Audit Contract Rev 4."""
    if not isinstance(authenticated_source, str) or not authenticated_source:
        raise ProducerNotAuthorizedError("authenticated_source must be a non-empty string.")
    if not isinstance(payload, dict):
        raise InvalidEventError("Event payload must be a JSON object.")

    keys = set(payload)
    extra = keys - ALLOWED_REQUEST_FIELDS
    if extra:
        raise InvalidEventError("Event payload contains unknown top-level field(s).")
    missing = REQUIRED_REQUEST_FIELDS - keys
    if missing:
        raise InvalidEventError("Event payload is missing required field(s).")

    schema_version = payload["schema_version"]
    if not isinstance(schema_version, str) or schema_version != SCHEMA_VERSION:
        raise InvalidEventError(f"schema_version must equal '{SCHEMA_VERSION}'.")

    event_id = payload["event_id"]
    if not isinstance(event_id, str) or EVENT_ID_RE.fullmatch(event_id) is None:
        raise InvalidEventError("event_id must match ^evt-[0-9a-f]{32}$.")

    event_type = payload["event_type"]
    if not isinstance(event_type, str) or event_type not in EVENT_TYPES:
        raise InvalidEventError("event_type is not in the closed 13-event catalog.")

    severity = payload["severity"]
    if not isinstance(severity, str) or severity not in SEVERITIES:
        raise InvalidEventError("severity must be one of info, warning, high, critical.")

    incident_id = payload["incident_id"]
    if incident_id is not None and (
        not isinstance(incident_id, str) or INCIDENT_ID_RE.fullmatch(incident_id) is None
    ):
        raise InvalidEventError("incident_id must match ^inc-[0-9a-f]{12,64}$ or be null.")

    body_source = payload["source"]
    if not isinstance(body_source, str) or ACTOR_ACTION_REASON_RE.fullmatch(body_source) is None:
        raise InvalidEventError("source must match ^[a-z0-9_.-]{1,64}$.")

    actor = payload["actor"]
    if not isinstance(actor, str) or ACTOR_ACTION_REASON_RE.fullmatch(actor) is None:
        raise InvalidEventError("actor must match ^[a-z0-9_.-]{1,64}$.")

    actor_provenance = payload["actor_provenance"]
    if not isinstance(actor_provenance, str) or actor_provenance not in ACTOR_PROVENANCES:
        raise InvalidEventError("actor_provenance is not in the contract enum.")

    action = payload["action"]
    if not isinstance(action, str) or ACTOR_ACTION_REASON_RE.fullmatch(action) is None:
        raise InvalidEventError("action must match ^[a-z0-9_.-]{1,64}$.")

    decision = payload["decision"]
    if not isinstance(decision, str) or decision not in DECISIONS:
        raise InvalidEventError("decision is not in the contract enum.")

    reason_code = payload["reason_code"]
    if not isinstance(reason_code, str) or ACTOR_ACTION_REASON_RE.fullmatch(reason_code) is None:
        raise InvalidEventError("reason_code must match ^[a-z0-9_.-]{1,64}$.")

    correlation_id = payload["correlation_id"]
    if correlation_id is not None and (
        not isinstance(correlation_id, str) or CORRELATION_ID_RE.fullmatch(correlation_id) is None
    ):
        raise InvalidEventError("correlation_id must match ^[A-Za-z0-9_-]{1,64}$ or be null.")

    # Secret checks on top-level free-form token strings (defense in depth).
    for field_name, val in (
        ("actor", actor),
        ("action", action),
        ("reason_code", reason_code),
    ):
        _check_no_secret_pattern(val, field_name=field_name)

    has_occurred = "occurred_at_utc" in payload
    occurred_at_utc: str | None = None
    if has_occurred and payload["occurred_at_utc"] is not None:
        occurred_at_utc = _validate_utc_timestamp(
            payload["occurred_at_utc"], field_name="occurred_at_utc"
        )

    metadata, meta_bytes = _validate_metadata(payload["metadata"])

    _validate_authorization_and_provenance(
        authenticated_source=authenticated_source,
        body_source=body_source,
        event_type=event_type,
        actor=actor,
        actor_provenance=actor_provenance,
        incident_id=incident_id,
        correlation_id=correlation_id,
        metadata=metadata,
        identity_disabled_test_mode=identity_disabled_test_mode,
    )

    # Include occurred_at_utc in canonical hash only as sent (Rev 4 §2.2).
    canonical_request: dict[str, Any] = {
        "schema_version": schema_version,
        "event_id": event_id,
        "event_type": event_type,
        "severity": severity,
        "incident_id": incident_id,
        "source": body_source,
        "actor": actor,
        "actor_provenance": actor_provenance,
        "action": action,
        "decision": decision,
        "reason_code": reason_code,
        "correlation_id": correlation_id,
        "metadata": metadata,
    }
    if has_occurred:
        canonical_request["occurred_at_utc"] = occurred_at_utc

    raw_canonical = canonical_json_bytes(canonical_request)
    payload_sha256 = compute_payload_sha256(raw_canonical)
    approval_id, call_id, action_binding = _extract_receipt_bindings(
        event_type, correlation_id, metadata
    )

    return ValidatedAuditEvent(
        schema_version=schema_version,
        event_id=event_id,
        event_type=event_type,
        severity=severity,
        incident_id=incident_id,
        source=body_source,
        authenticated_source=authenticated_source,
        actor=actor,
        actor_provenance=actor_provenance,
        action=action,
        decision=decision,
        reason_code=reason_code,
        correlation_id=correlation_id,
        occurred_at_utc=occurred_at_utc,
        metadata_json=meta_bytes.decode("utf-8"),
        canonical_bytes=raw_canonical,
        payload_sha256=payload_sha256,
        approval_id=approval_id,
        call_id=call_id,
        action_binding=action_binding,
    )


def parse_and_validate_event(
    raw: bytes | str,
    *,
    authenticated_source: str,
    identity_disabled_test_mode: bool = False,
) -> ValidatedAuditEvent:
    """Parse raw UTF-8 JSON bytes strictly and validate against Rev 4."""
    parsed = parse_strict_json_object(raw)
    return validate_event_request(
        parsed,
        authenticated_source=authenticated_source,
        identity_disabled_test_mode=identity_disabled_test_mode,
    )
