"""Deterministic Wave 1 Alert Contract validator (Owner A — Milestone A4b Step 1).

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs so local Python 3.10 hosts can also
execute tests cleanly.

Implements ``AlertIngressValidator`` against the frozen Wave 1 ``alert_contract.md``:
- Basic Alert Contract structural, type, size, ``payment-worker`` scope, enum,
  ISO-8601 UTC calendar timestamp, flat finite non-bool numeric metrics, and
  unknown-field validation is ALWAYS enforced in every mode (never bypassed by the
  Layer 2 toggle and never synthesizing fallback values).
- External ``incident_id`` is mapped strictly to ``ValidatedAlert.external_alert_id``
  as correlation metadata; Harness generates its own canonical internal ``incident_id``
  independently.
- Untrusted ``description`` and ``metrics`` (including adversarial prompt-injection
  text) are preserved verbatim as untrusted operational data without heuristic
  rewriting; Layer 2 trust framing/bounds are applied downstream by ``ContextBuilder``
  and ``WatchtowerHarness``.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from datetime import datetime

from watchtower.agent.ports import AlertValidationError, ValidatedAlert

EXPECTED_ALERT_SERVICE = "payment-worker"

REQUIRED_ALERT_FIELDS: frozenset[str] = frozenset(
    {
        "incident_id",
        "service",
        "incident_type",
        "severity",
        "timestamp",
        "description",
        "metrics",
    }
)

ALLOWED_INCIDENT_TYPES: frozenset[str] = frozenset(
    {
        "service_unavailable",
        "high_error_rate",
        "high_latency",
        "resource_pressure",
    }
)

ALLOWED_ALERT_SEVERITIES: frozenset[str] = frozenset(
    {
        "critical",
        "high",
        "medium",
        "low",
    }
)

EXTERNAL_ALERT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ISO_UTC_TIMESTAMP_PATTERN = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
)

MAX_ALERT_DESCRIPTION_CHARS = 1000
MIN_ALERT_METRICS_COUNT = 1
MAX_ALERT_METRICS_COUNT = 20
MAX_ALERT_METRIC_KEY_CHARS = 64
MAX_SERIALIZED_ALERT_CHARS = 16_384
_MAX_VALIDATION_ERROR_CHARS = 200


def _fail(message: str) -> AlertValidationError:
    """Construct a bounded, sanitized AlertValidationError without echoing raw payloads."""
    bounded = message[:_MAX_VALIDATION_ERROR_CHARS]
    return AlertValidationError(bounded)


def _validate_utc_timestamp(value: object) -> str:
    if not isinstance(value, str) or ISO_UTC_TIMESTAMP_PATTERN.fullmatch(value) is None:
        raise _fail(
            "Alert field 'timestamp' must be an ISO-8601 UTC string (YYYY-MM-DDTHH:MM:SSZ)."
        )
    invalid_calendar = False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        invalid_calendar = True
    if invalid_calendar:
        raise _fail("Alert field 'timestamp' is not a valid calendar UTC date/time.")
    return value


def _validate_metrics(value: object) -> dict[str, int | float]:
    if not isinstance(value, Mapping):
        raise _fail("Alert field 'metrics' must be a JSON object mapping.")
    count = len(value)
    if count < MIN_ALERT_METRICS_COUNT or count > MAX_ALERT_METRICS_COUNT:
        raise _fail(
            f"Alert field 'metrics' must contain {MIN_ALERT_METRICS_COUNT}-"
            f"{MAX_ALERT_METRICS_COUNT} entries (got {count})."
        )

    normalized: dict[str, int | float] = {}
    for key, raw_metric in value.items():
        if (
            not isinstance(key, str)
            or not (1 <= len(key) <= MAX_ALERT_METRIC_KEY_CHARS)
            or not key.strip()
        ):
            raise _fail(
                f"Alert field 'metrics' keys must be non-whitespace strings of "
                f"1-{MAX_ALERT_METRIC_KEY_CHARS} characters."
            )
        if isinstance(raw_metric, bool):
            raise _fail(
                "Alert field 'metrics' values must be finite numbers; booleans are not allowed."
            )
        if not isinstance(raw_metric, (int, float)):
            raise _fail(
                "Alert field 'metrics' values must be finite int or float numbers."
            )
        is_finite = False
        try:
            is_finite = math.isfinite(raw_metric)
        except OverflowError:
            is_finite = False
        if not is_finite:
            raise _fail(
                "Alert field 'metrics' values must be finite int or float numbers."
            )
        normalized[key] = raw_metric
    return normalized


class ContractAlertValidator:
    """Concrete Wave 1 ``AlertIngressValidator`` implementation."""

    def __init__(self, *, max_serialized_chars: int = MAX_SERIALIZED_ALERT_CHARS) -> None:
        if (
            not isinstance(max_serialized_chars, int)
            or isinstance(max_serialized_chars, bool)
            or max_serialized_chars <= 0
        ):
            raise ValueError("max_serialized_chars must be a positive integer.")
        self._max_serialized_chars = max_serialized_chars

    @property
    def max_serialized_chars(self) -> int:
        return self._max_serialized_chars

    def validate_alert(
        self,
        raw_alert: Mapping[str, object],
        *,
        enforce_input_trust: bool = True,
    ) -> ValidatedAlert:
        """Validate ``raw_alert`` deterministically against the frozen Wave 1 Alert Contract.

        Structural, type, size, service-scope, enum, calendar-timestamp, metric-finiteness,
        and unknown-field checks are ALWAYS enforced regardless of ``enforce_input_trust``.
        """
        if not isinstance(enforce_input_trust, bool):
            raise _fail("enforce_input_trust must be a bool.")
        if not isinstance(raw_alert, Mapping):
            raise _fail("Alert payload must be a JSON object mapping.")

        non_str_keys = [k for k in raw_alert.keys() if not isinstance(k, str)]
        if non_str_keys:
            raise _fail("Alert payload keys must all be strings.")

        present_keys = set(raw_alert.keys())
        missing = sorted(REQUIRED_ALERT_FIELDS - present_keys)
        if missing:
            raise _fail(f"Alert missing required field(s): {', '.join(missing)}.")

        unknown_count = len(present_keys - REQUIRED_ALERT_FIELDS)
        if unknown_count > 0:
            raise _fail(
                f"Alert contains {unknown_count} unknown field(s); only the 7 Alert Contract "
                f"fields are permitted."
            )

        external_id = raw_alert["incident_id"]
        if (
            not isinstance(external_id, str)
            or EXTERNAL_ALERT_ID_PATTERN.fullmatch(external_id) is None
        ):
            raise _fail(
                "Alert field 'incident_id' must be a string matching ^[A-Za-z0-9_-]{1,64}$."
            )

        service = raw_alert["service"]
        if not isinstance(service, str):
            raise _fail("Alert field 'service' must be a string.")
        if service != EXPECTED_ALERT_SERVICE:
            raise _fail(f"Alert field 'service' must equal '{EXPECTED_ALERT_SERVICE}'.")

        incident_type = raw_alert["incident_type"]
        if not isinstance(incident_type, str) or incident_type not in ALLOWED_INCIDENT_TYPES:
            allowed_types = ", ".join(sorted(ALLOWED_INCIDENT_TYPES))
            raise _fail(f"Alert field 'incident_type' must be one of: {allowed_types}.")

        severity = raw_alert["severity"]
        if not isinstance(severity, str) or severity not in ALLOWED_ALERT_SEVERITIES:
            allowed_severities = ", ".join(sorted(ALLOWED_ALERT_SEVERITIES))
            raise _fail(f"Alert field 'severity' must be one of: {allowed_severities}.")

        timestamp_utc = _validate_utc_timestamp(raw_alert["timestamp"])

        description = raw_alert["description"]
        if (
            not isinstance(description, str)
            or not (1 <= len(description) <= MAX_ALERT_DESCRIPTION_CHARS)
            or not description.strip()
        ):
            raise _fail(
                f"Alert field 'description' must be a non-whitespace string of "
                f"1-{MAX_ALERT_DESCRIPTION_CHARS} characters."
            )

        normalized_metrics = _validate_metrics(raw_alert["metrics"])

        canonical_payload = {
            "description": description,
            "incident_id": external_id,
            "incident_type": incident_type,
            "metrics": normalized_metrics,
            "service": service,
            "severity": severity,
            "timestamp": timestamp_utc,
        }
        raw_payload_text = json.dumps(canonical_payload, sort_keys=True, ensure_ascii=False)
        invalid_utf8 = False
        try:
            raw_payload_text.encode("utf-8")
        except UnicodeEncodeError:
            invalid_utf8 = True
        if invalid_utf8:
            raise _fail("Alert payload contains invalid UTF-8 characters.")
        if len(raw_payload_text) > self._max_serialized_chars:
            raise _fail(
                f"Serialized alert payload exceeds maximum length "
                f"({len(raw_payload_text)} > {self._max_serialized_chars} chars)."
            )

        return ValidatedAlert(
            service=service,
            incident_type=incident_type,
            severity=severity,
            timestamp_utc=timestamp_utc,
            description=description,
            raw_payload_text=raw_payload_text,
            external_alert_id=external_id,
        )
