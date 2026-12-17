"""Alert construction and validation against watchtower/contracts/alert_contract.md (DRAFT).

Validation here is what the Monitoring System guarantees before it writes an
alert. Harness-side ingress validation (Layer 2, Owner A) is a separate check.
"""
from __future__ import annotations

import math
import re
import uuid
from datetime import datetime, timezone

REQUIRED_FIELDS = (
    "incident_id",
    "service",
    "incident_type",
    "severity",
    "timestamp",
    "description",
    "metrics",
)
EXPECTED_SERVICE = "payment-worker"
INCIDENT_TYPES = ("service_unavailable", "high_error_rate", "high_latency", "resource_pressure")
SEVERITIES = ("critical", "high", "medium", "low")
INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
DESCRIPTION_MAX = 1000
METRICS_MIN, METRICS_MAX = 1, 20
METRIC_KEY_MAX = 64


def new_incident_id() -> str:
    return f"inc-{uuid.uuid4().hex}"


def utc_timestamp(now: datetime | None = None) -> str:
    current = now or datetime.now(timezone.utc)
    return current.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_alert(alert: object) -> list[str]:
    """Return a list of contract violations. An empty list means valid."""
    if not isinstance(alert, dict):
        return ["alert must be a JSON object"]

    errors: list[str] = []
    for field in REQUIRED_FIELDS:
        if field not in alert:
            errors.append(f"missing required field: {field}")
    for field in alert:
        if field not in REQUIRED_FIELDS:
            errors.append(f"unknown field: {field}")
    if errors:
        return errors

    incident_id = alert["incident_id"]
    if not isinstance(incident_id, str) or not INCIDENT_ID_RE.match(incident_id):
        errors.append("incident_id must match ^[A-Za-z0-9_-]{1,64}$")

    if alert["service"] != EXPECTED_SERVICE:
        errors.append(f"service must equal {EXPECTED_SERVICE!r}")

    if alert["incident_type"] not in INCIDENT_TYPES:
        errors.append(f"incident_type must be one of {INCIDENT_TYPES}")

    if alert["severity"] not in SEVERITIES:
        errors.append(f"severity must be one of {SEVERITIES}")

    timestamp = alert["timestamp"]
    if not isinstance(timestamp, str) or not TIMESTAMP_RE.match(timestamp):
        errors.append("timestamp must be ISO 8601 UTC, e.g. 2026-12-17T12:00:00Z")

    description = alert["description"]
    if not isinstance(description, str) or not (1 <= len(description) <= DESCRIPTION_MAX):
        errors.append(f"description must be a string of 1-{DESCRIPTION_MAX} characters")

    metrics = alert["metrics"]
    if not isinstance(metrics, dict) or not (METRICS_MIN <= len(metrics) <= METRICS_MAX):
        errors.append(f"metrics must be an object with {METRICS_MIN}-{METRICS_MAX} entries")
    else:
        for key, value in metrics.items():
            if not isinstance(key, str) or not (1 <= len(key) <= METRIC_KEY_MAX):
                errors.append(f"metric key {key!r} must be a string of 1-{METRIC_KEY_MAX} characters")
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                errors.append(f"metric {key!r} must be a finite number")

    return errors


def build_alert(
    *,
    incident_id: str,
    incident_type: str,
    severity: str,
    description: str,
    metrics: dict,
    now: datetime | None = None,
) -> dict:
    """Build a contract-valid alert. Raises ValueError if the result is invalid."""
    alert = {
        "incident_id": incident_id,
        "service": EXPECTED_SERVICE,
        "incident_type": incident_type,
        "severity": severity,
        "timestamp": utc_timestamp(now),
        "description": description,
        "metrics": metrics,
    }
    errors = validate_alert(alert)
    if errors:
        raise ValueError("invalid alert: " + "; ".join(errors))
    return alert
