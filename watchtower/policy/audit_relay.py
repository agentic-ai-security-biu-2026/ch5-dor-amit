"""Policy Harness Audit Relay: POST /internal/audit-reports (Layer 5, WP8-A4b).

Implements ``watchtower/contracts/audit_contract.md`` (Revision 4) §3.4.

Security & isolation properties:
- Harness has no direct Audit route or token. Only ``identity == "harness"`` is accepted;
  missing/invalid tokens return ``401``, and every other identity (including
  ``policy_enforcement``, ``mcp_gateway``, and ``anonymous_test`` when Layer 1 is disabled)
  returns ``403`` without contacting Audit.
- Request body is capped at 8 KiB, parsed strictly (UTF-8, no duplicate keys, no
  ``NaN``/``Infinity``), and validated against the closed §3.4.3 schema.
- Policy stamps ``source="policy_enforcement"``, ``actor="harness"``,
  ``actor_provenance="delegated_caller"``, and a server-generated ``event_id`` using the
  shared WP8-A4a ``build_event()`` validator.
- Uses its own bounded per-identity rate budget and concurrency semaphore, completely
  separate from ``/tools/call``'s Layer 7 ``TokenBucketLimiter`` and ``CircuitBreaker``.
  Saturation returns ``503 audit_unavailable`` (no HTTP ``429``; exact saturation code
  flagged for Owner B review).
- Anti-recursion: Audit forwarding failures never emit ``service_error_observed``.
- Provisional timeout (``3.0s``) pending WP8-A4f SQLite latency measurement.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import ssl
import threading
import time
import urllib.error
import urllib.request
from typing import Any

from watchtower.common.audit_client import (
    ACK_ID_RE,
    MAX_ACK_BYTES,
    SHA256_RE,
    UTC_RE,
    AckReceipt,
    canonical_bytes,
    strict_loads,
)
from watchtower.common.audit_events import EventError, build_event

LOG = logging.getLogger("watchtower.policy.audit_relay")

RELAY_PATH = "/internal/audit-reports"
MAX_RELAY_BODY_BYTES = 8 * 1024  # 8 KiB (Rev 4 §3.4.2)

# Provisional timeout pending WP8-A4f SQLite WAL + synchronous=FULL latency measurements.
PROVISIONAL_AUDIT_TIMEOUT_SECONDS = 3.0

# Separate bounded relay limits (independent of /tools/call Layer 7 controls).
DEFAULT_RELAY_RATE_BURST = 20
DEFAULT_RELAY_RATE_PER_SECOND = 5.0
DEFAULT_RELAY_MAX_CONCURRENT = 8

RELAY_EVENT_DECISION: dict[str, str] = {
    "input_trust_rejected": "rejected",
    "harness_investigation_observed": "observed",
}

_REQUIRED_FIELDS = frozenset({
    "event_type",
    "severity",
    "incident_id",
    "action",
    "decision",
    "reason_code",
    "correlation_id",
    "metadata",
})
_OPTIONAL_FIELDS = frozenset({"occurred_at_utc"})
_ALLOWED_FIELDS = _REQUIRED_FIELDS | _OPTIONAL_FIELDS


class RelayValidationError(ValueError):
    """Sanitized validation failure mapped to HTTP 400 invalid_request."""


def relay_success(event_id: str) -> dict[str, Any]:
    return {
        "ok": True,
        "relayed": True,
        "event_id": event_id,
        "audit_status": "durably_persisted",
    }


def relay_error(code: str, message: str, retryable: bool) -> dict[str, Any]:
    return {
        "ok": False,
        "relayed": False,
        "error": {
            "code": code,
            "message": message,
            "retryable": retryable,
        },
    }


class RelayRateAndConcurrencyGuard:
    """Independent per-identity token bucket and concurrency cap for the Harness relay.

    Never shares state with ``/tools/call`` Layer 7 ``TokenBucketLimiter`` or
    ``CircuitBreaker``.
    """

    def __init__(
        self,
        *,
        burst: int = DEFAULT_RELAY_RATE_BURST,
        refill_per_second: float = DEFAULT_RELAY_RATE_PER_SECOND,
        max_concurrent: int = DEFAULT_RELAY_MAX_CONCURRENT,
        clock: Any = time.monotonic,
    ) -> None:
        if not isinstance(burst, int) or isinstance(burst, bool) or burst < 1:
            raise ValueError("relay burst must be a positive integer")
        if (
            not isinstance(refill_per_second, (int, float))
            or isinstance(refill_per_second, bool)
            or not math.isfinite(refill_per_second)
            or refill_per_second <= 0
        ):
            raise ValueError("relay refill_per_second must be a finite positive number")
        if not isinstance(max_concurrent, int) or isinstance(max_concurrent, bool) or max_concurrent < 1:
            raise ValueError("relay max_concurrent must be a positive integer")
        self._burst = float(burst)
        self._refill = float(refill_per_second)
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}
        self._semaphore = threading.BoundedSemaphore(max_concurrent)

    def try_acquire(self, identity: str) -> bool:
        """Non-blocking acquire of both concurrency slot and per-identity rate token."""
        if not self._semaphore.acquire(blocking=False):
            return False
        now = float(self._clock())
        allowed = False
        with self._lock:
            tokens, last = self._buckets.get(identity, (self._burst, now))
            elapsed = max(0.0, now - last)
            tokens = min(self._burst, tokens + elapsed * self._refill)
            if tokens >= 1.0:
                self._buckets[identity] = (tokens - 1.0, now)
                allowed = True
            else:
                self._buckets[identity] = (tokens, now)
        if not allowed:
            self._semaphore.release()
        return allowed

    def release(self) -> None:
        self._semaphore.release()


def validate_and_build_relay_event(raw: bytes) -> dict[str, Any]:
    """Strictly parse an 8 KiB Harness relay request and build the trusted Audit event."""
    if len(raw) > MAX_RELAY_BODY_BYTES:
        raise RelayValidationError("request body exceeds 8 KiB limit")
    try:
        payload = strict_loads(raw)
    except (UnicodeDecodeError, ValueError):
        raise RelayValidationError("request body must be strict UTF-8 JSON") from None
    if not isinstance(payload, dict):
        raise RelayValidationError("request body must be a JSON object")

    keys = set(payload)
    if keys - _ALLOWED_FIELDS:
        raise RelayValidationError("request contains unknown top-level field(s)")
    if _REQUIRED_FIELDS - keys:
        raise RelayValidationError("request is missing required field(s)")

    event_type = payload["event_type"]
    if not isinstance(event_type, str) or event_type not in RELAY_EVENT_DECISION:
        raise RelayValidationError("event_type is not permitted on the Harness relay")

    expected_decision = RELAY_EVENT_DECISION[event_type]
    if payload["decision"] != expected_decision:
        raise RelayValidationError("decision does not match event_type")

    occurred = payload.get("occurred_at_utc") if "occurred_at_utc" in payload else None

    try:
        return build_event(
            source="policy_enforcement",
            event_type=event_type,
            severity=payload["severity"],
            incident_id=payload["incident_id"],
            actor="harness",
            actor_provenance="delegated_caller",
            action=payload["action"],
            decision=payload["decision"],
            reason_code=payload["reason_code"],
            correlation_id=payload["correlation_id"],
            occurred_at_utc=occurred,
            metadata=payload["metadata"],
        )
    except EventError:
        raise RelayValidationError("relay report violates Audit event schema or safety rules") from None


def _verify_ack_envelope(
    ack: object,
    event_id: str,
    expected_sha: str,
    status: int,
) -> bool:
    """Strict Rev 4 §4.1 check returning True iff the ACK is valid and durable."""
    if not isinstance(ack, dict):
        return False
    if ack.get("ok") is not True or ack.get("durable_ack") is not True:
        return False
    if ack.get("status") != "durably_persisted":
        return False
    ack_id = ack.get("ack_id")
    persisted = ack.get("persisted_at_utc")
    if not (isinstance(ack_id, str) and ACK_ID_RE.match(ack_id)):
        return False
    if not (isinstance(persisted, str) and UTC_RE.match(persisted)):
        return False
    if ack.get("event_id") != event_id:
        return False
    if ack.get("payload_sha256") != expected_sha or not SHA256_RE.match(expected_sha):
        return False
    if "idempotent_replay" in ack and not isinstance(ack["idempotent_replay"], bool):
        return False
    if status == 200 and ack.get("idempotent_replay") is not True:
        return False
    return True


def _parse_audit_error_code(raw: bytes) -> str | None:
    try:
        body = strict_loads(raw)
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(body, dict):
        return None
    err = body.get("error")
    if isinstance(err, dict) and isinstance(err.get("code"), str):
        return err["code"]
    return None


def forward_relay_event(
    audit_client: Any,
    event: dict[str, Any],
    *,
    timeout: float = PROVISIONAL_AUDIT_TIMEOUT_SECONDS,
) -> tuple[int, dict[str, Any]]:
    """Forward one Policy-stamped event synchronously to Audit (Rev 4 §3.4.4).

    Uses ``AuditClient``'s configured URL, token, and TLS/no-redirect opener so HTTP
    ``201``/``200``, ``502`` (invalid/non-JSON ACK), ``503 audit_disabled_test``, and
    ``503 audit_unavailable`` are mapped accurately. Falls back cleanly for duck-typed
    test senders exposing only ``ack(event)``.
    """
    event_id = event["event_id"]
    if audit_client is None:
        return 503, relay_error("audit_unavailable", "audit service unavailable", True)

    if not all(hasattr(audit_client, attr) for attr in ("url", "_token", "_opener")):
        try:
            receipt = audit_client.ack(event)
        except Exception:  # noqa: BLE001 - anti-recursion: never emit another Audit event
            LOG.warning("policy audit relay forward failed")
            return 503, relay_error("audit_unavailable", "audit service unavailable", True)
        if isinstance(receipt, AckReceipt):
            return 201, relay_success(event_id)
        return 503, relay_error("audit_unavailable", "audit service unavailable", True)

    body = canonical_bytes(event)
    expected_sha = hashlib.sha256(body).hexdigest()
    req = urllib.request.Request(
        audit_client.url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {audit_client._token}",
        },
    )
    try:
        with audit_client._opener.open(req, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read(MAX_ACK_BYTES + 1)
    except urllib.error.HTTPError as err:
        err_body = b""
        try:
            err_body = err.read(MAX_ACK_BYTES + 1)
        except OSError:
            pass
        if err.code == 503:
            code = _parse_audit_error_code(err_body)
            if code == "audit_disabled_test":
                return 503, relay_error("audit_disabled_test", "audit service disabled in test mode", False)
            return 503, relay_error("audit_unavailable", "audit service unavailable", True)
        LOG.warning("policy audit relay rejected by audit (status=%s)", err.code)
        return 502, relay_error("internal_error", "audit service returned unexpected status", False)
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
        LOG.warning("policy audit relay unreachable, timed out, or TLS failed")
        return 503, relay_error("audit_unavailable", "audit service unavailable", True)

    if status not in (200, 201) or len(raw) > MAX_ACK_BYTES:
        return 502, relay_error("internal_error", "audit service returned invalid ACK", False)
    try:
        ack = strict_loads(raw)
    except (UnicodeDecodeError, ValueError):
        return 502, relay_error("internal_error", "audit service returned non-JSON ACK", False)
    if not _verify_ack_envelope(ack, event_id, expected_sha, status):
        return 502, relay_error("internal_error", "audit service returned invalid ACK", False)
    return status, relay_success(event_id)


def handle_relay_request(
    raw: bytes,
    *,
    identity: str | None,
    guard: RelayRateAndConcurrencyGuard,
    audit_client: Any,
    timeout: float = PROVISIONAL_AUDIT_TIMEOUT_SECONDS,
) -> tuple[int, dict[str, Any]]:
    """Full auth, rate/concurrency, validation, and forwarding path for POST /internal/audit-reports."""
    if identity is None:
        return 401, relay_error("unauthorized", "unauthorized", False)
    # Fail closed for every non-harness identity, including anonymous_test (Rev 4 §3.4.2).
    if identity != "harness":
        return 403, relay_error("forbidden", "forbidden", False)
    if not guard.try_acquire(identity):
        # Rev 4 §3.4.4 defines no HTTP 429; saturation returns 503 (flagged for Owner B review).
        return 503, relay_error("audit_unavailable", "audit relay busy; retry later", True)
    try:
        try:
            event = validate_and_build_relay_event(raw)
        except RelayValidationError as err:
            return 400, relay_error("invalid_request", str(err), False)
        return forward_relay_event(audit_client, event, timeout=timeout)
    finally:
        guard.release()
