"""Harness HTTP relay sink targeting Policy's POST /internal/audit-reports (WP8-A4c).

Implements the Harness-side client contract from ``watchtower/contracts/audit_contract.md``
(Revision 4) §§3.4.1–3.4.5:
- Uses ONLY the existing ``PolicyClientConfig`` (Policy URL, ``WATCHTOWER_TOKEN_HARNESS``,
  and standard TLS CA verification). Never reads or holds any Audit URL or Audit token.
- Sends the closed Rev 4 §3.4.3 request schema ONLY — never supplies ``event_id``,
  ``source``, ``actor``, ``actor_provenance``, ``persisted_at_utc``, or ``ack_id``.
- **At-most-once HTTP submission (zero automatic retries).** Any timeout, connection
  error, TLS error, redirect, or non-2xx response raises a sanitized ``RuntimeError``
  for ``BoundedQueueReporter`` to count in ``stats().failed`` without exposing tokens,
  alert bodies, or raw response content.
- Per-request HTTP timeout (provisional ``7.0s`` pending WP8-A4f latency measurements)
  is strictly separate from the queue shutdown/flush deadline (default ``2.0s``).
"""
from __future__ import annotations

import json
import math
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from watchtower.common.audit_client import _NoRedirect
from watchtower.common.audit_queue import (
    DEFAULT_MAX_QUEUE_SIZE,
    AuditReporter,
    BoundedQueueReporter,
    NoOpReporter,
)

from .policy_client import PolicyClientConfig

RELAY_PATH = "/internal/audit-reports"
MAX_RELAY_BODY_BYTES = 8 * 1024  # 8 KiB (Rev 4 §3.4.2)
MAX_RELAY_RESPONSE_BYTES = 4 * 1024

# Provisional per-request HTTP timeout (separate from queue close/flush deadline).
# Must exceed Nginx proxy_read_timeout (5s) > Policy->Audit timeout (3s).
PROVISIONAL_RELAY_TIMEOUT_SECONDS = 7.0
DEFAULT_RELAY_CLOSE_DEADLINE_SECONDS = 2.0

_RELAY_EVENT_DECISION: dict[str, str] = {
    "input_trust_rejected": "rejected",
    "harness_investigation_observed": "observed",
}


def build_relay_url(policy_url: str) -> str:
    """Derive ``<policy_base>/internal/audit-reports`` from a validated ``PolicyClientConfig.policy_url``."""
    base = policy_url.rstrip("/")
    if base.endswith("/tools/call"):
        base = base[: -len("/tools/call")]
    return f"{base}{RELAY_PATH}"


def build_relay_report(
    *,
    event_type: str,
    severity: str,
    incident_id: str | None,
    action: str,
    decision: str,
    reason_code: str,
    correlation_id: str | None = None,
    metadata: Mapping[str, Any] | None = None,
    occurred_at_utc: str | None = None,
) -> bytes:
    """Build an immutable canonical UTF-8 JSON snapshot matching Rev 4 §3.4.3.

    Never includes ``event_id``, ``source``, ``actor``, ``actor_provenance``,
    ``persisted_at_utc``, or ``ack_id``.
    """
    expected_decision = _RELAY_EVENT_DECISION.get(event_type)
    if expected_decision is None:
        raise ValueError(f"Unsupported Harness relay event_type: {event_type!r}")
    if decision != expected_decision:
        raise ValueError(f"event_type {event_type!r} requires decision {expected_decision!r}")
    if event_type == "input_trust_rejected" and incident_id is not None:
        raise ValueError("input_trust_rejected requires incident_id=None")

    payload: dict[str, Any] = {
        "event_type": event_type,
        "severity": severity,
        "incident_id": incident_id,
        "action": action,
        "decision": decision,
        "reason_code": reason_code,
        "correlation_id": correlation_id,
        "metadata": dict(metadata) if metadata is not None else {},
    }
    if occurred_at_utc is not None:
        payload["occurred_at_utc"] = occurred_at_utc

    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    if len(raw) > MAX_RELAY_BODY_BYTES:
        raise ValueError(f"Relay report exceeds {MAX_RELAY_BODY_BYTES} bytes")
    return raw


class HttpAuditRelaySink:
    """Best-effort, at-most-once HTTP sink sending Harness reports to Policy.

    Never retries failed or timed-out requests. Never writes to stdout or stderr.
    """

    def __init__(
        self,
        policy_config: PolicyClientConfig,
        *,
        timeout_seconds: float = PROVISIONAL_RELAY_TIMEOUT_SECONDS,
        ca_file: str | None = None,
    ) -> None:
        if not isinstance(policy_config, PolicyClientConfig):
            raise TypeError("policy_config must be a PolicyClientConfig instance")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a finite positive number")
        self._url = build_relay_url(policy_config.policy_url)
        self._token = policy_config.harness_token
        self._timeout = float(timeout_seconds)
        if self._url.startswith("https://"):
            context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
            self._opener = urllib.request.build_opener(
                _NoRedirect(),
                urllib.request.HTTPSHandler(context=context),
            )
        else:
            self._opener = urllib.request.build_opener(_NoRedirect())

    @property
    def url(self) -> str:
        return self._url

    @property
    def timeout_seconds(self) -> float:
        return self._timeout

    def __repr__(self) -> str:
        return f"HttpAuditRelaySink(url={self._url!r}, timeout_seconds={self._timeout!r})"

    def deliver(self, item: object) -> None:
        """Send one immutable JSON snapshot to Policy once. Raises on any failure."""
        if not isinstance(item, bytes):
            raise TypeError("relay sink item must be canonical JSON bytes")
        if len(item) > MAX_RELAY_BODY_BYTES:
            raise ValueError("relay report exceeds maximum size")
        req = urllib.request.Request(
            self._url,
            data=item,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._token}",
            },
        )
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                status = resp.status
                resp.read(MAX_RELAY_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as err:
            # Consume bounded error body without logging or retaining content.
            try:
                err.read(MAX_RELAY_RESPONSE_BYTES + 1)
            except OSError:
                pass
            raise RuntimeError(f"relay rejected with status {err.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
            raise RuntimeError("relay transport failed") from None
        if status not in (200, 201):
            raise RuntimeError(f"relay returned unexpected status {status}")


def create_harness_audit_reporter(
    policy_config: PolicyClientConfig | None,
    *,
    timeout_seconds: float = PROVISIONAL_RELAY_TIMEOUT_SECONDS,
    max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE,
    ca_file: str | None = None,
) -> AuditReporter:
    """Create a bounded non-blocking Harness audit reporter, or ``NoOpReporter`` if unconfigured."""
    if policy_config is None:
        return NoOpReporter()
    sink = HttpAuditRelaySink(
        policy_config,
        timeout_seconds=timeout_seconds,
        ca_file=ca_file,
    )
    return BoundedQueueReporter(
        sink,
        max_queue_size=max_queue_size,
        thread_name="watchtower-harness-audit-relay",
    )
