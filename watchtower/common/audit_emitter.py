"""Best-effort, non-blocking Audit emitter shared by Watchtower producers (WP8-A4a).

Wraps ``watchtower.common.audit_queue.BoundedQueueReporter`` around an
``AuditClient``-compatible ``ack(event)`` sender (or ``NoOpReporter`` when Audit
is not configured).

Guarantees:
- ``emit()`` validates nothing new beyond accepting a pre-built event dict (preserving
  its exact ``event_id`` and canonical payload) and enqueues without blocking.
- Delivery failures (missing/invalid ACK, timeouts, TLS errors, exceptions including
  ``BaseException``) are counted and optionally logged with sanitized operational
  metadata only — never tokens, request bodies, metadata values, or exception text.
- **Anti-recursion:** a failure while delivering an Audit event NEVER constructs or
  enqueues a ``service_error_observed`` (or any other) event back into this emitter.
- Shutdown is bounded by ``close(deadline_seconds=...)``.
"""
from __future__ import annotations

import json
import logging
from typing import Protocol, runtime_checkable

from .audit_client import AckReceipt, canonical_bytes
from .audit_queue import (
    DEFAULT_CLOSE_DEADLINE_SECONDS,
    DEFAULT_MAX_QUEUE_SIZE,
    AuditReporter,
    BoundedQueueReporter,
    NoOpReporter,
    ReporterStats,
)

LOG = logging.getLogger("watchtower.common.audit_emitter")


@runtime_checkable
class AuditAckSender(Protocol):
    """Minimal sender interface matching ``watchtower.common.audit_client.AuditClient``."""

    def ack(self, event: dict) -> AckReceipt | None:
        """Send one event and return a verified ``AckReceipt``, or ``None`` on failure."""


class _AuditAckSink:
    """``ReportSink`` adapter that delivers events via ``ack()`` without recursion."""

    def __init__(self, sender: AuditAckSender, *, source: str) -> None:
        self._sender = sender
        self._source = source

    def deliver(self, item: object) -> None:
        if not isinstance(item, bytes):
            LOG.warning("audit emitter dropped non-bytes snapshot (source=%s)", self._source)
            raise TypeError("audit emitter item must be canonical JSON bytes")
        event = json.loads(item.decode("utf-8"))
        # Pass the freshly decoded snapshot so event_id and canonical payload are preserved.
        receipt = self._sender.ack(event)
        if not isinstance(receipt, AckReceipt):
            # Signal failure to BoundedQueueReporter so ``failed`` is incremented.
            # NEVER enqueue another Audit event here (anti-recursion).
            event_type = event.get("event_type")
            safe_type = event_type if isinstance(event_type, str) else "unknown"
            LOG.warning(
                "audit best-effort delivery failed (source=%s, event_type=%s)",
                self._source,
                safe_type,
            )
            raise RuntimeError("audit ack unavailable")


class BestEffortAuditEmitter:
    """Non-blocking best-effort emitter for non-critical Audit events.

    Never use this emitter for critical fail-closed transitions (such as
    ``restart_authorization_intent``, ``approval_decision_recorded``, or
    ``approval_consumed``). Those require synchronous ACK verification or a
    durable transactional outbox.
    """

    def __init__(
        self,
        sender: AuditAckSender | None,
        *,
        source: str,
        max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE,
    ) -> None:
        self._source = source
        self._enabled = sender is not None
        if sender is None:
            self._reporter: AuditReporter = NoOpReporter()
        else:
            self._reporter = BoundedQueueReporter(
                _AuditAckSink(sender, source=source),
                max_queue_size=max_queue_size,
                thread_name=f"watchtower-audit-{source}",
            )

    @property
    def enabled(self) -> bool:
        return self._enabled

    def emit(self, event: dict) -> bool:
        """Enqueue an immutable canonical JSON snapshot without blocking.

        Returns ``False`` if disabled, not a dict, not canonically JSON-serializable,
        or rejected by the bounded queue (full / closed / dead worker).
        """
        if not self._enabled or not isinstance(event, dict):
            return False
        try:
            snapshot = canonical_bytes(event)
        except (TypeError, ValueError, UnicodeEncodeError):
            LOG.warning("audit emitter rejected unserializable event (source=%s)", self._source)
            return False
        return self._reporter.submit(snapshot)

    def close(self, deadline_seconds: float = DEFAULT_CLOSE_DEADLINE_SECONDS) -> ReporterStats:
        """Stop accepting events and flush for at most ``deadline_seconds``."""
        return self._reporter.close(deadline_seconds=deadline_seconds)

    def stats(self) -> ReporterStats:
        """Return an immutable snapshot of delivery/drop/failure counters."""
        return self._reporter.stats()
