"""Bounded, best-effort, transport-independent reporting queue (Owner A, WP8).

This module is infrastructure only. It knows nothing about event schemas, Policy,
Audit or HTTP: it moves opaque items from a caller to a ``ReportSink`` on a
dedicated daemon thread so that a slow, failing or hanging sink can never block
or alter the caller.

Guarantees
- ``submit`` never blocks and never raises for runtime conditions.
- Delivery is best-effort and lossy. A queued item is never a durable record.
- Every exception raised by a sink, including ``BaseException`` subclasses such as
  ``SystemExit``, is contained at the sink boundary and only counted. Its text is
  never retained, and this module never writes to stdout or stderr.
- If the worker thread ever ends unexpectedly, ``submit`` explicitly rejects (and
  counts) instead of silently accepting items that nobody will deliver.
- ``close`` is bounded by its deadline (measured with ``time.monotonic``), is safe
  to call repeatedly and concurrently, and never mutates state when its argument
  is invalid. The worker is a daemon thread, so a hanging sink cannot keep the
  interpreter alive.

Capacity
- Outstanding capacity is ``max_queue_size`` queued items plus at most one item
  currently being delivered (``max_queue_size + 1`` accepted-but-unfinished items).

Shutdown semantics
- ``close`` stops intake, then gives the worker until the caller's deadline to
  drain. When a deadline expires with work left, the queue is discarded: those
  items are ``abandoned`` and no queued item that had not started delivery will
  ever start afterwards (the dequeue and the abort check are one atomic step).
- Python cannot cancel a sink call that is already running. If one is still
  running at the deadline it is *not* abandoned: ``in_flight_at_deadline`` is set
  and the item is counted in ``delivered`` or ``failed`` if and when the call
  returns. Such a call may therefore finish after ``close`` has returned.
- When several ``close`` calls overlap, each waits up to its own deadline; the
  first deadline to expire with work remaining aborts the remainder for everyone.
"""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

DEFAULT_MAX_QUEUE_SIZE = 64
DEFAULT_CLOSE_DEADLINE_SECONDS = 2.0
MAX_CLOSE_DEADLINE_SECONDS = float(threading.TIMEOUT_MAX)


class ReporterConfigError(ValueError):
    """Invalid reporter configuration or argument."""


@runtime_checkable
class ReportSink(Protocol):
    """Generic destination for queued items. Called only from the worker thread."""

    def deliver(self, item: object) -> None:
        """Deliver one item. May raise; the reporter counts and ignores failures."""


@dataclass(frozen=True)
class ReporterStats:
    """Immutable counter snapshot.

    Semantics (all counts are of items unless stated otherwise):
    - ``submitted``: accepted into the queue.
    - ``delivered``: the sink's ``deliver`` returned normally (may happen after close).
    - ``failed``: the sink's ``deliver`` raised (any ``BaseException``), exception
      content discarded (may happen after close).
    - ``abandoned``: queued items discarded unstarted because a close deadline
      expired. Final: an abandoned item is never delivered.
    - ``in_flight_at_deadline``: 1 if a sink call was still running when a close
      deadline expired, else 0. That item is NOT in ``abandoned``; it lands in
      ``delivered`` or ``failed`` if its call completes.
    - ``pending``: items currently queued or being delivered.
    - ``dropped_full`` / ``dropped_closed`` / ``rejected_worker_dead``: ``submit``
      calls that were not accepted (these are never counted in ``submitted``).

    Invariant: ``submitted == delivered + failed + abandoned + pending``.
    """

    submitted: int = 0
    delivered: int = 0
    failed: int = 0
    abandoned: int = 0
    in_flight_at_deadline: int = 0
    pending: int = 0
    dropped_full: int = 0
    dropped_closed: int = 0
    rejected_worker_dead: int = 0


@runtime_checkable
class AuditReporter(Protocol):
    """Non-blocking best-effort reporter interface."""

    def submit(self, item: object) -> bool:
        """Enqueue without blocking. Returns False if the item was not accepted."""

    def close(self, deadline_seconds: float = DEFAULT_CLOSE_DEADLINE_SECONDS) -> ReporterStats:
        """Stop accepting items and flush for at most ``deadline_seconds``."""

    def stats(self) -> ReporterStats:
        """Return a counter snapshot."""


def _validate_deadline(deadline_seconds: object) -> float:
    if (
        not isinstance(deadline_seconds, (int, float))
        or isinstance(deadline_seconds, bool)
        or not math.isfinite(deadline_seconds)
        or deadline_seconds < 0
        or deadline_seconds > MAX_CLOSE_DEADLINE_SECONDS
    ):
        raise ReporterConfigError(
            "deadline_seconds must be a finite number between 0 and threading.TIMEOUT_MAX."
        )
    return float(deadline_seconds)


class NoOpReporter:
    """Reporter that discards everything. Safe default when reporting is not wired."""

    def submit(self, item: object) -> bool:
        return False

    def close(self, deadline_seconds: float = DEFAULT_CLOSE_DEADLINE_SECONDS) -> ReporterStats:
        _validate_deadline(deadline_seconds)
        return ReporterStats()

    def stats(self) -> ReporterStats:
        return ReporterStats()


class BoundedQueueReporter:
    """Bounded in-memory queue drained by one daemon worker thread."""

    def __init__(
        self,
        sink: ReportSink,
        *,
        max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE,
        thread_name: str = "watchtower-audit-reporter",
    ) -> None:
        if not isinstance(sink, ReportSink):
            raise ReporterConfigError("sink must implement ReportSink.")
        if (
            not isinstance(max_queue_size, int)
            or isinstance(max_queue_size, bool)
            or max_queue_size <= 0
        ):
            raise ReporterConfigError("max_queue_size must be a positive integer.")
        self._sink = sink
        self._max_queue_size = max_queue_size
        self._queue: deque[object] = deque()
        self._cond = threading.Condition()
        # All fields below are guarded by self._cond.
        self._closing = False
        self._abort = False
        self._worker_exited = False
        self._in_flight = False
        self._submitted = 0
        self._delivered = 0
        self._failed = 0
        self._abandoned = 0
        self._in_flight_at_deadline = 0
        self._dropped_full = 0
        self._dropped_closed = 0
        self._rejected_worker_dead = 0
        self._worker = threading.Thread(target=self._run, name=thread_name, daemon=True)
        self._worker.start()

    def submit(self, item: object) -> bool:
        with self._cond:
            if self._closing:
                self._dropped_closed += 1
                return False
            if self._worker_exited:
                self._rejected_worker_dead += 1
                return False
            if len(self._queue) >= self._max_queue_size:
                self._dropped_full += 1
                return False
            self._queue.append(item)
            self._submitted += 1
            self._cond.notify()
            return True

    def stats(self) -> ReporterStats:
        with self._cond:
            return self._snapshot_locked()

    def _snapshot_locked(self) -> ReporterStats:
        return ReporterStats(
            submitted=self._submitted,
            delivered=self._delivered,
            failed=self._failed,
            abandoned=self._abandoned,
            in_flight_at_deadline=self._in_flight_at_deadline,
            pending=len(self._queue) + (1 if self._in_flight else 0),
            dropped_full=self._dropped_full,
            dropped_closed=self._dropped_closed,
            rejected_worker_dead=self._rejected_worker_dead,
        )

    def close(self, deadline_seconds: float = DEFAULT_CLOSE_DEADLINE_SECONDS) -> ReporterStats:
        # Validate before touching any state so an invalid call leaves the reporter usable.
        deadline = _validate_deadline(deadline_seconds)
        deadline_at = time.monotonic() + deadline
        with self._cond:
            self._closing = True
            self._cond.notify_all()
        self._worker.join(timeout=max(0.0, deadline_at - time.monotonic()))
        with self._cond:
            if self._worker.is_alive() or self._queue:
                self._abort_locked()
            return self._snapshot_locked()

    def _abort_locked(self) -> None:
        """Discard unstarted work. Caller holds ``self._cond``."""
        self._abort = True
        self._abandoned += len(self._queue)
        self._queue.clear()
        if self._in_flight:
            self._in_flight_at_deadline = 1
        self._cond.notify_all()

    def _run(self) -> None:
        try:
            self._loop()
        except BaseException:  # noqa: BLE001 - never propagate to threading's excepthook
            pass
        finally:
            with self._cond:
                self._worker_exited = True
                self._cond.notify_all()

    def _loop(self) -> None:
        while True:
            with self._cond:
                # Dequeue, abort check and in-flight marking are one atomic step: once
                # the abort flag is set no unstarted item can begin delivery.
                while not self._queue and not self._closing and not self._abort:
                    self._cond.wait()
                if self._abort or not self._queue:
                    return
                item = self._queue.popleft()
                self._in_flight = True
            ok = False
            try:
                self._sink.deliver(item)
                ok = True
            except BaseException:  # noqa: BLE001 - contain at the sink boundary; text discarded
                pass
            with self._cond:
                self._in_flight = False
                if ok:
                    self._delivered += 1
                else:
                    self._failed += 1
