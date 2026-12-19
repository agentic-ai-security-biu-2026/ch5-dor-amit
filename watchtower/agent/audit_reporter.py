"""Compatibility re-export of the shared Audit queue in ``watchtower.common.audit_queue``.

Preserves all existing imports and public interfaces for Harness and its tests
without duplicating the bounded queue implementation.
"""
from watchtower.common.audit_queue import (  # noqa: F401
    DEFAULT_CLOSE_DEADLINE_SECONDS,
    DEFAULT_MAX_QUEUE_SIZE,
    MAX_CLOSE_DEADLINE_SECONDS,
    AuditReporter,
    BoundedQueueReporter,
    NoOpReporter,
    ReporterConfigError,
    ReporterStats,
    ReportSink,
    _validate_deadline,
)

__all__ = [
    "AuditReporter",
    "BoundedQueueReporter",
    "DEFAULT_CLOSE_DEADLINE_SECONDS",
    "DEFAULT_MAX_QUEUE_SIZE",
    "MAX_CLOSE_DEADLINE_SECONDS",
    "NoOpReporter",
    "ReportSink",
    "ReporterConfigError",
    "ReporterStats",
]
