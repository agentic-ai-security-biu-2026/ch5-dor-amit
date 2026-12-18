"""Approval audit envelopes: thin wrapper over watchtower/common/audit_events.py (source approval_interface)."""
from __future__ import annotations

from watchtower.common.audit_events import EventError, new_event_id  # noqa: F401 - re-exported
from watchtower.common import audit_events as _common

SOURCE = "approval_interface"


def build_event(**fields) -> dict:
    return _common.build_event(source=SOURCE, **fields)


def validate_event(event: dict) -> None:
    _common.validate_event(event, source=SOURCE)
