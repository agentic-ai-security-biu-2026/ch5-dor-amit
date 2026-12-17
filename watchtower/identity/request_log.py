"""Operational request log for Layer 1 decisions.

This is NOT the Layer 5 audit trail (that is Owner A's independent Audit Service).
It writes one JSON line per identity check through the ``watchtower.identity.requests``
logger, so the caller identity is visible during development and tests.
"""
from __future__ import annotations

import json
import logging

logger = logging.getLogger("watchtower.identity.requests")


def log_identity_check(service: str, path: str, identity: str | None) -> None:
    outcome = "rejected" if identity is None else "accepted"
    logger.info(json.dumps({
        "event": "identity_check",
        "service": service,
        "identity": identity,
        "path": path,
        "outcome": outcome,
    }, sort_keys=True))
