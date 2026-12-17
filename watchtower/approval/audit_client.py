"""Audit ACK client for Human Approval (approval_interface -> audit_service). Stdlib only.

Fails closed. ack() returns True only when the Audit Service answers with a durable ACK that
matches the event it was sent. Every other outcome returns False, and the approval operation is
refused: no URL configured, unreachable, timeout, non-2xx, malformed ACK, or a mismatched ACK.
This module never falls back to a fake. The test-only verifier lives under tests/support and
cannot be selected by configuration.

INTERIM wire format. This is NOT Owner A's Wave 2 Audit Event/ACK contract, which is not agreed yet.
It is provisional and is documented in watchtower/contracts/approval_contract.md, section 9:

  POST {APPROVAL_AUDIT_URL}/events
      Authorization: Bearer <WATCHTOWER_TOKEN_APPROVAL_INTERFACE>
      body: the event object (must contain a string "event_id")
  200/201 response (JSON):
      {"durable": true, "event_id": <same as sent>, "event_sha256": <sha256 of the canonical event>}

The ACK is not signed in this interim format. A signed ACK is a Wave 2 requirement.
"""
from __future__ import annotations

import hashlib
import json
import logging
import urllib.error
import urllib.request

LOG = logging.getLogger("watchtower.approval.audit")
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_ACK_BYTES = 16 * 1024


def canonical_sha256(event: dict) -> str:
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditClient:
    """Real verifier. Sends one event to the Audit Service and checks the ACK. Never raises."""

    def __init__(self, base_url: str, token: str, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("audit URL must start with http:// or https://")
        self.url = base_url.rstrip("/") + "/events"
        self._token = token
        self.timeout = timeout

    def ack(self, event: dict) -> bool:
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            LOG.warning("audit ack refused: event has no event_id")
            return False
        try:
            req = urllib.request.Request(
                self.url,
                data=json.dumps(event, sort_keys=True).encode("utf-8"),
                headers={"Content-Type": "application/json",
                         "Authorization": f"Bearer {self._token}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                if resp.status not in (200, 201):
                    LOG.warning("audit ack refused: status %s", resp.status)
                    return False
                raw = resp.read(MAX_ACK_BYTES + 1)
        except urllib.error.HTTPError as err:
            LOG.warning("audit ack refused: status %s", err.code)
            return False
        except (urllib.error.URLError, TimeoutError, OSError):
            LOG.warning("audit ack refused: audit service unreachable or timed out")
            return False
        if len(raw) > MAX_ACK_BYTES:
            LOG.warning("audit ack refused: ACK too large")
            return False
        try:
            ack = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            LOG.warning("audit ack refused: ACK is not JSON")
            return False
        if not isinstance(ack, dict) or ack.get("durable") is not True:
            LOG.warning("audit ack refused: ACK is not marked durable")
            return False
        if ack.get("event_id") != event_id:
            LOG.warning("audit ack refused: ACK event_id does not match")
            return False
        if ack.get("event_sha256") != canonical_sha256(event):
            LOG.warning("audit ack refused: ACK digest does not match the event")
            return False
        return True
