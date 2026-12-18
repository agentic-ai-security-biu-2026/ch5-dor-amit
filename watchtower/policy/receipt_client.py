"""Policy's ACK #2 receipt lookup: GET /audit/receipts/{event_id} on audit_service (audit contract 4.2).

Owner B. Policy uses its own Layer 1 identity (policy_enforcement -> audit_service edge, WATCHTOWER_TOKEN_POLICY_ENFORCEMENT).
No new token. The lookup is read-only and returns only the receipt and binding fields (Schema 4).

The event_id reaches Policy through the approval relay, so it is untrusted input. It is checked with fullmatch
against evt-<32 lowercase hex> before any URL is built. Transport follows the same rules as the Audit client:
HTTPS with certificate verification, plain http:// only on loopback in an isolated synthetic test run, and no
redirects. Any failure returns None, and the caller treats None as "receipt not verified" (fail closed).
"""
from __future__ import annotations

import logging
import re
import ssl
import urllib.error
import urllib.request

from watchtower.common.audit_client import DEFAULT_TIMEOUT_SECONDS, _NoRedirect, strict_loads

LOG = logging.getLogger("watchtower.policy.receipts")
RECEIPT_PATH = "/audit/receipts/"
MAX_RECEIPT_BYTES = 4 * 1024
EVENT_ID_RE = re.compile(r"evt-[0-9a-f]{32}")  # used with fullmatch: no trailing newline is accepted


def valid_event_id(value: object) -> bool:
    return isinstance(value, str) and EVENT_ID_RE.fullmatch(value) is not None


class ReceiptClient:
    def __init__(self, base_url: str, token: str, *, ca_file: str | None = None,
                 allow_plain_http: bool = False, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        if base_url.startswith("https://"):
            pass
        elif base_url.startswith("http://") and allow_plain_http:
            pass  # isolated synthetic test run on loopback only; enforced by the loader
        else:
            raise ValueError("audit URL must be https:// (plain http:// only in an isolated test run)")
        self.base = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout
        if base_url.startswith("https://"):
            context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
            self._opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=context))
        else:
            self._opener = urllib.request.build_opener(_NoRedirect())

    def get(self, event_id: object) -> dict | None:
        """The receipt body (a dict) for a committed event, or None for any failure. Never raises."""
        if not valid_event_id(event_id):
            LOG.warning("receipt lookup refused: event_id is not evt-<32 hex>")
            return None
        req = urllib.request.Request(
            f"{self.base}{RECEIPT_PATH}{event_id}", method="GET",
            headers={"Authorization": f"Bearer {self._token}"},
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = resp.status
                raw = resp.read(MAX_RECEIPT_BYTES + 1)
        except urllib.error.HTTPError as err:
            LOG.warning("receipt lookup refused: status %s", err.code)
            return None
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
            LOG.warning("receipt lookup refused: audit unreachable, timed out, or TLS failed")
            return None
        if status != 200:
            LOG.warning("receipt lookup refused: status %s", status)
            return None
        if len(raw) > MAX_RECEIPT_BYTES:
            LOG.warning("receipt lookup refused: receipt too large")
            return None
        try:
            body = strict_loads(raw)
        except (UnicodeDecodeError, ValueError):
            LOG.warning("receipt lookup refused: receipt is not strict JSON")
            return None
        return body if isinstance(body, dict) else None
