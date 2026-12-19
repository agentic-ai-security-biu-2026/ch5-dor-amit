"""Policy's client for approval_interface POST /approvals/<id>/consume (Owner B).

Same transport rules as the Audit client (common/audit_client.py): HTTPS only (plain http only on
loopback in isolated test mode, enforced by the loader), certificate verification, no redirects, a
bounded body, and a bounded timeout. Every failure returns (503, reason) so the caller denies.
The caller never retries a consume.
"""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request

from watchtower.common.audit_client import strict_loads

MAX_BODY_BYTES = 16 * 1024
CONSUME_PATH = "/approvals/{approval_id}/consume"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class ApprovalClient:
    def __init__(self, base_url: str, token: str, *, ca_file: str | None = None,
                 allow_plain_http: bool = False, timeout: float = 5.0) -> None:
        if base_url.startswith("https://"):
            context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
            handlers = [_NoRedirect(), urllib.request.HTTPSHandler(context=context)]
        elif base_url.startswith("http://") and allow_plain_http:
            handlers = [_NoRedirect()]
        else:
            raise ValueError("approval URL must be https:// (plain http:// only in an isolated test run)")
        self.base = base_url.rstrip("/")
        self._token = token
        self._opener = urllib.request.build_opener(*handlers)
        self.timeout = timeout

    def consume(self, approval_id: str, body: dict) -> tuple[int, dict]:
        data = json.dumps(body, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(
            self.base + CONSUME_PATH.format(approval_id=approval_id), data=data, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self._token}"})
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_BODY_BYTES + 1)
                status = resp.status
        except urllib.error.HTTPError as err:
            raw = err.read(MAX_BODY_BYTES + 1)
            status = err.code
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
            return 503, {"ok": False, "reason_code": "audit_ack_missing",
                         "error": {"code": "approval_unavailable", "message": "approval did not answer"}}
        if len(raw) > MAX_BODY_BYTES:
            return 503, {"ok": False, "reason_code": "audit_ack_missing"}
        try:
            parsed = strict_loads(raw)
        except (UnicodeDecodeError, ValueError):
            return 503, {"ok": False, "reason_code": "audit_ack_missing"}
        if not isinstance(parsed, dict):
            return 503, {"ok": False, "reason_code": "audit_ack_missing"}
        return status, parsed
