"""Audit ACK client for Human Approval (approval_interface -> audit_service). Stdlib only.

Implements the Durable ACK verification of the Audit Event & Durable ACK contract (section 4.1).
Fails closed: ack() returns an AckReceipt only when every check passes. Every other outcome returns
None and the approval operation is refused: no URL configured, unreachable, timeout, redirect, any
status other than 200/201, non-strict JSON, a missing or mismatched field, or a digest mismatch.

Wire format (audit contract sections 2 and 4):
  POST {APPROVAL_AUDIT_URL}/audit/events
      Authorization: Bearer <WATCHTOWER_TOKEN_APPROVAL_INTERFACE>
      Content-Type: application/json
      body: canonical JSON of the event (sorted keys, compact separators, ensure_ascii=False,
            allow_nan=False). payload_sha256 is the SHA-256 of exactly these bytes.
  201 (new commit) or 200 (identical replay) with a JSON body:
      {"ok": true, "durable_ack": true, "status": "durably_persisted", "ack_id": "ack-<32 hex>",
       "event_id": <same as sent>, "payload_sha256": <same as sent>,
       "persisted_at_utc": "YYYY-MM-DDTHH:MM:SSZ", "idempotent_replay": <bool>}

Transport: HTTPS with certificate verification. The CA bundle comes from APPROVAL_AUDIT_CA_FILE when
set. Plain http:// is accepted only for a loopback address in an isolated synthetic test run
(WATCHTOWER_TEST_MODE=isolated_synthetic); see approval/server.py load_config. Redirects are never
followed.

Not yet verified here: the Audit Service itself (owned by Owner A) does not exist yet. Tests use a
stub server under tests/, which proves this client's checks and nothing about the real service.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

LOG = logging.getLogger("watchtower.approval.audit")
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_ACK_BYTES = 16 * 1024
EVENTS_PATH = "/audit/events"
EVENT_ID_RE = re.compile(r"^evt-[0-9a-f]{32}$")
ACK_ID_RE = re.compile(r"^ack-[0-9a-f]{32}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class AckReceipt:
    """A verified Durable ACK. Only AuditClient.ack() creates one, after every check passes."""

    ack_id: str
    event_id: str
    payload_sha256: str
    persisted_at_utc: str


def canonical_bytes(event: dict) -> bytes:
    """Audit contract section 2.1: the exact bytes that are both sent and hashed."""
    return json.dumps(event, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def canonical_sha256(event: dict) -> str:
    return hashlib.sha256(canonical_bytes(event)).hexdigest()


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str):
    raise ValueError(f"non-finite JSON constant {name}")


def strict_loads(raw: bytes) -> object:
    """JSON parse that rejects duplicate keys and NaN/Infinity (audit contract section 2.1)."""
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates,
                      parse_constant=_reject_constant)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: returning None makes urllib raise HTTPError for the 3xx response."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class AuditClient:
    """Real verifier. Sends one event to the Audit Service and checks the ACK. Never raises from ack()."""

    def __init__(self, base_url: str, token: str, *, ca_file: str | None = None,
                 allow_plain_http: bool = False, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        if base_url.startswith("https://"):
            pass
        elif base_url.startswith("http://") and allow_plain_http:
            pass  # isolated synthetic test run on loopback only; enforced by the loader
        else:
            raise ValueError("audit URL must be https:// (plain http:// only in an isolated test run)")
        self.url = base_url.rstrip("/") + EVENTS_PATH
        self._token = token
        self.timeout = timeout
        if base_url.startswith("https://"):
            context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
            self._opener = urllib.request.build_opener(
                _NoRedirect(), urllib.request.HTTPSHandler(context=context))
        else:
            self._opener = urllib.request.build_opener(_NoRedirect())

    def ack(self, event: dict) -> AckReceipt | None:
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not EVENT_ID_RE.match(event_id):
            LOG.warning("audit ack refused: event_id is not evt-<32 hex>")
            return None
        try:
            body = canonical_bytes(event)
        except (TypeError, ValueError):
            LOG.warning("audit ack refused: event is not canonical JSON")
            return None
        expected_sha = hashlib.sha256(body).hexdigest()
        req = urllib.request.Request(
            self.url, data=body, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self._token}"},
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = resp.status
                raw = resp.read(MAX_ACK_BYTES + 1)
        except urllib.error.HTTPError as err:
            LOG.warning("audit ack refused: status %s", err.code)
            return None
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
            LOG.warning("audit ack refused: audit service unreachable, timed out, or TLS failed")
            return None
        if status not in (200, 201):
            LOG.warning("audit ack refused: status %s is not a durable ACK", status)
            return None
        if len(raw) > MAX_ACK_BYTES:
            LOG.warning("audit ack refused: ACK too large")
            return None
        try:
            ack = strict_loads(raw)
        except (UnicodeDecodeError, ValueError):
            LOG.warning("audit ack refused: ACK is not strict JSON")
            return None
        return _verify(ack, event_id, expected_sha, status)


def _verify(ack: object, event_id: str, expected_sha: str, status: int) -> AckReceipt | None:
    """Audit contract section 4.1, checks 1-6 that apply to the body (transport is checked above)."""
    if not isinstance(ack, dict):
        LOG.warning("audit ack refused: ACK body is not an object")
        return None
    if ack.get("ok") is not True or ack.get("durable_ack") is not True:
        LOG.warning("audit ack refused: ACK is not marked durable")
        return None
    if ack.get("status") != "durably_persisted":
        LOG.warning("audit ack refused: ACK status is not durably_persisted")
        return None
    ack_id, persisted = ack.get("ack_id"), ack.get("persisted_at_utc")
    if not (isinstance(ack_id, str) and ACK_ID_RE.match(ack_id)):
        LOG.warning("audit ack refused: ack_id malformed")
        return None
    if not (isinstance(persisted, str) and UTC_RE.match(persisted)):
        LOG.warning("audit ack refused: persisted_at_utc malformed")
        return None
    if ack.get("event_id") != event_id:
        LOG.warning("audit ack refused: ACK event_id does not match")
        return None
    if ack.get("payload_sha256") != expected_sha or not SHA256_RE.match(expected_sha):
        LOG.warning("audit ack refused: ACK payload_sha256 does not match the sent event")
        return None
    if "idempotent_replay" in ack and not isinstance(ack["idempotent_replay"], bool):
        LOG.warning("audit ack refused: idempotent_replay is not a boolean")
        return None
    if status == 200 and ack.get("idempotent_replay") is not True:
        LOG.warning("audit ack refused: 200 must be an idempotent replay")
        return None
    return AckReceipt(ack_id=ack_id, event_id=event_id, payload_sha256=expected_sha,
                      persisted_at_utc=persisted)
