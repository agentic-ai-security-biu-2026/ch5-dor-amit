"""Human Approval logic (Approval Contract, watchtower/contracts/approval_contract.md).

Stdlib only. This module does NOT enable restart_service. Policy does not call it
yet, and restart_service stays denied at Policy and at the Tool Backend. What it
provides is:

  create(approver, body)    record an on-call decision (approved or denied)
  check(approval_id, body)  read-only: is this approval valid, unused, unexpired, and bound to these args?
  consume(approval_id, body) atomically move approved -> consumed, after a durable Audit ACK

Both create and consume need a durable Audit ACK (audit contract section 4.1). If the ACK is
missing, unverifiable, or raises, the change is rolled back and the request is refused (fail closed).
The default verifier, NoAuditService, always reports "no ACK". The real verifier is
audit_client.AuditClient, configured by APPROVAL_AUDIT_URL. Tests inject a verifier.

Phase 2 event handling: every audit event is built by events.build_event (contract 2.2 envelope) and
uses a catalog event type (contract 3.2). A failed consume attempt is audited as
approval_consume_attempted. An Audit failure there does not change the deny.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol

from .audit_client import AckReceipt
from .events import EventError, build_event
from .store import ApprovalStore

SERVICE_NAME = "payment-worker"
ACTION = "restart_service"
APPROVER_ROLE = "oncall_engineer"
LIFETIME = timedelta(minutes=10)  # approval contract, section 5 (proposed default)
ARG_KEYS = frozenset({"service", "reason", "incident_id", "evidence_ref"})
ARG_TEXT_MAX = 300
DECIDE_KEYS = frozenset({"incident_id", "service", "action", "args", "decision"})
REQUEST_KEYS = frozenset({"call_id", "incident_id", "service", "action", "args"})
DECISIONS = ("approved", "denied")
# Canonical incident id (approval contract section 4: "inc-<hex>"; audit contract 2.2 regex).
INCIDENT_ID_RE = re.compile(r"^inc-[0-9a-f]{12,64}$")
CALL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
APPROVAL_ID_RE = re.compile(r"^apr-[0-9a-f]{32}$")

REASON_STATUS = {
    "approval_missing": 404,
    "invalid_request": 400,
    "audit_ack_missing": 503,
}
DENY_STATUS = 403


class ValidationError(ValueError):
    pass


class AuditUnavailable(Exception):
    """Raised inside a write transaction so the transaction rolls back."""


class AuditAckVerifier(Protocol):
    def ack(self, event: dict) -> AckReceipt | None:
        """Return a verified AckReceipt only for a durable acknowledgment; None otherwise."""


class NoAuditService:
    """Default verifier: no Audit Service is configured, so no ACK. Fails closed."""

    def ack(self, event: dict) -> AckReceipt | None:
        return None


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def binding_for(args: dict) -> str:
    """SHA-256 of the canonical JSON of the exact restart arguments (contract section 4)."""
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _require_keys(body: object, allowed: frozenset[str]) -> dict:
    if not isinstance(body, dict):
        raise ValidationError("request body must be a JSON object")
    extra = set(body) - allowed
    missing = allowed - set(body)
    if extra:
        raise ValidationError(f"unknown field(s): {sorted(extra)}")
    if missing:
        raise ValidationError(f"missing field(s): {sorted(missing)}")
    return body


def _validate_args(args: object, incident_id: str) -> dict:
    if not isinstance(args, dict):
        raise ValidationError("args must be an object")
    if set(args) != ARG_KEYS:
        raise ValidationError(f"args must have exactly these fields: {sorted(ARG_KEYS)}")
    for key in ("reason", "evidence_ref", "service", "incident_id"):
        value = args[key]
        if not isinstance(value, str) or not (1 <= len(value) <= ARG_TEXT_MAX):
            raise ValidationError(f"args.{key} must be a string of 1-{ARG_TEXT_MAX} characters")
    if args["service"] != SERVICE_NAME:
        raise ValidationError("args.service must be payment-worker")
    if args["incident_id"] != incident_id:
        raise ValidationError("args.incident_id must match incident_id")
    return args


def _validate_common(body: dict) -> tuple[str, dict]:
    incident_id = body["incident_id"]
    if not isinstance(incident_id, str) or not INCIDENT_ID_RE.match(incident_id):
        raise ValidationError("incident_id must be canonical inc-<12-64 lowercase hex>")
    if body["service"] != SERVICE_NAME:
        raise ValidationError("service must be payment-worker")
    if body["action"] != ACTION:
        raise ValidationError("action must be restart_service")
    return incident_id, _validate_args(body["args"], incident_id)


def validate_decide(body: object) -> dict:
    data = _require_keys(body, DECIDE_KEYS)
    incident_id, args = _validate_common(data)
    if data["decision"] not in DECISIONS:
        raise ValidationError("decision must be approved or denied")
    return {"incident_id": incident_id, "service": SERVICE_NAME, "action": ACTION,
            "args": args, "decision": data["decision"]}


def validate_request(body: object) -> dict:
    data = _require_keys(body, REQUEST_KEYS)
    if not isinstance(data["call_id"], str) or not CALL_ID_RE.match(data["call_id"]):
        raise ValidationError("call_id must match ^[A-Za-z0-9_-]{1,64}$")
    incident_id, args = _validate_common(data)
    return {"call_id": data["call_id"], "incident_id": incident_id, "service": SERVICE_NAME,
            "action": ACTION, "args": args}


def validate_approval_id(approval_id: str) -> str:
    if not APPROVAL_ID_RE.match(approval_id):
        raise ValidationError("approval_id is malformed")
    return approval_id


def _evaluate(row: dict | None, request: dict, now: str) -> str | None:
    """Return the first failing check's reason code, or None if the approval is usable."""
    if row is None:
        return "approval_missing"
    if row["decision"] == "denied" or row["state"] == "denied":
        return "approval_denied"
    if row["state"] == "consumed":
        return "approval_already_consumed"
    if now >= row["expires_at"]:
        return "approval_expired"
    if request["incident_id"] != row["incident_id"]:
        return "approval_incident_mismatch"
    if request["service"] != row["service"]:
        return "wrong_service"
    if request["action"] != row["action"]:
        return "approval_action_mismatch"
    if binding_for(request["args"]) != row["action_binding"]:
        return "approval_binding_mismatch"
    return None


def _deny(reason: str, message: str, status: int | None = None) -> tuple[int, dict]:
    status = status if status is not None else REASON_STATUS.get(reason, DENY_STATUS)
    retryable = reason == "audit_ack_missing"
    return status, {"ok": False, "decision": "deny", "reason_code": reason,
                    "error": {"code": reason, "message": message, "retryable": retryable}}


class ApprovalService:
    def __init__(self, store: ApprovalStore, audit: AuditAckVerifier | None = None,
                 clock: Callable[[], datetime] = utc_now) -> None:
        self.store = store
        self.audit = audit or NoAuditService()
        self.clock = clock

    def _acked(self, event: dict) -> bool:
        """True only for a verified AckReceipt. Anything else (None, False, raise) is a missing ACK."""
        try:
            return isinstance(self.audit.ack(event), AckReceipt)
        except Exception:  # noqa: BLE001 - any verifier failure is a missing ACK
            return False

    def create(self, approver: str, body: object) -> tuple[int, dict]:
        """Record a human decision. The approver comes from the authenticated identity, never from the body."""
        try:
            data = validate_decide(body)
        except ValidationError as err:
            return _deny("invalid_request", str(err))
        decided = self.clock()
        record = {
            "approval_id": f"apr-{uuid.uuid4().hex}",
            "approver": approver,
            "approver_role": APPROVER_ROLE,
            "incident_id": data["incident_id"],
            "service": data["service"],
            "action": data["action"],
            "action_binding": binding_for(data["args"]),
            "decision": data["decision"],
            "state": data["decision"],
            "decided_at": iso(decided),
            "expires_at": iso(decided + LIFETIME),
            "consumed_at": None,
        }
        try:
            event = build_event(
                event_type="approval_decision_recorded", severity="info",
                incident_id=record["incident_id"], actor=approver,
                actor_provenance="asserted_human_approver", action=ACTION,
                decision=record["decision"], reason_code=f"human_{record['decision']}",
                correlation_id=record["approval_id"], occurred_at_utc=record["decided_at"],
                metadata={"action_binding": record["action_binding"]})
        except EventError as err:
            return _deny("invalid_request", f"audit event rejected locally: {err}")
        try:
            with self.store.write() as con:
                cols = ", ".join(record)
                marks = ", ".join("?" for _ in record)
                con.execute(f"INSERT INTO approvals ({cols}) VALUES ({marks})", tuple(record.values()))
                if not self._acked(event):
                    raise AuditUnavailable()  # rolls back the INSERT
        except AuditUnavailable:
            return _deny("audit_ack_missing", "no durable Audit ACK; decision not recorded")
        return 201, {"ok": True, "approval": record}

    def check(self, approval_id: str, body: object) -> tuple[int, dict]:
        """Read-only. Never changes state. Policy may call it to ask 'is this usable?'."""
        try:
            validate_approval_id(approval_id)
            request = validate_request(body)
        except ValidationError as err:
            return _deny("invalid_request", str(err))
        row = self.store.read(approval_id)
        reason = _evaluate(row, request, iso(self.clock()))
        return 200, {"ok": True, "valid": reason is None, "reason_code": reason or "allowed_approval",
                     "approval_id": approval_id}

    def _attempt_event(self, approval_id: str, request: dict, reason: str, now: str) -> dict | None:
        try:
            return build_event(
                event_type="approval_consume_attempted", severity="warning",
                incident_id=request["incident_id"], actor="policy_enforcement",
                actor_provenance="delegated_caller", action=ACTION, decision="rejected",
                reason_code=reason, correlation_id=approval_id, occurred_at_utc=now,
                metadata={"call_id": request["call_id"]})
        except EventError:
            return None

    def consume(self, approval_id: str, body: object) -> tuple[int, dict]:
        """Atomically approved -> consumed. Only after the Audit ACK. Fails closed on any problem."""
        try:
            validate_approval_id(approval_id)
            request = validate_request(body)
        except ValidationError as err:
            return _deny("invalid_request", str(err))
        now = iso(self.clock())
        try:
            with self.store.write() as con:
                row = con.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
                row = dict(row) if row is not None else None
                reason = _evaluate(row, request, now)
                if reason is not None:
                    # Failed attempt: audited best-effort. The deny stands whether or not Audit records it.
                    attempt = self._attempt_event(approval_id, request, reason, now)
                    recorded = attempt is not None and self._acked(attempt)
                    status = 404 if reason == "approval_missing" else DENY_STATUS
                    code, out = _deny(reason, f"approval not usable: {reason}", status)
                    out["attempt_audit_recorded"] = recorded
                    return code, out  # no state write: nothing to roll back
                try:
                    event = build_event(
                        event_type="approval_consumed", severity="high",
                        incident_id=request["incident_id"], actor="policy_enforcement",
                        actor_provenance="delegated_caller", action=ACTION, decision="consumed",
                        reason_code="approval_consumed", correlation_id=approval_id,
                        occurred_at_utc=now,
                        metadata={"action_binding": row["action_binding"], "call_id": request["call_id"]})
                except EventError as err:
                    return _deny("invalid_request", f"audit event rejected locally: {err}")
                if not self._acked(event):
                    raise AuditUnavailable()
                cur = con.execute(
                    "UPDATE approvals SET state = 'consumed', consumed_at = ? "
                    "WHERE approval_id = ? AND state = 'approved' AND expires_at > ?",
                    (now, approval_id, now))
                if cur.rowcount != 1:
                    return _deny("approval_already_consumed", "approval was consumed concurrently")
                row["state"] = "consumed"
                row["consumed_at"] = now
        except AuditUnavailable:
            return _deny("audit_ack_missing", "no durable Audit ACK; approval not consumed")
        return 200, {"ok": True, "decision": "allow", "approval": row}
