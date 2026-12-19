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

Phase 3 ordering (audit contract 8.2-8.4): every state change is committed together with its audit
outbox row, in one short transaction. The HTTP call to Audit happens after the commit, with no lock
held. A row is marked delivered only after a verified Durable ACK. Undelivered rows are replayed with
the same event_id (replay() runs at startup). A failed consume attempt is audited as
approval_consume_attempted and never changes the deny.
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
    if not isinstance(incident_id, str) or not INCIDENT_ID_RE.fullmatch(incident_id):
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
    if row["state"] == "pending_audit":
        return "approval_audit_pending"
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


def _deny(reason: str, message: str, status: int | None = None, retryable: bool | None = None) -> tuple[int, dict]:
    status = status if status is not None else REASON_STATUS.get(reason, DENY_STATUS)
    if retryable is None:  # default: only a missing create/consume ACK is marked retryable
        retryable = reason == "audit_ack_missing"
    return status, {"ok": False, "decision": "deny", "reason_code": reason,
                    "error": {"code": reason, "message": message, "retryable": retryable}}


def _canonical_text(event: dict) -> str:
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _receipt_json(receipt: AckReceipt) -> dict:
    return {"ack_id": receipt.ack_id, "event_id": receipt.event_id,
            "payload_sha256": receipt.payload_sha256, "persisted_at_utc": receipt.persisted_at_utc}


class ApprovalService:
    def __init__(self, store: ApprovalStore, audit: AuditAckVerifier | None = None,
                 clock: Callable[[], datetime] = utc_now) -> None:
        self.store = store
        self.audit = audit or NoAuditService()
        self.clock = clock

    # --- outbox delivery ---------------------------------------------------------

    def _acked(self, event: dict) -> AckReceipt | None:
        """The verified receipt, or None. Only an AckReceipt counts (a bare True does not)."""
        try:
            receipt = self.audit.ack(event)
        except Exception:  # noqa: BLE001 - any verifier failure is a missing ACK
            return None
        return receipt if isinstance(receipt, AckReceipt) else None

    def _outbox(self, con, event: dict, approval_id: str, now: str) -> None:
        con.execute(
            "INSERT INTO audit_outbox (event_id, approval_id, event_type, payload_json, payload_sha256, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (event["event_id"], approval_id, event["event_type"], _canonical_text(event),
             hashlib.sha256(_canonical_text(event).encode("utf-8")).hexdigest(), now))

    def _deliver(self, event_id: str) -> AckReceipt | None:
        """Send one outbox row to Audit (no lock held) and record a verified ACK. Replays are safe."""
        row = self.store.outbox_row(event_id)
        if row is None:
            return None
        if row["delivered"]:
            return AckReceipt(ack_id=row["ack_id"], event_id=event_id,
                              payload_sha256=row["payload_sha256"], persisted_at_utc=row["persisted_at_utc"])
        event = json.loads(row["payload_json"])  # the exact canonical event that was committed
        receipt = self._acked(event)
        if receipt is None:
            return None
        with self.store.write() as con:
            con.execute("UPDATE audit_outbox SET delivered = 1, ack_id = ?, persisted_at_utc = ? "
                        "WHERE event_id = ? AND delivered = 0",
                        (receipt.ack_id, receipt.persisted_at_utc, event_id))
            if row["event_type"] == "approval_decision_recorded":
                # pending_audit -> approved or denied, only now that Audit has the decision.
                con.execute("UPDATE approvals SET state = decision WHERE approval_id = ? AND state = 'pending_audit'",
                            (row["approval_id"],))
        return receipt

    def replay(self) -> int:
        """Retry every undelivered outbox row with its original event_id. Returns the number delivered."""
        delivered = 0
        for row in self.store.undelivered():
            if self._deliver(row["event_id"]) is not None:
                delivered += 1
        return delivered

    # --- create ----------------------------------------------------------------------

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
            "state": "pending_audit",  # not usable until Audit has the decision (audit contract 8.2)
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
        with self.store.write() as con:  # commit first; no HTTP inside the transaction
            cols = ", ".join(record)
            marks = ", ".join("?" for _ in record)
            con.execute(f"INSERT INTO approvals ({cols}) VALUES ({marks})", tuple(record.values()))
            self._outbox(con, event, record["approval_id"], iso(decided))
        if self._deliver(event["event_id"]) is None:
            return 503, {"ok": False, "decision": "deny", "reason_code": "audit_ack_missing",
                         "approval_id": record["approval_id"], "state": "pending_audit",
                         "error": {"code": "audit_ack_missing",
                                   "message": "decision committed as pending_audit; not usable until Audit ACKs it",
                                   "retryable": True}}
        stored = self.store.read(record["approval_id"])
        return 201, {"ok": True, "approval": stored}

    # --- check (read-only) -------------------------------------------------------------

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

    # --- consume ---------------------------------------------------------------------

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
        """Atomically approved -> consumed, committed with its outbox row. The Audit ACK is sent after the
        commit. Only a verified ACK returns 200, and Policy may forward only after that 200."""
        try:
            validate_approval_id(approval_id)
            request = validate_request(body)
        except ValidationError as err:
            return _deny("invalid_request", str(err))
        now = iso(self.clock())
        with self.store.write() as con:
            row = con.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
            row = dict(row) if row is not None else None
            reason = _evaluate(row, request, now)
            if reason is None:
                event = build_event(
                    event_type="approval_consumed", severity="high",
                    incident_id=request["incident_id"], actor="policy_enforcement",
                    actor_provenance="delegated_caller", action=ACTION, decision="consumed",
                    reason_code="approval_consumed", correlation_id=approval_id, occurred_at_utc=now,
                    metadata={"action_binding": row["action_binding"], "call_id": request["call_id"]})
                cur = con.execute(
                    "UPDATE approvals SET state = 'consumed', consumed_at = ? "
                    "WHERE approval_id = ? AND state = 'approved' AND expires_at > ?",
                    (now, approval_id, now))
                if cur.rowcount != 1:  # cannot happen under BEGIN IMMEDIATE; kept as a guard
                    reason = "approval_already_consumed"
                else:
                    self._outbox(con, event, approval_id, now)
                    row["state"], row["consumed_at"] = "consumed", now
            if reason is not None:
                attempt = self._attempt_event(approval_id, request, reason, now)
                if attempt is not None:
                    self._outbox(con, attempt, approval_id, now)
        # Lock released. Deliver the committed row, or the attempt row, to Audit.
        if reason is None:
            receipt = self._deliver(event["event_id"])
            if receipt is None:
                return _deny("audit_ack_missing",
                             "approval consumed locally but no Audit ACK yet; the outbox will retry; "
                             "Policy must not call the backend", 503, retryable=False)
            # Only a verified ACK got us here. Policy does not trust this value: it looks the event up by
            # event_id on audit_service (audit contract 4.2) and recomputes every binding field itself.
            return 200, {"ok": True, "decision": "allow", "approval": row,
                         "event_id": receipt.event_id}
        recorded = attempt is not None and self._deliver(attempt["event_id"]) is not None
        status = 404 if reason == "approval_missing" else DENY_STATUS
        code, out = _deny(reason, f"approval not usable: {reason}", status)
        out["attempt_audit_recorded"] = recorded
        return code, out
