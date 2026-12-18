"""Layer 3 sensitive-action path for restart_service (Owner B). Contracts: policy_contract.md (Wave 2
extension), approval_contract.md sections 7-8, audit_contract.md sections 4.1 and 8.4.

Order (audit contract 8.4), every step fail-closed:
  1. approval_id well formed; restart args exact and bound to the request incident.
  2. deterministic preconditions: diagnostic evidence recorded by Policy and fresh; no restart of this
     service inside the cooldown.
  3. ACK #1: Policy submits restart_authorization_intent to Audit and needs a verified receipt.
  4. approval consume (approval_interface): committed before its own ACK. Policy gets 200 + receipt only
     when that ACK succeeded.
  5. ACK #2: Policy verifies the receipt through a verifier. The default verifier fails closed, because
     the real verification endpoint (a read-only Audit lookup) does not exist yet. A relayed receipt is
     never enough on its own.
  6. restart attempt recorded, then forwarded to the gateway. The outcome is recorded as observed. A
     timeout or unknown outcome is never retried.

Gating: RESTART_PATH_ENABLED is a code constant, not configuration, and it is False. While it is False,
server.py never calls this module, so restart_service stays denied with tool_not_enabled. Tests set
it through a patch. Steps 2-6 do not run in normal operation.

Proposed thresholds (open items, not decided here, for Owner A review):
  EVIDENCE_MAX_AGE  10 minutes between the diagnostic and the restart request
  RESTART_COOLDOWN  30 minutes between two restart attempts for the same service
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol

from watchtower.common.audit_client import AckReceipt
from watchtower.common.audit_events import EventError, build_event

from .state import PolicyState, parse_utc

RESTART_PATH_ENABLED = False  # NOT configuration. Flip only by a reviewed code change after Wave 2 sign-off.
SERVICE_NAME = "payment-worker"
ACTION = "restart_service"
ARG_KEYS = frozenset({"service", "reason", "incident_id", "evidence_ref"})
ARG_TEXT_MAX = 300
EVIDENCE_REF_RE = re.compile(r"^[0-9a-f]{32}$")       # a Policy execution_id
APPROVAL_ID_RE = re.compile(r"^apr-[0-9a-f]{32}$")
INCIDENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
CALL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
EVIDENCE_MAX_AGE = timedelta(minutes=10)  # PROPOSED (open item)
RESTART_COOLDOWN = timedelta(minutes=30)  # PROPOSED (open item)


class AckVerifier(Protocol):
    def verify(self, receipt: AckReceipt, expected: dict) -> bool:
        """True only when Audit itself confirms the receipt matches the expected event."""


class UnavailableAckVerifier:
    """Default: no Audit lookup endpoint exists, so ACK #2 cannot be verified. Fails closed."""

    def verify(self, receipt: AckReceipt, expected: dict) -> bool:
        return False


class ApprovalConsumer(Protocol):
    def consume(self, approval_id: str, body: dict) -> tuple[int, dict]:
        """POST /approvals/<id>/consume. Returns (status, body). Never raises for a refusal."""


class AuditSink(Protocol):
    def ack(self, event: dict) -> AckReceipt | None: ...


@dataclass
class RestartDeps:
    state: PolicyState
    audit: AuditSink
    approval: ApprovalConsumer
    verifier: AckVerifier
    forward: Callable[[str, dict], tuple[int, dict]]
    classify: Callable[[int, object], str]  # server.outcome_for: EXECUTED / DENIED / REJECTED / UNKNOWN
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def binding_for(args: dict) -> str:
    """Same canonical binding as approval_contract section 4 (checked against approval in tests)."""
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def restart_args_ok(args: object, incident_id: str) -> str | None:
    """Return None if valid, else the reason. Exact field set, service, bounds, and incident binding."""
    if not isinstance(args, dict) or set(args) != ARG_KEYS:
        return "args must have exactly service, reason, incident_id, evidence_ref"
    if args["service"] != SERVICE_NAME:
        return "args.service must be payment-worker"
    for key in ("reason", "incident_id", "evidence_ref"):
        if not isinstance(args[key], str):
            return f"args.{key} must be a string"
    if not (1 <= len(args["reason"]) <= ARG_TEXT_MAX):
        return "args.reason length out of bounds"
    if not EVIDENCE_REF_RE.match(args["evidence_ref"]):
        return "args.evidence_ref must be a Policy execution_id"
    if args["incident_id"] != incident_id:
        return "args.incident_id must match the request incident_id"
    return None


def _precondition(deps: RestartDeps, args: dict, incident_id: str, now: datetime) -> str | None:
    """Deterministic preconditions (proposed). Any fact that cannot be verified is a failure."""
    recorded = deps.state.evidence_recorded_at(args["evidence_ref"], incident_id, SERVICE_NAME)
    if recorded is None:
        return "no diagnostic evidence recorded by Policy for this incident and service"
    if now - parse_utc(recorded) > EVIDENCE_MAX_AGE:
        return "diagnostic evidence is older than the allowed age"
    last = deps.state.last_restart_started(SERVICE_NAME)
    if last is not None and now - parse_utc(last) < RESTART_COOLDOWN:
        return "restart cooldown has not elapsed"
    return None


def _event(event_type: str, **fields) -> dict:
    return build_event(source="policy_enforcement", event_type=event_type, actor="policy_enforcement",
                       actor_provenance="service_self", action=ACTION, **fields)


OUTCOME_DECISION = {"EXECUTED": "executed", "DENIED": "denied", "REJECTED": "rejected", "UNKNOWN": "unknown"}


def _deny(reason: str, message: str) -> tuple[int, dict, str, str]:
    body = {"ok": False, "error": {"code": reason, "message": message, "retryable": False}}
    return 403, body, "deny", reason


def authorize_restart(payload: dict, deps: RestartDeps) -> tuple[int, dict, str, str]:
    """Run steps 1-6. Returns (http_status, body, decision, reason_code). Never forwards unless every step passed."""
    call_id, incident_id, args = payload["call_id"], payload["incident_id"], payload["args"]
    approval_id = payload.get("approval_id")
    if not (isinstance(approval_id, str) and APPROVAL_ID_RE.match(approval_id)):
        return _deny("approval_missing", "approval_id is missing or malformed")
    if not (isinstance(incident_id, str) and INCIDENT_RE.match(incident_id)):
        return _deny("invalid_argument", "incident_id is malformed")
    if not (isinstance(call_id, str) and CALL_ID_RE.match(call_id)):
        return _deny("invalid_argument", "call_id is malformed")
    problem = restart_args_ok(args, incident_id)
    if problem is not None:
        return _deny("invalid_argument", problem)

    now = deps.clock()
    problem = _precondition(deps, args, incident_id, now)
    if problem is not None:
        return _deny("precondition_failed", problem)

    binding = binding_for(args)
    try:
        intent = _event("restart_authorization_intent", severity="high", incident_id=incident_id,
                        decision="allow", reason_code="preconditions_passed", correlation_id=call_id,
                        occurred_at_utc=_iso(now),
                        metadata={"approval_id": approval_id, "action_binding": binding})
    except EventError as err:
        return _deny("invalid_request", f"audit event rejected locally: {err}")
    receipt1 = deps.audit.ack(intent)
    if not isinstance(receipt1, AckReceipt):
        return _deny("audit_ack_missing", "ACK #1 (restart_authorization_intent) not durable; approval not consumed")

    status, body = deps.approval.consume(approval_id, {
        "call_id": call_id, "incident_id": incident_id, "service": SERVICE_NAME,
        "action": ACTION, "args": args})
    if status != 200:
        reason = body.get("reason_code") if isinstance(body, dict) else None
        return _deny(reason if isinstance(reason, str) else "audit_ack_missing",
                     "approval was not consumed; restart not attempted")
    relayed = body.get("ack") if isinstance(body, dict) else None
    if not isinstance(relayed, dict):
        return _deny("audit_ack_missing", "approval consumed without an ACK receipt; restart not attempted")
    receipt2 = AckReceipt(ack_id=str(relayed.get("ack_id")), event_id=str(relayed.get("event_id")),
                          payload_sha256=str(relayed.get("payload_sha256")),
                          persisted_at_utc=str(relayed.get("persisted_at_utc")))
    expected = {"event_type": "approval_consumed", "approval_id": approval_id, "call_id": call_id,
                "action_binding": binding, "incident_id": incident_id}
    if not deps.verifier.verify(receipt2, expected):
        return _deny("audit_ack_missing", "ACK #2 (approval_consumed) could not be verified; restart not attempted")

    attempt_id = uuid.uuid4().hex
    deps.state.record_restart_started(attempt_id, call_id, SERVICE_NAME, _iso(now))
    fwd_status, envelope = deps.forward(ACTION, args)
    outcome = deps.classify(fwd_status, envelope)
    deps.state.record_restart_outcome(attempt_id, outcome)
    try:  # observed outcome; best effort, never changes the answer and is never retried
        deps.audit.ack(_event("policy_restart_outcome_observed", severity="info", incident_id=incident_id,
                              decision=OUTCOME_DECISION[outcome],
                              reason_code=f"restart_{outcome.lower()}", correlation_id=call_id,
                              occurred_at_utc=_iso(deps.clock()),
                              metadata={"approval_id": approval_id, "action_binding": binding}))
    except EventError:
        pass
    return (fwd_status, envelope if isinstance(envelope, dict) else {"ok": False}, "allow",
            f"restart_{outcome.lower()}")
