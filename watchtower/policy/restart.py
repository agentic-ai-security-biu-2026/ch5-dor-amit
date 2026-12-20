"""Layer 3 sensitive-action path for restart_service (Owner B). Contracts: policy_contract.md (Wave 2
extension), approval_contract.md sections 7-8, audit_contract.md sections 4.1 and 8.4.

Order (audit contract 8.4), every step fail-closed:
  1. approval_id well formed; restart args exact and bound to the request incident.
  2. deterministic preconditions (below). Any fact that cannot be verified is a denial.
  3. ACK #1: Policy submits restart_authorization_intent to Audit and needs a verified receipt.
  4. approval consume (approval_interface): committed before its own ACK. Policy gets 200 + receipt only
     when that ACK succeeded.
  5. ACK #2: Policy looks up approval_consumed on audit_service (GET /audit/receipts/{event_id}) and checks
     every binding field against values it computed itself. The default lookup fails closed. A relayed
     receipt is never trusted.
  6. restart attempt recorded, then forwarded to the gateway. The outcome is recorded as observed. A
     timeout or unknown outcome is never retried. An attempt whose outcome is never recorded (a crash or
     an exception mid-forward) stays open, and an open attempt counts as UNKNOWN.

Step 2 preconditions (all deterministic; values are PROPOSED MVP DEFAULTS, not frozen):
  a. No effective UNKNOWN restart outcome for this service. An UNKNOWN outcome blocks every restart
     until an operator reconciles it (PolicyState.reconcile). The cooldown timer never clears it.
  b. Outage evidence: a run_diagnostic that Policy saw succeed for this exact incident and service, whose
     result is check=health_check, status=critical, service_status=down (see diagnostic_outage_evidence).
     Its freshness is measured from the Backend-generated generated_at_utc, not from Policy's record time.
     It must be no older than EVIDENCE_MAX_AGE and not in the future.
  c. Cooldown: RESTART_COOLDOWN must have elapsed since the Backend completion time of the latest
     CONFIRMED_EXECUTED restart. Starting an attempt, a denial, or a confirmed failure does not start it.

Gating: RESTART_PATH_ENABLED is a code constant, not configuration, and it is False. While it is False,
server.py never calls this module, so restart_service stays denied with tool_not_enabled. Tests set
it through a patch. Steps 2-6 do not run in normal operation.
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
from .receipt_client import valid_event_id

from .state import (
    CONFIRMED_EXECUTED, CONFIRMED_FAILED, NOT_EXECUTED, UNKNOWN, EvidenceAlreadyUsed, PolicyState, parse_utc,
)

RESTART_PATH_ENABLED = False  # NOT configuration. Flip only by a reviewed code change after Wave 2 sign-off.
SERVICE_NAME = "payment-worker"
ACTION = "restart_service"
ARG_KEYS = frozenset({"service", "reason", "incident_id", "evidence_ref"})
ARG_TEXT_MAX = 300
EVIDENCE_REF_RE = re.compile(r"^[0-9a-f]{32}$")       # a Policy execution_id
APPROVAL_ID_RE = re.compile(r"^apr-[0-9a-f]{32}$")
INCIDENT_RE = re.compile(r"^inc-[0-9a-f]{12,64}$")  # canonical internal incident_id (same as audit_events)
CALL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

# PROPOSED MVP DEFAULTS. Owner A agreed to these values for the lab; they are not frozen and may change.
EVIDENCE_MAX_AGE = timedelta(minutes=10)
RESTART_COOLDOWN = timedelta(minutes=30)

# Pre-forward timeout budget for the restart path (fix/restart-preforward-timeout-budget). Worst case, sequential:
#   ACK #1 (RESTART_AUDIT) + approval consume (RESTART_CONSUME) + ACK #2 (RESTART_RECEIPT) + forward (RESTART_FORWARD)
#   = 1.0 + 2.0 + 1.0 + 6.0 = 10.0s, under the Nginx sidecar's 12s proxy_read_timeout and the Harness 15s budget.
# Rule: an outer timeout is strictly greater than the inner timeouts it covers, plus a margin. The consume covers
# Approval's own Audit ACK (APPROVAL_AUDIT_TIMEOUT_SECONDS = 1.0 in approval/server.py), so 2.0 > 1.0 + 0.5.
# Measured Audit latency (TRACE WP8-A4f): p99 43 ms, max 44 ms, so 1.0s is about 23x the observed maximum.
RESTART_AUDIT_TIMEOUT_SECONDS = 1.0
RESTART_CONSUME_TIMEOUT_SECONDS = 2.0
RESTART_RECEIPT_TIMEOUT_SECONDS = 1.0
RESTART_FORWARD_TIMEOUT_SECONDS = 6.0  # restart-only; every other tool keeps the gateway default (10s)

OUTAGE_CHECK = "health_check"
OUTAGE_STATUS = "critical"
OUTAGE_SERVICE_STATUS = "down"

RESTART_REASON = {
    CONFIRMED_EXECUTED: "restart_executed",
    CONFIRMED_FAILED: "restart_failed",
    NOT_EXECUTED: "restart_not_executed",
    UNKNOWN: "restart_unknown",
}
OUTCOME_DECISION = {
    CONFIRMED_EXECUTED: "executed",
    CONFIRMED_FAILED: "failed",
    NOT_EXECUTED: "rejected",
    UNKNOWN: "unknown",
}


class ReceiptLookup(Protocol):
    def get(self, event_id: str) -> dict | None:
        """GET /audit/receipts/{event_id} on audit_service. Returns the receipt body, or None on any failure."""


class UnavailableReceiptLookup:
    """Default: no Audit receipt lookup is configured, so ACK #2 cannot be verified. Fails closed."""

    def get(self, event_id: str) -> dict | None:
        return None


ACK_ID_RE = re.compile(r"^ack-[0-9a-f]{32}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def verify_approval_receipt(receipt: object, event_id: str, expected: dict) -> bool:
    """ACK #2 check (audit contract 4.2). Every field Policy relies on is checked against a value Policy holds.

    `expected` is built by Policy from the approval and from its own restart args. The relayed body is never
    trusted, and the binding is recomputed by the caller, not copied from what approval_interface sent.
    """
    if not isinstance(receipt, dict):
        return False
    if receipt.get("ok") is not True or receipt.get("durable_ack") is not True:
        return False
    if receipt.get("status") != "durably_persisted" or receipt.get("event_id") != event_id:
        return False
    if not (isinstance(receipt.get("ack_id"), str) and ACK_ID_RE.match(receipt["ack_id"])):
        return False
    if not (isinstance(receipt.get("payload_sha256"), str) and SHA256_HEX_RE.match(receipt["payload_sha256"])):
        return False
    if _timestamp(receipt.get("persisted_at_utc")) is None:
        return False
    return all(receipt.get(key) == value for key, value in expected.items())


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
    receipts: ReceiptLookup
    forward: Callable[[str, dict], tuple[int, dict]]
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_success(envelope: object) -> bool:
    return isinstance(envelope, dict) and envelope.get("ok") is True and isinstance(envelope.get("result"), dict)


def _timestamp(value: object) -> datetime | None:
    """A strict YYYY-MM-DDTHH:MM:SSZ value as an aware datetime, or None. Anything else is not a time."""
    if not (isinstance(value, str) and TIMESTAMP_RE.match(value)):
        return None
    try:
        return parse_utc(value)
    except ValueError:
        return None


def diagnostic_outage_evidence(args: dict, status: int, envelope: object) -> str | None:
    """Return the Backend-generated time if this run_diagnostic result is valid outage evidence, else None.

    Valid evidence needs all of: the request asked for health_check; the Backend answered 200 with ok=true;
    the result is health_check, status critical, service_status down, for payment-worker; and the Backend
    stamped a well-formed generated_at_utc. The incident and service binding is applied by the caller, which
    stores the record with Policy's trusted incident_id. Nothing here reads LLM, Harness, or alert text.
    """
    if status != 200 or not _is_success(envelope):
        return None
    if args.get("check") != OUTAGE_CHECK or args.get("service") != SERVICE_NAME:
        return None
    diag = envelope["result"]
    inner = diag.get("result")
    if diag.get("check") != OUTAGE_CHECK or diag.get("status") != OUTAGE_STATUS:
        return None
    if not isinstance(inner, dict) or inner.get("service_status") != OUTAGE_SERVICE_STATUS:
        return None
    generated = diag.get("generated_at_utc")
    return generated if _timestamp(generated) is not None else None


def restart_outcome(status: int, envelope: object) -> tuple[str, str | None]:
    """Classify a restart forward as (outcome, Backend completion time). Only the Backend's own answer counts.

    A 200 is CONFIRMED_EXECUTED or CONFIRMED_FAILED only when result.outcome says so and result.generated_at_utc
    is well formed. A 4xx means the Backend did not act. Anything else, including a 200 without that proof,
    is UNKNOWN.
    """
    if status == 200 and _is_success(envelope):
        result = envelope["result"]
        completed = result.get("generated_at_utc")
        if _timestamp(completed) is not None:
            if result.get("outcome") == "executed":
                return CONFIRMED_EXECUTED, completed
            if result.get("outcome") == "failed":
                return CONFIRMED_FAILED, completed
        return UNKNOWN, None
    if 400 <= status < 500:
        return NOT_EXECUTED, None
    return UNKNOWN, None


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
    """Step 2 (a-c). Any fact that cannot be verified is a failure."""
    if deps.state.restart_blocked_by_unknown(SERVICE_NAME):
        return "an earlier restart has an unknown outcome and is not reconciled; all restarts are blocked"
    generated = deps.state.evidence_generated_at(args["evidence_ref"], incident_id, SERVICE_NAME)
    if generated is None:
        return "no outage diagnostic evidence recorded by Policy for this incident and service"
    generated_at = parse_utc(generated)
    if generated_at > now:
        return "diagnostic evidence is stamped in the future"
    if now - generated_at > EVIDENCE_MAX_AGE:
        return "diagnostic evidence is older than the allowed age"
    last = deps.state.last_confirmed_restart(SERVICE_NAME)
    if last is not None and now - parse_utc(last) < RESTART_COOLDOWN:
        return "restart cooldown has not elapsed since the last confirmed restart"
    return None


def _event(event_type: str, **fields) -> dict:
    return build_event(source="policy_enforcement", event_type=event_type, actor="policy_enforcement",
                       actor_provenance="service_self", action=ACTION, **fields)


def _deny(reason: str, message: str) -> tuple[int, dict, str, str]:
    body = {"ok": False, "error": {"code": reason, "message": message, "retryable": False}}
    return 403, body, "deny", reason


def authorize_restart(payload: dict, deps: RestartDeps) -> tuple[int, dict, str, str]:
    """Run steps 1-6. Returns (http_status, body, decision, reason_code). Never forwards unless every step passed."""
    call_id, incident_id, args = payload["call_id"], payload["incident_id"], payload["args"]
    approval_id = payload.get("approval_id")
    if not (isinstance(approval_id, str) and APPROVAL_ID_RE.match(approval_id)):
        return _deny("approval_missing", "approval_id is missing or malformed")
    if not (isinstance(incident_id, str) and INCIDENT_RE.fullmatch(incident_id)):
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

    # Single-use evidence. Claimed now, before ACK #1 and the approval consume, so a failed, denied or UNKNOWN
    # attempt can never be retried on the same diagnostic. A denial before the forward also uses it up: a new
    # diagnostic is then required (conservative, fail closed).
    attempt_id = uuid.uuid4().hex
    try:
        deps.state.claim_evidence(attempt_id, args["evidence_ref"], incident_id, SERVICE_NAME)
    except EvidenceAlreadyUsed:
        return _deny("precondition_failed",
                     "diagnostic evidence was already used by a restart attempt; a new diagnostic is required")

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
    # ACK #2 (audit contract 4.2). Policy takes only the event_id from the relay, validates it, and then looks the
    # event up on audit_service itself. Every binding field is checked against a value Policy computed: `binding`
    # is recomputed from Policy's own restart args above. Any relayed binding or receipt is ignored.
    relayed_event = body.get("event_id") if isinstance(body, dict) else None
    if not valid_event_id(relayed_event):
        return _deny("audit_ack_missing", "approval consumed without a valid event_id; restart not attempted")
    receipt2 = deps.receipts.get(relayed_event)
    # F1 (audit contract Rev 4, §4.2 check 6): the receipt must name the same incident as Policy's own trusted
    # request incident. Approval's incident is not used as the source of truth.
    expected = {"event_type": "approval_consumed", "authenticated_source": "approval_interface",
                "correlation_id": approval_id, "approval_id": approval_id, "call_id": call_id,
                "incident_id": incident_id, "action_binding": binding}
    if not verify_approval_receipt(receipt2, relayed_event, expected):
        return _deny("audit_ack_missing", "ACK #2 (approval_consumed) could not be verified by receipt lookup; "
                                          "restart not attempted")

    # Step 6. The attempt is written before the forward. It stays open (UNKNOWN) unless the Backend's answer
    # is recorded below. An exception from forward() leaves it open, which blocks restarts until reconciled.
    deps.state.record_restart_started(attempt_id, call_id, SERVICE_NAME, _iso(now))
    fwd_status, envelope = deps.forward(ACTION, args)
    outcome, completed = restart_outcome(fwd_status, envelope)
    if outcome != UNKNOWN:  # UNKNOWN is never written; the open row already means UNKNOWN
        deps.state.record_restart_outcome(attempt_id, outcome, completed)
    try:  # observed outcome; best effort, never changes the answer and is never retried
        deps.audit.ack(_event("policy_restart_outcome_observed", severity="info", incident_id=incident_id,
                              decision=OUTCOME_DECISION[outcome],
                              reason_code=RESTART_REASON[outcome], correlation_id=call_id,
                              occurred_at_utc=_iso(deps.clock()),
                              metadata={"approval_id": approval_id, "action_binding": binding}))
    except EventError:
        pass
    return (fwd_status, envelope if isinstance(envelope, dict) else {"ok": False}, "allow",
            RESTART_REASON[outcome])
