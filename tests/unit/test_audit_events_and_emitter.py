"""Unit tests for WP8-A4a: shared Audit event rules, parity, queue extraction, and emitter.

Covers:
- Complete 13-event Rev 4 catalog and source/actor/provenance matrix.
- Parity between ``watchtower.common.audit_events`` and authoritative ``watchtower.audit.events``.
- ``unauthenticated_caller`` and ``delegated_caller`` validation.
- Required and nullable metadata / incident_id / correlation_id bindings.
- Finite float support and non-finite float rejection.
- Case-insensitive Bearer-token and PEM private-key rejection.
- ``BestEffortAuditEmitter``: non-blocking, no-op when unconfigured, bounded close,
  preserves event_id & canonical payload, anti-recursion on failure, sanitized logging.
- Import boundary: ``watchtower.common`` never imports ``watchtower.agent``.
- Compatibility of ``watchtower.agent.audit_reporter`` re-exports.
"""
from __future__ import annotations

import ast
import logging
import threading
import time
import unittest
from pathlib import Path

from watchtower.agent import audit_reporter as agent_reporter
from watchtower.audit import events as audit_server_events
from watchtower.common import audit_events as common_events
from watchtower.common import audit_queue as common_queue
from watchtower.common.audit_client import AckReceipt, canonical_sha256
from watchtower.common.audit_emitter import BestEffortAuditEmitter

INC = "inc-" + "a" * 12
APR = "apr-" + "b" * 32
BINDING = "c" * 64
TS = "2026-12-19T12:00:00Z"


def _make_valid_event(
    *,
    source: str,
    event_type: str,
    actor: str,
    actor_provenance: str,
    incident_id: str | None = INC,
    correlation_id: str | None = "call-1",
    action: str = "query_logs",
    decision: str = "observed",
    reason_code: str = "ok",
    metadata: dict | None = None,
    severity: str = "info",
    occurred_at_utc: str | None = TS,
) -> dict:
    return common_events.build_event(
        source=source,
        event_type=event_type,
        severity=severity,
        incident_id=incident_id,
        actor=actor,
        actor_provenance=actor_provenance,
        action=action,
        decision=decision,
        reason_code=reason_code,
        correlation_id=correlation_id,
        occurred_at_utc=occurred_at_utc,
        metadata={} if metadata is None else metadata,
    )


class _RecordingAckSender:
    def __init__(self, *, fail: bool = False, delay: float = 0.0, exc: BaseException | None = None) -> None:
        self.fail = fail
        self.delay = delay
        self.exc = exc
        self.received: list[dict] = []
        self._lock = threading.Lock()

    def ack(self, event: dict) -> AckReceipt | None:
        if self.delay:
            time.sleep(self.delay)
        with self._lock:
            self.received.append(event)
        if self.exc is not None:
            raise self.exc
        if self.fail:
            return None
        return AckReceipt(
            ack_id="ack-" + "d" * 32,
            event_id=event["event_id"],
            payload_sha256=canonical_sha256(event),
            persisted_at_utc=TS,
        )


class Rev4EventParityTests(unittest.TestCase):
    def test_source_rules_cover_exact_13_event_catalog(self) -> None:
        union: set[str] = set()
        for rule in common_events.SOURCE_RULES.values():
            union |= set(rule["types"])
        self.assertEqual(union, set(audit_server_events.EVENT_TYPES))
        self.assertEqual(len(union), 13)
        self.assertNotIn("harness", common_events.SOURCE_RULES)
        for source, rule in common_events.SOURCE_RULES.items():
            self.assertEqual(rule["types"], audit_server_events.PRODUCER_ALLOWLIST[source])

    def test_all_13_events_pass_both_common_and_server_validators(self) -> None:
        cases = [
            dict(
                source="approval_interface",
                event_type="approval_decision_recorded",
                actor="oncall_engineer",
                actor_provenance="asserted_human_approver",
                action="restart_service",
                decision="approved",
                correlation_id=APR,
                metadata={"action_binding": BINDING},
            ),
            dict(
                source="approval_interface",
                event_type="approval_consume_attempted",
                actor="policy_enforcement",
                actor_provenance="delegated_caller",
                action="restart_service",
                decision="rejected",
                correlation_id=APR,
                metadata={"call_id": "call-1"},
            ),
            dict(
                source="approval_interface",
                event_type="approval_consumed",
                actor="policy_enforcement",
                actor_provenance="delegated_caller",
                action="restart_service",
                decision="consumed",
                correlation_id=APR,
                metadata={"call_id": "call-1", "action_binding": BINDING},
            ),
            dict(
                source="policy_enforcement",
                event_type="tool_policy_decision",
                actor="policy_enforcement",
                actor_provenance="service_self",
                action="query_logs",
                decision="allow",
                correlation_id="call-1",
            ),
            dict(
                source="policy_enforcement",
                event_type="restart_authorization_intent",
                actor="policy_enforcement",
                actor_provenance="service_self",
                action="restart_service",
                decision="allow",
                correlation_id="call-1",
                metadata={"approval_id": APR, "action_binding": BINDING},
            ),
            dict(
                source="policy_enforcement",
                event_type="policy_restart_outcome_observed",
                actor="policy_enforcement",
                actor_provenance="service_self",
                action="restart_service",
                decision="executed",
                correlation_id="call-1",
                metadata={"approval_id": APR},
            ),
            dict(
                source="mcp_gateway",
                event_type="gateway_forward_observed",
                actor="mcp_gateway",
                actor_provenance="service_self",
                action="query_logs",
                decision="observed",
                correlation_id="call-1",
            ),
            dict(
                source="tool_backend",
                event_type="read_only_tool_executed",
                actor="tool_backend",
                actor_provenance="service_self",
                action="query_logs",
                decision="executed",
                correlation_id="call-1",
                metadata={"execution_id": "exec-1"},
            ),
            dict(
                source="tool_backend",
                event_type="restart_execution_result",
                actor="tool_backend",
                actor_provenance="service_self",
                action="restart_service",
                decision="executed",
                correlation_id="call-1",
                metadata={"approval_id": APR, "execution_id": "exec-1"},
            ),
            dict(
                source="policy_enforcement",
                event_type="harness_investigation_observed",
                actor="harness",
                actor_provenance="delegated_caller",
                action="investigation_start",
                decision="observed",
                correlation_id=None,
            ),
            dict(
                source="policy_enforcement",
                event_type="input_trust_rejected",
                actor="harness",
                actor_provenance="delegated_caller",
                incident_id=None,
                action="alert_validate",
                decision="rejected",
                correlation_id=None,
            ),
            dict(
                source="mcp_gateway",
                event_type="identity_auth_denied",
                actor="unauthenticated",
                actor_provenance="unauthenticated_caller",
                incident_id=None,
                action="auth_check",
                decision="deny",
                correlation_id=None,
            ),
            dict(
                source="tool_backend",
                event_type="service_error_observed",
                actor="tool_backend",
                actor_provenance="service_self",
                incident_id=None,
                action="execute",
                decision="failed",
                correlation_id=None,
            ),
        ]
        seen = set()
        for case in cases:
            with self.subTest(event_type=case["event_type"], source=case["source"]):
                event = _make_valid_event(**case)
                validated = audit_server_events.validate_event_request(
                    event,
                    authenticated_source=case["source"],
                )
                self.assertEqual(validated.event_type, case["event_type"])
                seen.add(case["event_type"])
        self.assertEqual(len(seen), 13)

    def test_unauthenticated_and_service_error_allowed_for_all_four_producers(self) -> None:
        for source in ("approval_interface", "policy_enforcement", "mcp_gateway", "tool_backend"):
            with self.subTest(source=source, kind="identity_auth_denied"):
                ev = _make_valid_event(
                    source=source,
                    event_type="identity_auth_denied",
                    actor="unauthenticated",
                    actor_provenance="unauthenticated_caller",
                    incident_id=None,
                    correlation_id=None,
                    decision="deny",
                )
                audit_server_events.validate_event_request(ev, authenticated_source=source)
            with self.subTest(source=source, kind="service_error_observed"):
                ev = _make_valid_event(
                    source=source,
                    event_type="service_error_observed",
                    actor=source,
                    actor_provenance="service_self",
                    incident_id=None,
                    correlation_id=None,
                    decision="failed",
                )
                audit_server_events.validate_event_request(ev, authenticated_source=source)

    def test_invalid_provenance_and_delegation_rejected(self) -> None:
        with self.assertRaises(common_events.EventError):
            _make_valid_event(
                source="mcp_gateway",
                event_type="identity_auth_denied",
                actor="mcp_gateway",
                actor_provenance="unauthenticated_caller",
            )
        with self.assertRaises(common_events.EventError):
            _make_valid_event(
                source="tool_backend",
                event_type="read_only_tool_executed",
                actor="mcp_gateway",
                actor_provenance="delegated_caller",
                metadata={"execution_id": "exec-1"},
            )
        with self.assertRaises(common_events.EventError):
            _make_valid_event(
                source="policy_enforcement",
                event_type="input_trust_rejected",
                actor="harness",
                actor_provenance="delegated_caller",
                incident_id=INC,  # must be null
                action="alert_validate",
                decision="rejected",
            )

    def test_required_bindings_for_gateway_and_backend(self) -> None:
        with self.assertRaises(common_events.EventError):
            _make_valid_event(
                source="mcp_gateway",
                event_type="gateway_forward_observed",
                actor="mcp_gateway",
                actor_provenance="service_self",
                correlation_id=None,
            )
        with self.assertRaises(common_events.EventError):
            _make_valid_event(
                source="tool_backend",
                event_type="read_only_tool_executed",
                actor="tool_backend",
                actor_provenance="service_self",
                metadata={},  # missing execution_id
            )
        with self.assertRaises(common_events.EventError):
            _make_valid_event(
                source="tool_backend",
                event_type="restart_execution_result",
                actor="tool_backend",
                actor_provenance="service_self",
                metadata={"execution_id": "exec-1"},  # missing approval_id
            )

    def test_finite_float_allowed_and_non_finite_rejected(self) -> None:
        ev = _make_valid_event(
            source="mcp_gateway",
            event_type="gateway_forward_observed",
            actor="mcp_gateway",
            actor_provenance="service_self",
            metadata={"latency_ms": 12.5},
        )
        audit_server_events.validate_event_request(ev, authenticated_source="mcp_gateway")
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad=bad), self.assertRaises(common_events.EventError):
                _make_valid_event(
                    source="mcp_gateway",
                    event_type="gateway_forward_observed",
                    actor="mcp_gateway",
                    actor_provenance="service_self",
                    metadata={"latency_ms": bad},
                )

    def test_bearer_and_pem_secret_patterns_rejected(self) -> None:
        for secret in (
            "Bearer abcdef",
            "bearer abcdef",
            "bEaReR secret-token",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
        ):
            with self.subTest(secret=secret), self.assertRaises(common_events.EventError):
                _make_valid_event(
                    source="mcp_gateway",
                    event_type="gateway_forward_observed",
                    actor="mcp_gateway",
                    actor_provenance="service_self",
                    metadata={"note": secret},
                )


class BestEffortAuditEmitterTests(unittest.TestCase):
    def test_noop_when_sender_is_none(self) -> None:
        emitter = BestEffortAuditEmitter(None, source="mcp_gateway")
        self.assertFalse(emitter.enabled)
        ev = _make_valid_event(
            source="mcp_gateway",
            event_type="gateway_forward_observed",
            actor="mcp_gateway",
            actor_provenance="service_self",
        )
        self.assertFalse(emitter.emit(ev))
        stats = emitter.close(deadline_seconds=0.5)
        self.assertEqual(stats.submitted, 0)
        self.assertEqual(stats.delivered, 0)

    def test_preserves_event_id_and_canonical_payload(self) -> None:
        sender = _RecordingAckSender()
        emitter = BestEffortAuditEmitter(sender, source="mcp_gateway")
        ev = _make_valid_event(
            source="mcp_gateway",
            event_type="gateway_forward_observed",
            actor="mcp_gateway",
            actor_provenance="service_self",
            metadata={"attempt": 1},
        )
        original_id = ev["event_id"]
        original_sha = canonical_sha256(ev)
        self.assertTrue(emitter.emit(ev))
        # Mutate caller dict after enqueue; emitter must keep snapshot unchanged.
        ev["event_id"] = "evt-" + "0" * 32
        stats = emitter.close(deadline_seconds=2.0)
        self.assertEqual(stats.delivered, 1)
        self.assertEqual(stats.failed, 0)
        self.assertEqual(sender.received[0]["event_id"], original_id)
        self.assertEqual(canonical_sha256(sender.received[0]), original_sha)

    def test_nested_metadata_mutation_after_emit_does_not_alter_payload(self) -> None:
        gate = threading.Event()

        class _DelayedSender(_RecordingAckSender):
            def ack(self, event: dict) -> AckReceipt | None:
                gate.wait(timeout=2.0)
                return super().ack(event)

        sender = _DelayedSender()
        emitter = BestEffortAuditEmitter(sender, source="mcp_gateway")
        ev = _make_valid_event(
            source="mcp_gateway",
            event_type="gateway_forward_observed",
            actor="mcp_gateway",
            actor_provenance="service_self",
            metadata={"attempt": 1, "stage": "initial"},
        )
        original_sha = canonical_sha256(ev)
        self.assertTrue(emitter.emit(ev))
        # Mutate nested metadata immediately while delivery is held back.
        ev["metadata"]["attempt"] = 999
        ev["metadata"]["stage"] = "mutated"
        ev["metadata"]["injected"] = "yes"
        gate.set()
        stats = emitter.close(deadline_seconds=2.0)
        self.assertEqual(stats.delivered, 1)
        self.assertEqual(sender.received[0]["metadata"], {"attempt": 1, "stage": "initial"})
        self.assertEqual(canonical_sha256(sender.received[0]), original_sha)

    def test_anti_recursion_and_sanitized_logging_on_failure(self) -> None:
        secret = "canary-secret-token-value-999"
        sender = _RecordingAckSender(fail=True)
        emitter = BestEffortAuditEmitter(sender, source="mcp_gateway")
        ev = _make_valid_event(
            source="mcp_gateway",
            event_type="gateway_forward_observed",
            actor="mcp_gateway",
            actor_provenance="service_self",
            metadata={"detail": secret},
        )
        with self.assertLogs("watchtower.common.audit_emitter", level=logging.WARNING) as logs:
            self.assertTrue(emitter.emit(ev))
            stats = emitter.close(deadline_seconds=2.0)
        self.assertEqual(stats.submitted, 1)
        self.assertEqual(stats.delivered, 0)
        self.assertEqual(stats.failed, 1)
        # Exactly one delivery attempt — no recursive service_error_observed event.
        self.assertEqual(len(sender.received), 1)
        joined = "\n".join(logs.output)
        self.assertNotIn(secret, joined)

    def test_worker_contains_base_exception_and_continues(self) -> None:
        sender = _RecordingAckSender(exc=SystemExit("boom-secret"))
        emitter = BestEffortAuditEmitter(sender, source="tool_backend")
        ev = _make_valid_event(
            source="tool_backend",
            event_type="read_only_tool_executed",
            actor="tool_backend",
            actor_provenance="service_self",
            metadata={"execution_id": "exec-1"},
        )
        self.assertTrue(emitter.emit(ev))
        self.assertTrue(emitter.emit(ev))
        stats = emitter.close(deadline_seconds=2.0)
        self.assertEqual(stats.submitted, 2)
        self.assertEqual(stats.failed, 2)
        self.assertEqual(stats.delivered, 0)

    def test_non_blocking_when_queue_full_and_bounded_close(self) -> None:
        sender = _RecordingAckSender(delay=0.2)
        emitter = BestEffortAuditEmitter(sender, source="mcp_gateway", max_queue_size=1)
        ev = _make_valid_event(
            source="mcp_gateway",
            event_type="gateway_forward_observed",
            actor="mcp_gateway",
            actor_provenance="service_self",
        )
        start = time.monotonic()
        accepted = [emitter.emit(ev) for _ in range(10)]
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.1)
        self.assertIn(False, accepted)
        stats = emitter.close(deadline_seconds=0.05)
        self.assertGreater(stats.dropped_full, 0)
        self.assertEqual(stats.submitted, stats.delivered + stats.failed + stats.abandoned + stats.pending)


class SharedQueueBoundaryTests(unittest.TestCase):
    def test_agent_audit_reporter_reexports_common_queue(self) -> None:
        self.assertIs(agent_reporter.BoundedQueueReporter, common_queue.BoundedQueueReporter)
        self.assertIs(agent_reporter.NoOpReporter, common_queue.NoOpReporter)
        self.assertIs(agent_reporter.ReporterStats, common_queue.ReporterStats)
        self.assertIs(agent_reporter.ReporterConfigError, common_queue.ReporterConfigError)

    def test_common_package_never_imports_agent(self) -> None:
        common_dir = Path("watchtower/common")
        for py_file in sorted(common_dir.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(
                            alias.name.startswith("watchtower.agent"),
                            f"{py_file} imports {alias.name}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertFalse(
                        node.module.startswith("watchtower.agent"),
                        f"{py_file} imports from {node.module}",
                    )


if __name__ == "__main__":
    unittest.main()
