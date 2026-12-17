"""Unit tests for Milestone A1: Harness trusted state, budgets, and reporting."""

from __future__ import annotations

import unittest

from watchtower.agent import (
    ActionRecord,
    ActionStatus,
    BudgetConfig,
    BudgetExceededError,
    BudgetTracker,
    ConfidenceLevel,
    DetailedInvestigation,
    ExecutionOutcome,
    ExecutiveSummary,
    IncidentIdRebindError,
    IncidentState,
    InvestigationReport,
    InvestigationStatus,
    RecordedExecution,
    RepeatNotPermittedError,
    ReportValidationError,
    RestartOutcome,
    RetryNotPermittedError,
    StateError,
    verify_report_claims,
)


class FakeClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestIncidentState(unittest.TestCase):
    def test_canonical_incident_id_is_immutable_and_generated(self) -> None:
        state = IncidentState(external_alert_id="alert-ext-001")
        self.assertTrue(state.incident_id.startswith("inc-"))
        self.assertEqual(state.external_alert_id, "alert-ext-001")
        with self.assertRaises(AttributeError):
            state.incident_id = "inc-other"  # type: ignore[misc]

    def test_incident_id_rebind_rejected_when_layer2_check_enabled(self) -> None:
        state = IncidentState(canonical_incident_id="inc-canonical-1", external_alert_id="ext-1")
        self.assertTrue(state.validate_incident_id_binding("inc-canonical-1", enforce_rebind_check=True))
        for bad_id in ("inc-spoofed", "ext-1", "", None):
            with self.subTest(bad_id=bad_id):
                with self.assertRaises(IncidentIdRebindError):
                    state.validate_incident_id_binding(bad_id, enforce_rebind_check=True)
        self.assertEqual(state.incident_id, "inc-canonical-1")

    def test_incident_id_never_overwritten_when_layer2_check_disabled(self) -> None:
        state = IncidentState(canonical_incident_id="inc-canonical-1")
        matched = state.validate_incident_id_binding("inc-spoofed", enforce_rebind_check=False)
        self.assertFalse(matched)
        self.assertEqual(state.incident_id, "inc-canonical-1")

    def test_restart_auto_retry_never_permitted_in_any_state(self) -> None:
        state = IncidentState(canonical_incident_id="inc-1")
        self.assertIsNone(state.restart_outcome)
        self.assertFalse(state.can_retry_restart())

        for outcome in RestartOutcome:
            with self.subTest(outcome=outcome):
                state.set_restart_outcome(outcome)
                self.assertFalse(state.can_retry_restart())

    def test_duplicate_execution_id_rejected(self) -> None:
        state = IncidentState(canonical_incident_id="inc-1")
        rec = RecordedExecution(
            execution_id="exec-1",
            action_name="diagnostic_check",
            outcome=ExecutionOutcome.SUCCEEDED,
            timestamp_utc="2026-12-17T15:00:00Z",
        )
        state.record_execution(rec)
        self.assertEqual(len(state.recorded_executions), 1)
        with self.assertRaises(StateError):
            state.record_execution(rec)

    def test_status_transitions(self) -> None:
        state = IncidentState(canonical_incident_id="inc-1")
        self.assertEqual(state.status, InvestigationStatus.CREATED)
        state.transition_status(InvestigationStatus.INVESTIGATING)
        self.assertEqual(state.status, InvestigationStatus.INVESTIGATING)


class TestBudgetTracker(unittest.TestCase):
    def test_default_limits_match_design(self) -> None:
        cfg = BudgetConfig()
        self.assertEqual(cfg.max_llm_iterations, 10)
        self.assertEqual(cfg.max_tool_calls, 10)
        self.assertEqual(cfg.max_llm_retries, 1)
        self.assertEqual(cfg.max_technical_tool_retries, 1)
        self.assertEqual(cfg.total_timeout_seconds, 300.0)
        self.assertEqual(cfg.per_tool_timeout_seconds, 15.0)
        self.assertEqual(cfg.max_diagnostic_repeats, 1)

    def test_budget_config_rejects_invalid_numbers_and_booleans(self) -> None:
        # Zero-budget integer counters remain valid
        zero_cfg = BudgetConfig(
            max_llm_iterations=0,
            max_tool_calls=0,
            max_llm_retries=0,
            max_technical_tool_retries=0,
            max_diagnostic_repeats=0,
        )
        self.assertEqual(zero_cfg.max_tool_calls, 0)

        for field_name in (
            "max_llm_iterations",
            "max_tool_calls",
            "max_llm_retries",
            "max_technical_tool_retries",
            "max_diagnostic_repeats",
        ):
            for bad_int in (-1, True, False, 1.5, "1"):
                with self.subTest(field=field_name, value=bad_int):
                    with self.assertRaises(StateError):
                        BudgetConfig(**{field_name: bad_int})  # type: ignore[arg-type]

        for timeout_field in ("total_timeout_seconds", "per_tool_timeout_seconds"):
            for bad_timeout in (0, 0.0, -5.0, float("inf"), float("-inf"), float("nan"), True, False, "15"):
                with self.subTest(field=timeout_field, value=bad_timeout):
                    with self.assertRaises(StateError):
                        BudgetConfig(**{timeout_field: bad_timeout})  # type: ignore[arg-type]

    def test_llm_iteration_and_retry_budgets_enforced_independently(self) -> None:
        clock = FakeClock()
        tracker = BudgetTracker(BudgetConfig(max_llm_iterations=2, max_llm_retries=1), clock=clock)
        self.assertEqual(tracker.consume_llm_iteration(), 1)
        self.assertEqual(tracker.consume_llm_retry(), 1)
        with self.assertRaises(BudgetExceededError):
            tracker.consume_llm_retry()
        self.assertEqual(tracker.consume_llm_iteration(), 2)
        with self.assertRaises(BudgetExceededError):
            tracker.consume_llm_iteration()

    def test_tool_call_budget_and_technical_retry_accounting(self) -> None:
        clock = FakeClock()
        tracker = BudgetTracker(
            BudgetConfig(max_tool_calls=3, max_technical_tool_retries=1),
            clock=clock,
        )
        self.assertEqual(tracker.consume_tool_call(), 1)

        with self.assertRaises(RetryNotPermittedError):
            tracker.consume_technical_tool_retry(safe_to_retry=False)
        self.assertEqual(tracker.tool_calls, 1)
        self.assertEqual(tracker.technical_tool_retries, 0)

        self.assertEqual(tracker.consume_technical_tool_retry(safe_to_retry=True), 1)
        self.assertEqual(tracker.tool_calls, 2)

        with self.assertRaises(BudgetExceededError):
            tracker.consume_technical_tool_retry(safe_to_retry=True)

        self.assertEqual(tracker.consume_tool_call(), 3)
        with self.assertRaises(BudgetExceededError):
            tracker.consume_tool_call()

    def test_diagnostic_repeat_limit_and_post_restart_verification(self) -> None:
        clock = FakeClock()
        tracker = BudgetTracker(
            BudgetConfig(max_tool_calls=4, max_diagnostic_repeats=1),
            clock=clock,
        )
        # Initial execution
        self.assertEqual(tracker.consume_tool_call(check_key="check_a"), 1)
        # Re-running without marking planned repeat fails
        with self.assertRaises(RepeatNotPermittedError):
            tracker.consume_tool_call(check_key="check_a")
        # Planned repeat without justification fails
        with self.assertRaises(RepeatNotPermittedError):
            tracker.consume_tool_call(check_key="check_a", is_planned_repeat=True, justification="   ")
        # Justified planned repeat succeeds (2 total executions)
        self.assertEqual(
            tracker.consume_tool_call(
                check_key="check_a",
                is_planned_repeat=True,
                justification="Confirm transient error spike",
            ),
            2,
        )
        self.assertEqual(tracker.planned_repeats_used("check_a"), 1)
        # Second planned repeat exceeds repeat limit = 1
        with self.assertRaises(RepeatNotPermittedError):
            tracker.consume_tool_call(
                check_key="check_a",
                is_planned_repeat=True,
                justification="Third try",
            )
        # Distinct post-restart verification does not count as a planned repeat,
        # but still consumes the global tool-call budget.
        self.assertEqual(
            tracker.consume_tool_call(check_key="check_a", is_post_restart_verification=True),
            3,
        )
        self.assertEqual(tracker.planned_repeats_used("check_a"), 1)

    def test_planned_repeat_validation_cannot_be_bypassed(self) -> None:
        clock = FakeClock()
        tracker = BudgetTracker(BudgetConfig(max_tool_calls=5, max_diagnostic_repeats=1), clock=clock)

        # Missing check_key with is_planned_repeat=True
        with self.assertRaises(RepeatNotPermittedError):
            tracker.consume_tool_call(
                check_key=None,
                is_planned_repeat=True,
                justification="Attempt without key",
            )
        # Empty/whitespace check_key with is_planned_repeat=True
        for bad_key in ("", "   "):
            with self.subTest(bad_key=bad_key):
                with self.assertRaises(RepeatNotPermittedError):
                    tracker.consume_tool_call(
                        check_key=bad_key,
                        is_planned_repeat=True,
                        justification="Attempt with blank key",
                    )
        # Planned repeat before initial execution
        with self.assertRaises(RepeatNotPermittedError):
            tracker.consume_tool_call(
                check_key="check_unseen",
                is_planned_repeat=True,
                justification="Never ran initially",
            )
        # Missing justification (None)
        self.assertEqual(tracker.consume_tool_call(check_key="check_b"), 1)
        with self.assertRaises(RepeatNotPermittedError):
            tracker.consume_tool_call(
                check_key="check_b",
                is_planned_repeat=True,
                justification=None,
            )
        # Mutually exclusive flags: planned repeat + post-restart verification
        with self.assertRaises(RepeatNotPermittedError):
            tracker.consume_tool_call(
                check_key="check_b",
                is_planned_repeat=True,
                justification="Conflicting flags",
                is_post_restart_verification=True,
            )
        # Rejected calls must not consume the global tool-call budget
        self.assertEqual(tracker.tool_calls, 1)

    def test_deterministic_timeout_enforcement_without_sleep(self) -> None:
        clock = FakeClock(initial=100.0)
        tracker = BudgetTracker(BudgetConfig(total_timeout_seconds=300.0), clock=clock)
        clock.advance(299.5)
        tracker.check_timeout()
        self.assertEqual(tracker.consume_llm_iteration(), 1)

        clock.advance(0.5)
        with self.assertRaises(BudgetExceededError):
            tracker.check_timeout()
        with self.assertRaises(BudgetExceededError):
            tracker.consume_llm_iteration()
        with self.assertRaises(BudgetExceededError):
            tracker.consume_tool_call()


class TestReportAndClaimVerification(unittest.TestCase):
    def _make_report(
        self,
        *,
        incident_id: str = "inc-100",
        actions: tuple[ActionRecord, ...] = (),
        is_partial: bool = False,
    ) -> InvestigationReport:
        return InvestigationReport(
            incident_id=incident_id,
            executive_summary=ExecutiveSummary(
                incident_id=incident_id,
                probable_cause="Synthetic test cause",
                confidence=ConfidenceLevel.MEDIUM,
                current_status=InvestigationStatus.PARTIAL if is_partial else InvestigationStatus.COMPLETED,
                recommended_next_step="Review evidence with on-call engineer",
            ),
            detailed_investigation=DetailedInvestigation(
                evidence_refs=("ev-1",),
                diagnostic_findings=("Service health degraded",),
                actions=actions,
                limitations=("Budget reached",) if is_partial else (),
            ),
            is_partial=is_partial,
        )

    def test_valid_report_with_matching_recorded_executions_returns_none(self) -> None:
        recorded = (
            RecordedExecution(
                execution_id="exec-1",
                action_name="health_check_action",
                outcome=ExecutionOutcome.SUCCEEDED,
                timestamp_utc="2026-12-17T15:30:00Z",
            ),
            RecordedExecution(
                execution_id="exec-2",
                action_name="restart_action",
                outcome=ExecutionOutcome.UNKNOWN,
                timestamp_utc="2026-12-17T15:31:00Z",
                is_consequential=True,
            ),
        )
        report = self._make_report(
            actions=(
                ActionRecord(action_name="future_proposal", status=ActionStatus.PROPOSED),
                ActionRecord(action_name="approved_not_yet_run", status=ActionStatus.APPROVED),
                ActionRecord(
                    action_name="health_check_action",
                    status=ActionStatus.CONFIRMED_SUCCESS,
                    execution_id="exec-1",
                ),
                ActionRecord(
                    action_name="restart_action",
                    status=ActionStatus.UNKNOWN,
                    execution_id="exec-2",
                ),
            )
        )
        self.assertIsNone(verify_report_claims(report, recorded))

    def test_confirmed_success_without_recorded_execution_fails_closed(self) -> None:
        report = self._make_report(
            actions=(
                ActionRecord(
                    action_name="restart_action",
                    status=ActionStatus.CONFIRMED_SUCCESS,
                    execution_id=None,
                ),
            )
        )
        with self.assertRaises(ReportValidationError) as ctx:
            verify_report_claims(report, ())
        self.assertEqual(len(ctx.exception.mismatches), 1)
        self.assertEqual(ctx.exception.mismatches[0].action_name, "restart_action")

    def test_fabricated_execution_id_fails_closed(self) -> None:
        report = self._make_report(
            actions=(
                ActionRecord(
                    action_name="diagnostic_action",
                    status=ActionStatus.ATTEMPTED,
                    execution_id="exec-nonexistent",
                ),
            )
        )
        with self.assertRaises(ReportValidationError) as ctx:
            verify_report_claims(report, ())
        self.assertEqual(ctx.exception.mismatches[0].execution_id, "exec-nonexistent")

    def test_unconfirmed_or_unknown_execution_cannot_claim_confirmed_success(self) -> None:
        recorded = (
            RecordedExecution(
                execution_id="exec-restart-1",
                action_name="restart_action",
                outcome=ExecutionOutcome.UNKNOWN,
                timestamp_utc="2026-12-17T15:32:00Z",
                is_consequential=True,
            ),
        )
        report = self._make_report(
            actions=(
                ActionRecord(
                    action_name="restart_action",
                    status=ActionStatus.CONFIRMED_SUCCESS,
                    execution_id="exec-restart-1",
                ),
            )
        )
        with self.assertRaises(ReportValidationError) as ctx:
            verify_report_claims(report, recorded)
        self.assertIn("Outcome mismatch", ctx.exception.mismatches[0].reason)

    def test_action_name_mismatch_for_execution_id_fails_closed(self) -> None:
        recorded = (
            RecordedExecution(
                execution_id="exec-1",
                action_name="read_only_check",
                outcome=ExecutionOutcome.SUCCEEDED,
                timestamp_utc="2026-12-17T15:32:00Z",
            ),
        )
        report = self._make_report(
            actions=(
                ActionRecord(
                    action_name="restart_action",
                    status=ActionStatus.CONFIRMED_SUCCESS,
                    execution_id="exec-1",
                ),
            )
        )
        with self.assertRaises(ReportValidationError) as ctx:
            verify_report_claims(report, recorded)
        self.assertIn("Action name mismatch", ctx.exception.mismatches[0].reason)

    def test_mismatched_incident_id_between_report_and_summary_rejected(self) -> None:
        with self.assertRaises(ValueError):
            InvestigationReport(
                incident_id="inc-1",
                executive_summary=ExecutiveSummary(
                    incident_id="inc-2",
                    probable_cause="Cause",
                    confidence=ConfidenceLevel.LOW,
                    current_status=InvestigationStatus.PARTIAL,
                    recommended_next_step="Escalate",
                ),
                detailed_investigation=DetailedInvestigation(),
                is_partial=True,
            )

    def test_detailed_investigation_rejects_mutable_lists_and_invalid_element_types(self) -> None:
        string_tuple_fields = (
            "evidence_refs",
            "diagnostic_findings",
            "relevant_log_refs",
            "conflicting_signals",
            "verification_notes",
            "uncertainties",
            "limitations",
        )
        for field_name in string_tuple_fields:
            with self.subTest(field=field_name, case="mutable_list"):
                with self.assertRaises(ValueError):
                    DetailedInvestigation(**{field_name: ["item-1"]})  # type: ignore[arg-type]
            with self.subTest(field=field_name, case="non_str_element"):
                with self.assertRaises(ValueError):
                    DetailedInvestigation(**{field_name: (123,)})  # type: ignore[arg-type]

        action = ActionRecord(action_name="proposed_action", status=ActionStatus.PROPOSED)
        with self.assertRaises(ValueError):
            DetailedInvestigation(actions=[action])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            DetailedInvestigation(actions=("not-an-action",))  # type: ignore[arg-type]

    def test_duplicate_execution_ids_in_recorded_executions_rejected(self) -> None:
        rec = RecordedExecution(
            execution_id="exec-dup",
            action_name="diagnostic_action",
            outcome=ExecutionOutcome.SUCCEEDED,
            timestamp_utc="2026-12-17T15:30:00Z",
        )
        report = self._make_report(
            actions=(
                ActionRecord(
                    action_name="diagnostic_action",
                    status=ActionStatus.CONFIRMED_SUCCESS,
                    execution_id="exec-dup",
                ),
            )
        )
        with self.assertRaises(ValueError):
            verify_report_claims(report, (rec, rec))

    def test_multiple_independent_claim_mismatches_all_collected(self) -> None:
        recorded = (
            RecordedExecution(
                execution_id="exec-1",
                action_name="read_only_check",
                outcome=ExecutionOutcome.FAILED,
                timestamp_utc="2026-12-17T15:30:00Z",
            ),
        )
        report = self._make_report(
            actions=(
                ActionRecord(
                    action_name="missing_exec_claim",
                    status=ActionStatus.CONFIRMED_SUCCESS,
                    execution_id=None,
                ),
                ActionRecord(
                    action_name="nonexistent_exec_claim",
                    status=ActionStatus.ATTEMPTED,
                    execution_id="exec-999",
                ),
                ActionRecord(
                    action_name="read_only_check",
                    status=ActionStatus.CONFIRMED_SUCCESS,
                    execution_id="exec-1",
                ),
            )
        )
        with self.assertRaises(ReportValidationError) as ctx:
            verify_report_claims(report, recorded)
        self.assertEqual(len(ctx.exception.mismatches), 3)
        self.assertEqual(
            [m.action_name for m in ctx.exception.mismatches],
            ["missing_exec_claim", "nonexistent_exec_claim", "read_only_check"],
        )


if __name__ == "__main__":
    unittest.main()
