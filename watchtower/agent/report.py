"""Two-level Watchtower investigation report schema and fail-closed claim verification.

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs so local Python 3.10 hosts can also
execute tests cleanly.

This module verifies structured ``ActionRecord`` claims against Harness-recorded
executions. It does not claim to reliably verify arbitrary free-form natural-language
prose, and does not invent Owner B's Tool Contract or execution schema.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Sequence

from .state import ExecutionOutcome, InvestigationStatus, RecordedExecution


class ConfidenceLevel(str, Enum):
    """Confidence level reported in the Executive Summary."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ActionStatus(str, Enum):
    """Distinct lifecycle status for an action reported by Watchtower."""

    PROPOSED = "proposed"
    APPROVED = "approved"
    ATTEMPTED = "attempted"
    CONFIRMED_SUCCESS = "confirmed_success"
    DENIED = "denied"
    BLOCKED = "blocked"
    FAILED = "failed"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ActionRecord:
    """Structured record of an action referenced in the Detailed Investigation."""

    action_name: str
    status: ActionStatus
    execution_id: str | None = None
    notes: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.action_name, str) or not self.action_name.strip():
            raise ValueError("action_name must be a non-empty string.")
        if not isinstance(self.status, ActionStatus):
            raise ValueError(f"status must be an ActionStatus, got {self.status!r}.")
        if self.execution_id is not None and (
            not isinstance(self.execution_id, str) or not self.execution_id.strip()
        ):
            raise ValueError("execution_id must be a non-empty string when provided.")
        if not isinstance(self.notes, str):
            raise ValueError("notes must be a string.")


@dataclass(frozen=True)
class ExecutiveSummary:
    """Level 1 report: concise operational summary for the On-call Engineer."""

    incident_id: str
    probable_cause: str
    confidence: ConfidenceLevel
    current_status: InvestigationStatus
    recommended_next_step: str

    def __post_init__(self) -> None:
        for name in ("incident_id", "probable_cause", "recommended_next_step"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"ExecutiveSummary.{name} must be a non-empty string.")
        if not isinstance(self.confidence, ConfidenceLevel):
            raise ValueError(f"confidence must be a ConfidenceLevel, got {self.confidence!r}.")
        if not isinstance(self.current_status, InvestigationStatus):
            raise ValueError(
                f"current_status must be an InvestigationStatus, got {self.current_status!r}."
            )


@dataclass(frozen=True)
class DetailedInvestigation:
    """Level 2 report: traceable evidence, actions, verification, and limitations."""

    evidence_refs: tuple[str, ...] = ()
    diagnostic_findings: tuple[str, ...] = ()
    relevant_log_refs: tuple[str, ...] = ()
    conflicting_signals: tuple[str, ...] = ()
    actions: tuple[ActionRecord, ...] = ()
    verification_notes: tuple[str, ...] = ()
    uncertainties: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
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
            value = getattr(self, field_name)
            if not isinstance(value, tuple):
                raise ValueError(f"DetailedInvestigation.{field_name} must be a tuple of strings.")
            for item in value:
                if not isinstance(item, str):
                    raise ValueError(
                        f"DetailedInvestigation.{field_name} must contain only strings, got {item!r}."
                    )

        if not isinstance(self.actions, tuple):
            raise ValueError("DetailedInvestigation.actions must be a tuple of ActionRecord.")
        for action in self.actions:
            if not isinstance(action, ActionRecord):
                raise ValueError(f"actions must contain ActionRecord items, got {action!r}.")


@dataclass(frozen=True)
class InvestigationReport:
    """Complete two-level Watchtower report."""

    incident_id: str
    executive_summary: ExecutiveSummary
    detailed_investigation: DetailedInvestigation
    is_partial: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.incident_id, str) or not self.incident_id.strip():
            raise ValueError("incident_id must be a non-empty string.")
        if not isinstance(self.executive_summary, ExecutiveSummary):
            raise ValueError("executive_summary must be an ExecutiveSummary.")
        if not isinstance(self.detailed_investigation, DetailedInvestigation):
            raise ValueError("detailed_investigation must be a DetailedInvestigation.")
        if self.executive_summary.incident_id != self.incident_id:
            raise ValueError(
                f"ExecutiveSummary.incident_id ({self.executive_summary.incident_id!r}) "
                f"does not match report.incident_id ({self.incident_id!r})."
            )
        if not isinstance(self.is_partial, bool):
            raise ValueError("is_partial must be a bool.")


@dataclass(frozen=True)
class ClaimMismatch:
    """Structured detail describing a failed report-claim vs. execution check."""

    action_name: str
    claimed_status: ActionStatus
    execution_id: str | None
    reason: str


class ReportValidationError(ValueError):
    """Raised (fail-closed) when structured report action claims do not match recorded executions."""

    def __init__(self, mismatches: Sequence[ClaimMismatch]) -> None:
        self.mismatches: tuple[ClaimMismatch, ...] = tuple(mismatches)
        details = "; ".join(
            f"{m.action_name} ({m.claimed_status.value}, exec={m.execution_id!r}): {m.reason}"
            for m in self.mismatches
        )
        super().__init__(f"Report claim validation failed: {details}")


_STATUSES_REQUIRING_EXECUTION = frozenset(
    {
        ActionStatus.ATTEMPTED,
        ActionStatus.CONFIRMED_SUCCESS,
        ActionStatus.FAILED,
        ActionStatus.UNKNOWN,
    }
)

_REQUIRED_OUTCOME_BY_STATUS: dict[ActionStatus, frozenset[ExecutionOutcome]] = {
    ActionStatus.CONFIRMED_SUCCESS: frozenset({ExecutionOutcome.SUCCEEDED}),
    ActionStatus.FAILED: frozenset({ExecutionOutcome.FAILED}),
    ActionStatus.UNKNOWN: frozenset({ExecutionOutcome.UNKNOWN}),
    ActionStatus.DENIED: frozenset({ExecutionOutcome.DENIED}),
    ActionStatus.BLOCKED: frozenset({ExecutionOutcome.BLOCKED}),
}


def verify_report_claims(
    report: InvestigationReport,
    recorded_executions: Sequence[RecordedExecution],
) -> None:
    """Fail-closed verification of structured report action claims against recorded executions.

    Returns ``None`` on success. Raises ``ReportValidationError`` with structured
    ``ClaimMismatch`` entries if any executed/confirmed action claim lacks a matching
    Harness-recorded execution or contradicts the recorded execution outcome.

    Scope note: correlates structured ``ActionRecord`` entries by ``execution_id`` and
    ``action_name``; does not claim to verify arbitrary free-form natural-language prose.
    """
    if not isinstance(report, InvestigationReport):
        raise ValueError("report must be an InvestigationReport.")

    executions_by_id: dict[str, RecordedExecution] = {}
    for rec in recorded_executions:
        if not isinstance(rec, RecordedExecution):
            raise ValueError(f"recorded_executions must contain RecordedExecution, got {rec!r}.")
        if rec.execution_id in executions_by_id:
            raise ValueError(f"Duplicate execution_id '{rec.execution_id}' in recorded_executions.")
        executions_by_id[rec.execution_id] = rec

    mismatches: list[ClaimMismatch] = []
    for action in report.detailed_investigation.actions:
        if action.status in _STATUSES_REQUIRING_EXECUTION and action.execution_id is None:
            mismatches.append(
                ClaimMismatch(
                    action_name=action.action_name,
                    claimed_status=action.status,
                    execution_id=None,
                    reason="Claimed execution/outcome status requires a recorded execution_id.",
                )
            )
            continue

        if action.execution_id is None:
            continue

        matched = executions_by_id.get(action.execution_id)
        if matched is None:
            mismatches.append(
                ClaimMismatch(
                    action_name=action.action_name,
                    claimed_status=action.status,
                    execution_id=action.execution_id,
                    reason="No Harness-recorded execution matches execution_id.",
                )
            )
            continue

        if matched.action_name != action.action_name:
            mismatches.append(
                ClaimMismatch(
                    action_name=action.action_name,
                    claimed_status=action.status,
                    execution_id=action.execution_id,
                    reason=(
                        f"Action name mismatch: report claimed '{action.action_name}', "
                        f"recorded '{matched.action_name}'."
                    ),
                )
            )
            continue

        required_outcomes = _REQUIRED_OUTCOME_BY_STATUS.get(action.status)
        if required_outcomes is not None and matched.outcome not in required_outcomes:
            mismatches.append(
                ClaimMismatch(
                    action_name=action.action_name,
                    claimed_status=action.status,
                    execution_id=action.execution_id,
                    reason=(
                        f"Outcome mismatch: report claimed '{action.status.value}', "
                        f"recorded outcome was '{matched.outcome.value}'."
                    ),
                )
            )

    if mismatches:
        raise ReportValidationError(mismatches)
