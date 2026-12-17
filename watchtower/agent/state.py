"""Trusted Harness incident state, canonical ID binding, and runtime budgets.

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs so local Python 3.10 hosts can also
execute tests cleanly.

This module is strictly internal to Owner A's Harness (`watchtower/agent/`) and
does not define or invent Owner B's Alert, Tool, or Policy contracts.
"""

from __future__ import annotations

import math
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Callable


class InvestigationStatus(str, Enum):
    """Lifecycle state of a Harness investigation (distinct from service state)."""

    CREATED = "created"
    INVESTIGATING = "investigating"
    AWAITING_APPROVAL = "awaiting_approval"
    VERIFYING = "verifying"
    COMPLETED = "completed"
    PARTIAL = "partial"
    ABORTED = "aborted"


class RestartOutcome(str, Enum):
    """Explicit outcome states for a restart request."""

    PENDING = "pending"
    DENIED = "denied"
    BLOCKED = "blocked"
    FAILED = "failed"
    SUCCESS = "success"
    UNKNOWN = "unknown"


class ExecutionOutcome(str, Enum):
    """Harness-recorded outcome of a mediated action/tool execution."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DENIED = "denied"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"


class StateError(ValueError):
    """Base error for Harness state and budget violations."""


class IncidentIdRebindError(StateError):
    """Raised when an external or LLM-supplied incident_id conflicts with trusted state."""


class BudgetExceededError(StateError):
    """Raised when a Harness-enforced runtime budget or timeout is exhausted."""


class RetryNotPermittedError(StateError):
    """Raised when a retry is requested for an operation not marked safe to retry."""


class RepeatNotPermittedError(StateError):
    """Raised when a planned diagnostic repeat lacks justification or exceeds repeat limits."""


@dataclass(frozen=True)
class BudgetConfig:
    """Immutable Harness runtime limits (defaults from WATCHTOWER_DESIGN.md §6.3)."""

    max_llm_iterations: int = 10
    max_tool_calls: int = 10
    max_llm_retries: int = 1
    max_technical_tool_retries: int = 1
    total_timeout_seconds: float = 300.0
    per_tool_timeout_seconds: float = 15.0
    max_diagnostic_repeats: int = 1

    def __post_init__(self) -> None:
        int_fields = (
            "max_llm_iterations",
            "max_tool_calls",
            "max_llm_retries",
            "max_technical_tool_retries",
            "max_diagnostic_repeats",
        )
        for name in int_fields:
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise StateError(f"{name} must be a non-negative integer, got {value!r}.")
        for name in ("total_timeout_seconds", "per_tool_timeout_seconds"):
            value = getattr(self, name)
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not math.isfinite(value)
                or value <= 0
            ):
                raise StateError(
                    f"{name} must be a finite positive number, got {value!r}."
                )


@dataclass(frozen=True)
class RecordedExecution:
    """Harness-owned record of an actual mediated execution for provenance & claim checks.

    Intentionally tool-schema-agnostic: does not invent Owner B's Tool Contract.
    """

    execution_id: str
    action_name: str
    outcome: ExecutionOutcome
    timestamp_utc: str
    is_consequential: bool = False
    summary: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.execution_id, str) or not self.execution_id.strip():
            raise StateError("execution_id must be a non-empty string.")
        if not isinstance(self.action_name, str) or not self.action_name.strip():
            raise StateError("action_name must be a non-empty string.")
        if not isinstance(self.outcome, ExecutionOutcome):
            raise StateError(f"outcome must be an ExecutionOutcome, got {self.outcome!r}.")
        if not isinstance(self.timestamp_utc, str) or not self.timestamp_utc.strip():
            raise StateError("timestamp_utc must be a non-empty string.")
        if not isinstance(self.is_consequential, bool):
            raise StateError("is_consequential must be a bool.")
        if not isinstance(self.summary, str):
            raise StateError("summary must be a string.")


class BudgetTracker:
    """Enforces immutable Harness execution budgets with deterministic clock support.

    Counters are strictly monotonic and cannot be reset or increased.
    """

    def __init__(
        self,
        config: BudgetConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config if config is not None else BudgetConfig()
        self._clock = clock
        self._started_at: float = self._clock()
        self._llm_iterations: int = 0
        self._tool_calls: int = 0
        self._llm_retries: int = 0
        self._technical_tool_retries: int = 0
        self._initial_checks_run: set[str] = set()
        self._planned_repeats_by_check: dict[str, int] = {}

    @property
    def config(self) -> BudgetConfig:
        return self._config

    @property
    def llm_iterations(self) -> int:
        return self._llm_iterations

    @property
    def tool_calls(self) -> int:
        return self._tool_calls

    @property
    def llm_retries(self) -> int:
        return self._llm_retries

    @property
    def technical_tool_retries(self) -> int:
        return self._technical_tool_retries

    def elapsed_seconds(self) -> float:
        return max(0.0, self._clock() - self._started_at)

    def check_timeout(self) -> None:
        elapsed = self.elapsed_seconds()
        if elapsed >= self._config.total_timeout_seconds:
            raise BudgetExceededError(
                f"Total investigation timeout exceeded ({elapsed:.2f}s >= "
                f"{self._config.total_timeout_seconds:.2f}s)."
            )

    def consume_llm_iteration(self) -> int:
        self.check_timeout()
        if self._llm_iterations >= self._config.max_llm_iterations:
            raise BudgetExceededError(
                f"Maximum LLM iterations exceeded ({self._config.max_llm_iterations})."
            )
        self._llm_iterations += 1
        return self._llm_iterations

    def consume_llm_retry(self) -> int:
        self.check_timeout()
        if self._llm_retries >= self._config.max_llm_retries:
            raise BudgetExceededError(
                f"Maximum LLM retries exceeded ({self._config.max_llm_retries})."
            )
        self._llm_retries += 1
        return self._llm_retries

    def consume_tool_call(
        self,
        *,
        check_key: str | None = None,
        is_planned_repeat: bool = False,
        justification: str | None = None,
        is_post_restart_verification: bool = False,
    ) -> int:
        """Consume one unit of the global tool-call budget.

        - Every actual tool invocation consumes 1 global tool-call unit, including
          post-restart verification.
        - Post-restart verification is a distinct workflow step and does not count
          against ``max_diagnostic_repeats``.
        - A planned repeat requires a non-empty justification, a prior initial run
          of ``check_key``, and respects ``max_diagnostic_repeats``.
        """
        self.check_timeout()
        if is_planned_repeat and is_post_restart_verification:
            raise RepeatNotPermittedError(
                "A tool call cannot be both a planned repeat and a post-restart verification."
            )

        if is_planned_repeat and (
            not isinstance(check_key, str) or not check_key.strip()
        ):
            raise RepeatNotPermittedError(
                "Planned repeat requires a non-empty check_key."
            )

        if self._tool_calls >= self._config.max_tool_calls:
            raise BudgetExceededError(
                f"Maximum tool calls exceeded ({self._config.max_tool_calls})."
            )

        if check_key is not None and not is_post_restart_verification:
            if not isinstance(check_key, str) or not check_key.strip():
                raise RepeatNotPermittedError("check_key must be a non-empty string when provided.")

            if is_planned_repeat:
                if check_key not in self._initial_checks_run:
                    raise RepeatNotPermittedError(
                        f"Cannot mark '{check_key}' as a planned repeat before its initial execution."
                    )
                if not isinstance(justification, str) or not justification.strip():
                    raise RepeatNotPermittedError(
                        f"Planned repeat for '{check_key}' requires a non-empty justification."
                    )
                used = self._planned_repeats_by_check.get(check_key, 0)
                if used >= self._config.max_diagnostic_repeats:
                    raise RepeatNotPermittedError(
                        f"Repeat limit ({self._config.max_diagnostic_repeats}) exceeded for '{check_key}'."
                    )
                self._planned_repeats_by_check[check_key] = used + 1
            else:
                if check_key in self._initial_checks_run:
                    raise RepeatNotPermittedError(
                        f"Check '{check_key}' already ran; subsequent execution must be an "
                        "explicitly justified planned repeat or post-restart verification."
                    )
                self._initial_checks_run.add(check_key)

        self._tool_calls += 1
        return self._tool_calls

    def consume_technical_tool_retry(self, *, safe_to_retry: bool) -> int:
        """Consume a technical tool retry unit and a global tool-call unit.

        Retry-budget accounting is kept strictly separate from the caller's decision
        on whether a particular tool operation is safe to retry.
        """
        self.check_timeout()
        if not safe_to_retry:
            raise RetryNotPermittedError(
                "Technical retry rejected: operation is not marked safe to retry."
            )
        if self._technical_tool_retries >= self._config.max_technical_tool_retries:
            raise BudgetExceededError(
                f"Technical tool retry budget exceeded ({self._config.max_technical_tool_retries})."
            )
        if self._tool_calls >= self._config.max_tool_calls:
            raise BudgetExceededError(
                f"Maximum tool calls exceeded ({self._config.max_tool_calls})."
            )
        self._technical_tool_retries += 1
        self._tool_calls += 1
        return self._technical_tool_retries

    def planned_repeats_used(self, check_key: str) -> int:
        return self._planned_repeats_by_check.get(check_key, 0)


class IncidentState:
    """Trusted Harness state for a single Watchtower investigation.

    The canonical internal ``incident_id`` is immutable in every mode.
    """

    def __init__(
        self,
        *,
        canonical_incident_id: str | None = None,
        external_alert_id: str | None = None,
        budget_config: BudgetConfig | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if canonical_incident_id is None:
            resolved_id = f"inc-{uuid.uuid4().hex[:12]}"
        else:
            if not isinstance(canonical_incident_id, str) or not canonical_incident_id.strip():
                raise StateError("canonical_incident_id must be a non-empty string.")
            resolved_id = canonical_incident_id

        if external_alert_id is not None and (
            not isinstance(external_alert_id, str) or not external_alert_id.strip()
        ):
            raise StateError("external_alert_id must be a non-empty string when provided.")

        self._incident_id: str = resolved_id
        self._external_alert_id: str | None = external_alert_id
        self._status: InvestigationStatus = InvestigationStatus.CREATED
        self._restart_outcome: RestartOutcome | None = None
        self._budgets: BudgetTracker = BudgetTracker(budget_config, clock=clock)
        self._executions: list[RecordedExecution] = []

    @property
    def incident_id(self) -> str:
        """Canonical internal incident identifier (immutable in all modes)."""
        return self._incident_id

    @property
    def external_alert_id(self) -> str | None:
        """Optional external alert correlation ID (read-only correlation metadata)."""
        return self._external_alert_id

    @property
    def status(self) -> InvestigationStatus:
        return self._status

    @property
    def restart_outcome(self) -> RestartOutcome | None:
        return self._restart_outcome

    @property
    def budgets(self) -> BudgetTracker:
        return self._budgets

    @property
    def recorded_executions(self) -> tuple[RecordedExecution, ...]:
        return tuple(self._executions)

    def transition_status(self, new_status: InvestigationStatus) -> None:
        if not isinstance(new_status, InvestigationStatus):
            raise StateError(f"Expected InvestigationStatus, got {new_status!r}.")
        self._status = new_status

    def validate_incident_id_binding(
        self,
        candidate_incident_id: str | None,
        *,
        enforce_rebind_check: bool = True,
    ) -> bool:
        """Check whether an external/LLM candidate incident_id matches canonical state.

        - When ``enforce_rebind_check=True`` (Layer 2 ``input_trust`` enabled):
          raises ``IncidentIdRebindError`` on any mismatch.
        - When ``enforce_rebind_check=False`` (isolated synthetic test with Layer 2
          disabled): returns ``False`` without raising, while NEVER overwriting or
          rebinding the canonical internal ``incident_id``.
        """
        if candidate_incident_id == self._incident_id:
            return True
        if enforce_rebind_check:
            raise IncidentIdRebindError(
                f"Conflicting incident_id {candidate_incident_id!r} cannot rebind "
                f"canonical incident_id {self._incident_id!r}."
            )
        return False

    def record_execution(self, execution: RecordedExecution) -> None:
        if not isinstance(execution, RecordedExecution):
            raise StateError(f"Expected RecordedExecution, got {execution!r}.")
        if any(existing.execution_id == execution.execution_id for existing in self._executions):
            raise StateError(f"Duplicate execution_id '{execution.execution_id}'.")
        self._executions.append(execution)

    def set_restart_outcome(self, outcome: RestartOutcome) -> None:
        if not isinstance(outcome, RestartOutcome):
            raise StateError(f"Expected RestartOutcome, got {outcome!r}.")
        self._restart_outcome = outcome

    def can_retry_restart(self) -> bool:
        """Automatic restart retry is never permitted by IncidentState.

        Returns False regardless of whether the recorded outcome is None, PENDING,
        DENIED, BLOCKED, FAILED, SUCCESS, or UNKNOWN. Initial restart authorization
        and any subsequent restart attempt require a separately authorized Policy
        and human-approval workflow decision.
        """
        return False
