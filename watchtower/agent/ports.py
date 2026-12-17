"""Harness-internal port Protocols and boundary types for Milestone A4a (Owner A).

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs so local Python 3.10 hosts can also
execute tests cleanly.

Important scope note:
- These are Harness-internal ports/projections for Milestone A4a, NOT Owner B's
  pending Wave 1 Alert, Tool, or Basic Read-Only Policy shared contracts.
- Concrete Alert Contract validation and HTTP Policy Enforcement client adapters
  belong to Milestone A4b once Owner B's Wave 1 contracts are jointly frozen.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Protocol, runtime_checkable

from watchtower.llm.adapter import freeze_json_object

from .state import ExecutionOutcome

ALLOWED_READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {"query_logs", "run_diagnostic", "read_config"}
)
BLOCKED_SENSITIVE_TOOLS: frozenset[str] = frozenset({"restart_service"})


class AlertValidationError(ValueError):
    """Raised before IncidentState creation when an incoming alert fails validation."""


class HarnessConfigError(ValueError):
    """Raised on invalid WatchtowerHarness configuration or disallowed initial checks."""


class MediatedToolDecision(str, Enum):
    """Decision returned across the Harness -> Policy Enforcement mediation boundary."""

    ALLOWED = "allowed"
    DENIED = "denied"
    PENDING_APPROVAL = "pending_approval"
    ERROR = "error"


@dataclass(frozen=True)
class ValidatedAlert:
    """Internal Harness projection of a validated alert (not the Wave 1 wire schema)."""

    service: str
    incident_type: str
    severity: str
    timestamp_utc: str
    description: str
    raw_payload_text: str
    external_alert_id: str | None = None

    def __post_init__(self) -> None:
        for field_name in ("service", "incident_type", "severity", "timestamp_utc", "description"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise AlertValidationError(f"ValidatedAlert.{field_name} must be a non-empty string.")
        if not isinstance(self.raw_payload_text, str):
            raise AlertValidationError("ValidatedAlert.raw_payload_text must be a string.")
        if self.external_alert_id is not None and (
            not isinstance(self.external_alert_id, str) or not self.external_alert_id.strip()
        ):
            raise AlertValidationError(
                "ValidatedAlert.external_alert_id must be a non-empty string when provided."
            )


@dataclass(frozen=True)
class MediatedToolRequest:
    """Tool mediation request sent from Harness to Policy Enforcement.

    ``incident_id`` is always bound from trusted Harness IncidentState.
    """

    incident_id: str
    call_id: str
    tool_name: str
    arguments: Mapping[str, object]

    def __post_init__(self) -> None:
        for field_name in ("incident_id", "call_id", "tool_name"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"MediatedToolRequest.{field_name} must be a non-empty string.")
        object.__setattr__(self, "arguments", freeze_json_object(self.arguments))


@dataclass(frozen=True)
class MediatedToolResult:
    """Structured result returned from Policy Enforcement mediation."""

    execution_id: str
    call_id: str
    tool_name: str
    decision: MediatedToolDecision
    outcome: ExecutionOutcome
    content: str
    timestamp_utc: str
    safe_to_retry: bool = False
    reason: str = ""

    def __post_init__(self) -> None:
        for field_name in ("execution_id", "call_id", "tool_name", "timestamp_utc"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"MediatedToolResult.{field_name} must be a non-empty string.")
        if not isinstance(self.decision, MediatedToolDecision):
            raise ValueError(f"decision must be a MediatedToolDecision, got {self.decision!r}.")
        if not isinstance(self.outcome, ExecutionOutcome):
            raise ValueError(f"outcome must be an ExecutionOutcome, got {self.outcome!r}.")
        if not isinstance(self.content, str):
            raise ValueError("MediatedToolResult.content must be a string.")
        if not isinstance(self.safe_to_retry, bool):
            raise ValueError("MediatedToolResult.safe_to_retry must be a bool.")
        if not isinstance(self.reason, str):
            raise ValueError("MediatedToolResult.reason must be a string.")


@dataclass(frozen=True)
class InitialCheckStep:
    """Predefined deterministic read-only check executed before the LLM loop."""

    tool_name: str
    arguments: Mapping[str, object]
    check_key: str

    def __post_init__(self) -> None:
        if not isinstance(self.tool_name, str) or self.tool_name not in ALLOWED_READ_ONLY_TOOLS:
            raise HarnessConfigError(
                f"InitialCheckStep.tool_name '{self.tool_name}' is not in ALLOWED_READ_ONLY_TOOLS."
            )
        if not isinstance(self.check_key, str) or not self.check_key.strip():
            raise HarnessConfigError("InitialCheckStep.check_key must be a non-empty string.")
        object.__setattr__(self, "arguments", freeze_json_object(self.arguments))


@runtime_checkable
class AlertIngressValidator(Protocol):
    """Port for deterministic Layer 2 alert validation (concrete impl in A4b)."""

    def validate_alert(
        self,
        raw_alert: Mapping[str, object],
        *,
        enforce_input_trust: bool,
    ) -> ValidatedAlert:
        ...


@runtime_checkable
class PolicyMediator(Protocol):
    """Port for independent Policy Enforcement mediation (concrete HTTP client in A4b).

    Represents the mandatory Harness -> Policy Enforcement boundary; never a direct
    Harness -> MCP Gateway shortcut.
    """

    def mediate_tool_call(
        self,
        request: MediatedToolRequest,
        *,
        timeout_seconds: float,
    ) -> MediatedToolResult:
        ...
