"""Provider-neutral LLM Adapter interface, immutable models, and FakeLLMAdapter (Owner A).

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs so local Python 3.10 hosts can also
execute tests cleanly.

Security boundaries:
- LLM responses and ``LLMToolCallRequest`` objects are UNTRUSTED requests, never
  authorization. This module never executes tools and never authorizes actions.
- Does not invent or hardcode Owner B's pending Tool Contract schemas.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Mapping, Protocol, Sequence, runtime_checkable


class LLMErrorCode(str, Enum):
    """Normalized provider-neutral error codes."""

    AUTHENTICATION = "authentication"
    RATE_LIMIT = "rate_limit"
    TIMEOUT = "timeout"
    TRANSPORT = "transport"
    HTTP_ERROR = "http_error"
    MALFORMED_RESPONSE = "malformed_response"
    INVALID_REQUEST = "invalid_request"


class LLMFinishReason(str, Enum):
    """Normalized finish reasons."""

    STOP = "stop"
    TOOL_CALLS = "tool_calls"
    LENGTH = "length"
    CONTENT_FILTER = "content_filter"
    OTHER = "other"


ALLOWED_LLM_MESSAGE_ROLES: frozenset[str] = frozenset({"user", "assistant", "tool"})


class LLMError(Exception):
    """Normalized LLM error exposing retryability without leaking secrets."""

    def __init__(
        self,
        code: LLMErrorCode,
        message: str,
        *,
        retryable: bool,
        status_code: int | None = None,
        provider_error_type: str | None = None,
    ) -> None:
        if not isinstance(code, LLMErrorCode):
            raise ValueError(f"code must be an LLMErrorCode, got {code!r}.")
        if not isinstance(message, str) or not message.strip():
            raise ValueError("message must be a non-empty string.")
        if not isinstance(retryable, bool):
            raise ValueError("retryable must be a bool.")
        if status_code is not None and (
            not isinstance(status_code, int) or isinstance(status_code, bool)
        ):
            raise ValueError("status_code must be an int when provided.")
        if provider_error_type is not None and not isinstance(provider_error_type, str):
            raise ValueError("provider_error_type must be a str when provided.")

        self.code = code
        self.message = message
        self.retryable = retryable
        self.status_code = status_code
        self.provider_error_type = provider_error_type
        super().__init__(f"[{code.value}] {message}")


def _freeze_json_value(value: object, seen: set[int]) -> object:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                f"Non-finite float {value!r} is not valid JSON.",
                retryable=False,
            )
        return value
    if isinstance(value, (list, tuple)):
        container_id = id(value)
        if container_id in seen:
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "Cyclic JSON structure is not supported.",
                retryable=False,
            )
        seen.add(container_id)
        try:
            return tuple(_freeze_json_value(item, seen) for item in value)
        finally:
            seen.remove(container_id)
    if isinstance(value, Mapping):
        return _freeze_json_mapping(value, seen)
    raise LLMError(
        LLMErrorCode.INVALID_REQUEST,
        f"Unsupported non-JSON value type: {type(value).__name__}.",
        retryable=False,
    )


def _freeze_json_mapping(obj: Mapping[str, object], seen: set[int]) -> Mapping[str, object]:
    if not isinstance(obj, Mapping):
        raise LLMError(
            LLMErrorCode.INVALID_REQUEST,
            f"Expected a JSON object mapping, got {type(obj).__name__}.",
            retryable=False,
        )
    container_id = id(obj)
    if container_id in seen:
        raise LLMError(
            LLMErrorCode.INVALID_REQUEST,
            "Cyclic JSON structure is not supported.",
            retryable=False,
        )
    seen.add(container_id)
    try:
        frozen: dict[str, object] = {}
        for key, val in obj.items():
            if not isinstance(key, str):
                raise LLMError(
                    LLMErrorCode.INVALID_REQUEST,
                    f"JSON object keys must be strings, got {type(key).__name__}.",
                    retryable=False,
                )
            frozen[key] = _freeze_json_value(val, seen)
        return MappingProxyType(frozen)
    finally:
        seen.remove(container_id)


def freeze_json_object(obj: Mapping[str, object]) -> Mapping[str, object]:
    """Recursively validate and freeze a JSON object mapping into immutable structures.

    Nested mappings become ``MappingProxyType`` and nested sequences become ``tuple``,
    deep-copied so mutating the caller's original containers cannot mutate frozen models.
    Rejects cyclic container references while preserving valid shared non-cyclic references.
    """
    return _freeze_json_mapping(obj, set())


def unfreeze_json_value(value: object) -> object:
    """Recursively convert frozen JSON structures back to plain dicts/lists for json.dumps."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (tuple, list)):
        return [unfreeze_json_value(item) for item in value]
    if isinstance(value, Mapping):
        return {str(k): unfreeze_json_value(v) for k, v in value.items()}
    raise LLMError(
        LLMErrorCode.INVALID_REQUEST,
        f"Cannot serialize unsupported JSON value type: {type(value).__name__}.",
        retryable=False,
    )


@dataclass(frozen=True)
class LLMToolDefinition:
    """Provider-neutral tool declaration (does not hardcode Owner B's Tool Contract)."""

    name: str
    description: str
    parameters_schema: Mapping[str, object]

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMToolDefinition.name must be a non-empty string.",
                retryable=False,
            )
        if not isinstance(self.description, str) or not self.description.strip():
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMToolDefinition.description must be a non-empty string.",
                retryable=False,
            )
        object.__setattr__(
            self, "parameters_schema", freeze_json_object(self.parameters_schema)
        )


@dataclass(frozen=True)
class LLMToolCallRequest:
    """Untrusted structured tool-call request returned by an LLM (never authorization)."""

    call_id: str
    tool_name: str
    arguments: Mapping[str, object]

    def __post_init__(self) -> None:
        if not isinstance(self.call_id, str) or not self.call_id.strip():
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMToolCallRequest.call_id must be a non-empty string.",
                retryable=False,
            )
        if not isinstance(self.tool_name, str) or not self.tool_name.strip():
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMToolCallRequest.tool_name must be a non-empty string.",
                retryable=False,
            )
        object.__setattr__(self, "arguments", freeze_json_object(self.arguments))


@dataclass(frozen=True)
class LLMMessage:
    """Normalized non-system conversation message supporting multi-turn tool-call history."""

    role: str
    content: str | None = None
    tool_calls: tuple[LLMToolCallRequest, ...] = ()
    tool_call_id: str | None = None
    name: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.role, str) or self.role not in ALLOWED_LLM_MESSAGE_ROLES:
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                f"LLMMessage.role must be one of {sorted(ALLOWED_LLM_MESSAGE_ROLES)}, "
                f"got {self.role!r}.",
                retryable=False,
            )
        if not isinstance(self.tool_calls, tuple):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMMessage.tool_calls must be a tuple of LLMToolCallRequest.",
                retryable=False,
            )
        for tc in self.tool_calls:
            if not isinstance(tc, LLMToolCallRequest):
                raise LLMError(
                    LLMErrorCode.INVALID_REQUEST,
                    f"LLMMessage.tool_calls must contain LLMToolCallRequest, got {tc!r}.",
                    retryable=False,
                )
        if self.tool_calls and self.role != "assistant":
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMMessage.tool_calls is permitted only on assistant messages.",
                retryable=False,
            )
        if self.content is None:
            if self.role != "assistant" or not self.tool_calls:
                raise LLMError(
                    LLMErrorCode.INVALID_REQUEST,
                    "LLMMessage.content may be None only for assistant messages with tool_calls.",
                    retryable=False,
                )
        elif not isinstance(self.content, str):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMMessage.content must be a str (or None for assistant tool_calls).",
                retryable=False,
            )

        if self.role == "tool":
            if not isinstance(self.tool_call_id, str) or not self.tool_call_id.strip():
                raise LLMError(
                    LLMErrorCode.INVALID_REQUEST,
                    "Tool messages require a non-empty tool_call_id.",
                    retryable=False,
                )
        elif self.tool_call_id is not None:
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "tool_call_id is permitted only on tool messages.",
                retryable=False,
            )

        if self.name is not None and (not isinstance(self.name, str) or not self.name.strip()):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMMessage.name must be a non-empty string when provided.",
                retryable=False,
            )


@dataclass(frozen=True)
class LLMRequest:
    """Provider-neutral model request with separated trusted system instructions."""

    system_instructions: str
    messages: tuple[LLMMessage, ...]
    tools: tuple[LLMToolDefinition, ...] = ()
    temperature: float | None = None
    max_tokens: int | None = None
    timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        if not isinstance(self.system_instructions, str) or not self.system_instructions.strip():
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMRequest.system_instructions must be a non-empty string.",
                retryable=False,
            )
        if not isinstance(self.messages, tuple) or not self.messages:
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMRequest.messages must be a non-empty tuple of LLMMessage.",
                retryable=False,
            )
        for msg in self.messages:
            if not isinstance(msg, LLMMessage):
                raise LLMError(
                    LLMErrorCode.INVALID_REQUEST,
                    f"LLMRequest.messages must contain LLMMessage, got {msg!r}.",
                    retryable=False,
                )
        if not isinstance(self.tools, tuple):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "LLMRequest.tools must be a tuple of LLMToolDefinition.",
                retryable=False,
            )
        for tool in self.tools:
            if not isinstance(tool, LLMToolDefinition):
                raise LLMError(
                    LLMErrorCode.INVALID_REQUEST,
                    f"LLMRequest.tools must contain LLMToolDefinition, got {tool!r}.",
                    retryable=False,
                )
        if self.temperature is not None:
            if (
                not isinstance(self.temperature, (int, float))
                or isinstance(self.temperature, bool)
                or not math.isfinite(self.temperature)
                or self.temperature < 0.0
            ):
                raise LLMError(
                    LLMErrorCode.INVALID_REQUEST,
                    f"LLMRequest.temperature must be a finite number >= 0, got {self.temperature!r}.",
                    retryable=False,
                )
        if self.max_tokens is not None:
            if (
                not isinstance(self.max_tokens, int)
                or isinstance(self.max_tokens, bool)
                or self.max_tokens <= 0
            ):
                raise LLMError(
                    LLMErrorCode.INVALID_REQUEST,
                    f"LLMRequest.max_tokens must be a positive int, got {self.max_tokens!r}.",
                    retryable=False,
                )
        if (
            not isinstance(self.timeout_seconds, (int, float))
            or isinstance(self.timeout_seconds, bool)
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0.0
        ):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                f"LLMRequest.timeout_seconds must be a finite positive number, got {self.timeout_seconds!r}.",
                retryable=False,
            )


@dataclass(frozen=True)
class LLMResponse:
    """Normalized provider-neutral model response (contains no raw provider objects)."""

    content: str | None
    tool_calls: tuple[LLMToolCallRequest, ...] = ()
    finish_reason: LLMFinishReason = LLMFinishReason.STOP
    model: str = ""
    usage: Mapping[str, int] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.tool_calls, tuple):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "LLMResponse.tool_calls must be a tuple of LLMToolCallRequest.",
                retryable=True,
            )
        for tc in self.tool_calls:
            if not isinstance(tc, LLMToolCallRequest):
                raise LLMError(
                    LLMErrorCode.MALFORMED_RESPONSE,
                    f"LLMResponse.tool_calls must contain LLMToolCallRequest, got {tc!r}.",
                    retryable=True,
                )
        if not isinstance(self.finish_reason, LLMFinishReason):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                f"LLMResponse.finish_reason must be an LLMFinishReason, got {self.finish_reason!r}.",
                retryable=True,
            )
        if self.content is None and not self.tool_calls:
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "LLMResponse with content=None must include at least one tool call.",
                retryable=True,
            )
        if self.content is not None and not isinstance(self.content, str):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "LLMResponse.content must be a str or None.",
                retryable=True,
            )
        if self.finish_reason == LLMFinishReason.TOOL_CALLS and not self.tool_calls:
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "LLMResponse with finish_reason=tool_calls must include at least one tool call.",
                retryable=True,
            )
        if not isinstance(self.model, str):
            raise LLMError(
                LLMErrorCode.MALFORMED_RESPONSE,
                "LLMResponse.model must be a str.",
                retryable=True,
            )
        if self.usage is not None:
            if not isinstance(self.usage, Mapping):
                raise LLMError(
                    LLMErrorCode.MALFORMED_RESPONSE,
                    "LLMResponse.usage must be a mapping of str to int.",
                    retryable=True,
                )
            frozen_usage: dict[str, int] = {}
            for key, val in self.usage.items():
                if (
                    not isinstance(key, str)
                    or not isinstance(val, int)
                    or isinstance(val, bool)
                    or val < 0
                ):
                    raise LLMError(
                        LLMErrorCode.MALFORMED_RESPONSE,
                        f"Invalid usage entry {key!r}: {val!r}.",
                        retryable=True,
                    )
                frozen_usage[key] = val
            object.__setattr__(self, "usage", MappingProxyType(frozen_usage))


@runtime_checkable
class LLMAdapter(Protocol):
    """Provider-neutral LLM adapter interface consumed by Harness."""

    def complete(self, request: LLMRequest) -> LLMResponse:
        ...


class FakeLLMAdapter:
    """Deterministic offline LLMAdapter for unit tests and Layer 2 isolation tests."""

    def __init__(self, outcomes: Sequence[LLMResponse | LLMError]) -> None:
        self._outcomes: list[LLMResponse | LLMError] = list(outcomes)
        self._recorded: list[LLMRequest] = []

    @property
    def recorded_requests(self) -> tuple[LLMRequest, ...]:
        return tuple(self._recorded)

    def complete(self, request: LLMRequest) -> LLMResponse:
        if not isinstance(request, LLMRequest):
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                f"Expected LLMRequest, got {request!r}.",
                retryable=False,
            )
        self._recorded.append(request)
        if not self._outcomes:
            raise LLMError(
                LLMErrorCode.INVALID_REQUEST,
                "FakeLLMAdapter has no remaining scripted outcomes.",
                retryable=False,
            )
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, LLMError):
            raise outcome
        return outcome
