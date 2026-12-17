"""Frozen Wave 1 read-only LLM tool definitions for Watchtower (Milestone A4b Step 2).

Official project baseline: Python 3.11+ (stdlib only, no third-party dependencies).
Uses Python 3.10-compatible stdlib constructs so local Python 3.10 hosts can also
execute tests cleanly.

Matches frozen ``watchtower/contracts/tool_contract.md`` and ``policy_contract.md``:
- Exposes ONLY the three Wave 1 read-only tools: ``query_logs``, ``run_diagnostic``,
  and ``read_config``.
- ``restart_service`` is intentionally ABSENT and unexposed to the LLM in Wave 1.
- Every tool schema requires ``service`` restricted to ``["payment-worker"]`` and
  sets ``additionalProperties: False``.
- Parameter schemas are recursively frozen by ``LLMToolDefinition`` (``MappingProxyType``
  and ``tuple``) so callers cannot mutate them in place.
"""

from __future__ import annotations

from watchtower.llm.adapter import LLMToolDefinition

EXPECTED_TOOL_SERVICE = "payment-worker"

QUERY_LOGS_TOOL = LLMToolDefinition(
    name="query_logs",
    description=(
        "Read bounded synthetic log entries for the payment-worker service only "
        "(read-only; newest entries first, messages capped at 300 characters)."
    ),
    parameters_schema={
        "type": "object",
        "additionalProperties": False,
        "required": ["service"],
        "properties": {
            "service": {
                "type": "string",
                "enum": [EXPECTED_TOOL_SERVICE],
                "description": "Target service name. Must equal 'payment-worker'.",
            },
            "level": {
                "type": "string",
                "enum": ["INFO", "WARN", "ERROR"],
                "description": "Optional log severity filter. Omit to include all levels.",
            },
            "since": {
                "type": "string",
                "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
                "description": (
                    "Optional inclusive lower bound in ISO 8601 UTC (YYYY-MM-DDTHH:MM:SSZ)."
                ),
            },
            "until": {
                "type": "string",
                "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
                "description": (
                    "Optional inclusive upper bound in ISO 8601 UTC (YYYY-MM-DDTHH:MM:SSZ); "
                    "must be >= since when both are supplied."
                ),
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 200,
                "default": 50,
                "description": "Maximum number of log entries to return (1-200, default 50).",
            },
        },
    },
)

RUN_DIAGNOSTIC_TOOL = LLMToolDefinition(
    name="run_diagnostic",
    description=(
        "Run a fixed, closed-enum read-only diagnostic check for the payment-worker "
        "service only (never executes shell commands)."
    ),
    parameters_schema={
        "type": "object",
        "additionalProperties": False,
        "required": ["service", "check"],
        "properties": {
            "service": {
                "type": "string",
                "enum": [EXPECTED_TOOL_SERVICE],
                "description": "Target service name. Must equal 'payment-worker'.",
            },
            "check": {
                "type": "string",
                "enum": ["health_check", "resource_usage", "error_rate", "latency"],
                "description": "Closed enum of pre-approved read-only diagnostic checks.",
            },
            "window_minutes": {
                "type": "integer",
                "minimum": 1,
                "maximum": 60,
                "default": 5,
                "description": (
                    "Evaluation window in minutes (1-60, default 5). Valid ONLY when "
                    "check is 'error_rate'; omit for all other checks."
                ),
            },
        },
    },
)

READ_CONFIG_TOOL = LLMToolDefinition(
    name="read_config",
    description=(
        "Read allowlisted operational configuration keys for the payment-worker service "
        "only (read-only; restricted keys are classified as redacted by name only and "
        "their values are never exposed)."
    ),
    parameters_schema={
        "type": "object",
        "additionalProperties": False,
        "required": ["service", "config_keys"],
        "properties": {
            "service": {
                "type": "string",
                "enum": [EXPECTED_TOOL_SERVICE],
                "description": "Target service name. Must equal 'payment-worker'.",
            },
            "config_keys": {
                "type": "array",
                "minItems": 1,
                "maxItems": 20,
                "items": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 64,
                },
                "description": (
                    "1-20 configuration key names (1-64 characters each). Approved "
                    "operational keys: LOG_LEVEL, PORT, MAX_RETRIES."
                ),
            },
        },
    },
)

READ_ONLY_TOOL_DEFINITIONS: tuple[LLMToolDefinition, ...] = (
    QUERY_LOGS_TOOL,
    RUN_DIAGNOSTIC_TOOL,
    READ_CONFIG_TOOL,
)


def get_read_only_tool_definitions() -> tuple[LLMToolDefinition, ...]:
    """Return the immutable tuple of frozen Wave 1 read-only LLM tool definitions."""
    return READ_ONLY_TOOL_DEFINITIONS
