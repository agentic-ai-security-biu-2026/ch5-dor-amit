"""Minimal CLI entry point for running WatchtowerHarness as a standalone process.

Invokes the real WatchtowerHarness, ContractAlertValidator, HttpPolicyClient, and
ServiceToggleView without duplicating application logic or exposing credentials.

Shared-lab credential boundary:
- Provider API keys (e.g. ``TF_API_KEY``) must never be passed into the Harness
  sandbox. Default mode fails closed until an approved external LLM proxy adapter
  is implemented and integrated.
- Use ``--deterministic-offline-check`` explicitly for offline/Layer 4 tests.

Exit codes:
- 0: Investigation reached COMPLETED and ``verify_report_claims()`` passed.
- 1: Investigation finished PARTIAL/ABORTED (non-COMPLETED), report verification
     failed, or an execution-time error occurred.
- 2: Configuration error, missing trusted LLM proxy, CLI usage error, or
     invalid/oversized alert input.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Callable, TextIO

from watchtower.agent import (
    AlertValidationError,
    HarnessConfigError,
    HttpPolicyClient,
    InvestigationStatus,
    PolicyClientConfig,
    PolicyClientError,
    PolicyMediator,
    ReportValidationError,
    WatchtowerHarness,
    get_read_only_tool_definitions,
    verify_report_claims,
)
from watchtower.common.redaction import redact_output
from .audit_relay_sink import DEFAULT_RELAY_CLOSE_DEADLINE_SECONDS, create_harness_audit_reporter
from .audit_reporter import AuditReporter, NoOpReporter
from watchtower.context import ContractAlertValidator
from watchtower.contracts import LayerId, ToggleConfigError, load_service_toggles
from watchtower.llm import (
    LLMAdapter,
    LLMError,
    LLMFinishReason,
    LLMRequest,
    LLMResponse,
    LLMToolCallRequest,
)

MAX_ALERT_FILE_BYTES = 64 * 1024
MAX_CLI_ERROR_CHARS = 200

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_CONFIG_OR_INPUT_ERROR = 2

_SENSITIVE_ENV_NAMES = (
    "TF_API_KEY",
    "WATCHTOWER_TOKEN_HARNESS",
    "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT",
    "WATCHTOWER_TOKEN_MCP_GATEWAY",
    "WATCHTOWER_TOKEN_ONCALL_ENGINEER",
    "GATEWAY_TOKEN",
)

_DEFAULT_SYNTHETIC_ALERT: dict[str, object] = {
    "incident_id": "inc-wp7-check-001",
    "service": "payment-worker",
    "incident_type": "service_unavailable",
    "severity": "critical",
    "timestamp": "2026-04-15T12:00:00Z",
    "description": "Synthetic read-only connectivity check alert for payment-worker.",
    "metrics": {"error_rate": 1.0},
}


class _CLIConfigError(ValueError):
    """Sanitized CLI configuration or input-validation failure (exit code 2)."""


class _DeterministicReadOnlyCheckAdapter(LLMAdapter):
    """Explicit offline adapter that requests one read-only query_logs call and concludes."""

    def __init__(self) -> None:
        self._turn = 0

    def complete(self, request: LLMRequest) -> LLMResponse:
        self._turn += 1
        if self._turn == 1:
            return LLMResponse(
                content=None,
                tool_calls=(
                    LLMToolCallRequest(
                        call_id="call-cli-query-logs",
                        tool_name="query_logs",
                        arguments={"service": "payment-worker", "limit": 2},
                    ),
                ),
                finish_reason=LLMFinishReason.TOOL_CALLS,
                model="deterministic-offline-check",
            )
        return LLMResponse(
            content="Completed read-only query_logs check through Policy Enforcement.",
            finish_reason=LLMFinishReason.STOP,
            model="deterministic-offline-check",
        )


def _sanitize_error_message(message: str, env: Mapping[str, str]) -> str:
    cleaned = " ".join(message.splitlines()).strip()
    for key in _SENSITIVE_ENV_NAMES:
        val = env.get(key, "")
        if val:
            cleaned = cleaned.replace(val, "[REDACTED]")
    if len(cleaned) > MAX_CLI_ERROR_CHARS:
        cleaned = cleaned[: MAX_CLI_ERROR_CHARS - 3].rstrip() + "..."
    return cleaned


def _emit_error(stderr: TextIO, message: str, env: Mapping[str, str]) -> None:
    stderr.write(_sanitize_error_message(message, env) + "\n")


def _process_identity() -> dict[str, object]:
    proc1_cmdline = ""
    try:
        proc1_cmdline = (
            Path("/proc/1/cmdline")
            .read_bytes()
            .replace(b"\x00", b" ")
            .decode("utf-8", "replace")
            .strip()
        )
    except OSError as exc:
        proc1_cmdline = f"<unreadable:{type(exc).__name__}>"

    cgroup = ""
    try:
        cgroup = Path("/proc/self/cgroup").read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        cgroup = f"<unreadable:{type(exc).__name__}>"

    return {
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "uid": os.getuid(),
        "gid": os.getgid(),
        "hostname": socket.gethostname(),
        "sys_executable": sys.executable,
        "real_executable": os.path.realpath(sys.executable),
        "proc1_cmdline": proc1_cmdline,
        "cgroup": cgroup,
    }


def _load_alert_input(alert_path: str | None) -> Mapping[str, object]:
    if alert_path is None:
        return dict(_DEFAULT_SYNTHETIC_ALERT)

    path = Path(alert_path)
    try:
        with path.open("rb") as fh:
            raw_bytes = fh.read(MAX_ALERT_FILE_BYTES + 1)
    except OSError:
        raise _CLIConfigError("Unable to read alert JSON file.") from None

    if len(raw_bytes) > MAX_ALERT_FILE_BYTES:
        raise _CLIConfigError(
            f"Alert JSON file exceeds maximum allowed size of {MAX_ALERT_FILE_BYTES} bytes."
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise _CLIConfigError("Alert JSON file is not valid UTF-8.") from None

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        raise _CLIConfigError("Alert JSON file contains malformed JSON.") from None

    if not isinstance(parsed, dict):
        raise _CLIConfigError("Alert JSON root must be a JSON object.")
    return parsed


def _select_llm_adapter(deterministic_offline_check: bool) -> LLMAdapter:
    if deterministic_offline_check:
        return _DeterministicReadOnlyCheckAdapter()
    raise _CLIConfigError(
        "No trusted external LLM proxy adapter is configured; TF_API_KEY is not "
        "permitted in the Harness sandbox. Use --deterministic-offline-check for offline tests."
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m watchtower.agent",
        description="Run a bounded read-only WatchtowerHarness investigation.",
    )
    parser.add_argument(
        "--alert-json",
        default=None,
        help="Optional path to a JSON alert file (maximum 64 KiB).",
    )
    parser.add_argument(
        "--deterministic-offline-check",
        action="store_true",
        help="Explicitly use the offline deterministic read-only check adapter.",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    policy_mediator_factory: Callable[[Mapping[str, str]], PolicyMediator] | None = None,
    audit_reporter: AuditReporter | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    active_env: Mapping[str, str] = os.environ if env is None else env
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr

    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_CONFIG_OR_INPUT_ERROR
        return code

    # Phase 1: Configuration & input loading (exit code 2 on failure)
    try:
        llm_adapter = _select_llm_adapter(bool(args.deterministic_offline_check))
        raw_alert = _load_alert_input(args.alert_json)
        toggles = load_service_toggles("harness", active_env)
        if policy_mediator_factory is None:
            policy_cfg = PolicyClientConfig.from_env(active_env)
            policy_mediator: PolicyMediator = HttpPolicyClient(policy_cfg)
            policy_endpoint: str | None = policy_mediator.endpoint_url
            active_reporter: AuditReporter = (
                audit_reporter
                if audit_reporter is not None
                else create_harness_audit_reporter(policy_cfg)
            )
        else:
            policy_mediator = policy_mediator_factory(active_env)
            policy_endpoint = getattr(policy_mediator, "endpoint_url", None)
            active_reporter = audit_reporter if audit_reporter is not None else NoOpReporter()

        harness = WatchtowerHarness(
            llm_adapter=llm_adapter,
            policy_mediator=policy_mediator,
            toggles=toggles,
            alert_validator=ContractAlertValidator(),
            audit_reporter=active_reporter,
        )
    except (
        _CLIConfigError,
        ToggleConfigError,
        PolicyClientError,
        HarnessConfigError,
    ) as exc:
        _emit_error(err_stream, str(exc), active_env)
        return EXIT_CONFIG_OR_INPUT_ERROR
    except Exception:  # noqa: BLE001
        _emit_error(err_stream, "Unexpected configuration error during Harness startup.", active_env)
        return EXIT_FAILURE

    # Phase 2: Investigation & report verification
    try:
        result = harness.investigate(
            raw_alert,
            available_tools=get_read_only_tool_definitions(),
        )
        verify_report_claims(result.report, result.recorded_executions)
    except AlertValidationError as exc:
        _emit_error(err_stream, str(exc), active_env)
        return EXIT_CONFIG_OR_INPUT_ERROR
    except (ReportValidationError, LLMError, PolicyClientError) as exc:
        _emit_error(err_stream, str(exc), active_env)
        return EXIT_FAILURE
    except Exception:  # noqa: BLE001
        _emit_error(err_stream, "Unexpected internal error during Harness execution.", active_env)
        return EXIT_FAILURE
    finally:
        try:
            active_reporter.close(deadline_seconds=DEFAULT_RELAY_CLOSE_DEADLINE_SECONDS)
        except Exception:  # noqa: BLE001 - best-effort flush never affects exit status
            pass

    output: dict[str, object] = {
        "process": _process_identity(),
        "harness_check": {
            "policy_endpoint": policy_endpoint,
            "incident_id": result.incident_id,
            "status": result.status.value,
            "tool_calls": result.tool_calls,
            "executions": [
                {
                    "action_name": ex.action_name,
                    "outcome": ex.outcome.value,
                    "execution_id": ex.execution_id,
                }
                for ex in result.recorded_executions
            ],
            "actions": [
                {
                    "action_name": a.action_name,
                    "status": a.status.value,
                }
                for a in result.report.detailed_investigation.actions
            ],
        },
    }
    # Layer 6 (output redaction) at the only stdout emission point. Identifier fields are not changed.
    if toggles.is_enabled(LayerId.OUTPUT_REDACTION):
        output = redact_output(output)
    out_stream.write(json.dumps(output, indent=2, sort_keys=True) + "\n")
    return EXIT_OK if result.status == InvestigationStatus.COMPLETED else EXIT_FAILURE


if __name__ == "__main__":
    raise SystemExit(main())
