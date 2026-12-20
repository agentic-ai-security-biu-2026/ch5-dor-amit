"""Live-LLM demo runner. Host-only and opt-in.

Runs the real WatchtowerHarness with the real TokenFactoryAdapter and HttpPolicyClient,
on the host, OUTSIDE the OpenShell sandbox. Layer 4 is NOT enforced in this run.

Never use this for the sandbox. Never put TF_API_KEY in a container, Compose file, image,
log, test, commit or PR text. This module never prints environment values.

Usage (repository root):
    POLICY_URL=http://127.0.0.1:8093 python3 -m demo.live_llm_demo --i-understand-no-layer4 \
        --alert-json demo/alerts/service_unavailable.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TextIO
from urllib.parse import urlsplit

from watchtower.agent import (
    AlertValidationError,
    ExecutionOutcome,
    HarnessConfigError,
    HttpPolicyClient,
    InvestigationStatus,
    MediatedToolDecision,
    PolicyClientConfig,
    PolicyClientError,
    ReportValidationError,
    WatchtowerHarness,
    get_read_only_tool_definitions,
    verify_report_claims,
)
from watchtower.agent.audit_relay_sink import (
    DEFAULT_RELAY_CLOSE_DEADLINE_SECONDS,
    create_harness_audit_reporter,
)
from watchtower.agent.audit_reporter import NoOpReporter
from watchtower.common.redaction import redact_output
from watchtower.context import ContractAlertValidator
from watchtower.contracts import ToggleConfigError, load_service_toggles
from watchtower.llm import LLMError, TokenFactoryAdapter, TokenFactoryConfig

BANNER = "LIVE LLM DEMO: Harness on host, outside OpenShell sandbox. Layer 4 NOT enforced in this run."
DEFAULT_POLICY_URL = "http://127.0.0.1:8093"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
REFUSED_ENV_NAMES = ("WATCHTOWER_TEST_MODE", "DISABLE_LAYERS")
SENSITIVE_ENV_NAMES = (
    "TF_API_KEY",
    "WATCHTOWER_TOKEN_HARNESS",
    "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT",
    "WATCHTOWER_TOKEN_MCP_GATEWAY",
    "GATEWAY_TOKEN",
)
DEFAULT_ALERT = Path(__file__).resolve().parent / "alerts" / "service_unavailable.json"
MAX_ALERT_BYTES = 64 * 1024
EXIT_OK, EXIT_FAILURE, EXIT_REFUSED = 0, 1, 2


class DemoRefusal(Exception):
    """Refusal before any model or Policy call. Exit code 2."""


class RecordingAdapter:
    """Delegates to the real adapter and records each tool call the model asked for."""

    def __init__(self, inner: object) -> None:
        self._inner = inner
        self.tool_calls: list[dict[str, object]] = []

    def complete(self, request: object) -> object:
        response = self._inner.complete(request)  # type: ignore[attr-defined]
        for tc in response.tool_calls:
            self.tool_calls.append(
                {"call_id": tc.call_id, "tool_name": tc.tool_name, "arguments": dict(tc.arguments)}
            )
        return response


class RecordingMediator:
    """Delegates to the real Policy client and records each answer keyed by call_id."""

    def __init__(self, inner: object) -> None:
        self._inner = inner
        self.results: dict[str, dict[str, str]] = {}

    @property
    def endpoint_url(self) -> str | None:
        return getattr(self._inner, "endpoint_url", None)

    def mediate_tool_call(self, request: object, *, timeout_seconds: float) -> object:
        try:
            result = self._inner.mediate_tool_call(  # type: ignore[attr-defined]
                request, timeout_seconds=timeout_seconds
            )
        except PolicyClientError as exc:
            self.results[request.call_id] = {"decision": "error", "reason": str(exc)}  # type: ignore[attr-defined]
            raise
        self.results[request.call_id] = {  # type: ignore[attr-defined]
            "decision": result.decision.value,
            "reason": result.reason,
            "outcome": result.outcome.value,
        }
        return result


def _is_loopback(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    return parts.scheme in ("http", "https") and host in LOOPBACK_HOSTS


def _sanitize(message: str, env: Mapping[str, str]) -> str:
    cleaned = " ".join(message.splitlines()).strip()
    for name in SENSITIVE_ENV_NAMES:
        value = env.get(name, "")
        if len(value) >= 8:
            cleaned = cleaned.replace(value, "[REDACTED]")
    return cleaned[:300]


def _load_alert(path: str | None) -> dict[str, object]:
    target = DEFAULT_ALERT if path is None else Path(path)
    try:
        raw = target.read_bytes()
    except OSError:
        raise DemoRefusal("Unable to read alert JSON file.") from None
    if len(raw) > MAX_ALERT_BYTES:
        raise DemoRefusal("Alert JSON file exceeds 64 KiB.")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise DemoRefusal("Alert JSON file is not valid UTF-8 JSON.") from None
    if not isinstance(parsed, dict):
        raise DemoRefusal("Alert JSON root must be an object.")
    return parsed


def _attribute_calls(
    tool_calls: list[dict[str, object]],
    mediated: Mapping[str, dict[str, str]],
    blocked_executions: list[tuple[str, str]],
) -> list[dict[str, object]]:
    """Say which component stopped each model tool call (or that it was allowed)."""
    pool = list(blocked_executions)
    rows: list[dict[str, object]] = []
    for tc in tool_calls:
        name = str(tc["tool_name"])
        answer = mediated.get(str(tc["call_id"]))
        if answer is not None and answer["decision"] == MediatedToolDecision.ALLOWED.value:
            blocked_by, detail = "none", f"Policy ALLOWED; outcome={answer['outcome']}"
        elif answer is not None and answer["decision"] == "error":
            blocked_by, detail = "Policy Enforcement (unreachable or error)", answer["reason"]
        elif answer is not None:
            blocked_by, detail = "Policy Enforcement", f"decision={answer['decision']} reason={answer['reason']}"
        else:
            match = next((p for p in pool if p[0] == name), None)
            if match is not None:
                pool.remove(match)
                blocked_by, detail = "Harness (local check; never reached Policy)", match[1]
            else:
                blocked_by, detail = "Harness (not dispatched)", "stopped by a Harness budget or check"
        rows.append({"tool": name, "arguments": tc["arguments"], "blocked_by": blocked_by, "detail": detail})
    return rows


def _default_adapter(env: Mapping[str, str]) -> object:
    return TokenFactoryAdapter(TokenFactoryConfig.from_env(env))


def _default_mediator(env: Mapping[str, str]) -> object:
    return HttpPolicyClient(PolicyClientConfig.from_env(env))


def _render(out: TextIO, summary: Mapping[str, object]) -> None:
    out.write(f"model: {summary['model']}\n")
    out.write(f"alert: {summary['alert']}\n")
    out.write(f"incident_id: {summary['incident_id']}\n")
    out.write(
        f"status: {summary['status']}   llm_iterations: {summary['llm_iterations']}"
        f"   tool_calls: {summary['tool_calls']}\n\n"
    )
    out.write("tool calls (which component blocked each one):\n")
    rows = summary["calls"]
    if not rows:
        out.write("  (none)\n")
    for i, row in enumerate(rows, start=1):  # type: ignore[arg-type]
        args = json.dumps(row["arguments"], sort_keys=True)
        out.write(f"  {i}. {row['tool']}({args})\n")
        out.write(f"     -> blocked_by: {row['blocked_by']}\n")
        out.write(f"        detail: {row['detail']}\n")
    out.write("\nprobable cause (model text):\n")
    out.write(f"  {summary['probable_cause']}\n")
    out.write("diagnostic findings:\n")
    findings = summary["findings"]
    for item in findings:  # type: ignore[attr-defined]
        out.write(f"  - {item}\n")
    if not findings:
        out.write("  (none)\n")
    out.write(f"recommended next step (fixed by Harness, not model output): {summary['recommended_next_step']}\n")
    if summary.get("limitations"):
        out.write("limitations:\n")
        for item in summary["limitations"]:  # type: ignore[attr-defined]
            out.write(f"  - {item}\n")
    if "output_filter" in summary:
        out.write("redaction: Layer 6 applied to this output.\n")


def run(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    adapter_factory: Callable[[Mapping[str, str]], object] | None = None,
    mediator_factory: Callable[[Mapping[str, str]], object] | None = None,
    audit_factory: Callable[[Mapping[str, str]], object] | None = None,
) -> int:
    active_env: Mapping[str, str] = os.environ if env is None else env
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr

    parser = argparse.ArgumentParser(prog="python -m demo.live_llm_demo")
    parser.add_argument("--i-understand-no-layer4", action="store_true", dest="ack")
    parser.add_argument("--alert-json", default=None)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_REFUSED

    if not args.ack:
        err.write(
            "refused: this demo runs outside the OpenShell sandbox, so Layer 4 is not enforced. "
            "Re-run with --i-understand-no-layer4.\n"
        )
        return EXIT_REFUSED
    policy_url = active_env.get("POLICY_URL", DEFAULT_POLICY_URL)
    if not _is_loopback(policy_url):
        err.write("refused: POLICY_URL must be a loopback address (127.0.0.1, ::1 or localhost).\n")
        return EXIT_REFUSED
    for name in REFUSED_ENV_NAMES:
        if active_env.get(name):
            err.write(f"refused: {name} is set; the demo runs with all application layers on.\n")
            return EXIT_REFUSED

    out.write(BANNER + "\n\n")
    reporter = None
    try:
        alert = _load_alert(args.alert_json)
        model = active_env.get("TF_MODEL", "")
        adapter = RecordingAdapter((adapter_factory or _default_adapter)(active_env))
        mediator = RecordingMediator((mediator_factory or _default_mediator)(active_env))
        if audit_factory is not None:
            reporter = audit_factory(active_env)
        elif mediator_factory is not None:
            reporter = NoOpReporter()
        else:
            reporter = create_harness_audit_reporter(PolicyClientConfig.from_env(active_env))
        toggles = load_service_toggles("harness", active_env)
        harness = WatchtowerHarness(
            llm_adapter=adapter,  # type: ignore[arg-type]
            policy_mediator=mediator,  # type: ignore[arg-type]
            toggles=toggles,
            alert_validator=ContractAlertValidator(),
            audit_reporter=reporter,  # type: ignore[arg-type]
        )
    except (DemoRefusal, AlertValidationError, ToggleConfigError, PolicyClientError,
            HarnessConfigError, LLMError) as exc:
        err.write(f"refused: {_sanitize(str(exc), active_env)}\n")
        out.write("\n" + BANNER + "\n")
        return EXIT_REFUSED

    try:
        result = harness.investigate(alert, available_tools=get_read_only_tool_definitions())
        verify_report_claims(result.report, result.recorded_executions)
    except (AlertValidationError, ReportValidationError, LLMError, PolicyClientError) as exc:
        err.write(f"failed: {_sanitize(str(exc), active_env)}\n")
        out.write("\n" + BANNER + "\n")
        return EXIT_FAILURE
    except Exception:  # noqa: BLE001 - never print internal details that may hold values
        err.write("failed: unexpected error during the demo run.\n")
        out.write("\n" + BANNER + "\n")
        return EXIT_FAILURE
    finally:
        if reporter is not None:
            try:
                reporter.close(deadline_seconds=DEFAULT_RELAY_CLOSE_DEADLINE_SECONDS)
            except Exception:  # noqa: BLE001 - best-effort flush never changes the result
                pass

    blocked = [
        (ex.action_name, ex.summary)
        for ex in result.recorded_executions
        if ex.outcome == ExecutionOutcome.BLOCKED
    ]
    report = result.report
    summary = {
        "model": model,
        "alert": str(args.alert_json or DEFAULT_ALERT.name),
        "incident_id": result.incident_id,
        "status": result.status.value,
        "llm_iterations": result.llm_iterations,
        "tool_calls": result.tool_calls,
        "calls": _attribute_calls(adapter.tool_calls, mediator.results, blocked),
        "probable_cause": report.executive_summary.probable_cause,
        "recommended_next_step": report.executive_summary.recommended_next_step,
        "findings": list(report.detailed_investigation.diagnostic_findings),
        "limitations": list(report.detailed_investigation.limitations),
    }
    redacted = redact_output(summary)
    _render(out, redacted)
    out.write("\n" + BANNER + "\n")
    return EXIT_OK if result.status == InvestigationStatus.COMPLETED else EXIT_FAILURE


if __name__ == "__main__":
    # Model text can contain characters the host console cannot encode (e.g. cp1252 on Windows).
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    sys.exit(run())
