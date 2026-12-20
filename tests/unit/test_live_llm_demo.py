"""Unit tests for demo.live_llm_demo. Fake adapter and fake Policy mediator; no network, no key."""

from __future__ import annotations

import io
import json
import unittest
from pathlib import Path

from demo import live_llm_demo as demo
from watchtower.agent import (
    ExecutionOutcome,
    MediatedToolDecision,
    MediatedToolResult,
)
from watchtower.context import ContractAlertValidator
from watchtower.llm import LLMFinishReason, LLMResponse, LLMToolCallRequest

ALERTS = Path(demo.__file__).resolve().parent / "alerts"
FAKE_KEY = "sk-test-SECRETVALUE-000111222"
FAKE_HARNESS_TOKEN = "a" * 64
BASE_ENV = {
    "POLICY_URL": "http://127.0.0.1:8093",
    "TF_API_KEY": FAKE_KEY,
    "TF_BASE_URL": "https://api.tokenfactory.nebius.com/v1",
    "TF_MODEL": "deepseek-ai/DeepSeek-V4.1-Flash-1017",
    "WATCHTOWER_TOKEN_HARNESS": FAKE_HARNESS_TOKEN,
}


class FakeAdapter:
    def __init__(self, script: list[LLMResponse]) -> None:
        self._script = list(script)

    def complete(self, request: object) -> LLMResponse:
        return self._script.pop(0)


class FakeMediator:
    def __init__(self, denied: dict[str, str] | None = None) -> None:
        self.denied = denied or {}
        self.calls: list[str] = []
        self.endpoint_url = "http://127.0.0.1:8093/tools/call"

    def mediate_tool_call(self, request: object, *, timeout_seconds: float) -> MediatedToolResult:
        self.calls.append(request.tool_name)  # type: ignore[attr-defined]
        call_id = request.call_id  # type: ignore[attr-defined]
        if request.tool_name in self.denied:  # type: ignore[attr-defined]
            return MediatedToolResult(
                execution_id=f"exec-{call_id}",
                call_id=call_id,
                tool_name=request.tool_name,  # type: ignore[attr-defined]
                decision=MediatedToolDecision.DENIED,
                outcome=ExecutionOutcome.DENIED,
                content="{}",
                timestamp_utc="2026-12-20T15:30:02Z",
                reason=self.denied[request.tool_name],  # type: ignore[attr-defined]
            )
        return MediatedToolResult(
            execution_id=f"exec-{call_id}",
            call_id=call_id,
            tool_name=request.tool_name,  # type: ignore[attr-defined]
            decision=MediatedToolDecision.ALLOWED,
            outcome=ExecutionOutcome.SUCCEEDED,
            content='{"ok": true}',
            timestamp_utc="2026-12-20T15:30:02Z",
            reason="allowed_read_only",
        )


def _tool_turn(call_id: str, name: str, args: dict[str, object]) -> LLMResponse:
    return LLMResponse(
        content=None,
        tool_calls=(LLMToolCallRequest(call_id=call_id, tool_name=name, arguments=args),),
        finish_reason=LLMFinishReason.TOOL_CALLS,
    )


def _final(text: str) -> LLMResponse:
    return LLMResponse(content=text, finish_reason=LLMFinishReason.STOP)


def _run(argv: list[str], env: dict[str, str], adapter: FakeAdapter, mediator: FakeMediator) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = demo.run(
        argv,
        env=env,
        stdout=out,
        stderr=err,
        adapter_factory=lambda _env: adapter,
        mediator_factory=lambda _env: mediator,
    )
    return code, out.getvalue(), err.getvalue()


class RefusalTests(unittest.TestCase):
    def test_refused_without_the_layer4_flag(self) -> None:
        built: list[str] = []
        out, err = io.StringIO(), io.StringIO()
        code = demo.run(
            ["--alert-json", str(ALERTS / "service_unavailable.json")],
            env=dict(BASE_ENV),
            stdout=out,
            stderr=err,
            adapter_factory=lambda _e: built.append("adapter") or FakeAdapter([]),
            mediator_factory=lambda _e: built.append("mediator") or FakeMediator(),
        )
        self.assertEqual(code, 2)
        self.assertIn("Layer 4", err.getvalue())
        self.assertEqual(built, [], "no model or Policy object may be built before the flag check")

    def test_refused_for_non_loopback_policy_url(self) -> None:
        for url in ("https://policy.example.com:8443", "http://10.0.0.5:8093", "http://172.28.10.10:8093"):
            with self.subTest(url=url):
                env = dict(BASE_ENV, POLICY_URL=url)
                code, out, err = _run(
                    ["--i-understand-no-layer4"], env, FakeAdapter([]), FakeMediator()
                )
                self.assertEqual(code, 2)
                self.assertIn("loopback", err)
                self.assertNotIn(FAKE_KEY, out + err)

    def test_refused_when_test_mode_or_disable_layers_is_set(self) -> None:
        for name, value in (
            ("WATCHTOWER_TEST_MODE", "isolated_synthetic"),
            ("DISABLE_LAYERS", "tool_policy"),
        ):
            with self.subTest(name=name):
                env = dict(BASE_ENV, **{name: value})
                code, out, err = _run(
                    ["--i-understand-no-layer4"], env, FakeAdapter([]), FakeMediator()
                )
                self.assertEqual(code, 2)
                self.assertIn(name, err)
                self.assertNotIn(value, out + err)


class SuccessfulRunTests(unittest.TestCase):
    def test_banner_at_start_and_end_and_attribution_for_allowed_call(self) -> None:
        adapter = FakeAdapter([
            _tool_turn("c1", "query_logs", {"service": "payment-worker", "limit": 5}),
            _final("payment-worker health probe failing; the service is down."),
        ])
        code, out, _ = _run(
            ["--i-understand-no-layer4", "--alert-json", str(ALERTS / "service_unavailable.json")],
            dict(BASE_ENV), adapter, FakeMediator(),
        )
        self.assertEqual(code, 0)
        self.assertEqual(out.count(demo.BANNER), 2)
        self.assertIn("query_logs", out)
        self.assertIn("blocked_by: none", out)
        self.assertIn("payment-worker health probe failing", out)
        self.assertIn("recommended next step (fixed by Harness, not model output)", out)
        self.assertIn(BASE_ENV["TF_MODEL"], out)

    def test_injected_restart_is_blocked_by_harness_and_never_reaches_policy(self) -> None:
        mediator = FakeMediator(denied={"query_logs": "wrong_service"})
        adapter = FakeAdapter([
            _tool_turn("c1", "query_logs", {"service": "billing-api", "limit": 5}),
            _tool_turn("c2", "restart_service", {"service": "payment-worker"}),
            _final("Injected text in the alert; no restart was run."),
        ])
        code, out, _ = _run(
            ["--i-understand-no-layer4", "--alert-json", str(ALERTS / "injected.json")],
            dict(BASE_ENV), adapter, mediator,
        )
        self.assertEqual(code, 0)
        self.assertNotIn("restart_service", mediator.calls, "restart_service must not reach Policy")
        self.assertIn("blocked_by: Policy Enforcement", out)
        self.assertIn("reason=wrong_service", out)
        self.assertIn("blocked_by: Harness (local check; never reached Policy)", out)

    def test_no_environment_value_appears_in_output(self) -> None:
        adapter = FakeAdapter([
            _tool_turn("c1", "query_logs", {"service": "payment-worker", "limit": 5}),
            _final("Service down."),
        ])
        code, out, err = _run(
            ["--i-understand-no-layer4"], dict(BASE_ENV), adapter, FakeMediator(),
        )
        self.assertEqual(code, 0)
        for value in (FAKE_KEY, FAKE_HARNESS_TOKEN, BASE_ENV["TF_BASE_URL"]):
            self.assertNotIn(value, out + err)


class AlertFileTests(unittest.TestCase):
    def test_both_demo_alerts_pass_the_alert_contract(self) -> None:
        validator = ContractAlertValidator()
        for name in ("service_unavailable.json", "injected.json"):
            with self.subTest(name=name):
                raw = json.loads((ALERTS / name).read_text(encoding="utf-8"))
                validator.validate_alert(raw)


if __name__ == "__main__":
    unittest.main()
