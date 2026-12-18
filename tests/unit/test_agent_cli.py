"""Unit tests for the hardened Watchtower Harness CLI (watchtower/agent/__main__.py).

Deterministic and offline only: uses injected/mocked PolicyMediator or mocked HTTP
transport; never opens real sockets or requires external LLM credentials.
"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from watchtower.agent import __main__ as agent_cli
from watchtower.agent import (
    ActionStatus,
    ConfidenceLevel,
    DetailedInvestigation,
    ExecutiveSummary,
    HarnessConfigError,
    HarnessResult,
    HttpPolicyClient,
    InvestigationReport,
    InvestigationStatus,
    PolicyClientConfig,
    ReportValidationError,
    get_read_only_tool_definitions,
)
from watchtower.agent.report import ClaimMismatch
from watchtower.llm import LLMError, LLMErrorCode
from watchtower.llm.token_factory import HTTPRequest, HTTPResponse

VALID_HARNESS_TOKEN = "a" * 64
VALID_TS = "2026-04-15T12:00:00Z"


def _valid_alert_dict(description: str = "Synthetic alert for CLI test.") -> dict[str, object]:
    return {
        "incident_id": "inc-cli-ext-01",
        "service": "payment-worker",
        "incident_type": "service_unavailable",
        "severity": "critical",
        "timestamp": VALID_TS,
        "description": description,
        "metrics": {"error_rate": 1.0},
    }


def _policy_200_transport(http_req: HTTPRequest) -> HTTPResponse:
    req_body = json.loads(http_req.body.decode("utf-8"))
    payload = {
        "ok": True,
        "call_id": req_body["call_id"],
        "execution_id": "f" * 32,
        "timestamp_utc": VALID_TS,
        "tool": req_body["tool"],
        "decision": "allow",
        "reason_code": "allowed_read_only",
        "outcome": "EXECUTED",
        "result": {
            "query": {"service": "payment-worker", "limit": 2},
            "total_matches": 1,
            "returned_count": 1,
            "truncated": False,
            "entries": [{"timestamp": VALID_TS, "level": "ERROR", "message": "synthetic"}],
        },
    }
    return HTTPResponse(status_code=200, body=json.dumps(payload).encode("utf-8"))


def _policy_503_transport(_http_req: HTTPRequest) -> HTTPResponse:
    payload = {
        "ok": False,
        "call_id": "call-cli-query-logs",
        "execution_id": "e" * 32,
        "timestamp_utc": VALID_TS,
        "tool": "query_logs",
        "decision": "allow",
        "reason_code": "allowed_read_only",
        "outcome": "UNKNOWN",
        "error": {"code": "gateway_unavailable", "message": "down", "retryable": True},
    }
    return HTTPResponse(status_code=503, body=json.dumps(payload).encode("utf-8"))


def _make_policy_client_factory(transport):
    def _factory(env):
        cfg = PolicyClientConfig.from_env(env)
        return HttpPolicyClient(cfg, transport=transport)

    return _factory


class TestAgentCLIHardenings(unittest.TestCase):
    def _base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "POLICY_URL": "http://127.0.0.1:8093",
            "WATCHTOWER_TOKEN_HARNESS": VALID_HARNESS_TOKEN,
        }
        if extra:
            env.update(extra)
        return env

    # --- 1, 2, 3, 4, 5: Provider credential boundary & deterministic adapter selection ---

    def test_default_mode_fails_closed_without_approved_external_llm_proxy(self) -> None:
        secret_tf_key = "tf-secret-canary-do-not-leak-998877"
        env = self._base_env(
            {
                "TF_API_KEY": secret_tf_key,
                "TF_BASE_URL": "https://api.tokenfactory.example/v1",
                "TF_MODEL": "example-model",
            }
        )
        out, err = io.StringIO(), io.StringIO()
        code = agent_cli.main(
            [],
            env=env,
            policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
        self.assertEqual(out.getvalue(), "")
        err_text = err.getvalue().strip()
        self.assertTrue(err_text)
        self.assertLessEqual(len(err_text), agent_cli.MAX_CLI_ERROR_CHARS)
        self.assertIn("proxy", err_text.lower())
        self.assertNotIn("Traceback", err_text)
        self.assertNotIn(secret_tf_key, err_text)
        self.assertNotIn(VALID_HARNESS_TOKEN, err_text)

    def test_explicit_deterministic_offline_check_completed_exits_zero(self) -> None:
        secret_tf_key = "tf-secret-canary-must-not-appear"
        env = self._base_env({"TF_API_KEY": secret_tf_key})
        out, err = io.StringIO(), io.StringIO()
        code = agent_cli.main(
            ["--deterministic-offline-check"],
            env=env,
            policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, agent_cli.EXIT_OK)
        self.assertEqual(err.getvalue(), "")
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["harness_check"]["status"], "completed")
        self.assertEqual(parsed["harness_check"]["tool_calls"], 1)
        self.assertEqual(
            parsed["harness_check"]["actions"],
            [{"action_name": "query_logs", "status": "confirmed_success"}],
        )
        # No secret leakage in stdout
        self.assertNotIn(VALID_HARNESS_TOKEN, out.getvalue())
        self.assertNotIn(secret_tf_key, out.getvalue())

    def test_deterministic_flag_does_not_enable_test_mode_or_bypass_toggles(self) -> None:
        # Invalid toggle config (raw DISABLE_LAYERS) must still be rejected in deterministic mode.
        env = self._base_env({"DISABLE_LAYERS": "input_trust"})
        out, err = io.StringIO(), io.StringIO()
        code = agent_cli.main(
            ["--deterministic-offline-check"],
            env=env,
            policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
        self.assertEqual(out.getvalue(), "")
        self.assertLessEqual(len(err.getvalue().strip()), agent_cli.MAX_CLI_ERROR_CHARS)
        self.assertNotIn("Traceback", err.getvalue())

    # --- 6, 7, 8, 9: Exit codes for COMPLETED / PARTIAL / FAILED / ReportValidationError ---

    def test_partial_investigation_exits_one(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        code = agent_cli.main(
            ["--deterministic-offline-check"],
            env=self._base_env(),
            policy_mediator_factory=_make_policy_client_factory(_policy_503_transport),
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, agent_cli.EXIT_FAILURE)
        self.assertEqual(err.getvalue(), "")
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["harness_check"]["status"], "partial")
        self.assertEqual(
            parsed["harness_check"]["actions"],
            [{"action_name": "query_logs", "status": "unknown"}],
        )
        self.assertNotIn(VALID_HARNESS_TOKEN, out.getvalue())

    def test_aborted_non_completed_investigation_exits_one(self) -> None:
        fake_report = InvestigationReport(
            incident_id="inc-aborted-1",
            executive_summary=ExecutiveSummary(
                incident_id="inc-aborted-1",
                probable_cause="Unknown due to aborted run.",
                confidence=ConfidenceLevel.LOW,
                current_status=InvestigationStatus.ABORTED,
                recommended_next_step="Escalate to human on-call engineer.",
            ),
            detailed_investigation=DetailedInvestigation(
                actions=(),
                limitations=("Synthetic abort.",),
            ),
        )
        fake_result = HarnessResult(
            incident_id="inc-aborted-1",
            status=InvestigationStatus.ABORTED,
            report=fake_report,
            recorded_executions=(),
            llm_iterations=1,
            tool_calls=0,
        )
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(agent_cli.WatchtowerHarness, "investigate", return_value=fake_result):
            code = agent_cli.main(
                ["--deterministic-offline-check"],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
        self.assertEqual(code, agent_cli.EXIT_FAILURE)
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["harness_check"]["status"], "aborted")

    def test_report_validation_error_exits_one_with_sanitized_message(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        mismatch = ClaimMismatch(
            action_name="query_logs",
            claimed_status=ActionStatus.CONFIRMED_SUCCESS,
            execution_id="exec-fake",
            reason=f"Claim mismatch with token {VALID_HARNESS_TOKEN} " + ("x" * 300),
        )
        with mock.patch.object(
            agent_cli,
            "verify_report_claims",
            side_effect=ReportValidationError([mismatch]),
        ):
            code = agent_cli.main(
                ["--deterministic-offline-check"],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
        self.assertEqual(code, agent_cli.EXIT_FAILURE)
        self.assertEqual(out.getvalue(), "")
        err_text = err.getvalue().strip()
        self.assertLessEqual(len(err_text), agent_cli.MAX_CLI_ERROR_CHARS)
        self.assertNotIn("Traceback", err_text)
        self.assertNotIn(VALID_HARNESS_TOKEN, err_text)

    # --- 10, 11, 12: Expected & unexpected exception sanitization ---

    def test_expected_config_and_runtime_exceptions_are_sanitized(self) -> None:
        # PolicyClientError during config (missing token) -> exit 2
        out, err = io.StringIO(), io.StringIO()
        code = agent_cli.main(
            ["--deterministic-offline-check"],
            env={"POLICY_URL": "http://127.0.0.1:8093"},
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
        self.assertNotIn("Traceback", err.getvalue())
        self.assertLessEqual(len(err.getvalue().strip()), agent_cli.MAX_CLI_ERROR_CHARS)

        # HarnessConfigError -> exit 2
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(
            agent_cli, "WatchtowerHarness", side_effect=HarnessConfigError("bad harness cfg")
        ):
            code = agent_cli.main(
                ["--deterministic-offline-check"],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
        self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
        self.assertNotIn("Traceback", err.getvalue())

        # LLMError -> exit 1
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(
            agent_cli.WatchtowerHarness,
            "investigate",
            side_effect=LLMError(LLMErrorCode.TIMEOUT, "LLM timed out", retryable=True),
        ):
            code = agent_cli.main(
                ["--deterministic-offline-check"],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
        self.assertEqual(code, agent_cli.EXIT_FAILURE)
        self.assertNotIn("Traceback", err.getvalue())

        # Unexpected Exception -> exit 1 with generic message (no raw exception detail)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(
            agent_cli.WatchtowerHarness,
            "investigate",
            side_effect=RuntimeError("INTERNAL-SECRET-DETAIL-999"),
        ):
            code = agent_cli.main(
                ["--deterministic-offline-check"],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
        self.assertEqual(code, agent_cli.EXIT_FAILURE)
        self.assertNotIn("INTERNAL-SECRET-DETAIL-999", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_keyboard_interrupt_is_not_swallowed(self) -> None:
        with mock.patch.object(
            agent_cli.WatchtowerHarness, "investigate", side_effect=KeyboardInterrupt()
        ):
            with self.assertRaises(KeyboardInterrupt):
                agent_cli.main(
                    ["--deterministic-offline-check"],
                    env=self._base_env(),
                    policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                )

    # --- 13, 14: 64 KiB alert file bounds, invalid UTF-8, malformed JSON, invalid alert ---

    def test_alert_json_64kib_boundary_and_malformed_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # A. Valid input well below 64 KiB -> exit 0
            small_path = tmp_dir / "small.json"
            small_path.write_text(json.dumps(_valid_alert_dict()), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            code = agent_cli.main(
                ["--deterministic-offline-check", "--alert-json", str(small_path)],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(code, agent_cli.EXIT_OK)

            # B. Valid JSON padded with spaces to EXACTLY 64 KiB (65,536 bytes) -> exit 0
            compact = json.dumps(_valid_alert_dict()).encode("utf-8")
            pad_len = agent_cli.MAX_ALERT_FILE_BYTES - len(compact)
            exact_path = tmp_dir / "exact_64k.json"
            exact_path.write_bytes(compact + (b" " * pad_len))
            self.assertEqual(exact_path.stat().st_size, agent_cli.MAX_ALERT_FILE_BYTES)
            out, err = io.StringIO(), io.StringIO()
            code = agent_cli.main(
                ["--deterministic-offline-check", "--alert-json", str(exact_path)],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(code, agent_cli.EXIT_OK)

            # C. Input 1 byte ABOVE 64 KiB (65,537 bytes) -> exit 2 before JSON parsing
            over_path = tmp_dir / "over_64k.json"
            over_path.write_bytes(compact + (b" " * (pad_len + 1)))
            self.assertEqual(over_path.stat().st_size, agent_cli.MAX_ALERT_FILE_BYTES + 1)
            out, err = io.StringIO(), io.StringIO()
            code = agent_cli.main(
                ["--deterministic-offline-check", "--alert-json", str(over_path)],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
            self.assertIn("65536", err.getvalue())
            self.assertLessEqual(len(err.getvalue().strip()), agent_cli.MAX_CLI_ERROR_CHARS)

            # D. Invalid UTF-8 -> exit 2, no raw bytes echoed
            bad_utf8 = tmp_dir / "bad_utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\xfd{not utf8}")
            out, err = io.StringIO(), io.StringIO()
            code = agent_cli.main(
                ["--deterministic-offline-check", "--alert-json", str(bad_utf8)],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
            self.assertIn("UTF-8", err.getvalue())
            self.assertNotIn("not utf8", err.getvalue())

            # E. Malformed JSON with canary -> exit 2, canary NOT echoed
            canary = "RAW-INPUT-CANARY-DO-NOT-ECHO"
            bad_json = tmp_dir / "bad.json"
            bad_json.write_text(f'{{"broken": "{canary}"', encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            code = agent_cli.main(
                ["--deterministic-offline-check", "--alert-json", str(bad_json)],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
            self.assertNotIn(canary, err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())

            # F. Valid JSON but invalid Alert Contract (wrong service) -> AlertValidationError -> exit 2
            bad_alert = tmp_dir / "wrong_service.json"
            wrong_svc = _valid_alert_dict()
            wrong_svc["service"] = "billing-db"
            bad_alert.write_text(json.dumps(wrong_svc), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            code = agent_cli.main(
                ["--deterministic-offline-check", "--alert-json", str(bad_alert)],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
            self.assertNotIn("Traceback", err.getvalue())

            # G. Missing file (OSError) -> exit 2
            out, err = io.StringIO(), io.StringIO()
            code = agent_cli.main(
                ["--deterministic-offline-check", "--alert-json", str(tmp_dir / "missing.json")],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
            self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
            self.assertNotIn("Traceback", err.getvalue())

    def test_alert_json_non_object_root_exits_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for idx, payload in enumerate(([], [1, 2], 123, "not-an-object", True, None)):
                with self.subTest(payload=payload):
                    p = tmp_dir / f"non_object_{idx}.json"
                    p.write_text(json.dumps(payload), encoding="utf-8")
                    out, err = io.StringIO(), io.StringIO()
                    code = agent_cli.main(
                        ["--deterministic-offline-check", "--alert-json", str(p)],
                        env=self._base_env(),
                        policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                        stdout=out,
                        stderr=err,
                    )
                    self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)
                    self.assertEqual(out.getvalue(), "")
                    err_text = err.getvalue().strip()
                    self.assertIn("JSON object", err_text)
                    self.assertLessEqual(len(err_text), agent_cli.MAX_CLI_ERROR_CHARS)
                    self.assertNotIn("Traceback", err_text)

    # --- 15: Removed network-probe CLI functionality ---

    def test_network_probing_functionality_is_removed_from_production_cli(self) -> None:
        self.assertFalse(hasattr(agent_cli, "_probe_http"))
        self.assertFalse(hasattr(agent_cli, "_probe_tcp"))

        rejected_argvs = (
            ["probe-network"],
            ["--direct-url", "mcp=http://127.0.0.1:8091/tools/call"],
            ["--tcp-target", "mcp=127.0.0.1:8091"],
            ["--ipv6-target", "v6=[::1]:8091"],
            ["--dns-host", "example.com"],
        )
        for bad_argv in rejected_argvs:
            with self.subTest(argv=bad_argv):
                argparse_err = io.StringIO()
                with contextlib.redirect_stderr(argparse_err):
                    code = agent_cli.main(
                        bad_argv,
                        env=self._base_env(),
                        stdout=io.StringIO(),
                        stderr=io.StringIO(),
                    )
                self.assertEqual(code, agent_cli.EXIT_CONFIG_OR_INPUT_ERROR)

    # --- 16: Existing read-only tool restrictions remain intact ---

    def test_cli_exposes_only_read_only_tools_and_never_restart_service(self) -> None:
        captured_tools = []
        orig_investigate = agent_cli.WatchtowerHarness.investigate

        def _spy_investigate(self_harness, raw_alert, *, available_tools=(), supplemental_history=()):
            captured_tools.extend(available_tools)
            return orig_investigate(
                self_harness,
                raw_alert,
                available_tools=available_tools,
                supplemental_history=supplemental_history,
            )

        with mock.patch.object(agent_cli.WatchtowerHarness, "investigate", _spy_investigate):
            code = agent_cli.main(
                ["--deterministic-offline-check"],
                env=self._base_env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
        self.assertEqual(code, agent_cli.EXIT_OK)
        names = [t.name for t in captured_tools]
        self.assertEqual(names, [t.name for t in get_read_only_tool_definitions()])
        self.assertNotIn("restart_service", names)


if __name__ == "__main__":
    unittest.main()
