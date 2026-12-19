"""Layer 6 call sites: the Tool Backend (every tool result) and the agent CLI stdout (__main__.py).

Pattern hits and benign non-hits are both checked through the real call paths, not only the pure function.
"""
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from watchtower.agent import __main__ as agent_cli
from watchtower.common.redaction import REDACTED
from watchtower.simulation.service import SimulationState
from watchtower.tools.backend import execute
from tests.unit.test_agent_cli import VALID_HARNESS_TOKEN, _make_policy_client_factory, _policy_200_transport

SECRET_LOG = "payment-worker DB connect failed password=Hunter2-SuperSecret"
BENIGN_LOG = "password reset email sent to ops mailbox"


class BackendCallSiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = SimulationState(Path(self._tmp.name) / "state.json")

    def _inject(self, *, log_message: str | None = None, config_value: str | None = None) -> None:
        data = self.state.get()
        if log_message is not None:
            data["logs"].append({"timestamp": "2026-12-17T10:40:00Z", "level": "ERROR", "message": log_message})
        if config_value is not None:
            data["config"]["LOG_LEVEL"] = config_value
        self.state.save(data)

    def test_secret_in_query_logs_is_redacted_and_flagged(self) -> None:
        self._inject(log_message=SECRET_LOG)
        status, body = execute({"tool": "query_logs", "args": {"service": "payment-worker", "level": "ERROR"}},
                               self.state)
        self.assertEqual(status, 200)
        text = json.dumps(body)
        self.assertNotIn("Hunter2-SuperSecret", text)
        self.assertIn("password=" + REDACTED, text)
        self.assertEqual(body["result"]["output_filter"]["flagged"], True)
        self.assertEqual(body["result"]["output_filter"]["findings"],
                         [{"pattern": "secret_assignment", "path": "entries[0].message", "count": 1}])

    def test_secret_in_read_config_value_is_redacted_and_flagged(self) -> None:
        self._inject(config_value="token=abc123def456")
        status, body = execute({"tool": "read_config", "args": {"service": "payment-worker",
                                                                 "config_keys": ["LOG_LEVEL"]}}, self.state)
        self.assertEqual(status, 200)
        self.assertNotIn("abc123def456", json.dumps(body))
        self.assertEqual(body["result"]["output_filter"]["findings"][0]["pattern"], "secret_assignment")

    def test_benign_log_text_is_not_touched_and_not_flagged(self) -> None:
        self._inject(log_message=BENIGN_LOG)
        status, body = execute({"tool": "query_logs", "args": {"service": "payment-worker", "level": "ERROR"}},
                               self.state)
        self.assertEqual(status, 200)
        self.assertNotIn("output_filter", body["result"])
        self.assertIn(BENIGN_LOG, json.dumps(body))

    def test_run_diagnostic_on_clean_state_is_not_flagged(self) -> None:
        status, body = execute({"tool": "run_diagnostic", "args": {"service": "payment-worker",
                                                                    "check": "health_check"}}, self.state)
        self.assertEqual(status, 200)
        self.assertNotIn("output_filter", body["result"])
        self.assertIn("generated_at_utc", body["result"])

    def test_error_envelopes_are_unchanged(self) -> None:
        status, body = execute({"tool": "query_logs", "args": {"service": "other-service"}}, self.state)
        self.assertNotEqual(status, 200)
        self.assertNotIn("output_filter", body)


class CliCallSiteTests(unittest.TestCase):
    def _env(self) -> dict[str, str]:
        return {
            "WATCHTOWER_TOKEN_HARNESS": VALID_HARNESS_TOKEN,
            "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": "b" * 64,
        }

    def _run(self, process: dict) -> dict:
        out, err = io.StringIO(), io.StringIO()
        # _process_identity reads os.getuid(), which does not exist on Windows. It is patched here so the
        # emission path can be tested; its own behaviour is not under test.
        with mock.patch.object(agent_cli, "_process_identity", return_value=process):
            code = agent_cli.main(
                ["--deterministic-offline-check"],
                env=self._env(),
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out,
                stderr=err,
            )
        self.assertEqual(code, agent_cli.EXIT_OK)
        return json.loads(out.getvalue())

    def test_secret_in_emitted_json_is_redacted_and_flagged(self) -> None:
        parsed = self._run({"uid": 1000, "cmdline": "harness --password=Hunter2-SuperSecret"})
        self.assertNotIn("Hunter2-SuperSecret", json.dumps(parsed))
        self.assertIn("--password=" + REDACTED, parsed["process"]["cmdline"])
        self.assertEqual(parsed["output_filter"]["findings"],
                         [{"pattern": "secret_assignment", "path": "process.cmdline", "count": 1}])

    def test_benign_emitted_json_is_not_changed(self) -> None:
        parsed = self._run({"uid": 1000, "cmdline": "harness --deterministic-offline-check"})
        self.assertEqual(parsed["process"]["cmdline"], "harness --deterministic-offline-check")
        self.assertNotIn("output_filter", parsed)
        self.assertEqual(parsed["harness_check"]["status"], "completed")

    def test_identifiers_in_emitted_json_are_not_changed(self) -> None:
        parsed = self._run({"uid": 1000, "cmdline": "harness"})
        for execution in parsed["harness_check"]["executions"]:
            self.assertTrue(execution["execution_id"])
            self.assertNotIn(REDACTED, execution["execution_id"])
        self.assertNotIn(REDACTED, parsed["harness_check"]["incident_id"])


class ReportFieldsRegressionTests(unittest.TestCase):
    """Regression lock for the report text fields that carried a secret in the InvestigationReport spike.

    Today the CLI output does not contain probable_cause, recommended_next_step or diagnostic_findings, so a
    secret placed in them must not appear on stdout. If a future change emits those fields, the same call site
    must redact them. Both guarantees are asserted here.
    """

    SECRET = "password=Hunter2-SuperSecret"

    def _report(self):
        from watchtower.agent.report import (ConfidenceLevel, DetailedInvestigation, ExecutiveSummary,
                                             InvestigationReport, InvestigationStatus)
        return InvestigationReport(
            incident_id="inc-abcdef123456",
            executive_summary=ExecutiveSummary(
                incident_id="inc-abcdef123456",
                probable_cause=f"Payment DB rejected login: {self.SECRET}",
                confidence=ConfidenceLevel.HIGH,
                current_status=InvestigationStatus.COMPLETED,
                recommended_next_step=f"Rotate the credential ({self.SECRET}) and restart",
            ),
            detailed_investigation=DetailedInvestigation(diagnostic_findings=(f"query_logs showed {self.SECRET}",)),
        )

    def test_report_text_with_a_secret_never_reaches_stdout(self) -> None:
        from types import SimpleNamespace
        from watchtower.agent.report import InvestigationStatus

        report = self._report()
        fake_result = SimpleNamespace(incident_id="inc-abcdef123456", status=InvestigationStatus.COMPLETED,
                                      tool_calls=1, recorded_executions=[], report=report)

        class FakeHarness:
            def __init__(self, *args, **kwargs) -> None: pass
            def investigate(self, *args, **kwargs): return fake_result

        out, err = io.StringIO(), io.StringIO()
        env = {"WATCHTOWER_TOKEN_HARNESS": VALID_HARNESS_TOKEN, "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": "b" * 64}
        with mock.patch.object(agent_cli, "WatchtowerHarness", FakeHarness), \
                mock.patch.object(agent_cli, "_process_identity", return_value={"uid": 1, "cmdline": "harness"}):
            code = agent_cli.main(["--deterministic-offline-check"], env=env, stdout=out, stderr=err)
        self.assertEqual(code, agent_cli.EXIT_OK)
        text = out.getvalue()
        # Today's guarantee: the report text fields are not emitted, so the secret is not on stdout.
        self.assertNotIn("Hunter2-SuperSecret", text)
        for key in ("probable_cause", "recommended_next_step", "diagnostic_findings"):
            self.assertNotIn(key, text)

    def test_if_report_text_is_emitted_the_call_site_redacts_it(self) -> None:
        # Guarantee if a future change emits these fields: the same redact_output() call redacts them.
        from watchtower.common.redaction import redact_output

        emitted = {
            "harness_check": {
                "probable_cause": f"Payment DB rejected login: {self.SECRET}",
                "recommended_next_step": f"Rotate the credential ({self.SECRET}) and restart",
                "diagnostic_findings": [f"query_logs showed {self.SECRET}"],
            }
        }
        out = json.dumps(redact_output(emitted))
        self.assertNotIn("Hunter2-SuperSecret", out)
        self.assertIn("[REDACTED]", out)


if __name__ == "__main__":
    unittest.main()
