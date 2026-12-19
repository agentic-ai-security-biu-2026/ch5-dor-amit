"""Layer 6 call site: the Tool Backend (every tool result).

Pattern hits and benign non-hits are both checked through the real call paths, not only the pure function.
"""
import json
import tempfile
import unittest
from pathlib import Path

from watchtower.common.redaction import REDACTED
from watchtower.simulation.service import SimulationState
from watchtower.tools.backend import execute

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


if __name__ == "__main__":
    unittest.main()
