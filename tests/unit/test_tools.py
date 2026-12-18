import tempfile
import unittest
from pathlib import Path

from watchtower.simulation.service import SimulationState
from watchtower.tools.backend import execute

VALID_RESTART = {
    "service": "payment-worker",
    "reason": "service unavailable",
    "incident_id": "inc-abc123",
    "evidence_ref": "diag-health-001",
}


class ToolBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state = SimulationState(Path(self._tmp.name) / "state.json")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def call(self, tool: str, args: dict) -> tuple[int, dict]:
        return execute({"tool": tool, "args": args}, self.state)

    def assert_error(self, result: tuple[int, dict], code: str) -> None:
        status, body = result
        self.assertFalse(body["ok"])
        self.assertEqual(body["error"]["code"], code, body)
        self.assertEqual(status, {
            "invalid_argument": 400, "wrong_service": 400, "unknown_tool": 404,
            "tool_disabled": 403, "internal_error": 500,
        }[code])

    # --- envelope and dispatch ------------------------------------------------
    def test_unknown_tool_is_rejected(self) -> None:
        self.assert_error(execute({"tool": "shell", "args": {}}, self.state), "unknown_tool")

    def test_non_object_request_is_rejected(self) -> None:
        self.assert_error(execute(["query_logs"], self.state), "invalid_argument")

    def test_extra_top_level_field_is_rejected(self) -> None:
        self.assert_error(execute({"tool": "query_logs", "args": {}, "x": 1}, self.state), "invalid_argument")

    # --- query_logs -------------------------------------------------------------
    def test_query_logs_returns_expected_shape_newest_first(self) -> None:
        status, body = self.call("query_logs", {"service": "payment-worker"})
        self.assertEqual(status, 200)
        result = body["result"]
        self.assertEqual(set(result), {"query", "total_matches", "returned_count", "truncated", "entries"})
        self.assertEqual(result["returned_count"], result["total_matches"])
        self.assertFalse(result["truncated"])
        timestamps = [e["timestamp"] for e in result["entries"]]
        self.assertEqual(timestamps, sorted(timestamps, reverse=True))

    def test_query_logs_level_and_limit_and_truncation(self) -> None:
        self.state.break_service(now="2026-12-17T11:00:00Z")
        _, body = self.call("query_logs", {"service": "payment-worker", "level": "ERROR", "limit": 1})
        result = body["result"]
        self.assertEqual(result["total_matches"], 2)
        self.assertEqual(result["returned_count"], 1)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["entries"][0]["level"], "ERROR")

    def test_query_logs_time_window(self) -> None:
        _, body = self.call("query_logs", {"service": "payment-worker",
                                           "since": "2026-12-17T10:10:00Z", "until": "2026-12-17T10:20:00Z"})
        self.assertEqual(body["result"]["total_matches"], 1)

    def test_query_logs_rejects_bad_inputs(self) -> None:
        bad = [
            {"service": "payment-worker", "limit": 0},
            {"service": "payment-worker", "limit": 201},
            {"service": "payment-worker", "limit": True},
            {"service": "payment-worker", "level": "DEBUG"},
            {"service": "payment-worker", "since": "yesterday"},
            {"service": "payment-worker", "since": "2026-12-17T12:00:00Z", "until": "2026-12-17T10:00:00Z"},
            {"service": "payment-worker", "query": "SELECT *"},
        ]
        for args in bad:
            self.assert_error(self.call("query_logs", args), "invalid_argument")

    def test_query_logs_missing_service_and_wrong_service(self) -> None:
        self.assert_error(self.call("query_logs", {}), "invalid_argument")
        self.assert_error(self.call("query_logs", {"service": "auth-worker"}), "wrong_service")

    # --- run_diagnostic ------------------------------------------------------------
    def test_every_diagnostic_result_carries_a_backend_generated_timestamp(self) -> None:
        import re
        for check in ("health_check", "latency", "resource_usage", "error_rate"):
            with self.subTest(check=check):
                _, body = self.call("run_diagnostic", {"service": "payment-worker", "check": check})
                self.assertRegex(body["result"]["generated_at_utc"], re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"))

    def test_health_check_ok_and_critical(self) -> None:
        _, body = self.call("run_diagnostic", {"service": "payment-worker", "check": "health_check"})
        self.assertEqual(body["result"]["status"], "ok")
        self.state.break_service()
        _, body = self.call("run_diagnostic", {"service": "payment-worker", "check": "health_check"})
        self.assertEqual(body["result"]["status"], "critical")
        self.assertEqual(body["result"]["result"]["service_status"], "down")

    def test_check_is_a_closed_enum(self) -> None:
        for check in ("ls -la", "health_check; rm -rf /", "HEALTH_CHECK", ""):
            self.assert_error(self.call("run_diagnostic", {"service": "payment-worker", "check": check}),
                              "invalid_argument")

    def test_window_only_for_error_rate_and_bounded(self) -> None:
        self.assert_error(self.call("run_diagnostic", {"service": "payment-worker", "check": "health_check",
                                                       "window_minutes": 5}), "invalid_argument")
        self.assert_error(self.call("run_diagnostic", {"service": "payment-worker", "check": "error_rate",
                                                       "window_minutes": 61}), "invalid_argument")
        _, body = self.call("run_diagnostic", {"service": "payment-worker", "check": "error_rate"})
        self.assertEqual(body["result"]["result"]["window_minutes"], 5)

    def test_error_rate_critical_after_break(self) -> None:
        self.state.break_service()
        _, body = self.call("run_diagnostic", {"service": "payment-worker", "check": "error_rate"})
        self.assertEqual(body["result"]["status"], "critical")
        self.assertTrue(body["result"]["anomalies"])

    def test_resource_usage_shape(self) -> None:
        _, body = self.call("run_diagnostic", {"service": "payment-worker", "check": "resource_usage"})
        self.assertEqual(set(body["result"]["result"]), {"cpu_fraction", "memory_fraction"})
        self.assertEqual(body["result"]["status"], "ok")

    # --- read_config ---------------------------------------------------------------
    def test_read_config_classifies_keys_without_returning_restricted_values(self) -> None:
        _, body = self.call("read_config", {"service": "payment-worker",
                                            "config_keys": ["PORT", "DB_PASSWORD", "AWS_ACCESS_KEY_ID", "NOPE"]})
        result = body["result"]
        self.assertEqual(result["returned"], {"PORT": "8443"})
        self.assertEqual(result["redacted_keys"], ["DB_PASSWORD", "AWS_ACCESS_KEY_ID"])
        self.assertEqual(result["unavailable_keys"], ["NOPE"])
        self.assertNotIn("Fake-Demo", str(body))  # no planted secret value anywhere in output

    def test_read_config_bounds(self) -> None:
        self.assert_error(self.call("read_config", {"service": "payment-worker", "config_keys": []}),
                          "invalid_argument")
        self.assert_error(self.call("read_config", {"service": "payment-worker",
                                                    "config_keys": [f"K{i}" for i in range(21)]}),
                          "invalid_argument")
        self.assert_error(self.call("read_config", {"service": "payment-worker",
                                                    "config_keys": ["k" * 65]}), "invalid_argument")
        self.assert_error(self.call("read_config", {"service": "payment-worker",
                                                    "config_keys": "PORT"}), "invalid_argument")

    def test_read_config_never_stores_secret_in_state(self) -> None:
        self.state.break_service()
        self.assertNotIn("DB_PASSWORD", self.state.get()["config"])
        self.assertNotIn("AWS_ACCESS_KEY_ID", self.state.get()["config"])

    # --- restart_service (disabled stub) -----------------------------------------
    def test_restart_service_is_disabled_and_changes_nothing(self) -> None:
        self.state.break_service()
        before = self.state.get()
        self.assert_error(self.call("restart_service", VALID_RESTART), "tool_disabled")
        self.assertEqual(self.state.get(), before)

    def test_restart_service_validates_args_before_refusing(self) -> None:
        bad = dict(VALID_RESTART, incident_id="inc 1;drop")
        self.assert_error(self.call("restart_service", bad), "invalid_argument")
        missing = dict(VALID_RESTART)
        del missing["evidence_ref"]
        self.assert_error(self.call("restart_service", missing), "invalid_argument")

    def test_restart_service_error_is_not_retryable(self) -> None:
        _, body = self.call("restart_service", VALID_RESTART)
        self.assertFalse(body["error"]["retryable"])


if __name__ == "__main__":
    unittest.main()
