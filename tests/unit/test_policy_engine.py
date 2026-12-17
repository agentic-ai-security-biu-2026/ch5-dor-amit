import unittest

from watchtower.policy.engine import decide

INC = "inc-abc123"


def req(tool: str, args: dict, incident_id: str = INC) -> dict:
    return {"incident_id": incident_id, "tool": tool, "args": args}


class PolicyEngineTests(unittest.TestCase):
    def assert_deny(self, payload, code: str) -> None:
        verdict = decide(payload)
        self.assertFalse(verdict.allowed, payload)
        self.assertEqual(verdict.reason_code, code)
        self.assertEqual(verdict.decision, "deny")

    def test_read_only_tools_allowed_with_valid_args(self) -> None:
        cases = [
            req("query_logs", {"service": "payment-worker", "level": "ERROR", "limit": 5}),
            req("run_diagnostic", {"service": "payment-worker", "check": "health_check"}),
            req("read_config", {"service": "payment-worker", "config_keys": ["PORT"]}),
        ]
        for payload in cases:
            verdict = decide(payload)
            self.assertTrue(verdict.allowed, payload)
            self.assertEqual(verdict.reason_code, "allowed_read_only")
            self.assertEqual(verdict.decision, "allow")

    def test_restart_is_always_denied_in_wp5(self) -> None:
        payload = req("restart_service", {"service": "payment-worker", "reason": "x",
                                          "incident_id": INC, "evidence_ref": "e"})
        self.assert_deny(payload, "tool_not_enabled")

    def test_unknown_tool_denied(self) -> None:
        for tool in ("shell", "delete_everything", "QUERY_LOGS", "", None):
            payload = {"incident_id": INC, "tool": tool, "args": {"service": "payment-worker"}}
            self.assert_deny(payload, "unknown_tool")

    def test_wrong_or_missing_service_denied(self) -> None:
        self.assert_deny(req("query_logs", {"service": "auth-worker"}), "wrong_service")
        self.assert_deny(req("query_logs", {"limit": 5}), "wrong_service")

    def test_unknown_argument_name_denied(self) -> None:
        self.assert_deny(req("query_logs", {"service": "payment-worker", "shell": "rm -rf /"}),
                         "invalid_argument")

    def test_bad_incident_id_denied(self) -> None:
        for bad in ("", "inc 1", "x" * 65, "inc;drop", None, 123):
            self.assert_deny(req("query_logs", {"service": "payment-worker"}, incident_id=bad),
                             "invalid_argument")

    def test_malformed_requests_denied(self) -> None:
        self.assert_deny(["query_logs"], "invalid_request")
        self.assert_deny({"incident_id": INC, "tool": "query_logs"}, "invalid_request")
        self.assert_deny({"incident_id": INC, "tool": "query_logs", "args": {"service": "payment-worker"},
                          "extra": 1}, "invalid_request")
        self.assert_deny({"incident_id": INC, "tool": "query_logs", "args": ["x"]}, "invalid_request")

    def test_value_checks_are_left_to_backend(self) -> None:
        # Policy checks names and scope, not values: limit=9999 is the backend's job.
        verdict = decide(req("query_logs", {"service": "payment-worker", "limit": 9999}))
        self.assertTrue(verdict.allowed)


if __name__ == "__main__":
    unittest.main()
