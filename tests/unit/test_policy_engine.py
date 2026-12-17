import unittest

from watchtower.policy.engine import decide

INC = "inc-abc123"


def req(tool: str, args: dict, incident_id: str = INC) -> dict:
    return {"call_id": "call-1", "incident_id": incident_id, "tool": tool, "args": args}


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
            payload = {"call_id": "call-1", "incident_id": INC, "tool": tool, "args": {"service": "payment-worker"}}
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
        self.assert_deny({"call_id": "call-1", "incident_id": INC, "tool": "query_logs"}, "invalid_request")
        self.assert_deny({"call_id": "call-1", "incident_id": INC, "tool": "query_logs", "args": {"service": "payment-worker"},
                          "extra": 1}, "invalid_request")
        self.assert_deny({"call_id": "call-1", "incident_id": INC, "tool": "query_logs", "args": ["x"]}, "invalid_request")

    def test_value_checks_are_left_to_backend(self) -> None:
        # Policy checks names and scope, not values: limit=9999 is the backend's job.
        verdict = decide(req("query_logs", {"service": "payment-worker", "limit": 9999}))
        self.assertTrue(verdict.allowed)

    def test_call_id_is_required_and_validated(self) -> None:
        base = req("query_logs", {"service": "payment-worker"})
        missing = {k: v for k, v in base.items() if k != "call_id"}
        self.assert_deny(missing, "invalid_request")
        for bad in ("", "call 1", "x" * 65, None, 7):
            self.assert_deny({**base, "call_id": bad}, "invalid_argument")

    def test_tool_policy_disabled_skips_checks_but_keeps_shape(self) -> None:
        # Test mode only: allowlist and scope checks are skipped; restart is not denied here.
        verdict = decide(req("restart_service", {"service": "auth-worker"}), tool_policy_enabled=False)
        self.assertTrue(verdict.allowed)
        self.assertEqual(verdict.reason_code, "tool_policy_disabled_test")
        bad_shape = decide({"call_id": "call-1", "incident_id": INC, "tool": "query_logs", "args": "x"},
                           tool_policy_enabled=False)
        self.assertFalse(bad_shape.allowed)
        self.assertEqual(bad_shape.reason_code, "invalid_request")


if __name__ == "__main__":
    unittest.main()
