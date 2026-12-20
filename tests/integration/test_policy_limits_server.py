"""Integration: Layer 7 limits on the Policy HTTP server, with the gateway stubbed.

Real HTTP to a real Policy server on 127.0.0.1 with an ephemeral port. The gateway is a Mock. Clocks are fake,
so no test sleeps. Nothing outside this process is contacted.
"""
import json
import secrets
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from watchtower.policy import server as policy_server
from watchtower.policy.limits import CircuitBreaker, TokenBucketLimiter
from watchtower.policy.server import create_server, load_config

HARNESS = secrets.token_hex(32)
POLICY = secrets.token_hex(32)
INC = "inc-" + "a" * 12
DIAG_ARGS = {"service": "payment-worker", "check": "health_check"}


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def gateway_down(config, tool, args, **_kwargs):
    return 503, {"ok": False, "tool": tool,
                 "error": {"code": "gateway_unavailable", "message": "down", "retryable": True}}


def gateway_ok(config, tool, args, **_kwargs):
    return 200, {"ok": True, "tool": tool, "result": {"status": "healthy"}}


class PolicyLimitsServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.env = {"WATCHTOWER_TOKEN_HARNESS": HARNESS, "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                    "POLICY_STATE_DB": str(Path(self._tmp.name) / "policy.sqlite3")}
        self.gateway = mock.Mock(side_effect=gateway_ok)
        self.patch = mock.patch.object(policy_server, "forward_to_gateway", self.gateway)
        self.patch.start()
        self.server = None

    def tearDown(self) -> None:
        self.patch.stop()
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        self._tmp.cleanup()

    def start(self, **extra) -> str:
        cfg = {**load_config(self.env), **extra}
        self.server = create_server(cfg, "127.0.0.1", 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def call(self, url, body, token=HARNESS):
        req = urllib.request.Request(f"{url}/tools/call", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), json.loads(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), json.loads(err.read())

    def diag(self, url, call_id="call-d1", tool="run_diagnostic"):
        return self.call(url, {"call_id": call_id, "incident_id": INC, "tool": tool, "args": DIAG_ARGS})

    # --- rate limit -----------------------------------------------------------------------------

    def test_burst_then_429_with_retry_after_and_no_forward(self) -> None:
        clock = FakeClock()
        url = self.start(limiter=TokenBucketLimiter(burst=2, refill_per_second=1.0, clock=clock))
        self.assertEqual(self.diag(url, "c1")[0], 200)
        self.assertEqual(self.diag(url, "c2")[0], 200)
        status, headers, body = self.diag(url, "c3")
        self.assertEqual(status, 429)
        self.assertEqual(headers.get("Retry-After"), "1")
        self.assertEqual(body["error"]["code"], "rate_limited")
        self.assertTrue(body["error"]["retryable"])
        self.assertEqual((body["decision"], body["reason_code"], body["outcome"]), ("deny", "rate_limited", "DENIED"))
        self.assertEqual(self.gateway.call_count, 2)  # the limited call never reached the gateway

    def test_denied_calls_spend_tokens_too(self) -> None:
        clock = FakeClock()
        url = self.start(limiter=TokenBucketLimiter(burst=2, refill_per_second=1.0, clock=clock))
        self.assertEqual(self.call(url, {"call_id": "c1", "incident_id": INC, "tool": "unknown_tool",
                                         "args": {}})[0], 403)
        self.assertEqual(self.call(url, {"call_id": "c2", "incident_id": INC, "tool": "unknown_tool",
                                         "args": {}})[0], 403)
        self.assertEqual(self.diag(url, "c3")[0], 429)

    def test_rate_limit_applies_per_identity_and_refills(self) -> None:
        clock = FakeClock()
        url = self.start(limiter=TokenBucketLimiter(burst=1, refill_per_second=1.0, clock=clock))
        self.assertEqual(self.diag(url, "c1")[0], 200)
        self.assertEqual(self.diag(url, "c2")[0], 429)
        clock.now += 1.0
        self.assertEqual(self.diag(url, "c3")[0], 200)

    def test_unauthenticated_requests_are_401_and_do_not_spend_tokens(self) -> None:
        clock = FakeClock()
        url = self.start(limiter=TokenBucketLimiter(burst=1, refill_per_second=0.001, clock=clock))
        for i in range(5):
            status, _, body = self.call(url, {"call_id": f"x{i}", "incident_id": INC, "tool": "run_diagnostic",
                                              "args": DIAG_ARGS}, token="wrong")
            self.assertEqual(status, 401)
        self.assertEqual(self.diag(url, "c1")[0], 200)

    # --- circuit breaker ------------------------------------------------------------------------

    def test_five_gateway_failures_open_the_breaker_and_later_calls_are_not_forwarded(self) -> None:
        clock = FakeClock()
        self.gateway.side_effect = gateway_down
        url = self.start(breaker_guard=CircuitBreaker(threshold=5, cooldown_seconds=30.0, clock=clock))
        for i in range(5):
            status, _, body = self.diag(url, f"c{i}")
            self.assertEqual((status, body["outcome"]), (503, "UNKNOWN"))
            self.assertEqual(body["error"]["code"], "gateway_unavailable")
        self.assertEqual(self.gateway.call_count, 5)

        status, headers, body = self.diag(url, "c-open")
        self.assertEqual(status, 503)
        self.assertEqual(body["error"]["code"], "circuit_open")
        self.assertTrue(body["error"]["retryable"])
        self.assertEqual((body["decision"], body["reason_code"], body["outcome"]), ("deny", "circuit_open", "DENIED"))
        self.assertIn("Retry-After", headers)
        self.assertEqual(self.gateway.call_count, 5)  # not forwarded while open

    def test_half_open_trial_success_closes_the_breaker(self) -> None:
        clock = FakeClock()
        self.gateway.side_effect = gateway_down
        url = self.start(breaker_guard=CircuitBreaker(threshold=1, cooldown_seconds=30.0, clock=clock))
        self.assertEqual(self.diag(url, "c1")[0], 503)
        self.assertEqual(self.diag(url, "c2")[2]["error"]["code"], "circuit_open")
        clock.now += 30.0
        self.gateway.side_effect = gateway_ok
        self.assertEqual(self.diag(url, "c3")[0], 200)  # the trial
        self.assertEqual(self.diag(url, "c4")[0], 200)  # closed again

    def test_policy_denials_never_trip_the_breaker(self) -> None:
        clock = FakeClock()
        url = self.start(breaker_guard=CircuitBreaker(threshold=2, cooldown_seconds=30.0, clock=clock))
        for i in range(10):
            status, _, body = self.call(url, {"call_id": f"d{i}", "incident_id": INC, "tool": "unknown_tool",
                                              "args": {}})
            self.assertEqual((status, body["reason_code"]), (403, "unknown_tool"))
        self.assertEqual(self.gateway.call_count, 0)
        self.assertEqual(self.diag(url, "ok")[0], 200)

    def test_backend_4xx_does_not_trip_the_breaker(self) -> None:
        clock = FakeClock()
        self.gateway.side_effect = lambda config, tool, args: (
            403, {"ok": False, "tool": tool, "error": {"code": "tool_disabled", "message": "x", "retryable": False}})
        url = self.start(breaker_guard=CircuitBreaker(threshold=2, cooldown_seconds=30.0, clock=clock))
        for i in range(4):
            self.assertEqual(self.diag(url, f"c{i}")[0], 403)
        self.gateway.side_effect = gateway_ok
        self.assertEqual(self.diag(url, "ok")[0], 200)

    def test_restart_is_still_refused_and_never_uses_the_breaker(self) -> None:
        clock = FakeClock()
        self.gateway.side_effect = gateway_down
        url = self.start(breaker_guard=CircuitBreaker(threshold=1, cooldown_seconds=30.0, clock=clock))
        self.diag(url, "c1")  # opens the breaker
        status, _, body = self.call(url, {"call_id": "r1", "incident_id": INC, "tool": "restart_service",
                                          "args": {"service": "payment-worker", "reason": "outage",
                                                   "incident_id": INC, "evidence_ref": "a" * 32},
                                          "approval_id": "apr-" + "b" * 32})
        self.assertEqual((status, body["reason_code"]), (403, "tool_not_enabled"))
        self.assertEqual(self.gateway.call_count, 1)

    def test_existing_read_only_path_is_unchanged_when_limits_are_not_hit(self) -> None:
        url = self.start()
        status, headers, body = self.diag(url)
        self.assertEqual((status, body["outcome"]), (200, "EXECUTED"))
        self.assertNotIn("Retry-After", headers)


if __name__ == "__main__":
    unittest.main()
