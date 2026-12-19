"""Integration: Policy reports EXECUTED only for a valid downstream success.

A stub gateway returns the chosen status and body. The real Policy server forwards to it. EXECUTED
requires HTTP 200, body.ok is exactly true, and body.result is an object. Any other 200 becomes
502 UNKNOWN, so a malformed success is never reported as executed.
"""
import json
import secrets
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from watchtower.policy.limits import CircuitBreaker, TokenBucketLimiter
from watchtower.policy.server import create_server, is_success_envelope, load_config, outcome_for

HARNESS = secrets.token_hex(32)
POLICY = secrets.token_hex(32)
CALL = {"call_id": "call-outcome-1", "incident_id": "inc-outcome-1", "tool": "query_logs",
        "args": {"service": "payment-worker"}}


class StubGateway:
    """Test-only stand-in for the MCP Gateway. Returns the configured status and raw body."""

    def __init__(self) -> None:
        self.status = 200
        self.raw = b"{}"
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
                self.send_response(stub.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(stub.raw)))
                self.end_headers()
                self.wfile.write(stub.raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


class OutcomeTruthTableTests(unittest.TestCase):
    def test_only_a_valid_success_body_is_executed(self) -> None:
        valid = {"ok": True, "tool": "query_logs", "result": {"entries": []}}
        self.assertEqual(outcome_for(200, valid), "EXECUTED")
        for bad in [{"ok": True}, {"ok": True, "result": None}, {"ok": True, "result": []},
                    {"ok": "true", "result": {}}, {"ok": 1, "result": {}}, {"ok": False, "result": {}},
                    {"ok": False, "error": {"code": "x"}}, [], None, "ok"]:
            with self.subTest(body=bad):
                self.assertFalse(is_success_envelope(bad))
                self.assertEqual(outcome_for(200, bad), "UNKNOWN")

    def test_other_statuses_keep_their_meaning(self) -> None:
        self.assertEqual(outcome_for(403, {"ok": False}), "DENIED")
        self.assertEqual(outcome_for(400, {"ok": False}), "REJECTED")
        self.assertEqual(outcome_for(503, {"ok": False}), "UNKNOWN")


class PolicyOutcomeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gateway = StubGateway()
        cfg = load_config({"WATCHTOWER_TOKEN_HARNESS": HARNESS, "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                           "GATEWAY_URL": f"http://127.0.0.1:{cls.gateway.server.server_address[1]}"})
        # This class sends many deliberate 5xx responses through one shared server and asserts each outcome.
        # Layer 7 limits would otherwise start refusing calls partway through; they are tested on their own in
        # test_policy_limits_server.py, so here they are set so they cannot trip.
        cfg = {**cfg,
               "limiter": TokenBucketLimiter(burst=10**6, refill_per_second=1.0),
               "breaker_guard": CircuitBreaker(threshold=10**6, cooldown_seconds=30.0)}
        cls.policy = create_server(cfg, "127.0.0.1", 0)
        threading.Thread(target=cls.policy.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.policy.server_address[1]}/tools/call"

    @classmethod
    def tearDownClass(cls) -> None:
        for srv in (cls.policy, cls.gateway.server):
            srv.shutdown()
            srv.server_close()

    def send(self, status: int, raw: bytes) -> tuple[int, dict]:
        import urllib.error
        import urllib.request
        self.gateway.status, self.gateway.raw = status, raw
        req = urllib.request.Request(self.url, data=json.dumps(CALL).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {HARNESS}"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())

    def test_valid_success_is_executed(self) -> None:
        status, body = self.send(200, json.dumps({"ok": True, "tool": "query_logs",
                                                  "result": {"entries": []}}).encode())
        self.assertEqual((status, body["outcome"]), (200, "EXECUTED"))

    def test_malformed_200_bodies_are_unknown_not_executed(self) -> None:
        cases = [
            {"ok": True},                       # no result
            {"ok": True, "result": None},       # result not an object
            {"ok": False, "error": {"code": "x"}},
            {"ok": "true", "result": {}},       # ok is a string, not a boolean
        ]
        for body in cases:
            with self.subTest(body=body):
                status, out = self.send(200, json.dumps(body).encode())
                self.assertEqual((status, out["outcome"]), (502, "UNKNOWN"))
                self.assertFalse(out["ok"])
        status, out = self.send(200, b"[]")
        self.assertEqual((status, out["outcome"]), (502, "UNKNOWN"))

    def test_gateway_error_statuses_keep_their_outcome(self) -> None:
        status, out = self.send(403, json.dumps({"ok": False, "error": {"code": "tool_disabled"}}).encode())
        self.assertEqual((status, out["outcome"]), (403, "DENIED"))
        status, out = self.send(500, json.dumps({"ok": False, "error": {"code": "internal_error"}}).encode())
        self.assertEqual((status, out["outcome"]), (500, "UNKNOWN"))


if __name__ == "__main__":
    unittest.main()
