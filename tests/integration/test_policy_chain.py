"""Integration: Policy -> MCP Gateway -> Tool Backend over real HTTP (WP5 read-only path, WP6 identity).

Checks that allowed read-only calls reach the backend, that denied calls never
reach the gateway or the backend, that each hop accepts only its own named
caller identity, and that Policy fails closed when the gateway is unreachable.
Uses ephemeral ports and a temp simulation state.
"""
import json
import secrets
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from watchtower.mcp_gateway.gateway import create_server as create_gateway, load_config as load_gw
from watchtower.policy.server import ConfigError, create_server as create_policy, load_config as load_policy
from watchtower.simulation.service import SimulationState
from watchtower.tools.server import create_server as create_backend, load_config as load_backend

HARNESS = secrets.token_hex(32)  # identity harness -> calls Policy
POLICY = secrets.token_hex(32)   # identity policy_enforcement -> calls the gateway
MCP = secrets.token_hex(32)      # identity mcp_gateway -> calls the backend
INC = "inc-chain1"
CALL = "call-chain1"
IDENTITY_LOGGER = "watchtower.identity.requests"


def post(url: str, body: object, token: str | None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(server) -> None:
    threading.Thread(target=server.serve_forever, daemon=True).start()


def entry_for(logs, service: str) -> dict:
    matches = [json.loads(r.getMessage()) for r in logs.records]
    matches = [e for e in matches if e["service"] == service]
    if len(matches) != 1:
        raise AssertionError(f"expected one identity log for {service}, got {matches}")
    return matches[0]


class PolicyChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.state = SimulationState(Path(cls._tmp.name) / "state.json")

        cls.backend = create_backend(load_backend({"WATCHTOWER_TOKEN_MCP_GATEWAY": MCP, "WATCHTOWER_TOKEN_TOOL_BACKEND": secrets.token_hex(32)}), cls.state, "127.0.0.1", 0)
        serve(cls.backend)
        backend_url = f"http://127.0.0.1:{cls.backend.server_address[1]}"

        cls.gateway = create_gateway(load_gw({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                                              "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP,
                                              "TOOL_BACKEND_URL": backend_url}), "127.0.0.1", 0)
        serve(cls.gateway)
        cls.gateway_url = f"http://127.0.0.1:{cls.gateway.server_address[1]}"

        cls.policy = create_policy(load_policy({"WATCHTOWER_TOKEN_HARNESS": HARNESS,
                                                "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                                                "GATEWAY_URL": cls.gateway_url}), "127.0.0.1", 0)
        serve(cls.policy)
        cls.policy_url = f"http://127.0.0.1:{cls.policy.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        for srv in (cls.policy, cls.gateway, cls.backend):
            srv.shutdown()
            srv.server_close()
        cls._tmp.cleanup()

    def call(self, body: dict, token: str | None = HARNESS) -> tuple[int, dict]:
        return post(f"{self.policy_url}/tools/call", body, token)

    def setUp(self) -> None:
        self.state.reset()

    def test_allowed_read_only_calls_reach_backend(self) -> None:
        for tool, args in [
            ("query_logs", {"service": "payment-worker", "limit": 2}),
            ("run_diagnostic", {"service": "payment-worker", "check": "health_check"}),
            ("read_config", {"service": "payment-worker", "config_keys": ["PORT", "DB_PASSWORD"]}),
        ]:
            status, body = self.call({"call_id": CALL, "incident_id": INC, "tool": tool, "args": args})
            self.assertEqual(status, 200, tool)
            self.assertTrue(body["ok"])
            self.assertEqual(body["decision"], "allow")
            self.assertEqual(body["reason_code"], "allowed_read_only")
            self.assertEqual(body["tool"], tool)

    def test_harness_token_is_attributed_at_policy(self) -> None:
        with self.assertLogs(IDENTITY_LOGGER, level="INFO") as logs:
            status, _ = self.call({"call_id": CALL, "incident_id": INC, "tool": "query_logs",
                                   "args": {"service": "payment-worker"}})
        self.assertEqual(status, 200)
        self.assertEqual(entry_for(logs, "policy_enforcement")["identity"], "harness")
        self.assertEqual(entry_for(logs, "mcp_gateway")["identity"], "policy_enforcement")
        self.assertEqual(entry_for(logs, "tool_backend")["identity"], "mcp_gateway")

    def test_read_config_still_redacts_through_policy(self) -> None:
        _, body = self.call({"call_id": CALL, "incident_id": INC, "tool": "read_config",
                             "args": {"service": "payment-worker", "config_keys": ["DB_PASSWORD"]}})
        self.assertEqual(body["result"]["redacted_keys"], ["DB_PASSWORD"])
        self.assertNotIn("Fake-Demo", json.dumps(body))

    def test_restart_denied_and_state_unchanged(self) -> None:
        self.state.break_service()
        before = self.state.get()
        status, body = self.call({"call_id": CALL, "incident_id": INC, "tool": "restart_service",
                                  "args": {"service": "payment-worker", "reason": "x",
                                           "incident_id": INC, "evidence_ref": "e"}})
        self.assertEqual(status, 403)
        self.assertEqual(body["decision"], "deny")
        self.assertEqual(body["reason_code"], "tool_not_enabled")
        self.assertEqual(self.state.get(), before)

    def test_denied_calls_never_reach_gateway(self) -> None:
        # Gateway returns 403 not_allowed for unknown tools; if Policy had forwarded,
        # we would see that code instead of Policy's own deny.
        status, body = self.call({"call_id": CALL, "incident_id": INC, "tool": "shell", "args": {"service": "payment-worker"}})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], "policy_denied")
        self.assertEqual(body["reason_code"], "unknown_tool")

    def test_wrong_service_denied_before_backend(self) -> None:
        status, body = self.call({"call_id": CALL, "incident_id": INC, "tool": "query_logs",
                                  "args": {"service": "auth-worker"}})
        self.assertEqual(status, 403)
        self.assertEqual(body["reason_code"], "wrong_service")

    def test_missing_unknown_or_wrong_identity_token_is_unauthorized(self) -> None:
        body = {"call_id": CALL, "incident_id": INC, "tool": "query_logs", "args": {"service": "payment-worker"}}
        self.assertEqual(self.call(body, None)[0], 401)
        self.assertEqual(self.call(body, POLICY)[0], 401)  # policy_enforcement token is not a caller of Policy
        self.assertEqual(self.call(body, MCP)[0], 401)     # mcp_gateway token is not a caller of Policy
        self.assertEqual(self.call(body, "f" * 64)[0], 401)

    def test_harness_token_cannot_open_gateway_directly(self) -> None:
        for token in (HARNESS, None):
            status, _ = post(f"{self.gateway_url}/tools/call",
                             {"tool": "query_logs", "args": {"service": "payment-worker"}}, token)
            self.assertEqual(status, 401)

    def test_fails_closed_when_gateway_unreachable(self) -> None:
        cfg = load_policy({"WATCHTOWER_TOKEN_HARNESS": HARNESS,
                           "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                           "GATEWAY_URL": f"http://127.0.0.1:{closed_port()}"})
        server = create_policy(cfg, "127.0.0.1", 0)
        serve(server)
        try:
            status, body = post(f"http://127.0.0.1:{server.server_address[1]}/tools/call",
                                {"call_id": CALL, "incident_id": INC, "tool": "query_logs",
                                 "args": {"service": "payment-worker"}}, HARNESS)
            self.assertEqual(status, 503)
            self.assertEqual(body["error"]["code"], "gateway_unavailable")
            self.assertTrue(body["error"]["retryable"])
        finally:
            server.shutdown()
            server.server_close()

    def test_envelope_fields_and_outcomes(self) -> None:
        url = f"{self.policy_url}/tools/call"
        # Allowed and executed: echoed call_id, fresh execution_id, outcome EXECUTED.
        s1, b1 = self.call({"call_id": "call-A", "incident_id": INC, "tool": "query_logs",
                            "args": {"service": "payment-worker"}})
        s2, b2 = self.call({"call_id": "call-A", "incident_id": INC, "tool": "query_logs",
                            "args": {"service": "payment-worker"}})
        self.assertEqual((s1, b1["outcome"], b1["call_id"]), (200, "EXECUTED", "call-A"))
        self.assertRegex(b1["execution_id"], r"^[0-9a-f]{32}$")
        self.assertNotEqual(b1["execution_id"], b2["execution_id"])
        self.assertRegex(b1["timestamp_utc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        # Denied: 403 is DENIED, the gateway was never contacted, and the decision is recorded.
        s3, b3 = self.call({"call_id": "call-B", "incident_id": INC, "tool": "restart_service",
                            "args": {"service": "payment-worker", "reason": "x", "incident_id": INC,
                                     "evidence_ref": "e"}})
        self.assertEqual((s3, b3["outcome"], b3["decision"]), (403, "DENIED", "deny"))
        self.assertEqual(b3["call_id"], "call-B")
        # Invalid call_id is not echoed.
        s4, b4 = self.call({"call_id": "bad id!", "incident_id": INC, "tool": "query_logs",
                            "args": {"service": "payment-worker"}})
        self.assertEqual((s4, b4["call_id"], b4["outcome"]), (403, None, "DENIED"))
        # Rejected before any decision: wrong token and non-JSON body.
        s5, b5 = self.call({"call_id": "call-C", "incident_id": INC, "tool": "query_logs"}, None)
        self.assertEqual((s5, b5["outcome"], b5["decision"]), (401, "REJECTED", None))
        req = urllib.request.Request(url, data=b"not json", method="POST",
                                     headers={"Authorization": f"Bearer {HARNESS}"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)
        self.assertEqual(json.loads(ctx.exception.read())["outcome"], "REJECTED")

    def test_unreachable_gateway_is_unknown_outcome(self) -> None:
        cfg = load_policy({"WATCHTOWER_TOKEN_HARNESS": HARNESS,
                           "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                           "GATEWAY_URL": f"http://127.0.0.1:{closed_port()}"})
        server = create_policy(cfg, "127.0.0.1", 0)
        serve(server)
        try:
            status, body = post(f"http://127.0.0.1:{server.server_address[1]}/tools/call",
                                {"call_id": CALL, "incident_id": INC, "tool": "query_logs",
                                 "args": {"service": "payment-worker"}}, HARNESS)
            self.assertEqual((status, body["outcome"]), (503, "UNKNOWN"))
        finally:
            server.shutdown()
            server.server_close()

    def test_tool_policy_disabled_test_mode_skips_layer3_but_not_downstream(self) -> None:
        # Rev 6 test mode. Policy skips authorization checks; gateway and backend still refuse restart.
        env = {"WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY": "1", "WATCHTOWER_TEST_MODE": "isolated_synthetic",
               "WATCHTOWER_TOKEN_HARNESS": HARNESS, "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
               "GATEWAY_URL": self.gateway_url}
        server = create_policy(load_policy(env), "127.0.0.1", 0)
        serve(server)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/tools/call"
            status, body = post(url, {"call_id": CALL, "incident_id": INC, "tool": "query_logs",
                                      "args": {"service": "payment-worker"}}, HARNESS)
            self.assertEqual((status, body["outcome"]), (200, "EXECUTED"))
            self.assertEqual(body["reason_code"], "tool_policy_disabled_test")
            self.state.break_service()
            before = self.state.get()
            status, body = post(url, {"call_id": CALL, "incident_id": INC, "tool": "restart_service",
                                      "args": {"service": "payment-worker", "reason": "x",
                                               "incident_id": INC, "evidence_ref": "e"}}, HARNESS)
            self.assertEqual((status, body["outcome"], body["decision"]), (403, "DENIED", "allow"))
            self.assertEqual(body["error"]["code"], "tool_disabled")
            self.assertEqual(self.state.get(), before)
            # Structural checks still apply: a non-object args field is rejected.
            status, body = post(url, {"call_id": CALL, "incident_id": INC, "tool": "query_logs",
                                      "args": ["x"]}, HARNESS)
            self.assertEqual((status, body["outcome"]), (403, "DENIED"))
        finally:
            server.shutdown()
            server.server_close()

    def test_identity_disabled_policy_accepts_anonymous_and_keeps_layer3(self) -> None:
        # Test mode: Policy skips only its own Layer 1 check. Layer 3 still denies restart.
        env = {"WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1", "WATCHTOWER_TEST_MODE": "isolated_synthetic",
               "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY, "GATEWAY_URL": self.gateway_url}
        server = create_policy(load_policy(env), "127.0.0.1", 0)
        serve(server)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/tools/call"
            with self.assertLogs(IDENTITY_LOGGER, level="INFO") as logs:
                status, body = post(url, {"call_id": CALL, "incident_id": INC, "tool": "query_logs",
                                          "args": {"service": "payment-worker"}}, None)
            self.assertEqual(status, 200)
            self.assertEqual(entry_for(logs, "policy_enforcement")["identity"], "anonymous_test")
            status, body = post(url, {"call_id": CALL, "incident_id": INC, "tool": "restart_service",
                                      "args": {"service": "payment-worker", "reason": "x",
                                               "incident_id": INC, "evidence_ref": "e"}}, None)
            self.assertEqual(status, 403)
            self.assertEqual(body["reason_code"], "tool_not_enabled")
        finally:
            server.shutdown()
            server.server_close()


class PolicyConfigTests(unittest.TestCase):
    def test_refuses_missing_default_short_and_equal_tokens(self) -> None:
        with self.assertRaises(ConfigError):
            load_policy({"WATCHTOWER_TOKEN_HARNESS": "lab-gateway-token",
                         "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY})
        with self.assertRaises(ConfigError):
            load_policy({"WATCHTOWER_TOKEN_HARNESS": "short",
                         "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY})
        with self.assertRaises(ConfigError):
            load_policy({"WATCHTOWER_TOKEN_HARNESS": POLICY,
                         "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY})
        with self.assertRaises(ConfigError):
            load_policy({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY})  # harness token missing
        with self.assertRaises(ConfigError):
            load_policy({"WATCHTOWER_TOKEN_HARNESS": HARNESS})  # outbound token missing

    def test_tool_policy_toggle_requires_test_mode(self) -> None:
        with self.assertRaises(ConfigError):
            load_policy({"WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY": "1",
                         "WATCHTOWER_TOKEN_HARNESS": HARNESS,
                         "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY})


if __name__ == "__main__":
    unittest.main()
