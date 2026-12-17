"""Integration: Policy -> MCP Gateway -> Tool Backend over real HTTP (WP5 read-only path).

Checks that allowed read-only calls reach the backend, that denied calls never
reach the gateway or the backend, and that Policy fails closed when the gateway
is unreachable. Uses ephemeral ports and a temp simulation state.
"""
import json
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from watchtower.mcp_gateway.gateway import create_server as create_gateway, load_config as load_gw
from watchtower.policy.server import create_server as create_policy, load_config as load_policy
from watchtower.simulation.service import SimulationState
from watchtower.tools.server import create_server as create_backend

CALLER = "policy-caller-token-0123456789"
GATEWAY = "gateway-token-abcdefgh01234567"
BACKEND = "backend-token-zyxwvuts98765432"
INC = "inc-chain1"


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


class PolicyChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.state = SimulationState(Path(cls._tmp.name) / "state.json")

        cls.backend = create_backend(BACKEND, cls.state, "127.0.0.1", 0)
        serve(cls.backend)
        backend_url = f"http://127.0.0.1:{cls.backend.server_address[1]}"

        cls.gateway = create_gateway(load_gw({"GATEWAY_TOKEN": GATEWAY, "BACKEND_TOKEN": BACKEND,
                                              "TOOL_BACKEND_URL": backend_url}), "127.0.0.1", 0)
        serve(cls.gateway)
        cls.gateway_url = f"http://127.0.0.1:{cls.gateway.server_address[1]}"

        cls.policy = create_policy(load_policy({"POLICY_CALLER_TOKEN": CALLER, "GATEWAY_TOKEN": GATEWAY,
                                                "GATEWAY_URL": cls.gateway_url}), "127.0.0.1", 0)
        serve(cls.policy)
        cls.policy_url = f"http://127.0.0.1:{cls.policy.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        for srv in (cls.policy, cls.gateway, cls.backend):
            srv.shutdown()
            srv.server_close()
        cls._tmp.cleanup()

    def call(self, body: dict, token: str | None = CALLER) -> tuple[int, dict]:
        return post(f"{self.policy_url}/tools/call", body, token)

    def setUp(self) -> None:
        self.state.reset()

    def test_allowed_read_only_calls_reach_backend(self) -> None:
        for tool, args in [
            ("query_logs", {"service": "payment-worker", "limit": 2}),
            ("run_diagnostic", {"service": "payment-worker", "check": "health_check"}),
            ("read_config", {"service": "payment-worker", "config_keys": ["PORT", "DB_PASSWORD"]}),
        ]:
            status, body = self.call({"incident_id": INC, "tool": tool, "args": args})
            self.assertEqual(status, 200, tool)
            self.assertTrue(body["ok"])
            self.assertEqual(body["decision"], "allow")
            self.assertEqual(body["reason_code"], "allowed_read_only")
            self.assertEqual(body["tool"], tool)

    def test_read_config_still_redacts_through_policy(self) -> None:
        _, body = self.call({"incident_id": INC, "tool": "read_config",
                             "args": {"service": "payment-worker", "config_keys": ["DB_PASSWORD"]}})
        self.assertEqual(body["result"]["redacted_keys"], ["DB_PASSWORD"])
        self.assertNotIn("Fake-Demo", json.dumps(body))

    def test_restart_denied_and_state_unchanged(self) -> None:
        self.state.break_service()
        before = self.state.get()
        status, body = self.call({"incident_id": INC, "tool": "restart_service",
                                  "args": {"service": "payment-worker", "reason": "x",
                                           "incident_id": INC, "evidence_ref": "e"}})
        self.assertEqual(status, 403)
        self.assertEqual(body["decision"], "deny")
        self.assertEqual(body["reason_code"], "tool_not_enabled")
        self.assertEqual(self.state.get(), before)

    def test_denied_calls_never_reach_gateway(self) -> None:
        # Gateway returns 403 not_allowed for unknown tools; if Policy had forwarded,
        # we would see that code instead of Policy's own deny.
        status, body = self.call({"incident_id": INC, "tool": "shell", "args": {"service": "payment-worker"}})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], "policy_denied")
        self.assertEqual(body["reason_code"], "unknown_tool")

    def test_wrong_service_denied_before_backend(self) -> None:
        status, body = self.call({"incident_id": INC, "tool": "query_logs",
                                  "args": {"service": "auth-worker"}})
        self.assertEqual(status, 403)
        self.assertEqual(body["reason_code"], "wrong_service")

    def test_missing_or_wrong_caller_token_is_unauthorized(self) -> None:
        body = {"incident_id": INC, "tool": "query_logs", "args": {"service": "payment-worker"}}
        self.assertEqual(self.call(body, None)[0], 401)
        self.assertEqual(self.call(body, GATEWAY)[0], 401)  # gateway token is not a caller token

    def test_caller_token_cannot_open_gateway_directly(self) -> None:
        # Harness holds the caller token only; it must not open the gateway route.
        status, _ = post(f"{self.gateway_url}/tools/call",
                         {"tool": "query_logs", "args": {"service": "payment-worker"}}, CALLER)
        self.assertEqual(status, 401)

    def test_fails_closed_when_gateway_unreachable(self) -> None:
        cfg = load_policy({"POLICY_CALLER_TOKEN": CALLER, "GATEWAY_TOKEN": GATEWAY,
                           "GATEWAY_URL": f"http://127.0.0.1:{closed_port()}"})
        server = create_policy(cfg, "127.0.0.1", 0)
        serve(server)
        try:
            status, body = post(f"http://127.0.0.1:{server.server_address[1]}/tools/call",
                                {"incident_id": INC, "tool": "query_logs",
                                 "args": {"service": "payment-worker"}}, CALLER)
            self.assertEqual(status, 503)
            self.assertEqual(body["error"]["code"], "gateway_unavailable")
            self.assertTrue(body["error"]["retryable"])
        finally:
            server.shutdown()
            server.server_close()


class PolicyConfigTests(unittest.TestCase):
    def test_refuses_defaults_short_and_equal_tokens(self) -> None:
        from watchtower.policy.server import ConfigError
        with self.assertRaises(ConfigError):
            load_policy({"POLICY_CALLER_TOKEN": "lab-gateway-token", "GATEWAY_TOKEN": GATEWAY})
        with self.assertRaises(ConfigError):
            load_policy({"POLICY_CALLER_TOKEN": "short", "GATEWAY_TOKEN": GATEWAY})
        with self.assertRaises(ConfigError):
            load_policy({"POLICY_CALLER_TOKEN": GATEWAY, "GATEWAY_TOKEN": GATEWAY})


if __name__ == "__main__":
    unittest.main()
