"""Integration: MCP Gateway -> Tool Backend over real HTTP on ephemeral ports.

Covers the four tools through the gateway, gateway authentication and
allowlisting, backend authentication, and backend unreachability. No
Policy Enforcement is involved (WP5).
"""
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from watchtower.mcp_gateway.gateway import create_server as create_gateway, load_config
from watchtower.simulation.service import SimulationState
from watchtower.tools.server import create_server as create_backend

GATEWAY_TOKEN = "gateway-test-token-0123456789"
BACKEND_TOKEN = "backend-test-token-9876543210"
RESTART_ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": "inc-1",
                "evidence_ref": "diag-1"}


def post(url: str, body: dict | bytes, token: str | None) -> tuple[int, dict]:
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


class GatewayBackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.state = SimulationState(Path(cls._tmp.name) / "state.json")
        cls.backend = create_backend(BACKEND_TOKEN, cls.state, "127.0.0.1", 0)
        cls.backend_url = f"http://127.0.0.1:{cls.backend.server_address[1]}"
        threading.Thread(target=cls.backend.serve_forever, daemon=True).start()

        cfg = load_config({"GATEWAY_TOKEN": GATEWAY_TOKEN, "BACKEND_TOKEN": BACKEND_TOKEN,
                           "TOOL_BACKEND_URL": cls.backend_url})
        cls.gateway = create_gateway(cfg, "127.0.0.1", 0)
        cls.gw_url = f"http://127.0.0.1:{cls.gateway.server_address[1]}"
        threading.Thread(target=cls.gateway.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.gateway.shutdown()
        cls.backend.shutdown()
        cls.gateway.server_close()
        cls.backend.server_close()
        cls._tmp.cleanup()

    def call(self, tool: str, args: dict, token: str | None = GATEWAY_TOKEN) -> tuple[int, dict]:
        return post(f"{self.gw_url}/tools/call", {"tool": tool, "args": args}, token)

    def setUp(self) -> None:
        self.state.reset()

    # --- happy path: four tools through the gateway ----------------------------
    def test_query_logs_through_gateway(self) -> None:
        status, body = self.call("query_logs", {"service": "payment-worker", "limit": 3})
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(body["tool"], "query_logs")
        self.assertEqual(body["result"]["returned_count"], 3)

    def test_run_diagnostic_reflects_shared_state(self) -> None:
        self.state.break_service()
        status, body = self.call("run_diagnostic", {"service": "payment-worker", "check": "health_check"})
        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["status"], "critical")

    def test_read_config_through_gateway_redacts(self) -> None:
        status, body = self.call("read_config", {"service": "payment-worker",
                                                 "config_keys": ["LOG_LEVEL", "DB_PASSWORD"]})
        self.assertEqual(status, 200)
        self.assertEqual(body["result"]["returned"], {"LOG_LEVEL": "info"})
        self.assertEqual(body["result"]["redacted_keys"], ["DB_PASSWORD"])

    def test_restart_service_through_gateway_is_disabled_stub(self) -> None:
        before = self.state.get()
        status, body = self.call("restart_service", RESTART_ARGS)
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], "tool_disabled")
        self.assertEqual(self.state.get(), before)

    # --- gateway authentication and allowlist ----------------------------------
    def test_missing_or_wrong_gateway_token_is_unauthorized(self) -> None:
        for token in (None, "wrong-token-but-long-enough-12345"):
            status, body = self.call("query_logs", {"service": "payment-worker"}, token)
            self.assertEqual(status, 401)
            self.assertEqual(body["error"]["code"], "unauthorized")

    def test_tool_outside_allowlist_is_denied_at_gateway(self) -> None:
        for tool in ("delete_everything", "shell", "QUERY_LOGS"):
            status, body = self.call(tool, {})
            self.assertEqual(status, 403, tool)
            self.assertEqual(body["error"]["code"], "not_allowed")

    def test_gateway_rejects_malformed_requests(self) -> None:
        status, body = post(f"{self.gw_url}/tools/call", b"not json", GATEWAY_TOKEN)
        self.assertEqual(status, 400)
        status, body = post(f"{self.gw_url}/tools/call", {"tool": "query_logs", "args": {}, "extra": 1}, GATEWAY_TOKEN)
        self.assertEqual(status, 400)
        status, body = post(f"{self.gw_url}/tools/call", {"tool": "query_logs", "args": []}, GATEWAY_TOKEN)
        self.assertEqual(status, 400)

    def test_backend_rejects_direct_calls_without_backend_token(self) -> None:
        status, body = post(f"{self.backend_url}/execute", {"tool": "query_logs", "args": {}}, GATEWAY_TOKEN)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "unauthorized")

    def test_gateway_token_cannot_reach_backend_as_caller(self) -> None:
        # The backend accepts only BACKEND_TOKEN. The caller-facing token is not enough.
        status, _ = post(f"{self.backend_url}/execute", {"tool": "query_logs",
                                                         "args": {"service": "payment-worker"}}, GATEWAY_TOKEN)
        self.assertEqual(status, 401)

    def test_unreachable_backend_returns_retryable_error(self) -> None:
        import socket
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]  # bound then released: nothing listens here
        cfg = load_config({"GATEWAY_TOKEN": GATEWAY_TOKEN, "BACKEND_TOKEN": BACKEND_TOKEN,
                           "TOOL_BACKEND_URL": f"http://127.0.0.1:{closed_port}"})
        server = create_gateway(cfg, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            status, body = post(f"http://127.0.0.1:{server.server_address[1]}/tools/call",
                                {"tool": "query_logs", "args": {"service": "payment-worker"}}, GATEWAY_TOKEN)
            self.assertEqual(status, 503)
            self.assertEqual(body["error"]["code"], "backend_unavailable")
            self.assertTrue(body["error"]["retryable"])
        finally:
            server.shutdown()
            server.server_close()


class ConfigTests(unittest.TestCase):
    def test_refuses_public_default_or_short_tokens(self) -> None:
        from watchtower.mcp_gateway.gateway import ConfigError
        with self.assertRaises(ConfigError):
            load_config({"GATEWAY_TOKEN": "lab-gateway-token", "BACKEND_TOKEN": BACKEND_TOKEN})
        with self.assertRaises(ConfigError):
            load_config({"GATEWAY_TOKEN": "short", "BACKEND_TOKEN": BACKEND_TOKEN})
        with self.assertRaises(ConfigError):
            load_config({"BACKEND_TOKEN": BACKEND_TOKEN})

    def test_gateway_and_backend_tokens_must_differ(self) -> None:
        from watchtower.mcp_gateway.gateway import ConfigError
        with self.assertRaises(ConfigError):
            load_config({"GATEWAY_TOKEN": GATEWAY_TOKEN, "BACKEND_TOKEN": GATEWAY_TOKEN})


if __name__ == "__main__":
    unittest.main()
