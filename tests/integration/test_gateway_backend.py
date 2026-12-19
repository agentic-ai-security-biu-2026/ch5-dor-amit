"""Integration: MCP Gateway -> Tool Backend over real HTTP on ephemeral ports.

Covers the four tools through the gateway, per-identity authentication (WP6),
allowlisting, backend unreachability, and identity-disabled test mode. No
Policy Enforcement is involved (WP5).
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

from watchtower.common.correlation import CALL_ID_HEADER, INCIDENT_ID_HEADER
from watchtower.mcp_gateway.gateway import ConfigError, create_server as create_gateway, load_config
from watchtower.simulation.service import SimulationState
from watchtower.tools.server import create_server as create_backend, load_config as load_backend

POLICY_TOKEN = secrets.token_hex(32)  # identity policy_enforcement -> calls the gateway
MCP_TOKEN = secrets.token_hex(32)     # identity mcp_gateway -> calls the backend
BACKEND_TOKEN = secrets.token_hex(32)  # identity tool_backend -> outbound (Audit), Phase 1
RESTART_ARGS = {"service": "payment-worker", "reason": "outage", "incident_id": "inc-1",
                "evidence_ref": "diag-1"}
IDENTITY_LOGGER = "watchtower.identity.requests"


def post(url: str, body: dict | bytes, token: str | None) -> tuple[int, dict]:
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    headers = {
        "Content-Type": "application/json",
        CALL_ID_HEADER: "call-gw-test",
        INCIDENT_ID_HEADER: "inc-" + "a" * 12,
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def serve(server) -> None:
    threading.Thread(target=server.serve_forever, daemon=True).start()


def entries(logs) -> list[dict]:
    return [json.loads(record.getMessage()) for record in logs.records]


def entry_for(logs, service: str) -> dict:
    matches = [e for e in entries(logs) if e["service"] == service]
    if len(matches) != 1:
        raise AssertionError(f"expected one identity log for {service}, got {matches}")
    return matches[0]


class GatewayBackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.state = SimulationState(Path(cls._tmp.name) / "state.json")
        backend_env = {"WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN, "WATCHTOWER_TOKEN_TOOL_BACKEND": BACKEND_TOKEN}
        cls.backend = create_backend(load_backend(backend_env), cls.state, "127.0.0.1", 0)
        cls.backend_url = f"http://127.0.0.1:{cls.backend.server_address[1]}"
        serve(cls.backend)

        cfg = load_config({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
                           "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN,
                           "TOOL_BACKEND_URL": cls.backend_url})
        cls.gateway = create_gateway(cfg, "127.0.0.1", 0)
        cls.gw_url = f"http://127.0.0.1:{cls.gateway.server_address[1]}"
        serve(cls.gateway)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.gateway.shutdown()
        cls.backend.shutdown()
        cls.gateway.server_close()
        cls.backend.server_close()
        cls._tmp.cleanup()

    def call(self, tool: str, args: dict, token: str | None = POLICY_TOKEN) -> tuple[int, dict]:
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

    # --- per-identity attribution (WP6) -----------------------------------------
    def test_valid_policy_token_is_attributed_to_policy_enforcement(self) -> None:
        with self.assertLogs(IDENTITY_LOGGER, level="INFO") as logs:
            status, _ = self.call("query_logs", {"service": "payment-worker", "limit": 1})
        self.assertEqual(status, 200)
        gateway_entry = entry_for(logs, "mcp_gateway")
        self.assertEqual(gateway_entry["identity"], "policy_enforcement")
        self.assertEqual(gateway_entry["outcome"], "accepted")

    def test_backend_sees_mcp_gateway_identity_not_the_caller(self) -> None:
        with self.assertLogs(IDENTITY_LOGGER, level="INFO") as logs:
            self.call("query_logs", {"service": "payment-worker", "limit": 1})
        self.assertEqual(entry_for(logs, "tool_backend")["identity"], "mcp_gateway")

    # --- per-identity rejection -------------------------------------------------
    def test_missing_unknown_or_wrong_identity_token_is_unauthorized(self) -> None:
        for token in (None, "wrong-token-but-long-enough-12345", MCP_TOKEN):
            status, body = self.call("query_logs", {"service": "payment-worker"}, token)
            self.assertEqual(status, 401, token)
            self.assertEqual(body["error"]["code"], "unauthorized")

    def test_backend_rejects_callers_that_are_not_mcp_gateway(self) -> None:
        for token in (None, POLICY_TOKEN, "f" * 64):
            status, body = post(f"{self.backend_url}/execute", {"tool": "query_logs", "args": {}}, token)
            self.assertEqual(status, 401, token)
            self.assertEqual(body["error"]["code"], "unauthorized")

    def test_backend_rejection_is_logged_without_identity(self) -> None:
        with self.assertLogs(IDENTITY_LOGGER, level="INFO") as logs:
            post(f"{self.backend_url}/execute", {"tool": "query_logs", "args": {}}, POLICY_TOKEN)
        entry = json.loads(logs.records[-1].getMessage())
        self.assertEqual(entry["outcome"], "rejected")
        self.assertIsNone(entry["identity"])

    def test_tool_outside_allowlist_is_denied_at_gateway(self) -> None:
        for tool in ("delete_everything", "shell", "QUERY_LOGS"):
            status, body = self.call(tool, {})
            self.assertEqual(status, 403, tool)
            self.assertEqual(body["error"]["code"], "not_allowed")

    def test_gateway_rejects_malformed_requests(self) -> None:
        status, body = post(f"{self.gw_url}/tools/call", b"not json", POLICY_TOKEN)
        self.assertEqual(status, 400)
        status, body = post(f"{self.gw_url}/tools/call", {"tool": "query_logs", "args": {}, "extra": 1}, POLICY_TOKEN)
        self.assertEqual(status, 400)
        status, body = post(f"{self.gw_url}/tools/call", {"tool": "query_logs", "args": []}, POLICY_TOKEN)
        self.assertEqual(status, 400)

    def test_unreachable_backend_returns_retryable_error(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]  # bound then released: nothing listens here
        cfg = load_config({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
                           "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN,
                           "TOOL_BACKEND_URL": f"http://127.0.0.1:{closed_port}"})
        server = create_gateway(cfg, "127.0.0.1", 0)
        serve(server)
        try:
            status, body = post(f"http://127.0.0.1:{server.server_address[1]}/tools/call",
                                {"tool": "query_logs", "args": {"service": "payment-worker"}}, POLICY_TOKEN)
            self.assertEqual(status, 503)
            self.assertEqual(body["error"]["code"], "backend_unavailable")
            self.assertTrue(body["error"]["retryable"])
        finally:
            server.shutdown()
            server.server_close()

    # --- identity-disabled test mode (Rev 6) ------------------------------------
    def test_identity_disabled_accepts_anonymous_traffic_and_logs_it(self) -> None:
        env = {"WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1", "WATCHTOWER_TEST_MODE": "isolated_synthetic",
               "WATCHTOWER_TOKEN_TOOL_BACKEND": BACKEND_TOKEN}
        backend = create_backend(load_backend(env), self.state, "127.0.0.1", 0)
        serve(backend)
        try:
            cfg = load_config({"WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
                               "WATCHTOWER_TEST_MODE": "isolated_synthetic",
                               "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN,
                               "TOOL_BACKEND_URL": f"http://127.0.0.1:{backend.server_address[1]}"})
            gateway = create_gateway(cfg, "127.0.0.1", 0)
            serve(gateway)
            try:
                url = f"http://127.0.0.1:{gateway.server_address[1]}/tools/call"
                with self.assertLogs(IDENTITY_LOGGER, level="INFO") as logs:
                    status, body = post(url, {"tool": "query_logs", "args": {"service": "payment-worker", "limit": 1}}, None)
                self.assertEqual(status, 200)
                self.assertEqual(entry_for(logs, "mcp_gateway")["identity"], "anonymous_test")
                # The backend is identity-disabled too in this test, so it also logs anonymous_test.
                self.assertEqual(entry_for(logs, "tool_backend")["identity"], "anonymous_test")
                # Other layers still apply: the allowlist still denies unknown tools.
                status, body = post(url, {"tool": "shell", "args": {}}, None)
                self.assertEqual(status, 403)
                self.assertEqual(body["error"]["code"], "not_allowed")
            finally:
                gateway.shutdown()
                gateway.server_close()
        finally:
            backend.shutdown()
            backend.server_close()


class ConfigTests(unittest.TestCase):
    def test_refuses_missing_public_default_or_short_tokens(self) -> None:
        with self.assertRaises(ConfigError):
            load_config({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": "lab-gateway-token",
                         "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN})
        with self.assertRaises(ConfigError):
            load_config({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": "a" * 63,
                         "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN})
        with self.assertRaises(ConfigError):
            load_config({"WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN})  # inbound token missing
        with self.assertRaises(ConfigError):
            load_config({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN})  # outbound token missing

    def test_identity_tokens_must_be_pairwise_distinct(self) -> None:
        with self.assertRaises(ConfigError):
            load_config({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
                         "WATCHTOWER_TOKEN_MCP_GATEWAY": POLICY_TOKEN})

    def test_refuses_raw_disable_layers_key_even_when_empty(self) -> None:
        with self.assertRaises(ConfigError):
            load_config({"DISABLE_LAYERS": "", "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
                         "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN})

    def test_refuses_tool_policy_toggle_on_gateway(self) -> None:
        with self.assertRaises(ConfigError):  # out of scope for mcp_gateway
            load_config({"WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY": "1",
                         "WATCHTOWER_TEST_MODE": "isolated_synthetic",
                         "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY_TOKEN,
                         "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN})

    def test_identity_disable_requires_test_mode(self) -> None:
        with self.assertRaises(ConfigError):
            load_config({"WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
                         "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP_TOKEN})


if __name__ == "__main__":
    unittest.main()
