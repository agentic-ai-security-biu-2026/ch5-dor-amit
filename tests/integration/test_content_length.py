"""Integration: Content-Length is validated before the body is read, on all three HTTP servers.

Raw sockets send malformed headers. A correct server answers 400 promptly and closes. A hang
(read(-1) or a short body) or a dropped connection with no response is a failure.
"""
import secrets
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from watchtower.common.http_body import BodyLengthError, parse_content_length
from watchtower.mcp_gateway.gateway import create_server as create_gateway, load_config as load_gw
from watchtower.policy.server import create_server as create_policy, load_config as load_policy
from watchtower.simulation.service import SimulationState
from watchtower.tools.server import create_server as create_backend, load_config as load_backend

MCP = secrets.token_hex(32)
BACKEND = secrets.token_hex(32)  # tool_backend's own identity token
POLICY = secrets.token_hex(32)
HARNESS = secrets.token_hex(32)


class Headers:
    """Minimal stand-in for http.server headers, with get_all()."""

    def __init__(self, *pairs):
        self._pairs = pairs

    def get_all(self, name):
        values = [v for k, v in self._pairs if k.lower() == name.lower()]
        return values or None


class ParseContentLengthUnitTests(unittest.TestCase):
    def test_accepts_missing_and_plain_digits_within_limit(self) -> None:
        self.assertEqual(parse_content_length(Headers(), 100), 0)
        self.assertEqual(parse_content_length(Headers(("Content-Length", "2")), 100), 2)
        self.assertEqual(parse_content_length(Headers(("Content-Length", "100")), 100), 100)

    def test_rejects_negative_signed_empty_non_numeric_and_repeated(self) -> None:
        bad = [
            [("Content-Length", "-1")],
            [("Content-Length", "+5")],
            [("Content-Length", "")],
            [("Content-Length", "abc")],
            [("Content-Length", "1.5")],
            [("Content-Length", "5 5")],
            [("Content-Length", "5"), ("Content-Length", "5")],
            [("Content-Length", "99999999999999999999")],
        ]
        for pairs in bad:
            with self.subTest(pairs=pairs):
                with self.assertRaises(BodyLengthError):
                    parse_content_length(Headers(*pairs), 100)

    def test_oversized_is_flagged_as_too_large(self) -> None:
        with self.assertRaises(BodyLengthError) as ctx:
            parse_content_length(Headers(("Content-Length", "101")), 100)
        self.assertTrue(ctx.exception.too_large)


def raw_post(port: int, length_line: str, body: bytes = b"{}", auth: str | None = None) -> tuple[str, bytes]:
    """Send one request. Returns (status line or 'NO RESPONSE', body bytes after headers)."""
    headers = f"POST {PATH[port]} HTTP/1.1\r\nHost: test\r\n{length_line}\r\n"
    if auth:
        headers += f"Authorization: Bearer {auth}\r\n"
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
    try:
        s.sendall(headers.encode("latin-1") + b"\r\n" + body)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except (socket.timeout, ConnectionError):
        return "NO RESPONSE", b""
    finally:
        s.close()
    if not data:
        return "NO RESPONSE", b""
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.split(b"\r\n")[0].decode("latin-1"), rest


PATH: dict[int, str] = {}
BAD_LENGTHS = ["Content-Length: -1", "Content-Length: abc", "Content-Length: +5",
               "Content-Length: ", "Content-Length: 99999999999",
               "Content-Length: 2\r\nContent-Length: 2"]


class ServersRejectBadLengthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        state = SimulationState(Path(cls._tmp.name) / "state.json")
        cls.backend = create_backend(load_backend({"WATCHTOWER_TOKEN_MCP_GATEWAY": MCP, "WATCHTOWER_TOKEN_TOOL_BACKEND": BACKEND}), state, "127.0.0.1", 0)
        cls.gateway = create_gateway(load_gw({"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                                              "WATCHTOWER_TOKEN_MCP_GATEWAY": MCP,
                                              "TOOL_BACKEND_URL": f"http://127.0.0.1:{cls.backend.server_address[1]}"}),
                                     "127.0.0.1", 0)
        cls.policy = create_policy(load_policy({"WATCHTOWER_TOKEN_HARNESS": HARNESS,
                                                "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": POLICY,
                                                "GATEWAY_URL": f"http://127.0.0.1:{cls.gateway.server_address[1]}"}),
                                   "127.0.0.1", 0)
        cls.servers = {
            "tool_backend": (cls.backend, "/execute", MCP),
            "mcp_gateway": (cls.gateway, "/tools/call", POLICY),
            "policy": (cls.policy, "/tools/call", HARNESS),
        }
        for srv, _, _ in cls.servers.values():
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        for name, (srv, path, _) in cls.servers.items():
            PATH[srv.server_address[1]] = path

    @classmethod
    def tearDownClass(cls) -> None:
        for srv, _, _ in cls.servers.values():
            srv.shutdown()
            srv.server_close()
        cls._tmp.cleanup()

    def test_every_bad_content_length_gets_a_prompt_400(self) -> None:
        for name, (srv, _, token) in self.servers.items():
            for line in BAD_LENGTHS:
                with self.subTest(server=name, header=line):
                    status, _ = raw_post(srv.server_address[1], line, auth=token)
                    self.assertIn(" 400 ", status)

    def test_valid_request_still_reaches_the_handler(self) -> None:
        # Control: a correct length with a body that is rejected for other reasons, not for framing.
        srv, _, token = self.servers["policy"]
        status, body = raw_post(srv.server_address[1], "Content-Length: 2", body=b"{}", auth=token)
        self.assertIn(" 403 ", status)  # Policy's own deny for a malformed request: a handler response
        self.assertNotEqual(status, "NO RESPONSE")


if __name__ == "__main__":
    unittest.main()
