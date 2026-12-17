"""HTTP front for the Tool Backend. Only the MCP Gateway should call it.

POST /execute   Authorization: Bearer <BACKEND_TOKEN>   body: {"tool": ..., "args": {...}}
GET  /healthz   (no auth) liveness only

Configuration (environment):
  BACKEND_TOKEN       required; the server refuses to start without a non-default token.
  TOOL_BACKEND_HOST   default 127.0.0.1
  TOOL_BACKEND_PORT   default 8092 (proposed; not yet agreed in the Compose topology)
"""
from __future__ import annotations

import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from watchtower.simulation.service import SimulationState

from .backend import execute

MAX_BODY_BYTES = 64 * 1024
PUBLIC_DEFAULT_TOKENS = frozenset({"lab-gateway-token", "changeme", ""})


class ConfigError(RuntimeError):
    pass


def load_token(env: dict | None = None) -> str:
    env = os.environ if env is None else env
    token = env.get("BACKEND_TOKEN", "")
    if token in PUBLIC_DEFAULT_TOKENS or len(token) < 16:
        raise ConfigError(
            "BACKEND_TOKEN is missing, too short (min 16 chars), or a public default. "
            "Set a unique secret in .env; never commit it."
        )
    return token


def make_handler(token: str, state: SimulationState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:  # keep test output quiet
            return

        def _send(self, status: int, body: dict) -> None:
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            header = self.headers.get("Authorization", "")
            expected = f"Bearer {token}"
            return hmac.compare_digest(header.encode(), expected.encode())

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "component": "tool-backend"})
            return self._send(404, {"ok": False, "error": {"code": "not_found", "message": "not found", "retryable": False}})

        def do_POST(self) -> None:  # noqa: N802
            # Read the body before any early response. Replying without draining
            # the request makes the client see a reset (WinError 10053 on Windows).
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > MAX_BODY_BYTES:
                self.close_connection = True
                return self._send(400, {"ok": False, "tool": None,
                                        "error": {"code": "invalid_argument", "message": "body too large", "retryable": False}})
            raw = self.rfile.read(length)
            if self.path != "/execute":
                return self._send(404, {"ok": False, "error": {"code": "not_found", "message": "not found", "retryable": False}})
            if not self._authorized():
                return self._send(401, {"ok": False, "tool": None,
                                        "error": {"code": "unauthorized", "message": "unauthorized", "retryable": False}})
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self._send(400, {"ok": False, "tool": None,
                                        "error": {"code": "invalid_argument", "message": "body must be JSON", "retryable": False}})
            status, body = execute(payload, state)
            return self._send(status, body)

    return Handler


def create_server(token: str, state: SimulationState, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(token, state))


def main() -> int:
    try:
        token = load_token()
    except ConfigError as err:
        print(f"tool-backend: {err}", file=sys.stderr)
        return 2
    host = os.environ.get("TOOL_BACKEND_HOST", "127.0.0.1")
    port = int(os.environ.get("TOOL_BACKEND_PORT", "8092"))
    server = create_server(token, SimulationState(), host, port)
    print(f"tool-backend listening on {host}:{port}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
