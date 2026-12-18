"""HTTP front for the Tool Backend. Only the MCP Gateway should call it.

POST /execute   Authorization: Bearer <token of identity mcp_gateway>   body: {"tool": ..., "args": {...}}
GET  /healthz   (no auth) liveness only

Configuration (environment):
  WATCHTOWER_TOKEN_MCP_GATEWAY   required (unless identity is disabled in isolated test mode).
                                 The only caller this backend accepts is mcp_gateway.
  WATCHTOWER_SCOPED_DISABLE_IDENTITY=1 + WATCHTOWER_TEST_MODE=isolated_synthetic
                                 test-only: anonymous test traffic, see identity_contract.md.
  TOOL_BACKEND_HOST              default 127.0.0.1
  TOOL_BACKEND_PORT              default 8092 (proposed; not yet agreed in the Compose topology)
"""
from __future__ import annotations

import json
import logging
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from watchtower.identity.registry import IdentityConfigError, Inbound, load_receiver_auth
from watchtower.identity.request_log import log_identity_check
from watchtower.common.http_body import BodyLengthError, parse_content_length
from watchtower.simulation.service import SimulationState

from .backend import execute

MAX_BODY_BYTES = 64 * 1024
SERVICE = "tool_backend"


class ConfigError(RuntimeError):
    pass


def load_config(env: dict | None = None) -> Inbound:
    env = os.environ if env is None else env
    try:
        inbound, _outbound = load_receiver_auth(SERVICE, env)  # tool_backend has no outbound token
    except IdentityConfigError as err:
        raise ConfigError(str(err)) from err
    return inbound


def make_handler(inbound: Inbound, state: SimulationState) -> type[BaseHTTPRequestHandler]:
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

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "component": "tool-backend"})
            return self._send(404, {"ok": False, "error": {"code": "not_found", "message": "not found", "retryable": False}})

        def do_POST(self) -> None:  # noqa: N802
            # Read the body before any early response. Replying without draining
            # the request makes the client see a reset (WinError 10053 on Windows).
            try:
                length = parse_content_length(self.headers, MAX_BODY_BYTES)
            except BodyLengthError as err:
                self.close_connection = True
                return self._send(400, {"ok": False, "tool": None,
                                        "error": {"code": "invalid_argument", "message": str(err), "retryable": False}})
            raw = self.rfile.read(length)
            if self.path != "/execute":
                return self._send(404, {"ok": False, "error": {"code": "not_found", "message": "not found", "retryable": False}})
            identity = inbound.identify(self.headers.get("Authorization"))
            log_identity_check(SERVICE, self.path, identity)
            if identity is None:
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


def create_server(inbound: Inbound, state: SimulationState, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(inbound, state))


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        inbound = load_config()
    except ConfigError as err:
        print(f"tool-backend: {err}", file=sys.stderr)
        return 2
    # Phase 5: intents left open by a crash become 'unknown'. Restart is still refused by TOOLS.
    from datetime import datetime, timezone

    from .ledger import DEFAULT_LEDGER, RestartLedger
    ledger_path = os.environ.get("TOOL_BACKEND_LEDGER", str(DEFAULT_LEDGER))
    marked = RestartLedger(ledger_path).recover(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    if marked:
        print(f"tool-backend: marked {marked} unfinished restart intent(s) as unknown", file=sys.stderr)
    host = os.environ.get("TOOL_BACKEND_HOST", "127.0.0.1")
    port = int(os.environ.get("TOOL_BACKEND_PORT", "8092"))
    state_file = os.environ.get("SIMULATION_STATE_FILE", "").strip()
    server = create_server(inbound, SimulationState(state_file) if state_file else SimulationState(), host, port)
    print(f"tool-backend listening on {host}:{port}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
