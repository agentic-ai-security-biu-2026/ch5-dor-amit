"""Watchtower MCP Gateway: the only route from the agent side to the Tool Backend.

Runs as its own process, separate from the Tool Backend and from Policy
Enforcement. It keeps the lab stub's request shape (POST /tools/call with a
bearer token and {tool, args}) so the lab client code stays compatible.

What it does (WP2):
  - authenticates the caller with GATEWAY_TOKEN (constant-time compare);
  - allows exactly the four Watchtower tool names (hard-coded, fail closed);
  - forwards allowed calls to the Tool Backend with its own BACKEND_TOKEN;
  - passes the backend envelope back unchanged.

What it does NOT do (yet):
  - No policy decisions. Layer 3 Policy Enforcement (WP5) is not in the path.
  - No caller identity beyond one shared bearer token. Layer 1 is WP6.
  - It does not use the lab stub (../lab/mcp-gateway-stub). That stub only echoes.
    It never calls a backend, so it cannot front the Tool Backend.

Environment:
  GATEWAY_TOKEN       required; caller-facing bearer token (min 16 chars, not a public default).
  BACKEND_TOKEN       required; token for the Tool Backend. Must differ from GATEWAY_TOKEN.
  TOOL_BACKEND_URL    default http://127.0.0.1:8092
  MCP_GATEWAY_HOST    default 127.0.0.1
  MCP_GATEWAY_PORT    default 8091 (proposed; the lab stub already uses 8090)
"""
from __future__ import annotations

import hmac
import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_TOOLS = frozenset({"query_logs", "run_diagnostic", "read_config", "restart_service"})
MAX_BODY_BYTES = 64 * 1024
BACKEND_TIMEOUT_SECONDS = 10
PUBLIC_DEFAULT_TOKENS = frozenset({"lab-gateway-token", "changeme", ""})


class ConfigError(RuntimeError):
    pass


def _error(code: str, message: str, retryable: bool, tool: str | None = None) -> dict:
    return {"ok": False, "tool": tool, "error": {"code": code, "message": message, "retryable": retryable}}


ERROR_STATUS = {
    "invalid_argument": 400,
    "unknown_tool": 404,
    "not_allowed": 403,
    "unauthorized": 401,
    "backend_unavailable": 503,
    "internal_error": 500,
}


def load_config(env: dict | None = None) -> dict:
    env = os.environ if env is None else env
    gateway_token = env.get("GATEWAY_TOKEN", "")
    backend_token = env.get("BACKEND_TOKEN", "")
    for name, token in (("GATEWAY_TOKEN", gateway_token), ("BACKEND_TOKEN", backend_token)):
        if token in PUBLIC_DEFAULT_TOKENS or len(token) < 16:
            raise ConfigError(f"{name} is missing, too short (min 16 chars), or a public default.")
    if gateway_token == backend_token:
        raise ConfigError("GATEWAY_TOKEN and BACKEND_TOKEN must differ.")
    return {
        "gateway_token": gateway_token,
        "backend_token": backend_token,
        "backend_url": env.get("TOOL_BACKEND_URL", "http://127.0.0.1:8092").rstrip("/"),
        "host": env.get("MCP_GATEWAY_HOST", "127.0.0.1"),
        "port": int(env.get("MCP_GATEWAY_PORT", "8091")),
    }


def forward_to_backend(config: dict, tool: str, args: dict) -> tuple[int, dict]:
    """Send one call to the Tool Backend. Returns (http_status, envelope)."""
    body = json.dumps({"tool": tool, "args": args}).encode()
    req = urllib.request.Request(
        f"{config['backend_url']}/execute",
        data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {config['backend_token']}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=BACKEND_TIMEOUT_SECONDS) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        try:
            envelope = json.loads(err.read().decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return 502, _error("internal_error", "backend returned a non-JSON error", False, tool)
        if err.code == 401:
            # Gateway->backend credential problem. Do not forward it as the caller's auth error.
            return 500, _error("internal_error", "gateway could not authenticate to the tool backend", False, tool)
        return err.code, envelope
    except (urllib.error.URLError, TimeoutError, OSError):
        return 503, _error("backend_unavailable", "tool backend is unreachable", True, tool)


def make_handler(config: dict) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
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
            return hmac.compare_digest(header.encode(), f"Bearer {config['gateway_token']}".encode())

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "component": "mcp-gateway",
                                        "allowed_tools": sorted(ALLOWED_TOOLS)})
            return self._send(404, _error("invalid_argument", "not found", False))

        def do_POST(self) -> None:  # noqa: N802
            # Read the body before any early response (see tools/server.py for why).
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > MAX_BODY_BYTES:
                self.close_connection = True
                return self._send(400, _error("invalid_argument", "body too large", False))
            raw = self.rfile.read(length)
            if self.path != "/tools/call":
                return self._send(404, _error("invalid_argument", "not found", False))
            if not self._authorized():
                return self._send(401, _error("unauthorized", "unauthorized", False))
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self._send(400, _error("invalid_argument", "body must be JSON", False))
            if not isinstance(payload, dict) or set(payload) - {"tool", "args"}:
                return self._send(400, _error("invalid_argument", "request must be {tool, args}", False))
            tool = payload.get("tool")
            if not isinstance(tool, str) or tool not in ALLOWED_TOOLS:
                return self._send(403, _error("not_allowed", "tool is not on the gateway allowlist", False,
                                              tool if isinstance(tool, str) else None))
            args = payload.get("args", {})
            if not isinstance(args, dict):
                return self._send(400, _error("invalid_argument", "args must be an object", False, tool))
            status, envelope = forward_to_backend(config, tool, args)
            return self._send(status, envelope)

    return Handler


def create_server(config: dict, host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(
        (host if host is not None else config["host"], config["port"] if port is None else port),
        make_handler(config),
    )


def main() -> int:
    try:
        config = load_config()
    except ConfigError as err:
        print(f"mcp-gateway: {err}", file=sys.stderr)
        return 2
    server = create_server(config)
    print(f"mcp-gateway listening on {config['host']}:{config['port']}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
