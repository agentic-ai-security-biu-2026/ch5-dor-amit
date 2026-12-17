"""Policy Enforcement service: the only holder of the MCP Gateway token (Layer 3, WP5).

POST /tools/call   Authorization: Bearer <token of identity harness>
                   body: {"incident_id": ..., "tool": ..., "args": {...}}
GET  /healthz      liveness only

Flow: authenticate caller (identity harness) -> decide() -> on allow, forward {tool, args}
to MCP Gateway with the policy_enforcement identity token and return its envelope; on deny,
return 403 and never contact the gateway. If the gateway is unreachable, fail closed (503).

Environment:
  WATCHTOWER_TOKEN_HARNESS              required; inbound caller token (identity harness)
  WATCHTOWER_TOKEN_POLICY_ENFORCEMENT   required; outbound token to MCP Gateway
  WATCHTOWER_SCOPED_DISABLE_IDENTITY=1 + WATCHTOWER_TEST_MODE=isolated_synthetic
                                        test-only: anonymous test traffic, see identity_contract.md
  GATEWAY_URL         default http://127.0.0.1:8091 (proposed; not yet agreed)
  POLICY_HOST         default 127.0.0.1
  POLICY_PORT         default 8093 (proposed; not yet agreed)
"""
from __future__ import annotations

import json
import logging
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from watchtower.identity.registry import IdentityConfigError, load_receiver_auth
from watchtower.identity.request_log import log_identity_check

from .engine import decide

MAX_BODY_BYTES = 64 * 1024
GATEWAY_TIMEOUT_SECONDS = 10
SERVICE = "policy_enforcement"


class ConfigError(RuntimeError):
    pass


def _envelope(tool, code: str, message: str, retryable: bool, decision: str | None = None,
              reason: str | None = None) -> dict:
    body = {"ok": False, "tool": tool, "error": {"code": code, "message": message, "retryable": retryable}}
    if decision is not None:
        body["decision"] = decision
        body["reason_code"] = reason
    return body


def load_config(env: dict | None = None) -> dict:
    env = os.environ if env is None else env
    try:
        inbound, outbound_token = load_receiver_auth(SERVICE, env)
    except IdentityConfigError as err:
        raise ConfigError(str(err)) from err
    return {
        "inbound": inbound,
        "outbound_token": outbound_token,
        "gateway_url": env.get("GATEWAY_URL", "http://127.0.0.1:8091").rstrip("/"),
        "host": env.get("POLICY_HOST", "127.0.0.1"),
        "port": int(env.get("POLICY_PORT", "8093")),
    }


def forward_to_gateway(config: dict, tool: str, args: dict) -> tuple[int, dict]:
    body = json.dumps({"tool": tool, "args": args}).encode()
    req = urllib.request.Request(
        f"{config['gateway_url']}/tools/call",
        data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {config['outbound_token']}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=GATEWAY_TIMEOUT_SECONDS) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        try:
            envelope = json.loads(err.read().decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return 502, _envelope(tool, "internal_error", "gateway returned a non-JSON error", False)
        if err.code == 401:
            # Policy->gateway credential problem; never expose it as a caller auth error.
            return 500, _envelope(tool, "internal_error", "policy could not authenticate to the gateway", False)
        return err.code, envelope
    except (urllib.error.URLError, TimeoutError, OSError):
        return 503, _envelope(tool, "gateway_unavailable", "MCP gateway is unreachable; no tool ran", True)


def make_handler(config: dict) -> type[BaseHTTPRequestHandler]:
    inbound = config["inbound"]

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

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "component": "policy-enforcement"})
            return self._send(404, _envelope(None, "invalid_request", "not found", False))

        def do_POST(self) -> None:  # noqa: N802
            # Read the body before any early response (see tools/server.py).
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > MAX_BODY_BYTES:
                self.close_connection = True
                return self._send(400, _envelope(None, "invalid_request", "body too large", False))
            raw = self.rfile.read(length)
            if self.path != "/tools/call":
                return self._send(404, _envelope(None, "invalid_request", "not found", False))
            identity = inbound.identify(self.headers.get("Authorization"))
            log_identity_check(SERVICE, self.path, identity)
            if identity is None:
                return self._send(401, _envelope(None, "unauthorized", "unauthorized", False))
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self._send(400, _envelope(None, "invalid_request", "body must be JSON", False,
                                                 "deny", "invalid_request"))

            verdict = decide(payload)
            if not verdict.allowed:
                return self._send(403, _envelope(verdict.tool, "policy_denied", verdict.message, False,
                                                 verdict.decision, verdict.reason_code))

            status, envelope = forward_to_gateway(config, payload["tool"], payload["args"])
            if isinstance(envelope, dict):
                envelope["decision"] = verdict.decision
                envelope["reason_code"] = verdict.reason_code
            return self._send(status, envelope)

    return Handler


def create_server(config: dict, host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(
        (host if host is not None else config["host"], config["port"] if port is None else port),
        make_handler(config),
    )


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        config = load_config()
    except ConfigError as err:
        print(f"policy: {err}", file=sys.stderr)
        return 2
    server = create_server(config)
    print(f"policy-enforcement listening on {config['host']}:{config['port']}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
