"""Approval Interface HTTP service (Owner B, Human Approval).

Routes (Authorization: Bearer <token>):
  POST /approvals                  identity oncall_engineer          record an approve/deny decision
  POST /approvals/<id>/check       identity policy_enforcement       read-only validity check
  POST /approvals/<id>/consume     identity policy_enforcement       one-time consume (needs Audit ACK)
  GET  /healthz                    no auth, liveness only

Identity: a missing or unknown token gets 401. A valid identity that is not allowed on
a route gets 403, so the anonymous_test identity from identity-disabled test mode can
never create or consume an approval.

This service does not enable restart_service. Policy does not call it yet.

Environment:
  WATCHTOWER_TOKEN_ONCALL_ENGINEER      required (inbound, on-call decisions)
  WATCHTOWER_TOKEN_POLICY_ENFORCEMENT   required (inbound, policy checks and consume)
  WATCHTOWER_TOKEN_APPROVAL_INTERFACE   required (outbound, to the Audit Service)
  WATCHTOWER_SCOPED_DISABLE_IDENTITY=1 + WATCHTOWER_TEST_MODE=isolated_synthetic
                                        test-only: anonymous traffic, see identity_contract.md
  APPROVAL_AUDIT_URL       https:// base URL of the Audit Service (http:// only on loopback in isolated test mode)
  APPROVAL_AUDIT_CA_FILE   optional CA bundle for the Audit Service certificate
  APPROVAL_AUDIT_URL unset or empty -> no Audit Service: every create and consume fails closed
                     (503 audit_ack_missing). Set it to the Audit Service base URL to use it.
  APPROVAL_HOST      default 127.0.0.1
  APPROVAL_PORT      default 8094
  APPROVAL_DB        default watchtower/approval/runtime/approvals.sqlite3

The fake Audit verifier is test-only (tests/support/fake_audit.py). This loader never selects it.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from watchtower.identity.registry import IdentityConfigError, Inbound, load_receiver_auth
from watchtower.identity.request_log import log_identity_check

from .audit_client import AuditClient
from .service import ApprovalService, NoAuditService
from .store import ApprovalStore

SERVICE = "approval_interface"
MAX_BODY_BYTES = 64 * 1024
DEFAULT_DB = Path(__file__).resolve().parent / "runtime" / "approvals.sqlite3"
CONSUME_PATH = re.compile(r"^/approvals/(apr-[0-9a-f]{32})/(check|consume)$")
ROUTE_ALLOWED = {
    "create": frozenset({"oncall_engineer"}),
    "check": frozenset({"policy_enforcement"}),
    "consume": frozenset({"policy_enforcement"}),
}


class ConfigError(RuntimeError):
    pass


def load_config(env: dict | None = None) -> dict:
    env = os.environ if env is None else env
    try:
        inbound, outbound_token = load_receiver_auth(SERVICE, env)
    except IdentityConfigError as err:
        raise ConfigError(str(err)) from err
    audit_url = (env.get("APPROVAL_AUDIT_URL") or "").strip()
    if audit_url:
        # Plain http:// is a test-only exception: loopback address in an isolated synthetic run.
        plain_ok = (env.get("WATCHTOWER_TEST_MODE") == "isolated_synthetic"
                    and urlsplit(audit_url).hostname in ("127.0.0.1", "localhost"))
        try:
            audit = AuditClient(audit_url, outbound_token,
                                ca_file=(env.get("APPROVAL_AUDIT_CA_FILE") or "").strip() or None,
                                allow_plain_http=plain_ok)
        except ValueError as err:
            raise ConfigError(str(err)) from err
    else:
        audit = NoAuditService()  # fail closed: no Audit Service configured
    return {
        "inbound": inbound,
        "audit": audit,
        "host": env.get("APPROVAL_HOST", "127.0.0.1"),
        "port": int(env.get("APPROVAL_PORT", "8094")),
        "db_path": Path(env.get("APPROVAL_DB", DEFAULT_DB)),
    }


def make_handler(inbound: Inbound, service: ApprovalService) -> type[BaseHTTPRequestHandler]:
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

        def _deny(self, status: int, code: str, message: str) -> None:
            self._send(status, {"ok": False, "decision": "deny", "reason_code": code,
                                "error": {"code": code, "message": message, "retryable": False}})

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                return self._send(200, {"ok": True, "component": "approval-interface"})
            return self._deny(404, "invalid_request", "not found")

        def do_POST(self) -> None:  # noqa: N802
            # Read the body before any early response (see tools/server.py).
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > MAX_BODY_BYTES:
                self.close_connection = True
                return self._deny(400, "invalid_request", "body too large")
            raw = self.rfile.read(length)

            if self.path == "/approvals":
                route = "create"
                approval_id = None
            else:
                match = CONSUME_PATH.match(self.path)
                if match is None:
                    return self._deny(404, "invalid_request", "not found")
                approval_id, route = match.group(1), match.group(2)

            identity = inbound.identify(self.headers.get("Authorization"))
            log_identity_check(SERVICE, self.path, identity)
            if identity is None:
                return self._deny(401, "unauthorized", "unauthorized")
            if identity not in ROUTE_ALLOWED[route]:
                return self._deny(403, "forbidden", f"identity {identity} may not call this route")

            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self._deny(400, "invalid_request", "body must be JSON")

            if route == "create":
                status, out = service.create(identity, body)
            elif route == "check":
                status, out = service.check(approval_id, body)
            else:
                status, out = service.consume(approval_id, body)
            return self._send(status, out)

    return Handler


def create_server(config: dict, service: ApprovalService | None = None,
                  host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    if service is None:
        service = ApprovalService(ApprovalStore(config["db_path"]), audit=config["audit"])
        service.replay()  # deliver any outbox rows left undelivered by an earlier crash (same event_id)
    return ThreadingHTTPServer(
        (host if host is not None else config["host"], config["port"] if port is None else port),
        make_handler(config["inbound"], service),
    )


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        config = load_config()
    except ConfigError as err:
        print(f"approval: {err}", file=sys.stderr)
        return 2
    server = create_server(config)
    audit_state = "Audit Service configured" if isinstance(config["audit"], AuditClient) \
        else "no Audit Service configured: create and consume fail closed"
    print(f"approval-interface listening on {config['host']}:{config['port']} ({audit_state})",
          file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
