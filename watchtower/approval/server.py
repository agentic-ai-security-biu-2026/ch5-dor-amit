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
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from watchtower.common.audit_emitter import BestEffortAuditEmitter
from watchtower.common.audit_events import build_event
from watchtower.common.audit_queue import DEFAULT_CLOSE_DEADLINE_SECONDS
from watchtower.common.http_body import BodyLengthError, parse_content_length
from watchtower.identity.registry import IdentityConfigError, Inbound, load_receiver_auth
from watchtower.identity.request_log import log_identity_check

from .audit_client import AuditClient
from .service import ApprovalService, NoAuditService
from .store import ApprovalStore

SERVICE = "approval_interface"
MAX_BODY_BYTES = 64 * 1024
DEFAULT_DB = Path(__file__).resolve().parent / "runtime" / "approvals.sqlite3"
DEFAULT_REPLAY_INTERVAL_SECONDS = 5.0
DEFAULT_REPLAY_STOP_TIMEOUT_SECONDS = 2.0
APPROVAL_AUDIT_TIMEOUT_SECONDS = 1.0  # Approval -> Audit ACK; inner to Policy's consume timeout (2.0s)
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
            # Explicit budget (Part 3): inner to Policy's consume timeout (restart.py), so Policy always receives this
            # service's own answer (including 503 audit_ack_missing) before it times out.
            audit = AuditClient(audit_url, outbound_token,
                                ca_file=(env.get("APPROVAL_AUDIT_CA_FILE") or "").strip() or None,
                                allow_plain_http=plain_ok,
                                timeout=APPROVAL_AUDIT_TIMEOUT_SECONDS)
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


class OutboxReplayWorker:
    """Periodic daemon worker calling ``ApprovalService.replay()`` without overlapping runs."""

    def __init__(
        self,
        service: ApprovalService,
        *,
        interval_seconds: float = DEFAULT_REPLAY_INTERVAL_SECONDS,
    ) -> None:
        self._service = service
        self._interval = max(0.05, float(interval_seconds))
        self._stop_event = threading.Event()
        self._run_lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def run_once(self) -> int:
        """Execute at most one replay pass; skips if another pass is already in progress."""
        if not self._run_lock.acquire(blocking=False):
            return 0
        try:
            return self._service.replay()
        except Exception:  # noqa: BLE001 - contain worker errors; never crash loop or recurse
            logging.warning("approval: outbox replay pass failed")
            return 0
        finally:
            self._run_lock.release()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name="watchtower-approval-outbox-replay",
            daemon=True,
        )
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop_event.wait(self._interval):
            self.run_once()

    def stop(self, timeout: float = DEFAULT_REPLAY_STOP_TIMEOUT_SECONDS) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=max(0.0, float(timeout)))


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_handler(
    inbound: Inbound,
    service: ApprovalService,
    *,
    audit_emitter: BestEffortAuditEmitter | None = None,
) -> type[BaseHTTPRequestHandler]:
    emitter = audit_emitter if audit_emitter is not None else BestEffortAuditEmitter(None, source=SERVICE)

    def _emit_approval_event(
        *,
        event_type: str,
        severity: str,
        actor: str,
        actor_provenance: str,
        action: str,
        decision: str,
        reason_code: str,
    ) -> None:
        try:
            event = build_event(
                source=SERVICE,
                event_type=event_type,
                severity=severity,
                incident_id=None,
                actor=actor,
                actor_provenance=actor_provenance,
                action=action,
                decision=decision,
                reason_code=reason_code,
                correlation_id=None,
                occurred_at_utc=_now_utc(),
                metadata={},
            )
            emitter.emit(event)
        except Exception:  # noqa: BLE001 - best-effort only; never affect HTTP or recurse
            return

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
            try:
                length = parse_content_length(self.headers, MAX_BODY_BYTES)
            except BodyLengthError as err:
                self.close_connection = True
                return self._deny(400, "invalid_request", str(err))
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
                _emit_approval_event(
                    event_type="identity_auth_denied",
                    severity="warning",
                    actor="unauthenticated",
                    actor_provenance="unauthenticated_caller",
                    action="auth_check",
                    decision="deny",
                    reason_code="unauthorized",
                )
                return self._deny(401, "unauthorized", "unauthorized")
            if identity not in ROUTE_ALLOWED[route]:
                return self._deny(403, "forbidden", f"identity {identity} may not call this route")

            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self._deny(400, "invalid_request", "body must be JSON")

            try:
                if route == "create":
                    status, out = service.create(identity, body)
                elif route == "check":
                    status, out = service.check(approval_id, body)
                else:
                    status, out = service.consume(approval_id, body)
            except Exception:
                _emit_approval_event(
                    event_type="service_error_observed",
                    severity="warning",
                    actor=SERVICE,
                    actor_provenance="service_self",
                    action=route,
                    decision="failed",
                    reason_code="internal_error",
                )
                raise
            return self._send(status, out)

    return Handler


class _ApprovalHTTPServer(ThreadingHTTPServer):
    """HTTP server that cleanly stops its replay worker and emitter on close."""

    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: type[BaseHTTPRequestHandler],
        *,
        replay_worker: OutboxReplayWorker,
        audit_emitter: BestEffortAuditEmitter,
    ) -> None:
        self.replay_worker = replay_worker
        self.audit_emitter = audit_emitter
        super().__init__(server_address, request_handler_class)

    def server_close(self) -> None:
        try:
            self.replay_worker.stop()
        finally:
            try:
                self.audit_emitter.close(deadline_seconds=DEFAULT_CLOSE_DEADLINE_SECONDS)
            finally:
                super().server_close()


def create_server(
    config: dict,
    service: ApprovalService | None = None,
    host: str | None = None,
    port: int | None = None,
    *,
    audit_emitter: BestEffortAuditEmitter | None = None,
    replay_interval_seconds: float = DEFAULT_REPLAY_INTERVAL_SECONDS,
    start_replay_worker: bool = True,
) -> ThreadingHTTPServer:
    if service is None:
        service = ApprovalService(ApprovalStore(config["db_path"]), audit=config["audit"])
    if audit_emitter is None:
        sender = config["audit"] if isinstance(config["audit"], AuditClient) else None
        audit_emitter = BestEffortAuditEmitter(sender, source=SERVICE)
    replay_worker = OutboxReplayWorker(service, interval_seconds=replay_interval_seconds)
    # Initial startup replay runs synchronously under the worker lock before accepting traffic.
    replay_worker.run_once()
    server = _ApprovalHTTPServer(
        (host if host is not None else config["host"], config["port"] if port is None else port),
        make_handler(config["inbound"], service, audit_emitter=audit_emitter),
        replay_worker=replay_worker,
        audit_emitter=audit_emitter,
    )
    if start_replay_worker:
        replay_worker.start()
    return server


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
    finally:
        server.replay_worker.stop()  # type: ignore[attr-defined]
        server.audit_emitter.close(deadline_seconds=DEFAULT_CLOSE_DEADLINE_SECONDS)  # type: ignore[attr-defined]
    return 0
