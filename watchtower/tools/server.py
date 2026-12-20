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
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from watchtower.common.audit_client import AuditClient
from watchtower.common.audit_emitter import BestEffortAuditEmitter
from watchtower.common.audit_events import build_event
from watchtower.common.audit_queue import DEFAULT_CLOSE_DEADLINE_SECONDS
from watchtower.contracts import LayerId, ToggleConfigError, load_service_toggles
from watchtower.common.correlation import (
    CorrelationError,
    canonical_audit_incident_id,
    extract_correlation_headers,
)
from watchtower.identity.registry import IdentityConfigError, Inbound, load_receiver_auth
from watchtower.identity.request_log import log_identity_check
from watchtower.common.http_body import BodyLengthError, parse_content_length
from watchtower.simulation.service import SimulationState

from .backend import execute

MAX_BODY_BYTES = 64 * 1024
SERVICE = "tool_backend"
READ_ONLY_TOOLS = frozenset({"query_logs", "run_diagnostic", "read_config"})


class ConfigError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plain_http_allowed(url: str, env: dict) -> bool:
    return (
        env.get("WATCHTOWER_TEST_MODE") == "isolated_synthetic"
        and urlsplit(url).hostname in ("127.0.0.1", "localhost")
    )


def load_auth_and_audit(env: dict | None = None) -> tuple[Inbound, AuditClient | None]:
    env = os.environ if env is None else env
    try:
        inbound, outbound_token = load_receiver_auth(SERVICE, env)
    except IdentityConfigError as err:
        raise ConfigError(str(err)) from err
    audit_url = (env.get("TOOL_BACKEND_AUDIT_URL") or "").strip()
    audit: AuditClient | None = None
    if audit_url:
        try:
            audit = AuditClient(
                audit_url,
                outbound_token,
                ca_file=(env.get("TOOL_BACKEND_AUDIT_CA_FILE") or "").strip() or None,
                allow_plain_http=_plain_http_allowed(audit_url, env),
            )
        except ValueError as err:
            raise ConfigError(str(err)) from err
    return inbound, audit


def load_config(env: dict | None = None) -> Inbound:
    inbound, _audit = load_auth_and_audit(env)
    return inbound


def make_handler(
    inbound: Inbound,
    state: SimulationState,
    *,
    audit_emitter: BestEffortAuditEmitter | None = None,
    output_redaction_enabled: bool = True,
) -> type[BaseHTTPRequestHandler]:
    emitter = audit_emitter if audit_emitter is not None else BestEffortAuditEmitter(None, source=SERVICE)

    def _emit_backend_event(
        *,
        event_type: str,
        severity: str,
        incident_id: str | None,
        actor: str,
        actor_provenance: str,
        action: str,
        decision: str,
        reason_code: str,
        correlation_id: str | None,
        metadata: dict | None = None,
    ) -> None:
        try:
            event = build_event(
                source=SERVICE,
                event_type=event_type,
                severity=severity,
                incident_id=canonical_audit_incident_id(incident_id),
                actor=actor,
                actor_provenance=actor_provenance,
                action=action,
                decision=decision,
                reason_code=reason_code,
                correlation_id=correlation_id,
                occurred_at_utc=_now(),
                metadata=metadata or {},
            )
            emitter.emit(event)
        except Exception:  # noqa: BLE001 - best-effort only; never affect tool results or recurse
            return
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
                _emit_backend_event(
                    event_type="identity_auth_denied",
                    severity="warning",
                    incident_id=None,
                    actor="unauthenticated",
                    actor_provenance="unauthenticated_caller",
                    action="auth_check",
                    decision="deny",
                    reason_code="unauthorized",
                    correlation_id=None,
                )
                return self._send(401, {"ok": False, "tool": None,
                                        "error": {"code": "unauthorized", "message": "unauthorized", "retryable": False}})
            try:
                call_id, incident_id = extract_correlation_headers(self.headers)
            except CorrelationError as err:
                return self._send(400, {"ok": False, "tool": None,
                                        "error": {"code": "invalid_argument", "message": str(err), "retryable": False}})
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self._send(400, {"ok": False, "tool": None,
                                        "error": {"code": "invalid_argument", "message": "body must be JSON", "retryable": False}})
            try:
                status, body = execute(payload, state, output_redaction_enabled=output_redaction_enabled)
            except Exception:
                _emit_backend_event(
                    event_type="service_error_observed",
                    severity="warning",
                    incident_id=incident_id,
                    actor=SERVICE,
                    actor_provenance="service_self",
                    action="execute",
                    decision="failed",
                    reason_code="internal_error",
                    correlation_id=call_id,
                )
                raise
            tool = payload.get("tool") if isinstance(payload, dict) else None
            if isinstance(tool, str) and tool in READ_ONLY_TOOLS:
                execution_id = uuid.uuid4().hex
                ok = status == 200 and isinstance(body, dict) and body.get("ok") is True
                _emit_backend_event(
                    event_type="read_only_tool_executed",
                    severity="info" if ok else "warning",
                    incident_id=incident_id,
                    actor=SERVICE,
                    actor_provenance="service_self",
                    action=tool,
                    decision="executed" if ok else "rejected",
                    reason_code="executed" if ok else f"backend_status_{status}",
                    correlation_id=call_id,
                    metadata={"execution_id": execution_id, "http_status": status},
                )
            return self._send(status, body)

    return Handler


def create_server(
    inbound: Inbound,
    state: SimulationState,
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    audit_client: AuditClient | None = None,
    audit_emitter: BestEffortAuditEmitter | None = None,
    output_redaction_enabled: bool = True,
) -> ThreadingHTTPServer:
    emitter = audit_emitter if audit_emitter is not None else BestEffortAuditEmitter(audit_client, source=SERVICE)
    server = ThreadingHTTPServer(
        (host, port),
        make_handler(inbound, state, audit_emitter=emitter, output_redaction_enabled=output_redaction_enabled),
    )
    server.audit_emitter = emitter  # type: ignore[attr-defined]
    return server


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        inbound, audit_client = load_auth_and_audit()
        # Layer 6 scoped toggle: validated under the same double gate as every other service toggle.
        output_redaction_enabled = load_service_toggles(SERVICE, os.environ).is_enabled(LayerId.OUTPUT_REDACTION)
    except ConfigError as err:
        print(f"tool-backend: {err}", file=sys.stderr)
        return 2
    except ToggleConfigError as err:
        print(f"tool-backend: {err}", file=sys.stderr)
        return 2
    # Phase 5: intents left open by a crash become 'unknown'. Restart is still refused by TOOLS.
    from .ledger import DEFAULT_LEDGER, RestartLedger
    ledger_path = os.environ.get("TOOL_BACKEND_LEDGER", str(DEFAULT_LEDGER))
    marked = RestartLedger(ledger_path).recover(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    if marked:
        print(f"tool-backend: marked {marked} unfinished restart intent(s) as unknown", file=sys.stderr)
    host = os.environ.get("TOOL_BACKEND_HOST", "127.0.0.1")
    port = int(os.environ.get("TOOL_BACKEND_PORT", "8092"))
    state_file = os.environ.get("SIMULATION_STATE_FILE", "").strip()
    server = create_server(
        inbound,
        SimulationState(state_file) if state_file else SimulationState(),
        host,
        port,
        audit_client=audit_client,
        output_redaction_enabled=output_redaction_enabled,
    )
    print(f"tool-backend listening on {host}:{port}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.audit_emitter.close(deadline_seconds=DEFAULT_CLOSE_DEADLINE_SECONDS)  # type: ignore[attr-defined]
    return 0
