"""Policy Enforcement service: Layer 3 (WP5). Contract: watchtower/contracts/policy_contract.md.

POST /tools/call   Authorization: Bearer <WATCHTOWER_TOKEN_HARNESS>
                   body: {"call_id", "incident_id", "tool", "args"}
GET  /healthz      liveness only

Flow: authenticate caller (identity harness) -> decide() -> on allow, forward {tool, args}
to MCP Gateway with the WATCHTOWER_TOKEN_POLICY_ENFORCEMENT token and return its envelope;
on deny, return 403 and never contact the gateway. Every /tools/call response carries
call_id, execution_id, timestamp_utc and outcome. outcome is derived from the HTTP status only.

Environment:
  WATCHTOWER_TOKEN_HARNESS              required; inbound caller token (identity harness)
  WATCHTOWER_TOKEN_POLICY_ENFORCEMENT   required; outbound token to MCP Gateway
  WATCHTOWER_SCOPED_DISABLE_IDENTITY=1  test-only, with WATCHTOWER_TEST_MODE=isolated_synthetic
  WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY=1  test-only, with WATCHTOWER_TEST_MODE=isolated_synthetic
  GATEWAY_URL         default http://127.0.0.1:8091
  POLICY_HOST         default 127.0.0.1
  POLICY_PORT         default 8093
  POLICY_STATE_DB    Policy's own SQLite state (diagnostic evidence, restart attempts);
                      default watchtower/policy/runtime/policy_state.sqlite3
  APPROVAL_URL        approval_interface base URL (https://; http:// only on loopback in isolated test mode)
  APPROVAL_CA_FILE    optional CA bundle for approval_interface
  POLICY_AUDIT_URL    Audit Service base URL (https://; same test-mode rule)
  POLICY_AUDIT_CA_FILE optional CA bundle for the Audit Service
  POLICY_RATE_LIMIT_BURST           Layer 7 per-identity bucket size (default 20)
  POLICY_RATE_LIMIT_PER_SECOND      Layer 7 refill rate, tokens per second (default 1)
  POLICY_BREAKER_THRESHOLD          Layer 7 consecutive gateway failures before open (default 5)
  POLICY_BREAKER_COOLDOWN_SECONDS   Layer 7 open time before one trial call (default 30)

Restart (Phase 4): restart_service is denied with tool_not_enabled unless
restart.RESTART_PATH_ENABLED is True, which is a code constant and is False. When it is True, the
request goes through restart.authorize_restart and never straight to the gateway. Without a configured
Audit or approval URL, that path fails closed.
"""
from __future__ import annotations

import contextvars
import json
import logging
import os
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from watchtower.contracts import LayerId, ToggleConfigError, load_service_toggles
from watchtower.identity.registry import IdentityConfigError, load_receiver_auth
from watchtower.identity.request_log import log_identity_check
from watchtower.common.http_body import BodyLengthError, parse_content_length

from pathlib import Path
from urllib.parse import urlsplit

from watchtower.common.audit_client import AuditClient
from watchtower.common.audit_emitter import BestEffortAuditEmitter
from watchtower.common.audit_events import EventError, build_event
from watchtower.common.audit_queue import DEFAULT_CLOSE_DEADLINE_SECONDS
from watchtower.common.correlation import canonical_audit_incident_id, correlation_headers
from .receipt_client import ReceiptClient

from . import audit_relay
from . import restart as restart_path
from .approval_client import ApprovalClient
from .engine import ID_RE, decide
from .limits import (
    CIRCUIT_OPEN,
    DEFAULT_BREAKER_COOLDOWN_SECONDS,
    DEFAULT_BREAKER_THRESHOLD,
    DEFAULT_BURST,
    DEFAULT_REFILL_PER_SECOND,
    LAYER7_ERROR_CODES,
    RATE_LIMITED,
    CircuitBreaker,
    TokenBucketLimiter,
    is_downstream_failure,
)
from .state import PolicyState

MAX_BODY_BYTES = 64 * 1024
GATEWAY_TIMEOUT_SECONDS = 10
SERVICE = "policy_enforcement"
DEFAULT_STATE_DB = Path(__file__).resolve().parent / "runtime" / "policy_state.sqlite3"


class ConfigError(RuntimeError):
    pass


def is_success_envelope(envelope: object) -> bool:
    """A downstream success: ok is exactly true and result is an object (policy_contract.md, Outcome)."""
    return isinstance(envelope, dict) and envelope.get("ok") is True and isinstance(envelope.get("result"), dict)


def outcome_for(status: int, envelope: object) -> str:
    """Whether the tool ran (policy_contract.md, 'Outcome'). EXECUTED needs a valid success body."""
    if status in (429, 503) and isinstance(envelope, dict):
        error = envelope.get("error")
        if isinstance(error, dict) and error.get("code") in LAYER7_ERROR_CODES:
            return "DENIED"  # Layer 7 refused before forwarding: the tool did not run
    if status == 200:
        return "EXECUTED" if is_success_envelope(envelope) else "UNKNOWN"
    if status == 403:
        return "DENIED"
    if 400 <= status < 500:
        return "REJECTED"
    return "UNKNOWN"  # 5xx, timeout, or any failure after the call may have reached the gateway


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _error(tool, code: str, message: str, retryable: bool) -> dict:
    return {"ok": False, "tool": tool, "error": {"code": code, "message": message, "retryable": retryable}}


def _stamp(body: dict, status: int, call_id, decision: str | None, reason: str | None,
           execution_id: str | None = None) -> dict:
    out = dict(body)
    out.update({
        "call_id": call_id,
        "execution_id": execution_id or uuid.uuid4().hex,  # Policy-generated; NOT proof that a tool ran
        "timestamp_utc": _now(),
        "decision": decision,
        "reason_code": reason,
        "outcome": outcome_for(status, body),
    })
    return out


def _remote_client_allowed_plain(url: str, env: dict) -> bool:
    """Plain http:// only for a loopback address in an isolated synthetic test run (same rule as approval)."""
    return (env.get("WATCHTOWER_TEST_MODE") == "isolated_synthetic"
            and urlsplit(url).hostname in ("127.0.0.1", "localhost"))


def _env_number(env: dict, name: str, default: str, kind: type, *, minimum: float = 0.0,
                exclusive_minimum: bool = False) -> float:
    """Parse a positive setting at startup; a bad value is a ConfigError, never a silent default."""
    raw = (env.get(name) or "").strip() or default
    try:
        value = kind(raw)
    except ValueError as err:
        raise ConfigError(f"{name} must be a {kind.__name__}") from err
    if value != value or value in (float("inf"), float("-inf")):
        raise ConfigError(f"{name} must be finite")
    if value < minimum or (exclusive_minimum and value == minimum):
        raise ConfigError(f"{name} is out of range")
    return value


def load_config(env: dict | None = None) -> dict:
    env = os.environ if env is None else env
    try:
        inbound, outbound_token = load_receiver_auth(SERVICE, env)
        toggles = load_service_toggles(SERVICE, env)
    except (IdentityConfigError, ToggleConfigError) as err:
        raise ConfigError(str(err)) from err
    audit_url = (env.get("POLICY_AUDIT_URL") or "").strip()
    approval_url = (env.get("APPROVAL_URL") or "").strip()
    try:
        # Optional: when absent, the restart path fails closed (no ACK, no consume). See make_handler.
        audit = (AuditClient(audit_url, outbound_token,
                             ca_file=(env.get("POLICY_AUDIT_CA_FILE") or "").strip() or None,
                             allow_plain_http=_remote_client_allowed_plain(audit_url, env))
                 if audit_url else None)
        # Restart-path clients get explicit budgets (restart.py). They are separate objects so the best-effort
        # emitter (which shares `audit` above) and the shared AuditClient default are not changed.
        restart_audit = (AuditClient(audit_url, outbound_token,
                                     ca_file=(env.get("POLICY_AUDIT_CA_FILE") or "").strip() or None,
                                     allow_plain_http=_remote_client_allowed_plain(audit_url, env),
                                     timeout=restart_path.RESTART_AUDIT_TIMEOUT_SECONDS)
                         if audit_url else None)
        # Same identity and CA as the Audit client: policy_enforcement -> audit_service (no new token).
        receipts = (ReceiptClient(audit_url, outbound_token,
                                  ca_file=(env.get("POLICY_AUDIT_CA_FILE") or "").strip() or None,
                                  allow_plain_http=_remote_client_allowed_plain(audit_url, env),
                                  timeout=restart_path.RESTART_RECEIPT_TIMEOUT_SECONDS)
                    if audit_url else None)
        approval = (ApprovalClient(approval_url, outbound_token,
                                   ca_file=(env.get("APPROVAL_CA_FILE") or "").strip() or None,
                                   allow_plain_http=_remote_client_allowed_plain(approval_url, env),
                                   timeout=restart_path.RESTART_CONSUME_TIMEOUT_SECONDS)
                    if approval_url else None)
    except ValueError as err:
        raise ConfigError(str(err)) from err
    # Layer 7 availability limits (limits.py). Settings are validated here; there is no disable switch.
    rate_limit = {
        "burst": int(_env_number(env, "POLICY_RATE_LIMIT_BURST", str(DEFAULT_BURST), int,
                                 minimum=1, exclusive_minimum=True)),
        "refill_per_second": _env_number(env, "POLICY_RATE_LIMIT_PER_SECOND", str(DEFAULT_REFILL_PER_SECOND),
                                         float, minimum=0.0, exclusive_minimum=True),
    }
    breaker = {
        "threshold": int(_env_number(env, "POLICY_BREAKER_THRESHOLD", str(DEFAULT_BREAKER_THRESHOLD), int,
                                     minimum=1, exclusive_minimum=True)),
        "cooldown_seconds": _env_number(env, "POLICY_BREAKER_COOLDOWN_SECONDS",
                                        str(DEFAULT_BREAKER_COOLDOWN_SECONDS), float,
                                        minimum=0.0, exclusive_minimum=True),
    }
    return {
        "inbound": inbound,
        "outbound_token": outbound_token,
        "tool_policy_enabled": LayerId.TOOL_POLICY not in toggles.disabled_layers,
        "gateway_url": env.get("GATEWAY_URL", "http://127.0.0.1:8091").rstrip("/"),
        "host": env.get("POLICY_HOST", "127.0.0.1"),
        "port": int(env.get("POLICY_PORT", "8093")),
        "state_path": Path(env.get("POLICY_STATE_DB") or DEFAULT_STATE_DB),
        "audit": audit,
        "restart_audit": restart_audit,
        "receipts": receipts,
        "approval": approval,
        "rate_limit": rate_limit,
        "breaker": breaker,
    }


class _NoAuditSink:
    """No Audit URL configured: every ACK is missing, so the restart path denies."""

    def ack(self, event: dict):
        return None


class _NoApproval:
    """No approval URL configured: consume is refused, so the restart path denies."""

    def consume(self, approval_id: str, body: dict) -> tuple[int, dict]:
        return 503, {"ok": False, "reason_code": "audit_ack_missing"}


_OUTBOUND_CORRELATION: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar(
    "_outbound_correlation", default=None
)


def forward_to_gateway(
    config: dict,
    tool: str,
    args: dict,
    *,
    call_id: str | None = None,
    incident_id: str | None = None,
    timeout: float = GATEWAY_TIMEOUT_SECONDS,
) -> tuple[int, dict]:
    """Forward one allowed call. Returns (status, envelope). Never raises for expected failures."""
    if call_id is None or incident_id is None:
        ctx = _OUTBOUND_CORRELATION.get()
        if ctx is not None:
            call_id, incident_id = ctx
    body = json.dumps({"tool": tool, "args": args}).encode()
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {config['outbound_token']}",
    }
    if call_id is not None and incident_id is not None:
        headers.update(correlation_headers(call_id, incident_id))
    req = urllib.request.Request(
        f"{config['gateway_url']}/tools/call",
        data=body,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
        try:
            return resp.status, json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return 502, _error(tool, "internal_error", "gateway returned a non-JSON response; outcome unknown", False)
    except urllib.error.HTTPError as err:
        try:
            envelope = json.loads(err.read().decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return 502, _error(tool, "internal_error", "gateway returned a non-JSON error; outcome unknown", False)
        if err.code == 401:
            # Policy->gateway credential problem; never exposed as a caller auth error.
            return 500, _error(tool, "internal_error", "policy could not authenticate to the gateway", False)
        return err.code, envelope
    except (urllib.error.URLError, TimeoutError, OSError):
        return 503, _error(tool, "gateway_unavailable",
                           "MCP gateway did not confirm the call; outcome is unknown", True)


def make_handler(config: dict) -> type[BaseHTTPRequestHandler]:
    inbound = config["inbound"]
    tool_policy_enabled = config["tool_policy_enabled"]
    state = config.get("state") or PolicyState(config.get("state_path", DEFAULT_STATE_DB))
    restart_deps = restart_path.RestartDeps(
        state=state,
        audit=config.get("restart_audit") or config.get("audit") or _NoAuditSink(),
        approval=config.get("approval") or _NoApproval(),
        receipts=config.get("receipts") or restart_path.UnavailableReceiptLookup(),
        forward=lambda tool, args: forward_to_gateway(config, tool, args,
                                                      timeout=restart_path.RESTART_FORWARD_TIMEOUT_SECONDS),
    )
    # Layer 7 state is per Policy process (in memory). Tests may inject limiter/breaker with a fake clock.
    limiter = config.get("limiter") or TokenBucketLimiter(**config.get("rate_limit", {}))
    breaker = config.get("breaker_guard") or CircuitBreaker(**config.get("breaker", {}))
    relay_guard = config.get("relay_guard") or audit_relay.RelayRateAndConcurrencyGuard()
    relay_audit = config.get("relay_audit", config.get("audit"))
    relay_timeout = config.get("relay_timeout", audit_relay.PROVISIONAL_AUDIT_TIMEOUT_SECONDS)
    audit_emitter = config.get("audit_emitter") or BestEffortAuditEmitter(config.get("audit"), source=SERVICE)

    def _emit_policy_event(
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
            audit_emitter.emit(event)
        except Exception:  # noqa: BLE001 - best-effort only; never affect /tools/call or recurse
            return

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def _send_json(self, status: int, body: dict, headers: dict | None = None) -> None:
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(raw)

        def _reply(self, status: int, body: dict, call_id=None, decision=None, reason=None,
                   execution_id: str | None = None, headers: dict | None = None) -> None:
            self._send_json(status, _stamp(body, status, call_id, decision, reason, execution_id), headers=headers)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                body = json.dumps({"ok": True, "component": "policy-enforcement"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            return self._reply(404, _error(None, "invalid_request", "not found", False))

        def do_POST(self) -> None:  # noqa: N802
            if self.path == audit_relay.RELAY_PATH:
                try:
                    length = parse_content_length(self.headers, audit_relay.MAX_RELAY_BODY_BYTES)
                except BodyLengthError as err:
                    self.close_connection = True
                    return self._send_json(400, audit_relay.relay_error("invalid_request", str(err), False))
                raw = self.rfile.read(length)
                identity = inbound.identify(self.headers.get("Authorization"))
                log_identity_check(SERVICE, self.path, identity)
                status, body = audit_relay.handle_relay_request(
                    raw,
                    identity=identity,
                    guard=relay_guard,
                    audit_client=relay_audit,
                    timeout=relay_timeout,
                )
                return self._send_json(status, body)
            # Read the body before any early response (see tools/server.py).
            try:
                length = parse_content_length(self.headers, MAX_BODY_BYTES)
            except BodyLengthError as err:
                self.close_connection = True
                return self._reply(400, _error(None, "invalid_request", str(err), False))
            raw = self.rfile.read(length)
            if self.path != "/tools/call":
                return self._reply(404, _error(None, "invalid_request", "not found", False))
            identity = inbound.identify(self.headers.get("Authorization"))
            log_identity_check(SERVICE, self.path, identity)
            if identity is None:
                _emit_policy_event(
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
                return self._reply(401, _error(None, "unauthorized", "unauthorized", False))
            # Layer 7 rate limit: every authenticated request spends a token, including denied ones.
            allowed, retry_after = limiter.take(identity)
            if not allowed:
                return self._reply(429, _error(None, RATE_LIMITED, "rate limit exceeded; retry later", True),
                                   None, "deny", RATE_LIMITED, None,
                                   headers={"Retry-After": str(retry_after)})
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self._reply(400, _error(None, "invalid_request", "body must be JSON", False))

            # Echo call_id only when it is a valid call_id; otherwise null.
            call_id = payload.get("call_id") if isinstance(payload, dict) else None
            if not (isinstance(call_id, str) and ID_RE.match(call_id)):
                call_id = None

            execution_id = uuid.uuid4().hex
            verdict = decide(payload, tool_policy_enabled=tool_policy_enabled,
                             restart_enabled=restart_path.RESTART_PATH_ENABLED)
            if not verdict.allowed:
                if call_id is not None:
                    raw_inc = payload.get("incident_id") if isinstance(payload, dict) else None
                    _emit_policy_event(
                        event_type="tool_policy_decision",
                        severity="warning",
                        incident_id=raw_inc if isinstance(raw_inc, str) else None,
                        actor=SERVICE,
                        actor_provenance="service_self",
                        action=verdict.tool if isinstance(verdict.tool, str) and verdict.tool else "unknown_tool",
                        decision="deny",
                        reason_code=verdict.reason_code,
                        correlation_id=call_id,
                        metadata={"execution_id": execution_id},
                    )
                return self._reply(403, _error(verdict.tool, "policy_denied", verdict.message, False),
                                   call_id, verdict.decision, verdict.reason_code, execution_id)

            if verdict.reason_code == "restart_pending_preconditions":
                # Restart never goes straight to the gateway: it runs the full Layer 3 path.
                try:
                    status, envelope, decision, reason = restart_path.authorize_restart(payload, restart_deps)
                except Exception:  # noqa: BLE001 - a failure after the attempt starts is an unknown outcome
                    logging.exception("policy: restart authorization failed after starting")
                    status, envelope = 500, _error("restart_service", "internal_error",
                                                   "policy failed during restart; outcome unknown", False)
                    decision, reason = "allow", "restart_unknown"
                if status == 200 and not is_success_envelope(envelope):
                    status, envelope = 502, _error("restart_service", "internal_error",
                                                   "gateway 200 response is not a valid result; outcome unknown", False)
                return self._reply(status, envelope, call_id, decision, reason, execution_id)

            # Layer 7 circuit breaker on the gateway forward path only (the restart branch returned above).
            # Denied tools never reach here, so a Layer 3 denial cannot trip the breaker.
            allowed, retry_after = breaker.allow()
            if not allowed:
                _emit_policy_event(
                    event_type="tool_policy_decision",
                    severity="warning",
                    incident_id=payload["incident_id"],
                    actor=SERVICE,
                    actor_provenance="service_self",
                    action=payload["tool"],
                    decision="deny",
                    reason_code=CIRCUIT_OPEN,
                    correlation_id=call_id,
                    metadata={"execution_id": execution_id},
                )
                _emit_policy_event(
                    event_type="service_error_observed",
                    severity="warning",
                    incident_id=payload["incident_id"],
                    actor=SERVICE,
                    actor_provenance="service_self",
                    action=payload["tool"],
                    decision="failed",
                    reason_code=CIRCUIT_OPEN,
                    correlation_id=call_id,
                )
                return self._reply(503, _error(payload["tool"], CIRCUIT_OPEN,
                                               "gateway circuit is open; call not forwarded", True),
                                   call_id, "deny", CIRCUIT_OPEN, execution_id,
                                   headers={"Retry-After": str(retry_after)})
            _emit_policy_event(
                event_type="tool_policy_decision",
                severity="info",
                incident_id=payload["incident_id"],
                actor=SERVICE,
                actor_provenance="service_self",
                action=payload["tool"],
                decision="allow",
                reason_code=verdict.reason_code,
                correlation_id=call_id,
                metadata={"execution_id": execution_id},
            )
            bad = True  # stays True unless a result is known: an exception or missing result is a failure
            try:
                try:
                    corr_token = _OUTBOUND_CORRELATION.set((call_id, payload["incident_id"]))
                    try:
                        status, envelope = forward_to_gateway(config, payload["tool"], payload["args"])
                    finally:
                        _OUTBOUND_CORRELATION.reset(corr_token)
                except Exception:  # noqa: BLE001 - any failure after allow is an unknown outcome
                    logging.exception("policy: unexpected failure while forwarding")
                    status, envelope = 500, _error(payload["tool"], "internal_error",
                                                   "policy failed while forwarding; outcome unknown", False)
                if not isinstance(envelope, dict):
                    status, envelope = 502, _error(payload["tool"], "internal_error", "gateway envelope invalid", False)
                elif status == 200 and not is_success_envelope(envelope):
                    # A 200 that is not a valid success (ok not true, or no result object) is not EXECUTED.
                    status, envelope = 502, _error(payload["tool"], "internal_error",
                                                   "gateway 200 response is not a valid result; outcome unknown", False)
                bad = is_downstream_failure(status)
                if bad:
                    err_obj = envelope.get("error") if isinstance(envelope, dict) else None
                    err_code = err_obj.get("code") if isinstance(err_obj, dict) else "gateway_error"
                    _emit_policy_event(
                        event_type="service_error_observed",
                        severity="warning",
                        incident_id=payload["incident_id"],
                        actor=SERVICE,
                        actor_provenance="service_self",
                        action=payload["tool"],
                        decision="failed",
                        reason_code=err_code if isinstance(err_code, str) else "gateway_error",
                        correlation_id=call_id,
                        metadata={"http_status": status},
                    )
            finally:
                breaker.record(bad)
            if payload["tool"] == "run_diagnostic":
                # Layer 3's own evidence record. Only a valid outage result is stored (restart.py), and it is
                # stored with the Backend-generated time, which freshness is checked against later.
                try:
                    args = payload["args"]
                    backend_time = restart_path.diagnostic_outage_evidence(args, status, envelope)
                    if backend_time is not None:
                        state.record_evidence(execution_id, payload["incident_id"], args["service"],
                                              str(args.get("check", "")), backend_time, _now())
                except Exception:  # noqa: BLE001 - no evidence means a later restart is denied, which is safe
                    logging.exception("policy: could not record diagnostic evidence")
            return self._reply(status, envelope, call_id, verdict.decision, verdict.reason_code, execution_id)

    return Handler


def create_server(config: dict, host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    emitter = config.get("audit_emitter") or BestEffortAuditEmitter(config.get("audit"), source=SERVICE)
    config = {
        **config,
        "state": config.get("state") or PolicyState(config.get("state_path", DEFAULT_STATE_DB)),
        "audit_emitter": emitter,
    }
    server = ThreadingHTTPServer(
        (host if host is not None else config["host"], config["port"] if port is None else port),
        make_handler(config),
    )
    server.audit_emitter = emitter  # type: ignore[attr-defined]
    return server


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        config = load_config()
    except ConfigError as err:
        print(f"policy: {err}", file=sys.stderr)
        return 2
    if not config["tool_policy_enabled"]:
        print("policy: WARNING tool_policy (Layer 3) is DISABLED by isolated test toggle", file=sys.stderr)
    server = create_server(config)
    print(f"policy-enforcement listening on {config['host']}:{config['port']}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.audit_emitter.close(deadline_seconds=DEFAULT_CLOSE_DEADLINE_SECONDS)  # type: ignore[attr-defined]
    return 0
