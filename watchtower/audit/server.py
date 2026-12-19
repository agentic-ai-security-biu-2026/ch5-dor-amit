"""Audit Service HTTP server (Layer 5, WP8-A2).

Implements ``watchtower/contracts/audit_contract.md`` (Revision 4) §§2-4, §7:
- ``POST /audit/events``              authenticated direct producers -> Durable ACK
- ``GET  /audit/receipts/{event_id}`` ``policy_enforcement`` ONLY -> Schema 4 receipt
- ``GET  /healthz``                   unauthenticated liveness check only

Security properties:
- Uses ``watchtower.identity.registry.load_receiver_auth("audit_service", env)``
  (Layer 1 constant-time bearer lookup); no parallel auth system.
- ``authenticated_source`` comes exclusively from Layer 1 ``Inbound.identify()``.
- ``anonymous_test`` is rejected whenever Layer 1 is active and never grants
  ``GET /audit/receipts/{event_id}`` access.
- Strict ``Content-Length`` validation before reading bodies (``parse_content_length``).
- Never logs bearer tokens, raw event bodies, metadata, or exception details.
- Bounded concurrent request handling and socket read timeout.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from watchtower.common.http_body import BodyLengthError, parse_content_length
from watchtower.contracts import LayerId, ToggleConfigError, load_service_toggles
from watchtower.identity.registry import IdentityConfigError, Inbound, load_receiver_auth
from watchtower.identity.request_log import log_identity_check

from .events import (
    MAX_RAW_EVENT_BYTES,
    AuditError,
    EventIdConflictError,
    InvalidEventError,
    InvalidEventIdError,
    ProducerNotAuthorizedError,
    StorageUnavailableError,
    parse_and_validate_event,
    validate_event_id,
)
from .store import AuditStore

SERVICE = "audit_service"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8095
DEFAULT_DB_PATH = Path(__file__).resolve().parent / "runtime" / "audit.db"
RECEIPT_PREFIX = "/audit/receipts/"
MAX_CONCURRENT_REQUESTS = 32
DEFAULT_REQUEST_TIMEOUT_SECONDS = 5.0


class AuditConfigError(RuntimeError):
    """Startup configuration error (fail closed)."""


@dataclass(frozen=True)
class AuditServiceConfig:
    inbound: Inbound
    audit_enabled: bool
    identity_disabled_test_mode: bool
    db_path: Path
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    request_timeout_seconds: float = DEFAULT_REQUEST_TIMEOUT_SECONDS
    max_concurrent_requests: int = MAX_CONCURRENT_REQUESTS


def load_config(env: Mapping[str, str] | None = None) -> AuditServiceConfig:
    source = os.environ if env is None else env
    try:
        inbound, _ = load_receiver_auth(SERVICE, source)
        toggles = load_service_toggles(SERVICE, source)
    except (IdentityConfigError, ToggleConfigError) as err:
        raise AuditConfigError(str(err)) from None

    raw_port = source.get("AUDIT_PORT", str(DEFAULT_PORT))
    try:
        port = int(raw_port)
    except ValueError:
        raise AuditConfigError("AUDIT_PORT must be an integer.") from None
    if not (0 <= port <= 65535):
        raise AuditConfigError("AUDIT_PORT must be between 0 and 65535.")

    db_value = (source.get("AUDIT_DB_PATH") or "").strip()
    db_path = Path(db_value) if db_value else DEFAULT_DB_PATH

    identity_disabled = LayerId.IDENTITY in toggles.disabled_layers
    audit_enabled = LayerId.AUDIT not in toggles.disabled_layers

    return AuditServiceConfig(
        inbound=inbound,
        audit_enabled=audit_enabled,
        identity_disabled_test_mode=identity_disabled and toggles.test_mode_active,
        db_path=db_path,
        host=source.get("AUDIT_HOST", DEFAULT_HOST),
        port=port,
    )


def _error_body(code: str, message: str, *, retryable: bool = False) -> dict[str, Any]:
    return {
        "ok": False,
        "durable_ack": False,
        "error": {
            "code": code,
            "message": message,
            "retryable": retryable,
        },
    }


def _is_json_content_type(header_value: str | None) -> bool:
    if not header_value:
        return False
    media_type = header_value.split(";", 1)[0].strip().lower()
    return media_type == "application/json"


class AuditHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with daemon threads and bounded concurrent requests."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        max_concurrent_requests: int = MAX_CONCURRENT_REQUESTS,
    ) -> None:
        self._semaphore = threading.BoundedSemaphore(max_concurrent_requests)
        super().__init__(server_address, handler_class)

    def acquire_slot(self) -> bool:
        return self._semaphore.acquire(blocking=False)

    def release_slot(self) -> None:
        self._semaphore.release()


def make_handler(config: AuditServiceConfig, store: AuditStore) -> type[BaseHTTPRequestHandler]:
    inbound = config.inbound
    audit_enabled = config.audit_enabled
    identity_disabled_test_mode = config.identity_disabled_test_mode
    request_timeout = config.request_timeout_seconds

    class Handler(BaseHTTPRequestHandler):
        timeout = request_timeout

        def log_message(self, *args: object) -> None:
            # Never emit default stderr request logs that could echo paths or headers.
            return

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_error_json(
            self,
            status: int,
            code: str,
            message: str,
            *,
            retryable: bool = False,
        ) -> None:
            self._send_json(status, _error_body(code, message, retryable=retryable))

        def _with_concurrency_guard(self, fn) -> None:
            server = self.server
            if not isinstance(server, AuditHTTPServer) or not server.acquire_slot():
                self.close_connection = True
                return self._send_error_json(
                    503,
                    "storage_unavailable",
                    "audit service is busy",
                    retryable=True,
                )
            try:
                fn()
            except Exception:  # noqa: BLE001 - never leak internal details or tracebacks
                self.close_connection = True
                try:
                    self._send_error_json(500, "internal_error", "internal server error")
                except OSError:
                    pass
            finally:
                server.release_slot()

        def _method_not_allowed(self) -> None:
            self._send_error_json(405, "method_not_allowed", "method not allowed")

        def _head_method_not_allowed(self) -> None:
            self.send_response(405)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Allow", "GET, POST")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            self._with_concurrency_guard(self._handle_get)

        def _handle_get(self) -> None:
            if self.path == "/healthz":
                return self._send_json(
                    200,
                    {
                        "ok": True,
                        "component": "audit-service",
                        "audit_enabled": audit_enabled,
                    },
                )
            if self.path == "/audit/events":
                return self._method_not_allowed()
            if self.path.startswith(RECEIPT_PREFIX):
                return self._handle_get_receipt()
            return self._send_error_json(404, "not_found", "not found")

        def _handle_get_receipt(self) -> None:
            caller = inbound.identify(self.headers.get("Authorization"))
            log_identity_check(SERVICE, "/audit/receipts/*", caller)
            if caller is None:
                return self._send_error_json(401, "unauthorized", "unauthorized")
            if caller != "policy_enforcement":
                return self._send_error_json(
                    403,
                    "producer_not_authorized",
                    "caller is not authorized to read audit receipts",
                )

            raw_id = self.path[len(RECEIPT_PREFIX) :]
            if not raw_id or "/" in raw_id or "?" in raw_id or "#" in raw_id or "%" in raw_id:
                return self._send_error_json(
                    400,
                    "invalid_event_id",
                    "event_id must match ^evt-[0-9a-f]{32}$.",
                )
            try:
                event_id = validate_event_id(raw_id)
            except InvalidEventIdError as err:
                return self._send_error_json(400, err.code, err.message)

            if not audit_enabled:
                return self._send_error_json(
                    503,
                    "audit_disabled_test",
                    "audit layer is disabled in isolated test mode",
                    retryable=False,
                )

            try:
                receipt = store.get_receipt(event_id)
            except StorageUnavailableError:
                return self._send_error_json(
                    503,
                    "storage_unavailable",
                    "audit storage unavailable",
                    retryable=True,
                )

            if receipt is None:
                return self._send_error_json(404, "receipt_not_found", "receipt not found")
            return self._send_json(200, receipt.to_dict())

        def do_POST(self) -> None:  # noqa: N802
            self._with_concurrency_guard(self._handle_post)

        def _handle_post(self) -> None:
            try:
                length = parse_content_length(self.headers, MAX_RAW_EVENT_BYTES)
            except BodyLengthError as err:
                self.close_connection = True
                return self._send_error_json(400, "invalid_event", str(err))

            raw = self.rfile.read(length) if length > 0 else b""
            if len(raw) != length:
                self.close_connection = True
                return self._send_error_json(400, "invalid_event", "incomplete request body")

            if self.path == "/healthz" or self.path.startswith(RECEIPT_PREFIX):
                return self._method_not_allowed()
            if self.path != "/audit/events":
                return self._send_error_json(404, "not_found", "not found")

            caller = inbound.identify(self.headers.get("Authorization"))
            log_identity_check(SERVICE, self.path, caller)
            if caller is None:
                return self._send_error_json(401, "unauthorized", "unauthorized")

            if not _is_json_content_type(self.headers.get("Content-Type")):
                return self._send_error_json(
                    400,
                    "invalid_event",
                    "Content-Type must be application/json",
                )

            if not audit_enabled:
                return self._send_error_json(
                    503,
                    "audit_disabled_test",
                    "audit layer is disabled in isolated test mode",
                    retryable=False,
                )

            try:
                event = parse_and_validate_event(
                    raw,
                    authenticated_source=caller,
                    identity_disabled_test_mode=identity_disabled_test_mode,
                )
            except InvalidEventError as err:
                return self._send_error_json(400, err.code, err.message)
            except ProducerNotAuthorizedError as err:
                return self._send_error_json(403, err.code, err.message)
            except AuditError as err:
                return self._send_error_json(400, err.code, err.message)

            try:
                ack = store.append(event)
            except EventIdConflictError as err:
                return self._send_error_json(409, err.code, err.message)
            except StorageUnavailableError:
                return self._send_error_json(
                    503,
                    "storage_unavailable",
                    "audit storage unavailable",
                    retryable=True,
                )

            status = 200 if ack.idempotent_replay else 201
            return self._send_json(status, ack.to_dict())

        def do_PUT(self) -> None:  # noqa: N802
            self._with_concurrency_guard(self._method_not_allowed)

        def do_DELETE(self) -> None:  # noqa: N802
            self._with_concurrency_guard(self._method_not_allowed)

        def do_PATCH(self) -> None:  # noqa: N802
            self._with_concurrency_guard(self._method_not_allowed)

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._with_concurrency_guard(self._method_not_allowed)

        def do_HEAD(self) -> None:  # noqa: N802
            self._with_concurrency_guard(self._head_method_not_allowed)

    return Handler


def create_server(
    config: AuditServiceConfig,
    *,
    store: AuditStore | None = None,
    host: str | None = None,
    port: int | None = None,
) -> AuditHTTPServer:
    active_store = store if store is not None else AuditStore(config.db_path)
    return AuditHTTPServer(
        (config.host if host is None else host, config.port if port is None else port),
        make_handler(config, active_store),
        max_concurrent_requests=config.max_concurrent_requests,
    )


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        config = load_config()
    except AuditConfigError as err:
        print(f"audit: {err}", file=sys.stderr)
        return 2
    if not config.audit_enabled:
        print("audit: WARNING audit (Layer 5) is DISABLED by isolated test toggle", file=sys.stderr)
    try:
        store = AuditStore(config.db_path)
    except StorageUnavailableError as err:
        print(f"audit: {err.message}", file=sys.stderr)
        return 2
    server = create_server(config, store=store)
    bind_host, bind_port = server.server_address[:2]
    print(f"audit-service listening on {bind_host}:{bind_port}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
