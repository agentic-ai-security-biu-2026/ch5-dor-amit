"""Durable SQLite storage core for the Watchtower Audit Service (Layer 5, WP8-A1).

Implements ``watchtower/contracts/audit_contract.md`` (Revision 4) §5:
- Directory mode ``0700``, database files (``audit.db``, ``-wal``, ``-shm``) mode ``0600``.
- Startup-verified ``PRAGMA journal_mode = WAL;`` (fail closed if not ``"wal"``).
- Per-connection ``PRAGMA synchronous = FULL;`` (verified ``== 2``),
  ``PRAGMA foreign_keys = ON;``, and ``PRAGMA busy_timeout = 5000;``.
- Single ``BEGIN IMMEDIATE ... COMMIT`` transaction per submission.
- Server-assigned ``ack_id`` and ``persisted_at_utc`` inside the transaction.
- Commit-before-Durable-ACK: ``DurableAck`` is returned only after ``COMMIT`` succeeds.
- Idempotent replay (same ``event_id`` + ``payload_sha256``) vs. conflict
  (``EventIdConflictError`` when ``payload_sha256`` differs).
- Application-level append-only: no update or delete methods or SQL statements exist.
  (This is NOT hardware WORM or tamper-proof storage; host-admin deletion remains possible.)
"""
from __future__ import annotations

import os
import secrets
import sqlite3
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .events import (
    AuditReceipt,
    DurableAck,
    EventIdConflictError,
    StorageUnavailableError,
    ValidatedAuditEvent,
    validate_event_id,
)

DIR_MODE = 0o700
DB_FILE_MODE = 0o600
BUSY_TIMEOUT_MS = 5000

_EXPECTED_COLUMNS: frozenset[str] = frozenset(
    {
        "event_id",
        "ack_id",
        "persisted_at_utc",
        "payload_sha256",
        "authenticated_source",
        "schema_version",
        "event_type",
        "severity",
        "incident_id",
        "actor",
        "actor_provenance",
        "action",
        "decision",
        "reason_code",
        "correlation_id",
        "occurred_at_utc",
        "approval_id",
        "call_id",
        "action_binding",
        "event_json",
    }
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_events (
    event_id             TEXT PRIMARY KEY,
    ack_id               TEXT NOT NULL UNIQUE,
    persisted_at_utc     TEXT NOT NULL,
    payload_sha256       TEXT NOT NULL,
    authenticated_source TEXT NOT NULL,
    schema_version       TEXT NOT NULL,
    event_type           TEXT NOT NULL,
    severity             TEXT NOT NULL,
    incident_id          TEXT,
    actor                TEXT NOT NULL,
    actor_provenance     TEXT NOT NULL,
    action               TEXT NOT NULL,
    decision             TEXT NOT NULL,
    reason_code          TEXT NOT NULL,
    correlation_id       TEXT,
    occurred_at_utc      TEXT,
    approval_id          TEXT,
    call_id              TEXT,
    action_binding       TEXT,
    event_json           BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_events_incident ON audit_events (incident_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_source_type ON audit_events (authenticated_source, event_type);
"""


def _default_utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_ack_id() -> str:
    return f"ack-{secrets.token_hex(16)}"


def _chmod_if_exists(path: Path, mode: int) -> None:
    if path.exists():
        os.chmod(path, mode)


def _is_posix() -> bool:
    return os.name == "posix"


class AuditStore:
    """Thread-safe, append-only SQLite 3 audit log store (no HTTP concerns)."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        clock: Callable[[], str] = _default_utc_now,
        ack_id_factory: Callable[[], str] = _default_ack_id,
    ) -> None:
        self.db_path = Path(db_path)
        self._clock = clock
        self._ack_id_factory = ack_id_factory
        self._write_lock = threading.Lock()
        self._initialize()

    def _initialize(self) -> None:
        try:
            parent = self.db_path.parent
            created = not parent.exists()
            if created:
                parent.mkdir(parents=True, mode=DIR_MODE, exist_ok=True)
                if _is_posix():
                    os.chmod(parent, DIR_MODE)
            if _is_posix():
                actual_dir_mode = stat.S_IMODE(parent.stat().st_mode)
                if actual_dir_mode != DIR_MODE:
                    raise StorageUnavailableError(
                        f"Existing audit directory permissions must be 0700, got {oct(actual_dir_mode)}."
                    )

            con = self._open_raw_connection()
            try:
                mode_row = con.execute("PRAGMA journal_mode = WAL;").fetchone()
                journal_mode = str(mode_row[0]).lower() if mode_row else ""
                if journal_mode != "wal":
                    raise StorageUnavailableError(
                        f"SQLite journal_mode must be 'wal', got '{journal_mode}'."
                    )
                self._apply_and_verify_connection_pragmas(con)
                con.executescript(SCHEMA_SQL)
                self._verify_schema(con)
            finally:
                con.close()

            self._enforce_db_file_permissions()
        except StorageUnavailableError:
            raise
        except (OSError, sqlite3.Error) as err:
            raise StorageUnavailableError(f"Failed to initialize audit database: {type(err).__name__}.") from None

    def _open_raw_connection(self) -> sqlite3.Connection:
        con = sqlite3.connect(
            str(self.db_path),
            timeout=BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,
        )
        con.row_factory = sqlite3.Row
        return con

    @staticmethod
    def _apply_and_verify_connection_pragmas(con: sqlite3.Connection) -> None:
        con.execute("PRAGMA synchronous = FULL;")
        sync_row = con.execute("PRAGMA synchronous;").fetchone()
        sync_val = int(sync_row[0]) if sync_row else -1
        if sync_val != 2:
            raise StorageUnavailableError(
                f"SQLite synchronous pragma must be FULL (2), got {sync_val}."
            )
        con.execute("PRAGMA foreign_keys = ON;")
        con.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS};")

    def _connect(self) -> sqlite3.Connection:
        try:
            con = self._open_raw_connection()
        except sqlite3.Error as err:
            raise StorageUnavailableError(f"Cannot open audit database: {type(err).__name__}.") from None
        try:
            mode_row = con.execute("PRAGMA journal_mode;").fetchone()
            journal_mode = str(mode_row[0]).lower() if mode_row else ""
            if journal_mode != "wal":
                raise StorageUnavailableError(
                    f"SQLite journal_mode must be 'wal', got '{journal_mode}'."
                )
            self._apply_and_verify_connection_pragmas(con)
            return con
        except StorageUnavailableError:
            con.close()
            raise
        except sqlite3.Error as err:
            con.close()
            raise StorageUnavailableError(f"Failed to configure audit connection: {type(err).__name__}.") from None

    def _enforce_db_file_permissions(self) -> None:
        if not _is_posix():
            return
        for suffix in ("", "-wal", "-shm"):
            _chmod_if_exists(Path(f"{self.db_path}{suffix}"), DB_FILE_MODE)

    @staticmethod
    def _verify_schema(con: sqlite3.Connection) -> None:
        rows = con.execute("PRAGMA table_info(audit_events);").fetchall()
        actual_cols = {str(r["name"]) for r in rows}
        if not rows or actual_cols != _EXPECTED_COLUMNS:
            raise StorageUnavailableError("Audit database schema is invalid or corrupted.")

    def append(self, event: ValidatedAuditEvent) -> DurableAck:
        """Persist a validated event and return a DurableAck ONLY after COMMIT succeeds."""
        if not isinstance(event, ValidatedAuditEvent):
            raise TypeError("event must be a ValidatedAuditEvent instance.")

        with self._write_lock:
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE;")
                persisted_at_utc = self._clock()
                ack_id = self._ack_id_factory()
                try:
                    con.execute(
                        """
                        INSERT INTO audit_events (
                            event_id, ack_id, persisted_at_utc, payload_sha256,
                            authenticated_source, schema_version, event_type, severity,
                            incident_id, actor, actor_provenance, action, decision,
                            reason_code, correlation_id, occurred_at_utc,
                            approval_id, call_id, action_binding, event_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            event.event_id,
                            ack_id,
                            persisted_at_utc,
                            event.payload_sha256,
                            event.authenticated_source,
                            event.schema_version,
                            event.event_type,
                            event.severity,
                            event.incident_id,
                            event.actor,
                            event.actor_provenance,
                            event.action,
                            event.decision,
                            event.reason_code,
                            event.correlation_id,
                            event.occurred_at_utc,
                            event.approval_id,
                            event.call_id,
                            event.action_binding,
                            event.canonical_bytes,
                        ),
                    )
                except sqlite3.IntegrityError:
                    existing = con.execute(
                        """
                        SELECT ack_id, persisted_at_utc, payload_sha256
                        FROM audit_events
                        WHERE event_id = ?;
                        """,
                        (event.event_id,),
                    ).fetchone()
                    con.execute("ROLLBACK;")
                    if existing is None:
                        raise StorageUnavailableError("Audit insert failed due to constraint violation.") from None
                    if str(existing["payload_sha256"]) != event.payload_sha256:
                        raise EventIdConflictError() from None
                    return DurableAck(
                        ack_id=str(existing["ack_id"]),
                        event_id=event.event_id,
                        payload_sha256=event.payload_sha256,
                        persisted_at_utc=str(existing["persisted_at_utc"]),
                        idempotent_replay=True,
                    )
                except sqlite3.Error:
                    con.execute("ROLLBACK;")
                    raise StorageUnavailableError("Audit database insert failed.") from None

                # Commit MUST succeed before constructing or returning a DurableAck.
                con.execute("COMMIT;")
            except (EventIdConflictError, StorageUnavailableError):
                raise
            except sqlite3.Error as err:
                try:
                    if con.in_transaction:
                        con.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise StorageUnavailableError(
                    f"Audit database transaction failed: {type(err).__name__}."
                ) from None
            finally:
                con.close()

            self._enforce_db_file_permissions()
            return DurableAck(
                ack_id=ack_id,
                event_id=event.event_id,
                payload_sha256=event.payload_sha256,
                persisted_at_utc=persisted_at_utc,
                idempotent_replay=False,
            )

    def get_receipt(self, event_id: str) -> AuditReceipt | None:
        """Read-only lookup returning minimal receipt fields for ``event_id``, or ``None``."""
        validated_id = validate_event_id(event_id)
        con = self._connect()
        try:
            row = con.execute(
                """
                SELECT
                    event_id, ack_id, payload_sha256, persisted_at_utc,
                    event_type, authenticated_source, incident_id,
                    correlation_id, approval_id, call_id, action_binding
                FROM audit_events
                WHERE event_id = ?;
                """,
                (validated_id,),
            ).fetchone()
        except sqlite3.Error as err:
            raise StorageUnavailableError(
                f"Audit database lookup failed: {type(err).__name__}."
            ) from None
        finally:
            con.close()

        if row is None:
            return None
        return AuditReceipt(
            event_id=str(row["event_id"]),
            ack_id=str(row["ack_id"]),
            payload_sha256=str(row["payload_sha256"]),
            persisted_at_utc=str(row["persisted_at_utc"]),
            event_type=str(row["event_type"]),
            authenticated_source=str(row["authenticated_source"]),
            incident_id=None if row["incident_id"] is None else str(row["incident_id"]),
            correlation_id=None if row["correlation_id"] is None else str(row["correlation_id"]),
            approval_id=None if row["approval_id"] is None else str(row["approval_id"]),
            call_id=None if row["call_id"] is None else str(row["call_id"]),
            action_binding=None if row["action_binding"] is None else str(row["action_binding"]),
        )
