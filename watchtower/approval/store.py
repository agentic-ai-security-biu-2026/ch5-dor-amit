"""Durable approval records and the Audit outbox (SQLite, stdlib only).

Each decision is one row. The only state transitions are:
  pending_audit -> approved | denied   (create: promoted after a verified Audit ACK)
  approved      -> consumed           (consume: committed with its outbox row, then ACKed)
Rows are otherwise never edited. Every transition is one BEGIN IMMEDIATE transaction, so two concurrent
consume attempts cannot both succeed, and a consumed approval stays consumed after a restart (approval
contract, section 6).

audit_outbox holds one row per audit event. It is written in the same transaction as the state change
it records. Delivery to the Audit Service happens after that transaction commits, with the database
lock released, and the row is marked delivered only after a verified Durable ACK. Undelivered rows are
replayed with the same event_id (audit contract sections 6 and 8.3).
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

COLUMNS = ("approval_id", "approver", "approver_role", "incident_id", "service", "action",
           "action_binding", "decision", "state", "decided_at", "expires_at", "consumed_at")

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    approval_id     TEXT PRIMARY KEY,
    approver        TEXT NOT NULL,
    approver_role   TEXT NOT NULL,
    incident_id     TEXT NOT NULL,
    service         TEXT NOT NULL,
    action          TEXT NOT NULL,
    action_binding  TEXT NOT NULL,
    decision        TEXT NOT NULL CHECK (decision IN ('approved', 'denied')),
    state           TEXT NOT NULL CHECK (state IN ('pending_audit', 'approved', 'denied', 'consumed')),
    decided_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    consumed_at     TEXT
)
"""

OUTBOX_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_outbox (
    event_id          TEXT PRIMARY KEY,
    approval_id       TEXT NOT NULL,
    event_type        TEXT NOT NULL,
    payload_json      TEXT NOT NULL,
    payload_sha256    TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    delivered         INTEGER NOT NULL DEFAULT 0 CHECK (delivered IN (0, 1)),
    ack_id            TEXT,
    persisted_at_utc  TEXT
)
"""


class ApprovalStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        con = self._connect()
        try:
            self._migrate(con)
            con.execute(SCHEMA)
            con.execute(OUTBOX_SCHEMA)
        finally:
            # sqlite3's own context manager commits but does not close; close explicitly
            # so the file is released (matters on Windows for temp-dir cleanup).
            con.close()

    def _connect(self) -> sqlite3.Connection:
        # isolation_level=None: explicit transactions only (see write()).
        con = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        con.row_factory = sqlite3.Row
        return con

    @staticmethod
    def _migrate(con: sqlite3.Connection) -> None:
        """Databases created before Phase 3 lack the 'pending_audit' state. Rebuild the table once."""
        found = con.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'approvals'").fetchone()
        if found is None or "pending_audit" in found[0]:
            return
        con.execute("BEGIN IMMEDIATE")
        try:
            con.execute("ALTER TABLE approvals RENAME TO approvals_pre_phase3")
            con.execute(SCHEMA)
            cols = ", ".join(COLUMNS)
            con.execute(f"INSERT INTO approvals ({cols}) SELECT {cols} FROM approvals_pre_phase3")
            con.execute("DROP TABLE approvals_pre_phase3")
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        """One write transaction. Takes the database write lock up front (BEGIN IMMEDIATE).
        Never hold this across a network call."""
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            yield con
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def read(self, approval_id: str) -> dict | None:
        con = self._connect()
        try:
            row = con.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
        finally:
            con.close()
        return None if row is None else dict(row)

    def outbox_row(self, event_id: str) -> dict | None:
        con = self._connect()
        try:
            row = con.execute("SELECT * FROM audit_outbox WHERE event_id = ?", (event_id,)).fetchone()
        finally:
            con.close()
        return None if row is None else dict(row)

    def undelivered(self) -> list[dict]:
        con = self._connect()
        try:
            rows = con.execute("SELECT * FROM audit_outbox WHERE delivered = 0 ORDER BY created_at, event_id").fetchall()
        finally:
            con.close()
        return [dict(r) for r in rows]
