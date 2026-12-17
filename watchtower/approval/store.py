"""Durable approval records (SQLite, stdlib only).

Each decision is one row. Rows are never edited except for the one transition
approved -> consumed, which happens inside a BEGIN IMMEDIATE transaction so two
concurrent consume attempts cannot both succeed. Because the state is on disk,
a consumed approval stays consumed after a restart (approval contract, section 6).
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
    state           TEXT NOT NULL CHECK (state IN ('approved', 'denied', 'consumed')),
    decided_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    consumed_at     TEXT
)
"""


class ApprovalStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        con = self._connect()
        try:
            con.execute(SCHEMA)
        finally:
            # sqlite3's own context manager commits but does not close; close explicitly
            # so the file is released (matters on Windows for temp-dir cleanup).
            con.close()

    def _connect(self) -> sqlite3.Connection:
        # isolation_level=None: explicit transactions only (see write()).
        con = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        con.row_factory = sqlite3.Row
        return con

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        """One write transaction. Takes the database write lock up front (BEGIN IMMEDIATE)."""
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
