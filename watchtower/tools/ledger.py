"""Tool Backend restart ledger (SQLite, stdlib only). Owner B. Phase 5.

Kept in its own database file, separate from the Payment Worker Simulation state, so a scenario reset
cannot erase it (audit contract 8.3).

Protocol around any restart effect (the effect is NOT reachable from restart_service in this build):
  1. write_intent(execution_id)   committed BEFORE the effect acts
  2. effect runs on the simulation state
  3. write_result(execution_id, executed | failed)   committed after the effect
If the process dies between 1 and 3, recover() on the next start marks the intent 'unknown'. An unknown
restart is never retried. The row is kept so the outcome is recorded instead of silently lost.

Audit delivery of these rows (restart_execution_result) is not wired yet: it needs Owner A's Audit
endpoint and the Backend outbox sender. This module only records the local facts.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

RESULTS = frozenset({"executed", "failed", "unknown"})
DEFAULT_LEDGER = Path(__file__).resolve().parent / "runtime" / "restart_ledger.sqlite3"

SCHEMA = """
CREATE TABLE IF NOT EXISTS restart_execution (
    execution_id  TEXT PRIMARY KEY,
    approval_id   TEXT NOT NULL,
    service       TEXT NOT NULL,
    intent_at     TEXT NOT NULL,
    result        TEXT CHECK (result IS NULL OR result IN ('executed', 'failed', 'unknown')),
    result_at     TEXT,
    recovered     INTEGER NOT NULL DEFAULT 0 CHECK (recovered IN (0, 1))
);
"""


class RestartLedger:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        con = self._connect()
        try:
            con.executescript(SCHEMA)
        finally:
            con.close()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        con.row_factory = sqlite3.Row
        return con

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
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

    def write_intent(self, execution_id: str, approval_id: str, service: str, now: str) -> None:
        with self.write() as con:  # durable before the effect acts
            con.execute("INSERT INTO restart_execution (execution_id, approval_id, service, intent_at) "
                        "VALUES (?, ?, ?, ?)", (execution_id, approval_id, service, now))

    def write_result(self, execution_id: str, result: str, now: str) -> None:
        if result not in RESULTS - {"unknown"}:
            raise ValueError("result must be executed or failed; unknown is written only by recover()")
        with self.write() as con:
            cur = con.execute("UPDATE restart_execution SET result = ?, result_at = ? "
                              "WHERE execution_id = ? AND result IS NULL", (result, now, execution_id))
            if cur.rowcount != 1:
                raise RuntimeError("no open intent for this execution_id")

    def recover(self, now: str) -> int:
        """Mark every intent without a result as unknown. Returns how many were marked."""
        with self.write() as con:
            cur = con.execute("UPDATE restart_execution SET result = 'unknown', result_at = ?, recovered = 1 "
                              "WHERE result IS NULL", (now,))
            return cur.rowcount

    def get(self, execution_id: str) -> dict | None:
        con = self._connect()
        try:
            row = con.execute("SELECT * FROM restart_execution WHERE execution_id = ?", (execution_id,)).fetchone()
        finally:
            con.close()
        return None if row is None else dict(row)
