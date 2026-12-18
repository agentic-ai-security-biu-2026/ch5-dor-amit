"""Policy Enforcement's own durable state (SQLite, stdlib only). Owner B.

Two facts Layer 3 needs for restart preconditions, both recorded by Policy itself, never by the LLM:
  diagnostic_evidence  execution_id of each run_diagnostic that Policy saw succeed (outcome EXECUTED),
                       with its incident and service. A restart may cite only one of these.
  restart_attempts     each restart that Policy forwarded, written BEFORE the forward, so the cooldown
                       still holds after a crash. The outcome is filled in afterwards (may stay unknown).

The database lives under watchtower/policy/runtime/ (gitignored). Its path comes from POLICY_STATE_DB.
A database that cannot be opened stops the service at startup (fail closed).
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS diagnostic_evidence (
    execution_id  TEXT PRIMARY KEY,
    incident_id   TEXT NOT NULL,
    service       TEXT NOT NULL,
    check_name    TEXT NOT NULL,
    recorded_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS restart_attempts (
    attempt_id  TEXT PRIMARY KEY,
    call_id     TEXT NOT NULL,
    service     TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    outcome     TEXT
);
"""


class PolicyState:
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

    def record_evidence(self, execution_id: str, incident_id: str, service: str, check: str, now: str) -> None:
        with self.write() as con:
            con.execute("INSERT OR IGNORE INTO diagnostic_evidence VALUES (?, ?, ?, ?, ?)",
                        (execution_id, incident_id, service, check, now))

    def evidence_recorded_at(self, execution_id: str, incident_id: str, service: str) -> str | None:
        """Timestamp of a matching diagnostic, or None. Matches on all three fields, never on one alone."""
        con = self._connect()
        try:
            row = con.execute(
                "SELECT recorded_at FROM diagnostic_evidence WHERE execution_id = ? AND incident_id = ? AND service = ?",
                (execution_id, incident_id, service)).fetchone()
        finally:
            con.close()
        return None if row is None else row["recorded_at"]

    def last_restart_started(self, service: str) -> str | None:
        con = self._connect()
        try:
            row = con.execute("SELECT MAX(started_at) AS last FROM restart_attempts WHERE service = ?",
                              (service,)).fetchone()
        finally:
            con.close()
        return row["last"]

    def record_restart_started(self, attempt_id: str, call_id: str, service: str, now: str) -> None:
        with self.write() as con:
            con.execute("INSERT INTO restart_attempts (attempt_id, call_id, service, started_at, outcome) "
                        "VALUES (?, ?, ?, ?, NULL)", (attempt_id, call_id, service, now))

    def record_restart_outcome(self, attempt_id: str, outcome: str) -> None:
        with self.write() as con:
            con.execute("UPDATE restart_attempts SET outcome = ? WHERE attempt_id = ? AND outcome IS NULL",
                        (outcome, attempt_id))


def parse_utc(value: str) -> datetime:
    """A stored UTC timestamp as an aware datetime, so it can be compared with the clock."""
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
