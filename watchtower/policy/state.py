"""Policy Enforcement's own durable state (SQLite, stdlib only). Owner B.

Facts Layer 3 needs for restart preconditions, recorded by Policy itself, never by the LLM:
  diagnostic_evidence  one row per run_diagnostic that qualifies as outage evidence (restart.py). It
                       stores the Backend-generated timestamp, which freshness is checked against.
  restart_attempts     each restart that Policy forwarded. The row is written BEFORE the forward, so a
                       crash mid-forward leaves it open. An open row (outcome NULL) counts as UNKNOWN.
                       The outcome is filled in afterwards, from the Backend's answer only.

Blocking and cooldown rules (proposed MVP defaults; restart.py holds the values):
  - Only a CONFIRMED_EXECUTED outcome starts the cooldown, anchored to the Backend's completion time.
    Attempts, denials, and confirmed failures do not start it.
  - An UNKNOWN effective outcome blocks every restart of the service until reconcile() records a verified
    resolution. The cooldown timer never clears it.

Schema changes apply to new databases only. The runtime database is gitignored, so an operator must
delete an older one. A stale schema fails the insert, and that is a deny, not a silent allow.

The database lives under watchtower/policy/runtime/ (gitignored). Its path comes from POLICY_STATE_DB.
A database that cannot be opened stops the service at startup (fail closed).
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

CONFIRMED_EXECUTED = "CONFIRMED_EXECUTED"   # Backend reported the restart executed (completion time known)
CONFIRMED_FAILED = "CONFIRMED_FAILED"       # Backend reported the restart failed before effect
NOT_EXECUTED = "NOT_EXECUTED"               # refused before the Backend acted (4xx)
UNKNOWN = "UNKNOWN"                         # never written by the code path; an open row is UNKNOWN
OUTCOMES = frozenset({CONFIRMED_EXECUTED, CONFIRMED_FAILED, NOT_EXECUTED})
RESOLUTIONS = OUTCOMES  # a reconciliation may only resolve to a verified, non-unknown outcome

SCHEMA = """
CREATE TABLE IF NOT EXISTS diagnostic_evidence (
    execution_id         TEXT PRIMARY KEY,
    incident_id          TEXT NOT NULL,
    service              TEXT NOT NULL,
    check_name           TEXT NOT NULL,
    backend_generated_at TEXT NOT NULL,
    recorded_at          TEXT NOT NULL,
    consumed_by_attempt  TEXT
);
CREATE TABLE IF NOT EXISTS restart_attempts (
    attempt_id           TEXT PRIMARY KEY,
    call_id              TEXT NOT NULL,
    service              TEXT NOT NULL,
    started_at           TEXT NOT NULL,
    outcome              TEXT CHECK (outcome IS NULL OR outcome IN ('CONFIRMED_EXECUTED', 'CONFIRMED_FAILED', 'NOT_EXECUTED')),
    backend_completed_at TEXT,
    resolved_outcome     TEXT CHECK (resolved_outcome IS NULL OR resolved_outcome IN ('CONFIRMED_EXECUTED', 'CONFIRMED_FAILED', 'NOT_EXECUTED')),
    resolved_completed_at TEXT,
    resolved_by          TEXT,
    resolved_at          TEXT
);
"""

class EvidenceAlreadyUsed(RuntimeError):
    """The diagnostic evidence was already claimed by an earlier restart attempt (single use)."""


# The effective outcome of an attempt: a reconciliation, if any, overrides the recorded outcome.
# A NULL result (open or lost attempt) is UNKNOWN.
_EFFECTIVE = "COALESCE(resolved_outcome, outcome, 'UNKNOWN')"
_EFFECTIVE_COMPLETED = "COALESCE(resolved_completed_at, backend_completed_at)"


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

    # --- diagnostic evidence -------------------------------------------------------------

    def record_evidence(self, execution_id: str, incident_id: str, service: str, check: str,
                        backend_generated_at: str, recorded_at: str) -> None:
        with self.write() as con:
            con.execute("INSERT OR IGNORE INTO diagnostic_evidence (execution_id, incident_id, service, check_name, "
                        "backend_generated_at, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (execution_id, incident_id, service, check, backend_generated_at, recorded_at))

    def claim_evidence(self, attempt_id: str, execution_id: str, incident_id: str, service: str) -> None:
        """Single-use evidence: the first restart attempt that starts with it claims it, whatever its outcome.

        Atomic (BEGIN IMMEDIATE). A second attempt with the same evidence raises EvidenceAlreadyUsed, so a failed
        or UNKNOWN attempt can never be retried on the evidence it already used.
        """
        with self.write() as con:
            cur = con.execute(
                "UPDATE diagnostic_evidence SET consumed_by_attempt = ? "
                "WHERE execution_id = ? AND incident_id = ? AND service = ? AND consumed_by_attempt IS NULL",
                (attempt_id, execution_id, incident_id, service))
            if cur.rowcount != 1:
                raise EvidenceAlreadyUsed("diagnostic evidence is unknown or was already used by an attempt")

    def evidence_generated_at(self, execution_id: str, incident_id: str, service: str) -> str | None:
        """Backend-generated time of a matching outage diagnostic, or None. Matches on all three fields."""
        con = self._connect()
        try:
            row = con.execute(
                "SELECT backend_generated_at FROM diagnostic_evidence "
                "WHERE execution_id = ? AND incident_id = ? AND service = ?",
                (execution_id, incident_id, service)).fetchone()
        finally:
            con.close()
        return None if row is None else row["backend_generated_at"]

    # --- restart attempts ----------------------------------------------------------------

    def record_restart_started(self, attempt_id: str, call_id: str, service: str, now: str) -> None:
        with self.write() as con:
            con.execute("INSERT INTO restart_attempts (attempt_id, call_id, service, started_at, outcome) "
                        "VALUES (?, ?, ?, ?, NULL)", (attempt_id, call_id, service, now))

    def record_restart_outcome(self, attempt_id: str, outcome: str, backend_completed_at: str | None = None) -> None:
        """Record the observed outcome. UNKNOWN is never written: an attempt without an outcome stays open."""
        if outcome not in OUTCOMES:
            raise ValueError("outcome must be CONFIRMED_EXECUTED, CONFIRMED_FAILED or NOT_EXECUTED")
        if outcome == CONFIRMED_EXECUTED and backend_completed_at is None:
            raise ValueError("a confirmed execution needs the Backend completion time")
        with self.write() as con:
            cur = con.execute("UPDATE restart_attempts SET outcome = ?, backend_completed_at = ? "
                              "WHERE attempt_id = ? AND outcome IS NULL",
                              (outcome, backend_completed_at, attempt_id))
            if cur.rowcount != 1:
                raise RuntimeError("no open restart attempt with this attempt_id")

    def restart_blocked_by_unknown(self, service: str) -> bool:
        """True while any attempt for this service has an effective UNKNOWN outcome. No timer clears it."""
        con = self._connect()
        try:
            row = con.execute(f"SELECT 1 FROM restart_attempts WHERE service = ? AND {_EFFECTIVE} = 'UNKNOWN' LIMIT 1",
                              (service,)).fetchone()
        finally:
            con.close()
        return row is not None

    def last_confirmed_restart(self, service: str) -> str | None:
        """Backend completion time of the latest CONFIRMED_EXECUTED attempt for this service, or None."""
        con = self._connect()
        try:
            row = con.execute(f"SELECT MAX({_EFFECTIVE_COMPLETED}) AS last FROM restart_attempts "
                              f"WHERE service = ? AND {_EFFECTIVE} = 'CONFIRMED_EXECUTED'",
                              (service,)).fetchone()
        finally:
            con.close()
        return row["last"]

    def reconcile(self, attempt_id: str, resolution: str, operator: str, now: str,
                  backend_completed_at: str | None = None) -> None:
        """Manual reconciliation of an UNKNOWN attempt, after a read-only check of the Backend.

        Operator-only: nothing in the request path calls this. It may only resolve an attempt whose effective
        outcome is UNKNOWN. A CONFIRMED_EXECUTED resolution needs the Backend completion time.
        """
        if resolution not in RESOLUTIONS:
            raise ValueError("resolution must be CONFIRMED_EXECUTED, CONFIRMED_FAILED or NOT_EXECUTED")
        if not operator:
            raise ValueError("an operator name is required")
        if resolution == CONFIRMED_EXECUTED and backend_completed_at is None:
            raise ValueError("a confirmed execution needs the Backend completion time")
        with self.write() as con:
            cur = con.execute(
                f"UPDATE restart_attempts SET resolved_outcome = ?, resolved_completed_at = ?, resolved_by = ?, "
                f"resolved_at = ? WHERE attempt_id = ? AND {_EFFECTIVE} = 'UNKNOWN'",
                (resolution, backend_completed_at, operator, now, attempt_id))
            if cur.rowcount != 1:
                raise RuntimeError("attempt is not open as UNKNOWN; nothing reconciled")


def parse_utc(value: str) -> datetime:
    """A stored UTC timestamp as an aware datetime, so it can be compared with the clock."""
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
