"""Unit tests for WP8-A1 Audit domain validation and durable SQLite storage core."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from watchtower.audit import (
    DB_FILE_MODE,
    DIR_MODE,
    EVENT_TYPES,
    MAX_METADATA_KEYS,
    MAX_RAW_EVENT_BYTES,
    PRODUCER_ALLOWLIST,
    AuditStore,
    EventIdConflictError,
    InvalidEventError,
    InvalidEventIdError,
    ProducerNotAuthorizedError,
    StorageUnavailableError,
    canonical_json_bytes,
    compute_payload_sha256,
    parse_and_validate_event,
    parse_strict_json_object,
    validate_event_request,
)

INCIDENT_ID = "inc-" + "a" * 32
APPROVAL_ID = "apr-" + "b" * 32
ACTION_BINDING = "c" * 64


def _make_event(
    *,
    event_id: str | None = None,
    event_type: str = "tool_policy_decision",
    source: str = "policy_enforcement",
    actor: str = "policy_enforcement",
    actor_provenance: str = "service_self",
    severity: str = "info",
    incident_id: str | None = INCIDENT_ID,
    action: str = "query_logs",
    decision: str = "allow",
    reason_code: str = "allowed_read_only",
    correlation_id: str | None = "call-1234",
    occurred_at_utc: str | None = "2026-12-19T10:00:00Z",
    include_occurred: bool = True,
    metadata: dict | None = None,
) -> dict:
    event = {
        "schema_version": "1.0.0",
        "event_id": event_id or ("evt-" + "1" * 32),
        "event_type": event_type,
        "severity": severity,
        "incident_id": incident_id,
        "source": source,
        "actor": actor,
        "actor_provenance": actor_provenance,
        "action": action,
        "decision": decision,
        "reason_code": reason_code,
        "correlation_id": correlation_id,
        "metadata": {} if metadata is None else metadata,
    }
    if include_occurred:
        event["occurred_at_utc"] = occurred_at_utc
    return event


def _approval_consumed_event(event_id: str | None = None) -> dict:
    return _make_event(
        event_id=event_id or ("evt-" + "2" * 32),
        event_type="approval_consumed",
        source="approval_interface",
        actor="policy_enforcement",
        actor_provenance="delegated_caller",
        severity="high",
        action="approval_consume",
        decision="consumed",
        reason_code="approval_consumed",
        correlation_id=APPROVAL_ID,
        metadata={"call_id": "call-abc123", "action_binding": ACTION_BINDING},
    )


class TestStrictJsonAndCanonicalHash(unittest.TestCase):
    def test_rejects_duplicate_keys_top_level_and_nested(self) -> None:
        with self.assertRaises(InvalidEventError):
            parse_strict_json_object('{"a":1,"a":2}')
        with self.assertRaises(InvalidEventError):
            parse_strict_json_object('{"meta":{"k":1,"k":2}}')

    def test_rejects_non_finite_constants(self) -> None:
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token), self.assertRaises(InvalidEventError):
                parse_strict_json_object(f'{{"x":{token}}}')

    def test_rejects_non_object_invalid_utf8_surrogates_and_oversized(self) -> None:
        for bad in (b"[1,2,3]", b'"hello"', b"null", b"\xff\xfe"):
            with self.subTest(bad=bad), self.assertRaises(InvalidEventError):
                parse_strict_json_object(bad)
        with self.assertRaises(InvalidEventError):
            parse_strict_json_object('{"a":"\ud800"}')
        oversized = b'{"a":"' + b"x" * MAX_RAW_EVENT_BYTES + b'"}'
        with self.assertRaises(InvalidEventError):
            parse_strict_json_object(oversized)

    def test_canonical_digest_matches_rev4_formula(self) -> None:
        event = _make_event()
        expected_bytes = json.dumps(
            event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        expected_sha = hashlib.sha256(expected_bytes).hexdigest()

        validated = validate_event_request(event, authenticated_source="policy_enforcement")
        self.assertEqual(validated.canonical_bytes, expected_bytes)
        self.assertEqual(validated.payload_sha256, expected_sha)
        self.assertEqual(compute_payload_sha256(canonical_json_bytes(event)), expected_sha)

    def test_occurred_at_utc_hashed_only_when_present(self) -> None:
        ev_omitted = _make_event(include_occurred=False)
        ev_null = _make_event(include_occurred=True, occurred_at_utc=None)
        v1 = validate_event_request(ev_omitted, authenticated_source="policy_enforcement")
        v2 = validate_event_request(ev_null, authenticated_source="policy_enforcement")
        self.assertNotIn(b"occurred_at_utc", v1.canonical_bytes)
        self.assertIn(b'"occurred_at_utc":null', v2.canonical_bytes)
        self.assertNotEqual(v1.payload_sha256, v2.payload_sha256)


class TestSchemaAndAuthorization(unittest.TestCase):
    def test_catalog_has_exact_13_events_and_no_direct_harness(self) -> None:
        self.assertEqual(len(EVENT_TYPES), 13)
        self.assertNotIn("harness", PRODUCER_ALLOWLIST)
        covered = set().union(*PRODUCER_ALLOWLIST.values())
        self.assertEqual(covered, EVENT_TYPES)

    def test_rejects_server_generated_and_unknown_fields(self) -> None:
        for field in ("persisted_at_utc", "ack_id", "unknown_extra"):
            ev = _make_event()
            ev[field] = "2026-12-19T10:00:00Z"
            with self.subTest(field=field), self.assertRaises(InvalidEventError):
                validate_event_request(ev, authenticated_source="policy_enforcement")

    def test_rejects_missing_required_field(self) -> None:
        ev = _make_event()
        del ev["reason_code"]
        with self.assertRaises(InvalidEventError):
            validate_event_request(ev, authenticated_source="policy_enforcement")

    def test_rejects_invalid_timestamps_and_enums(self) -> None:
        bad_ts = _make_event(occurred_at_utc="2026-02-30T10:00:00Z")
        with self.assertRaises(InvalidEventError):
            validate_event_request(bad_ts, authenticated_source="policy_enforcement")
        bad_sev = _make_event(severity="debug")
        with self.assertRaises(InvalidEventError):
            validate_event_request(bad_sev, authenticated_source="policy_enforcement")
        bad_dec = _make_event(decision="maybe")
        with self.assertRaises(InvalidEventError):
            validate_event_request(bad_dec, authenticated_source="policy_enforcement")

    def test_metadata_bounds_sensitive_keys_and_secret_patterns(self) -> None:
        too_many = {f"k{i}": i for i in range(MAX_METADATA_KEYS + 1)}
        with self.assertRaises(InvalidEventError):
            validate_event_request(
                _make_event(metadata=too_many), authenticated_source="policy_enforcement"
            )
        with self.assertRaises(InvalidEventError):
            validate_event_request(
                _make_event(metadata={"api_token": "abc"}),
                authenticated_source="policy_enforcement",
            )
        with self.assertRaises(InvalidEventError):
            validate_event_request(
                _make_event(metadata={"note": "Bearer synthetic-canary-value"}),
                authenticated_source="policy_enforcement",
            )
        # F2: case-insensitive Bearer detection.
        for prefix in ("bearer ", "BEARER ", "bEaReR "):
            with self.subTest(prefix=prefix), self.assertRaises(InvalidEventError):
                validate_event_request(
                    _make_event(metadata={"note": f"{prefix}synthetic-canary-value"}),
                    authenticated_source="policy_enforcement",
                )
        with self.assertRaises(InvalidEventError):
            validate_event_request(
                _make_event(metadata={"note": "-----BEGIN RSA PRIVATE KEY-----"}),
                authenticated_source="policy_enforcement",
            )
        with self.assertRaises(InvalidEventError):
            validate_event_request(
                _make_event(metadata={"nested": {"a": 1}}),
                authenticated_source="policy_enforcement",
            )
        with self.assertRaises(InvalidEventError):
            validate_event_request(
                _make_event(metadata={"bad_float": float("inf")}),
                authenticated_source="policy_enforcement",
            )

    def test_source_mismatch_and_disallowed_event_type_raise_403(self) -> None:
        ev = _make_event(source="mcp_gateway", actor="mcp_gateway")
        with self.assertRaises(ProducerNotAuthorizedError):
            validate_event_request(ev, authenticated_source="policy_enforcement")

        with self.assertRaises(ProducerNotAuthorizedError):
            validate_event_request(
                _make_event(
                    event_type="restart_execution_result",
                    source="policy_enforcement",
                    actor="policy_enforcement",
                ),
                authenticated_source="policy_enforcement",
            )

        with self.assertRaises(ProducerNotAuthorizedError):
            validate_event_request(
                _make_event(
                    event_type="harness_investigation_observed",
                    source="harness",
                    actor="harness",
                ),
                authenticated_source="harness",
            )

    def test_approval_and_harness_relay_provenance_rules(self) -> None:
        # Valid approval_decision_recorded
        validate_event_request(
            _make_event(
                event_type="approval_decision_recorded",
                source="approval_interface",
                actor="oncall_engineer",
                actor_provenance="asserted_human_approver",
                decision="approved",
                correlation_id=APPROVAL_ID,
                metadata={"action_binding": ACTION_BINDING},
            ),
            authenticated_source="approval_interface",
        )
        # Valid approval_consumed
        validate_event_request(_approval_consumed_event(), authenticated_source="approval_interface")

        # approval_consumed missing action_binding -> InvalidEventError
        bad_consumed = _approval_consumed_event()
        bad_consumed["metadata"] = {"call_id": "call-abc123"}
        with self.assertRaises(InvalidEventError):
            validate_event_request(bad_consumed, authenticated_source="approval_interface")

        # Valid relayed input_trust_rejected (incident_id must be null)
        validate_event_request(
            _make_event(
                event_type="input_trust_rejected",
                source="policy_enforcement",
                actor="harness",
                actor_provenance="delegated_caller",
                incident_id=None,
                decision="rejected",
                correlation_id=None,
            ),
            authenticated_source="policy_enforcement",
        )
        # input_trust_rejected with non-null incident_id -> rejected
        with self.assertRaises(InvalidEventError):
            validate_event_request(
                _make_event(
                    event_type="input_trust_rejected",
                    source="policy_enforcement",
                    actor="harness",
                    actor_provenance="delegated_caller",
                    incident_id=INCIDENT_ID,
                    decision="rejected",
                ),
                authenticated_source="policy_enforcement",
            )

    def test_isolated_test_anonymous_only_in_test_mode(self) -> None:
        ev = _make_event(
            source="anonymous_test",
            actor="anonymous_test",
            actor_provenance="isolated_test_anonymous",
        )
        with self.assertRaises(ProducerNotAuthorizedError):
            validate_event_request(ev, authenticated_source="anonymous_test", identity_disabled_test_mode=False)
        validated = validate_event_request(
            ev, authenticated_source="anonymous_test", identity_disabled_test_mode=True
        )
        self.assertEqual(validated.authenticated_source, "anonymous_test")

        # F4: isolated_test_anonymous must not bypass event-specific metadata bindings.
        bad_anon_consumed = _make_event(
            event_type="approval_consumed",
            source="anonymous_test",
            actor="anonymous_test",
            actor_provenance="isolated_test_anonymous",
            correlation_id=APPROVAL_ID,
            metadata={"call_id": "call-abc123"},
        )
        with self.assertRaises(InvalidEventError):
            validate_event_request(
                bad_anon_consumed,
                authenticated_source="anonymous_test",
                identity_disabled_test_mode=True,
            )

    def test_event_specific_required_bindings_rev4_section_3_2(self) -> None:
        # F1: missing required metadata/correlation fields must fail closed.
        missing_cases = [
            (
                "approval_interface",
                _make_event(
                    event_type="approval_decision_recorded",
                    source="approval_interface",
                    actor="oncall_engineer",
                    actor_provenance="asserted_human_approver",
                    decision="approved",
                    correlation_id=APPROVAL_ID,
                    metadata={},
                ),
            ),
            (
                "approval_interface",
                _make_event(
                    event_type="approval_consume_attempted",
                    source="approval_interface",
                    actor="policy_enforcement",
                    actor_provenance="delegated_caller",
                    decision="rejected",
                    correlation_id=APPROVAL_ID,
                    metadata={},
                ),
            ),
            (
                "policy_enforcement",
                _make_event(
                    event_type="tool_policy_decision",
                    source="policy_enforcement",
                    actor="policy_enforcement",
                    actor_provenance="service_self",
                    correlation_id=None,
                ),
            ),
            (
                "policy_enforcement",
                _make_event(
                    event_type="restart_authorization_intent",
                    source="policy_enforcement",
                    actor="policy_enforcement",
                    actor_provenance="service_self",
                    metadata={"approval_id": APPROVAL_ID},
                ),
            ),
            (
                "policy_enforcement",
                _make_event(
                    event_type="policy_restart_outcome_observed",
                    source="policy_enforcement",
                    actor="policy_enforcement",
                    actor_provenance="service_self",
                    decision="failed",
                    metadata={},
                ),
            ),
            (
                "mcp_gateway",
                _make_event(
                    event_type="gateway_forward_observed",
                    source="mcp_gateway",
                    actor="mcp_gateway",
                    actor_provenance="service_self",
                    decision="observed",
                    correlation_id=None,
                ),
            ),
            (
                "tool_backend",
                _make_event(
                    event_type="read_only_tool_executed",
                    source="tool_backend",
                    actor="tool_backend",
                    actor_provenance="service_self",
                    decision="executed",
                    metadata={},
                ),
            ),
            (
                "tool_backend",
                _make_event(
                    event_type="restart_execution_result",
                    source="tool_backend",
                    actor="tool_backend",
                    actor_provenance="service_self",
                    decision="executed",
                    metadata={"approval_id": APPROVAL_ID},
                ),
            ),
        ]
        for auth_src, payload in missing_cases:
            with self.subTest(event_type=payload["event_type"]), self.assertRaises(InvalidEventError):
                validate_event_request(payload, authenticated_source=auth_src)

        # Positive checks for the newly enforced bindings.
        validate_event_request(
            _make_event(
                event_type="restart_authorization_intent",
                source="policy_enforcement",
                actor="policy_enforcement",
                actor_provenance="service_self",
                metadata={"approval_id": APPROVAL_ID, "action_binding": ACTION_BINDING},
            ),
            authenticated_source="policy_enforcement",
        )
        validate_event_request(
            _make_event(
                event_type="read_only_tool_executed",
                source="tool_backend",
                actor="tool_backend",
                actor_provenance="service_self",
                decision="executed",
                metadata={"execution_id": "exec-001"},
            ),
            authenticated_source="tool_backend",
        )
        validate_event_request(
            _make_event(
                event_type="restart_execution_result",
                source="tool_backend",
                actor="tool_backend",
                actor_provenance="service_self",
                decision="executed",
                metadata={"approval_id": APPROVAL_ID, "execution_id": "exec-002"},
            ),
            authenticated_source="tool_backend",
        )

    def test_identity_auth_denied_requires_unauthenticated_caller(self) -> None:
        validate_event_request(
            _make_event(
                event_type="identity_auth_denied",
                source="mcp_gateway",
                actor="unauthenticated",
                actor_provenance="unauthenticated_caller",
                incident_id=None,
                decision="deny",
                reason_code="unauthorized",
            ),
            authenticated_source="mcp_gateway",
        )
        with self.assertRaises(InvalidEventError):
            validate_event_request(
                _make_event(
                    event_type="identity_auth_denied",
                    source="mcp_gateway",
                    actor="mcp_gateway",
                    actor_provenance="service_self",
                    decision="deny",
                ),
                authenticated_source="mcp_gateway",
            )


class TestAuditStoreDurabilityAndReceipts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.audit_dir = Path(self._tmp.name) / "audit"
        self.db_path = self.audit_dir / "audit.db"
        self._counter = 0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _next_ack(self) -> str:
        self._counter += 1
        return f"ack-{self._counter:032x}"

    def _new_store(self, clock_time: str = "2026-12-19T12:00:00Z") -> AuditStore:
        return AuditStore(
            self.db_path,
            clock=lambda: clock_time,
            ack_id_factory=self._next_ack,
        )

    def test_new_event_persistence_idempotent_replay_and_conflict(self) -> None:
        store = self._new_store("2026-12-19T12:00:00Z")
        ev = parse_and_validate_event(
            json.dumps(_make_event()).encode("utf-8"),
            authenticated_source="policy_enforcement",
        )

        ack1 = store.append(ev)
        self.assertFalse(ack1.idempotent_replay)
        self.assertEqual(ack1.event_id, ev.event_id)
        self.assertEqual(ack1.persisted_at_utc, "2026-12-19T12:00:00Z")
        self.assertEqual(ack1.payload_sha256, ev.payload_sha256)

        # Replay returns original ack_id and persisted_at_utc.
        store2 = self._new_store("2026-12-19T13:30:00Z")
        ack2 = store2.append(ev)
        self.assertTrue(ack2.idempotent_replay)
        self.assertEqual(ack2.ack_id, ack1.ack_id)
        self.assertEqual(ack2.persisted_at_utc, ack1.persisted_at_utc)

        # Conflict: same event_id, different payload.
        altered = validate_event_request(
            _make_event(reason_code="different_reason"),
            authenticated_source="policy_enforcement",
        )
        with self.assertRaises(EventIdConflictError):
            store2.append(altered)

        # Stored record must remain untouched.
        receipt = store2.get_receipt(ev.event_id)
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertEqual(receipt.payload_sha256, ev.payload_sha256)
        self.assertEqual(receipt.ack_id, ack1.ack_id)

    def test_concurrent_duplicate_submissions_produce_single_commit(self) -> None:
        store = self._new_store()
        ev = validate_event_request(_approval_consumed_event(), authenticated_source="approval_interface")
        barrier = threading.Barrier(8)
        acks = []
        errors = []
        lock = threading.Lock()

        def worker() -> None:
            try:
                barrier.wait(timeout=5)
                ack = store.append(ev)
                with lock:
                    acks.append(ack)
            except Exception as exc:  # noqa: BLE001
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(errors, [])
        self.assertEqual(len(acks), 8)
        new_commits = [a for a in acks if not a.idempotent_replay]
        replays = [a for a in acks if a.idempotent_replay]
        self.assertEqual(len(new_commits), 1)
        self.assertEqual(len(replays), 7)
        self.assertEqual({a.ack_id for a in acks}, {new_commits[0].ack_id})

        con = sqlite3.connect(str(self.db_path))
        try:
            count = con.execute("SELECT COUNT(*) FROM audit_events;").fetchone()[0]
        finally:
            con.close()
        self.assertEqual(count, 1)

    def test_receipt_fields_for_approval_consumed_and_missing_lookup(self) -> None:
        store = self._new_store("2026-12-19T12:05:00Z")
        ev = validate_event_request(_approval_consumed_event(), authenticated_source="approval_interface")
        ack = store.append(ev)

        receipt = store.get_receipt(ev.event_id)
        self.assertIsNotNone(receipt)
        assert receipt is not None
        as_dict = receipt.to_dict()
        self.assertEqual(
            set(as_dict),
            {
                "ok",
                "durable_ack",
                "status",
                "event_id",
                "ack_id",
                "payload_sha256",
                "persisted_at_utc",
                "event_type",
                "authenticated_source",
                "incident_id",
                "correlation_id",
                "approval_id",
                "call_id",
                "action_binding",
            },
        )
        self.assertEqual(receipt.event_id, ev.event_id)
        self.assertEqual(receipt.ack_id, ack.ack_id)
        self.assertEqual(receipt.payload_sha256, ev.payload_sha256)
        self.assertEqual(receipt.persisted_at_utc, "2026-12-19T12:05:00Z")
        self.assertEqual(receipt.event_type, "approval_consumed")
        self.assertEqual(receipt.authenticated_source, "approval_interface")
        self.assertEqual(receipt.incident_id, INCIDENT_ID)
        self.assertEqual(receipt.correlation_id, APPROVAL_ID)
        self.assertEqual(receipt.approval_id, APPROVAL_ID)
        self.assertEqual(receipt.call_id, "call-abc123")
        self.assertEqual(receipt.action_binding, ACTION_BINDING)

        self.assertIsNone(store.get_receipt("evt-" + "f" * 32))
        with self.assertRaises(InvalidEventIdError):
            store.get_receipt("not-an-event-id")

    def test_wal_mode_synchronous_full_and_posix_permissions(self) -> None:
        store = self._new_store()
        ev = validate_event_request(_make_event(), authenticated_source="policy_enforcement")
        store.append(ev)

        con = sqlite3.connect(str(self.db_path))
        try:
            mode = con.execute("PRAGMA journal_mode;").fetchone()[0]
        finally:
            con.close()
        self.assertEqual(str(mode).lower(), "wal")

        # Per-connection pragma verification on store._connect().
        check_con = store._connect()  # noqa: SLF001
        try:
            sync_val = check_con.execute("PRAGMA synchronous;").fetchone()[0]
            fk_val = check_con.execute("PRAGMA foreign_keys;").fetchone()[0]
        finally:
            check_con.close()
        self.assertEqual(int(sync_val), 2)
        self.assertEqual(int(fk_val), 1)

        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.audit_dir.stat().st_mode), DIR_MODE)
            self.assertEqual(stat.S_IMODE(self.db_path.stat().st_mode), DB_FILE_MODE)

    def test_existing_unsafe_parent_dir_is_rejected_without_chmod(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX permissions check only")
        unsafe_dir = Path(self._tmp.name) / "shared_dir"
        unsafe_dir.mkdir(mode=0o755)
        os.chmod(unsafe_dir, 0o755)
        with self.assertRaises(StorageUnavailableError):
            AuditStore(unsafe_dir / "audit.db")
        # F3: mode must NOT have been silently changed to 0700.
        self.assertEqual(stat.S_IMODE(unsafe_dir.stat().st_mode), 0o755)

    def test_append_only_api_has_no_update_or_delete_methods(self) -> None:
        public_methods = [m for m in dir(AuditStore) if not m.startswith("_")]
        for forbidden in ("update", "delete", "remove", "clear", "truncate", "purge"):
            self.assertFalse(any(forbidden in m.lower() for m in public_methods))

    def test_corrupted_or_invalid_schema_fails_closed(self) -> None:
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.audit_dir, DIR_MODE)
        self.db_path.write_bytes(b"not a valid sqlite database")
        with self.assertRaises(StorageUnavailableError):
            AuditStore(self.db_path)

        bad_schema_db = self.audit_dir / "bad_schema.db"
        con = sqlite3.connect(str(bad_schema_db))
        try:
            con.execute("PRAGMA journal_mode = WAL;")
            con.execute("CREATE TABLE audit_events (event_id TEXT PRIMARY KEY);")
            con.commit()
        finally:
            con.close()
        with self.assertRaises(StorageUnavailableError):
            AuditStore(bad_schema_db)

    def test_failed_commit_rolls_back_and_does_not_issue_ack(self) -> None:
        store = self._new_store()
        ev = validate_event_request(_make_event(), authenticated_source="policy_enforcement")

        orig_open = store._open_raw_connection  # noqa: SLF001

        class FailingCommitConnection:
            def __init__(self, inner: sqlite3.Connection) -> None:
                self._inner = inner

            def execute(self, sql: str, *args):
                if sql.strip().upper().startswith("COMMIT"):
                    raise sqlite3.OperationalError("simulated commit failure")
                return self._inner.execute(sql, *args)

            @property
            def in_transaction(self) -> bool:
                return self._inner.in_transaction

            def close(self) -> None:
                self._inner.close()

            def __getattr__(self, name: str):
                return getattr(self._inner, name)

        with mock.patch.object(
            store, "_open_raw_connection", side_effect=lambda: FailingCommitConnection(orig_open())
        ):
            with self.assertRaises(StorageUnavailableError):
                store.append(ev)

        self.assertIsNone(store.get_receipt(ev.event_id))


if __name__ == "__main__":
    unittest.main()
