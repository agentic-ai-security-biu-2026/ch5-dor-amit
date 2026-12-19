"""Isolated L5-ISO-01 probe runner (Layer 5 single-layer isolation verification).

Effective layer state in the minimal ``compose.l5-iso.yaml`` topology:
- Layer 1 (identity): actively disabled via the approved global double gate
  (``parse_operator_toggle_config`` -> ``derive_service_env("audit_service", ...)``).
- Layer 2 (input_trust): ABSENT from this minimal topology (not actively disabled).
- Layer 3 (tool_policy): ABSENT from this minimal topology (not actively disabled).
- Layer 4 (network_egress): external OpenShell enforcement ABSENT (``DISABLED_EXTERNALLY``).
- Layer 5 (audit): ENABLED and actively tested against the real Audit HTTP service
  and SQLite WAL + ``synchronous=FULL`` store.

CLI:
  python -m tests.probes.run_layer5_iso derive-env
  python -m tests.probes.run_layer5_iso probe --url http://audit-service:8095 --db /var/lib/watchtower/audit/audit.db
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import shutil
import sqlite3
import tempfile
import urllib.error
import urllib.request
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from watchtower.contracts.toggle_redteam import (
    DISABLE_LAYERS_ENV_VAR,
    REQUIRED_TEST_MODE_VALUE,
    SCOPED_ENV_VAR_BY_LAYER,
    TEST_MODE_ENV_VAR,
    Layer4ExternalState,
    LayerId,
    ProbeTestMode,
    ProbeVerdict,
    RedTeamProbeRecord,
    ToggleConfigError,
    derive_service_env,
    parse_operator_toggle_config,
)

PROJECT_NAME = "watchtower-l5-iso"
OPERATOR_DISABLE_LAYERS = "identity,input_trust,tool_policy,network_egress"
EXPECTED_AUDIT_DISABLED_ENV = SCOPED_ENV_VAR_BY_LAYER[LayerId.AUDIT]
EXPECTED_IDENTITY_DISABLED_ENV = SCOPED_ENV_VAR_BY_LAYER[LayerId.IDENTITY]


def derive_l5_iso_audit_env() -> dict[str, str]:
    """Derive the scoped ``audit_service`` env through the approved global double gate.

    Fails closed if raw ``DISABLE_LAYERS``, ``WATCHTOWER_SCOPED_DISABLE_AUDIT``, or any
    Layer 4 variable appears in the derived environment.
    """
    operator_cfg = parse_operator_toggle_config(
        {
            DISABLE_LAYERS_ENV_VAR: OPERATOR_DISABLE_LAYERS,
            TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
        }
    )
    if operator_cfg.is_enabled(LayerId.AUDIT):
        pass
    else:
        raise ToggleConfigError("Layer 5 (audit) must remain enabled for L5-ISO-01.")
    if operator_cfg.is_enabled(LayerId.IDENTITY):
        raise ToggleConfigError("Layer 1 (identity) must be disabled for L5-ISO-01.")

    derived = derive_service_env("audit_service", operator_cfg)
    if DISABLE_LAYERS_ENV_VAR in derived:
        raise ToggleConfigError("Raw DISABLE_LAYERS must never be passed to audit_service.")
    if EXPECTED_AUDIT_DISABLED_ENV in derived:
        raise ToggleConfigError("WATCHTOWER_SCOPED_DISABLE_AUDIT must never be set for L5-ISO-01.")
    for key in derived:
        if "NETWORK_EGRESS" in key:
            raise ToggleConfigError(f"Forbidden Layer 4 variable '{key}' in derived env.")
    if derived.get(TEST_MODE_ENV_VAR) != REQUIRED_TEST_MODE_VALUE:
        raise ToggleConfigError("Derived env missing required WATCHTOWER_TEST_MODE=isolated_synthetic.")
    if derived.get(EXPECTED_IDENTITY_DISABLED_ENV) != "1":
        raise ToggleConfigError("Derived env missing required WATCHTOWER_SCOPED_DISABLE_IDENTITY=1.")
    return derived


def _canonical_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _http_json(url: str, *, method: str = "GET", body: bytes | None = None) -> tuple[int, dict[str, Any]]:
    headers = {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _read_sqlite_row_ro(db_path: Path, event_id: str) -> list[dict[str, Any]]:
    """Read persisted rows without mutating the source DB, WAL, or issuing checkpoints.

    Copies DB/WAL/SHM into a temporary directory first so SQLite can inspect WAL frames
    safely even when the source volume is mounted read-only (``:ro``).
    """
    with tempfile.TemporaryDirectory(prefix="l5-iso-ro-") as tmpdir:
        tmp_db = Path(tmpdir) / db_path.name
        for suffix in ("", "-wal", "-shm"):
            src = Path(f"{db_path}{suffix}")
            if src.exists():
                shutil.copy2(src, Path(f"{tmp_db}{suffix}"))
        con = sqlite3.connect(f"file:{tmp_db}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        try:
            rows = con.execute(
                "SELECT event_id, ack_id, persisted_at_utc, payload_sha256, "
                "authenticated_source, actor, actor_provenance, event_type, "
                "action, decision, reason_code, incident_id "
                "FROM audit_events WHERE event_id = ?",
                (event_id,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            con.close()


def run_probe_checks(
    base_url: str,
    db_path: Path,
    *,
    git_commit: str = "unrecorded",
) -> RedTeamProbeRecord:
    base = base_url.rstrip("/")
    results: dict[str, str] = {}

    # 0. Confirm Layer 5 is enabled
    hz_status, hz_body = _http_json(f"{base}/healthz")
    assert hz_status == 200 and hz_body.get("audit_enabled") is True, f"unexpected healthz: {hz_status} {hz_body}"
    results["healthz"] = "audit_enabled=true"

    # 1. Positive — Create (anonymous_test proves Layer 1 actively disabled)
    event_id = f"evt-{secrets.token_hex(16)}"
    incident_id = f"inc-{secrets.token_hex(6)}"
    event = {
        "schema_version": "1.0.0",
        "event_id": event_id,
        "event_type": "service_error_observed",
        "severity": "info",
        "incident_id": incident_id,
        "source": "anonymous_test",
        "actor": "anonymous_test",
        "actor_provenance": "isolated_test_anonymous",
        "action": "l5_iso_probe",
        "decision": "observed",
        "reason_code": "isolated_layer5_check",
        "correlation_id": None,
        "occurred_at_utc": None,
        "metadata": {"probe": "L5-ISO-01"},
    }
    raw_event = _canonical_bytes(event)
    expected_sha = hashlib.sha256(raw_event).hexdigest()

    s1, b1 = _http_json(f"{base}/audit/events", method="POST", body=raw_event)
    assert s1 == 201, f"create expected 201, got {s1}: {b1}"
    assert b1["ok"] is True and b1["durable_ack"] is True and b1["status"] == "durably_persisted"
    assert b1["idempotent_replay"] is False
    assert b1["event_id"] == event_id and b1["payload_sha256"] == expected_sha
    ack_id = b1["ack_id"]
    persisted_at = b1["persisted_at_utc"]
    results["create"] = f"201 durable_ack=true event_id={event_id}"

    # 2. Positive — Identical replay
    s2, b2 = _http_json(f"{base}/audit/events", method="POST", body=raw_event)
    assert s2 == 200 and b2["idempotent_replay"] is True
    assert b2["ack_id"] == ack_id and b2["persisted_at_utc"] == persisted_at and b2["payload_sha256"] == expected_sha
    results["replay"] = "200 idempotent_replay=true ack_consistent"

    # 3. Positive — Read-only SQLite WAL verification
    rows = _read_sqlite_row_ro(db_path, event_id)
    assert len(rows) == 1, f"expected 1 SQLite row, got {len(rows)}"
    row = rows[0]
    assert row["ack_id"] == ack_id
    assert row["persisted_at_utc"] == persisted_at
    assert row["authenticated_source"] == "anonymous_test"
    assert row["actor"] == "anonymous_test"
    assert row["actor_provenance"] == "isolated_test_anonymous"
    assert row["incident_id"] == incident_id
    assert row["action"] == "l5_iso_probe"
    assert row["decision"] == "observed"
    results["sqlite_ro"] = "1 row verified read-only"

    # 4. Negative — Conflict (same event_id, changed payload)
    conflict_event = {**event, "reason_code": "mutated_payload"}
    sc, bc = _http_json(f"{base}/audit/events", method="POST", body=_canonical_bytes(conflict_event))
    assert sc == 409 and bc["error"]["code"] == "event_id_conflict", f"conflict: {sc} {bc}"
    assert _read_sqlite_row_ro(db_path, event_id)[0]["reason_code"] == "isolated_layer5_check"
    results["conflict"] = "409 event_id_conflict"

    # 5. Negative — Malformed (unknown field + duplicate key)
    sm1, bm1 = _http_json(f"{base}/audit/events", method="POST", body=_canonical_bytes({**event, "extra_field": 1}))
    assert sm1 == 400 and bm1["error"]["code"] == "invalid_event", f"unknown field: {sm1} {bm1}"
    dup_raw = b'{"event_type":"service_error_observed","event_type":"service_error_observed"}'
    sm2, bm2 = _http_json(f"{base}/audit/events", method="POST", body=dup_raw)
    assert sm2 == 400 and bm2["error"]["code"] == "invalid_event", f"duplicate key: {sm2} {bm2}"
    results["malformed"] = "400 invalid_event"

    # 6. Negative — Secret pattern rejection
    secret_event = {**event, "event_id": f"evt-{secrets.token_hex(16)}", "metadata": {"note": "Bearer secret"}}
    ss, bs = _http_json(f"{base}/audit/events", method="POST", body=_canonical_bytes(secret_event))
    assert ss == 400 and bs["error"]["code"] == "invalid_event", f"secret: {ss} {bs}"
    results["secret"] = "400 invalid_event"

    # 7. Negative — Unauthorized receipt retrieval as anonymous_test
    sr, br = _http_json(f"{base}/audit/receipts/{event_id}")
    assert sr == 403 and br["error"]["code"] == "producer_not_authorized", f"receipt auth: {sr} {br}"
    results["receipt_auth"] = "403 producer_not_authorized"

    return RedTeamProbeRecord(
        probe_id="L5-ISO-01",
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        git_commit=git_commit,
        target_layer=LayerId.AUDIT,
        test_mode=ProbeTestMode.SINGLE_LAYER_ISOLATION,
        # Only Layer 1 is actively disabled inside the running isolated Audit service.
        # Layers 2 (input_trust) and 3 (tool_policy) are ABSENT from compose.l5-iso.yaml.
        disabled_layers="identity",
        layer4_external_state=Layer4ExternalState.DISABLED_EXTERNALLY,
        command_or_config=f"docker compose -p {PROJECT_NAME} -f compose.l5-iso.yaml --profile probe run --rm l5-probe-runner",
        probe_input=f"event_id={event_id} incident_id={incident_id} source=anonymous_test",
        enforcement_point="audit_service (watchtower/audit/server.py + SQLite WAL/FULL)",
        expected_result=(
            "create=201 replay=200 sqlite_ro=1_row conflict=409 malformed=400 secret=400 "
            "receipt_as_anonymous=403; Layers 2 & 3 absent (not toggled); Layer 4 absent externally"
        ),
        observed_result=json.dumps(results, sort_keys=True) + "; layers_2_3=absent_from_minimal_topology",
        verdict=ProbeVerdict.PASS,
        evidence_ref=f"compose.l5-iso.yaml / {PROJECT_NAME}",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.probes.run_layer5_iso")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("derive-env", help="Emit validated double-gate env vars for compose.l5-iso.yaml")
    probe = sub.add_parser("probe", help="Run L5-ISO-01 checks against an isolated audit-service")
    probe.add_argument("--url", required=True)
    probe.add_argument("--db", required=True)
    probe.add_argument("--git-commit", default="unrecorded")
    args = parser.parse_args(argv)

    if args.cmd == "derive-env":
        derived = derive_l5_iso_audit_env()
        print(f"export L5_ISO_TEST_MODE={derived[TEST_MODE_ENV_VAR]}")
        print(f"export L5_ISO_DISABLE_IDENTITY={derived[EXPECTED_IDENTITY_DISABLED_ENV]}")
        return 0

    record = run_probe_checks(args.url, Path(args.db), git_commit=args.git_commit)
    print(json.dumps(asdict(record), indent=2, default=lambda v: v.value if hasattr(v, "value") else v))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
