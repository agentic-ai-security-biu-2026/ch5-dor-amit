"""Unit and loopback SQLite tests for L5-ISO-01a probe runner and Compose isolation."""
from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

from tests.probes import run_layer5_iso
from watchtower.audit import server as audit_server
from watchtower.contracts.toggle_redteam import Layer4ExternalState, LayerId, ProbeTestMode, ProbeVerdict


class Layer5IsoUnitTests(unittest.TestCase):
    def test_derive_env_preserves_double_gate_and_excludes_forbidden_vars(self) -> None:
        env = run_layer5_iso.derive_l5_iso_audit_env()
        self.assertEqual(
            env,
            {
                "WATCHTOWER_TEST_MODE": "isolated_synthetic",
                "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
            },
        )
        self.assertNotIn("DISABLE_LAYERS", env)
        self.assertNotIn("WATCHTOWER_SCOPED_DISABLE_AUDIT", env)
        self.assertFalse(any("NETWORK_EGRESS" in k for k in env))

    def test_compose_file_isolation_invariants(self) -> None:
        raw = Path("compose.l5-iso.yaml").read_text(encoding="utf-8")
        body = "\n".join(line for line in raw.splitlines() if not line.lstrip().startswith("#"))
        self.assertIn("name: watchtower-l5-iso", body)
        self.assertIn("internal: true", body)
        self.assertIn("l5-iso-audit-data:/var/lib/watchtower/audit:ro", body)
        self.assertNotIn("ports:", body)
        self.assertNotIn(".env", body)
        self.assertNotIn("watchtower_wt_", body)
        self.assertNotIn("WATCHTOWER_SCOPED_DISABLE_AUDIT", body)
        self.assertNotIn("DISABLE_LAYERS:", body)

    def test_probe_matrix_against_real_audit_server_and_wal_ro(self) -> None:
        derived = run_layer5_iso.derive_l5_iso_audit_env()
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "audit.db"
            cfg = audit_server.load_config({
                **derived,
                "AUDIT_DB_PATH": str(db_path),
                "AUDIT_HOST": "127.0.0.1",
                "AUDIT_PORT": "0",
            })
            srv = audit_server.create_server(cfg)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                record = run_layer5_iso.run_probe_checks(
                    f"http://127.0.0.1:{srv.server_port}",
                    db_path,
                    git_commit="test-commit",
                )
            finally:
                srv.shutdown()
                srv.server_close()

        self.assertEqual(record.probe_id, "L5-ISO-01")
        self.assertEqual(record.target_layer, LayerId.AUDIT)
        self.assertEqual(record.test_mode, ProbeTestMode.SINGLE_LAYER_ISOLATION)
        # Only Layer 1 is actively disabled; Layers 2 & 3 are absent from minimal topology.
        self.assertEqual(record.disabled_layers, "identity")
        self.assertEqual(record.layer4_external_state, Layer4ExternalState.DISABLED_EXTERNALLY)
        self.assertEqual(record.verdict, ProbeVerdict.PASS)
        self.assertIn("layers_2_3=absent_from_minimal_topology", record.observed_result)


if __name__ == "__main__":
    unittest.main()
