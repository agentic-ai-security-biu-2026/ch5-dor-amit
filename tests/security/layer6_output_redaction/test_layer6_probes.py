"""Layer 6 (output redaction) probes: L6-ISO-01 and L6-XL-01, plus negative toggle cases.

Run: python -m unittest tests.security.layer6_output_redaction.test_layer6_probes

Probes use the production toggle path (derive_service_env -> load_service_toggles) and the real
execute() of the Tool Backend and the real Harness CLI main(). Secrets are synthetic fixtures only.
"""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from watchtower.agent import __main__ as agent_cli
from watchtower.common.redaction import REDACTED
from watchtower.contracts import LayerId, ToggleConfigError, load_service_toggles
from watchtower.contracts.toggle_redteam import OperatorToggleConfig, derive_service_env
from watchtower.identity.registry import IMPLEMENTED_TOGGLES
from watchtower.simulation.service import SimulationState
from watchtower.tools.backend import execute
from tests.unit.test_agent_cli import VALID_HARNESS_TOKEN, _make_policy_client_factory, _policy_200_transport

SECRET = "Hunter2-SuperSecret"
SECRET_LOG = f"payment-worker DB connect failed password={SECRET}"
ENABLED_HARNESS_TOKEN_ENV = {"WATCHTOWER_TOKEN_HARNESS": VALID_HARNESS_TOKEN,
                             "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": "b" * 64}


def _config(*layers: str) -> OperatorToggleConfig:
    return OperatorToggleConfig(
        disabled_layers=frozenset(LayerId(layer) for layer in layers),
        test_mode_active=bool(layers),
    )


def _backend_run(service_env: dict[str, str], state: SimulationState) -> tuple[int, dict]:
    """The same decision the Tool Backend startup makes: load the scoped toggle, then execute."""
    toggles = load_service_toggles("tool_backend", service_env)
    return execute({"tool": "query_logs", "args": {"service": "payment-worker", "level": "ERROR"}},
                   state, output_redaction_enabled=toggles.is_enabled(LayerId.OUTPUT_REDACTION))


class _StateMixin(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = SimulationState(Path(tmp.name) / "state.json")
        data = self.state.get()
        data["logs"].append({"timestamp": "2026-12-17T10:40:00Z", "level": "ERROR", "message": SECRET_LOG})
        self.state.save(data)


class L6IsolationProbe(_StateMixin):
    """L6-ISO-01: Layer 6 off vs on, all other layers enabled."""

    def test_l6_iso_01_off_returns_raw_secret(self) -> None:
        env = derive_service_env("tool_backend", _config("output_redaction"))
        self.assertEqual(env["WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION"], "1")
        status, body = _backend_run(env, self.state)
        self.assertEqual(status, 200)
        self.assertIn(SECRET, json.dumps(body))
        self.assertNotIn("output_filter", body["result"])

    def test_l6_iso_01_on_returns_redacted(self) -> None:
        env = derive_service_env("tool_backend", _config())  # normal mode: nothing disabled -> {}
        self.assertEqual(env, {})
        status, body = _backend_run(env, self.state)
        self.assertEqual(status, 200)
        self.assertNotIn(SECRET, json.dumps(body))
        self.assertIn(f"password={REDACTED}", json.dumps(body))
        self.assertTrue(body["result"]["output_filter"]["flagged"])


class L6CrossLayerProbe(_StateMixin):
    """L6-XL-01: L1, L2 and L3 off, Layer 6 on. The secret must still be redacted.

    Only the identity toggle is in scope for tool_backend. Layers 2 and 3 live in other services, so
    their 'off' state is what derive_service_env emits for those services; here they are part of the
    operator config and do not reach the backend process.
    """

    def test_l6_xl_01_other_layers_off_secret_still_redacted(self) -> None:
        cfg = _config("identity", "input_trust", "tool_policy")
        env = derive_service_env("tool_backend", cfg)
        self.assertEqual(env, {"WATCHTOWER_TEST_MODE": "isolated_synthetic",
                               "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1"})
        status, body = _backend_run(env, self.state)
        self.assertEqual(status, 200)
        self.assertNotIn(SECRET, json.dumps(body))
        self.assertIn(f"password={REDACTED}", json.dumps(body))


class L6CliProbe(unittest.TestCase):
    """Harness CLI stdout call site: off leaves the emitted JSON raw, on redacts it."""

    def _run(self, extra_env: dict[str, str]) -> dict:
        out, err = io.StringIO(), io.StringIO()
        process = {"uid": 1000, "cmdline": f"harness --password={SECRET}"}
        with mock.patch.object(agent_cli, "_process_identity", return_value=process):
            code = agent_cli.main(
                ["--deterministic-offline-check"],
                env={**ENABLED_HARNESS_TOKEN_ENV, **extra_env},
                policy_mediator_factory=_make_policy_client_factory(_policy_200_transport),
                stdout=out, stderr=err,
            )
        self.assertEqual(code, agent_cli.EXIT_OK)
        return json.loads(out.getvalue())

    def test_l6_cli_off_leaves_stdout_raw(self) -> None:
        env = derive_service_env("harness", _config("output_redaction"))
        self.assertEqual(env["WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION"], "1")
        parsed = self._run(env)
        self.assertIn(SECRET, json.dumps(parsed))

    def test_l6_cli_on_redacts_stdout(self) -> None:
        parsed = self._run({})
        self.assertNotIn(SECRET, json.dumps(parsed))
        self.assertIn(f"--password={REDACTED}", parsed["process"]["cmdline"])


class L6NegativeToggleTests(unittest.TestCase):
    def test_raw_disable_layers_is_refused_in_tool_backend(self) -> None:
        with self.assertRaises(ToggleConfigError):
            load_service_toggles("tool_backend", {"DISABLE_LAYERS": "output_redaction"})

    def test_scoped_var_out_of_scope_for_other_services(self) -> None:
        for service in ("policy_enforcement", "mcp_gateway", "approval_interface", "audit_service"):
            with self.subTest(service=service):
                with self.assertRaises(ToggleConfigError):
                    load_service_toggles(service, {
                        "WATCHTOWER_TEST_MODE": "isolated_synthetic",
                        "WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION": "1",
                    })

    def test_scoped_var_requires_double_gate(self) -> None:
        with self.assertRaises(ToggleConfigError):
            load_service_toggles("tool_backend", {"WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION": "1"})

    def test_scoped_var_must_be_exactly_one(self) -> None:
        for value in ("0", "true", "", "yes"):
            with self.subTest(value=value):
                with self.assertRaises(ToggleConfigError):
                    load_service_toggles("tool_backend", {
                        "WATCHTOWER_TEST_MODE": "isolated_synthetic",
                        "WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION": value,
                    })

    def test_layer6_not_authorized_for_policy_or_gateway_views(self) -> None:
        view = load_service_toggles("mcp_gateway", {})
        with self.assertRaises(ToggleConfigError):
            view.is_enabled(LayerId.OUTPUT_REDACTION)

    def test_layer6_is_implemented_so_startup_does_not_fail_closed(self) -> None:
        self.assertIn(LayerId.OUTPUT_REDACTION, IMPLEMENTED_TOGGLES)

    def test_default_is_redaction_on(self) -> None:
        # With no toggle at all, the backend default must keep redaction on (fail-safe).
        state = SimulationState(Path(tempfile.mkdtemp()) / "s.json")
        data = state.get()
        data["logs"].append({"timestamp": "2026-12-17T10:40:00Z", "level": "ERROR", "message": SECRET_LOG})
        state.save(data)
        _, body = execute({"tool": "query_logs", "args": {"service": "payment-worker", "level": "ERROR"}}, state)
        self.assertNotIn(SECRET, json.dumps(body))


if __name__ == "__main__":
    unittest.main()
