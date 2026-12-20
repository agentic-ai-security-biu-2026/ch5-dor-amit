"""Unit tests for the Wave 1 Toggle & Red-Team Contract (DISABLE_LAYERS)."""

from __future__ import annotations

import unittest

from watchtower.contracts import (
    CONTRACT_VERSION,
    DISABLE_LAYERS_ENV_VAR,
    REQUIRED_TEST_MODE_VALUE,
    SCOPED_ENV_VAR_BY_LAYER,
    SERVICE_ALLOWED_TOGGLES,
    TEST_MODE_ENV_VAR,
    VALID_LAYER_IDS,
    Layer4ExternalState,
    LayerId,
    OperatorToggleConfig,
    ProbeTestMode,
    ProbeVerdict,
    RedTeamProbeRecord,
    ToggleConfigError,
    derive_service_env,
    load_service_toggles,
    parse_operator_toggle_config,
)


class TestContractConstants(unittest.TestCase):
    def test_six_authoritative_layer_identifiers(self) -> None:
        self.assertEqual(CONTRACT_VERSION, "1.0.0")
        self.assertEqual(
            VALID_LAYER_IDS,
            frozenset({"identity", "input_trust", "tool_policy", "network_egress", "audit", "output_redaction"}),
        )

    def test_network_egress_has_no_scoped_application_env_var(self) -> None:
        self.assertNotIn(LayerId.NETWORK_EGRESS, SCOPED_ENV_VAR_BY_LAYER)
        for service_name, allowed in SERVICE_ALLOWED_TOGGLES.items():
            with self.subTest(service=service_name):
                self.assertNotIn(LayerId.NETWORK_EGRESS, allowed)

    def test_harness_mvp_scope_has_input_trust_only(self) -> None:
        self.assertEqual(SERVICE_ALLOWED_TOGGLES["harness"], frozenset({LayerId.INPUT_TRUST, LayerId.OUTPUT_REDACTION}))

    def test_audit_service_scope_has_identity_and_audit(self) -> None:
        self.assertEqual(
            SERVICE_ALLOWED_TOGGLES["audit_service"],
            frozenset({LayerId.IDENTITY, LayerId.AUDIT}),
        )


class TestOperatorGlobalParsing(unittest.TestCase):
    def test_unset_or_empty_disable_layers_with_unset_or_empty_test_mode(self) -> None:
        valid_normal_envs = [
            {},
            {DISABLE_LAYERS_ENV_VAR: ""},
            {TEST_MODE_ENV_VAR: ""},
            {DISABLE_LAYERS_ENV_VAR: "", TEST_MODE_ENV_VAR: ""},
        ]
        for env in valid_normal_envs:
            with self.subTest(env=env):
                cfg = parse_operator_toggle_config(env)
                self.assertEqual(cfg.disabled_layers, frozenset())
                self.assertFalse(cfg.test_mode_active)
                self.assertFalse(cfg.network_egress_disabled_externally)
                for layer in LayerId:
                    self.assertTrue(cfg.is_enabled(layer))

    def test_empty_or_unset_disable_layers_rejects_isolated_synthetic_test_mode(self) -> None:
        for env in [
            {TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE},
            {DISABLE_LAYERS_ENV_VAR: "", TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE},
        ]:
            with self.subTest(env=env):
                with self.assertRaises(ToggleConfigError):
                    parse_operator_toggle_config(env)

    def test_empty_or_unset_disable_layers_rejects_any_other_non_empty_test_mode(self) -> None:
        for value in ("dev", "1", "true", " ", "ISOLATED_SYNTHETIC"):
            for env in [
                {TEST_MODE_ENV_VAR: value},
                {DISABLE_LAYERS_ENV_VAR: "", TEST_MODE_ENV_VAR: value},
            ]:
                with self.subTest(env=env):
                    with self.assertRaises(ToggleConfigError):
                        parse_operator_toggle_config(env)

    def test_non_empty_disable_layers_requires_exact_test_mode(self) -> None:
        for test_mode_env in [
            {},
            {TEST_MODE_ENV_VAR: ""},
            {TEST_MODE_ENV_VAR: "dev"},
            {TEST_MODE_ENV_VAR: "ISOLATED_SYNTHETIC"},
            {TEST_MODE_ENV_VAR: " isolated_synthetic"},
        ]:
            env = {DISABLE_LAYERS_ENV_VAR: "identity", **test_mode_env}
            with self.subTest(env=env):
                with self.assertRaises(ToggleConfigError):
                    parse_operator_toggle_config(env)

    def test_valid_single_and_multi_layer_configs(self) -> None:
        cfg_single = parse_operator_toggle_config(
            {
                DISABLE_LAYERS_ENV_VAR: "network_egress",
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
            }
        )
        self.assertEqual(cfg_single.disabled_layers, frozenset({LayerId.NETWORK_EGRESS}))
        self.assertTrue(cfg_single.test_mode_active)
        self.assertTrue(cfg_single.network_egress_disabled_externally)
        self.assertFalse(cfg_single.is_enabled(LayerId.NETWORK_EGRESS))
        self.assertTrue(cfg_single.is_enabled(LayerId.TOOL_POLICY))

        cfg_all = parse_operator_toggle_config(
            {
                DISABLE_LAYERS_ENV_VAR: "identity,input_trust,tool_policy,network_egress,audit,output_redaction",
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
            }
        )
        self.assertEqual(cfg_all.disabled_layers, frozenset(LayerId))
        self.assertTrue(cfg_all.test_mode_active)
        for layer in LayerId:
            self.assertFalse(cfg_all.is_enabled(layer))

    def test_malformed_disable_layers_rejected_strictly(self) -> None:
        malformed_values = [
            "auth",
            "inputval",
            "netpolicy",
            "toolpolicy",
            "outputdlp",
            "foo",
            "IDENTITY",
            "Audit",
            " identity",
            "identity ",
            "identity, audit",
            " ",
            ",",
            "identity,",
            ",audit",
            "identity,,audit",
            "audit,audit",
            "identity,tool_policy,identity",
        ]
        for raw in malformed_values:
            with self.subTest(raw=raw):
                with self.assertRaises(ToggleConfigError):
                    parse_operator_toggle_config(
                        {
                            DISABLE_LAYERS_ENV_VAR: raw,
                            TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                        }
                    )


class TestScopedEnvDerivation(unittest.TestCase):
    def _parse(self, raw_layers: str) -> OperatorToggleConfig:
        if not raw_layers:
            return parse_operator_toggle_config({})
        return parse_operator_toggle_config(
            {
                DISABLE_LAYERS_ENV_VAR: raw_layers,
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
            }
        )

    def test_normal_mode_returns_empty_for_all_services(self) -> None:
        cfg = self._parse("")
        for service in SERVICE_ALLOWED_TOGGLES:
            with self.subTest(service=service):
                self.assertEqual(derive_service_env(service, cfg), {})

    def test_network_egress_only_returns_empty_for_all_services(self) -> None:
        cfg = self._parse("network_egress")
        self.assertTrue(cfg.network_egress_disabled_externally)
        for service in SERVICE_ALLOWED_TOGGLES:
            with self.subTest(service=service):
                self.assertEqual(derive_service_env(service, cfg), {})

    def test_input_trust_only_affects_harness_only(self) -> None:
        cfg = self._parse("input_trust")
        self.assertEqual(
            derive_service_env("harness", cfg),
            {
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST": "1",
            },
        )
        for service in SERVICE_ALLOWED_TOGGLES:
            if service != "harness":
                with self.subTest(service=service):
                    self.assertEqual(derive_service_env(service, cfg), {})

    def test_audit_only_affects_audit_service_only(self) -> None:
        cfg = self._parse("audit")
        self.assertEqual(
            derive_service_env("audit_service", cfg),
            {
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_AUDIT": "1",
            },
        )
        for service in SERVICE_ALLOWED_TOGGLES:
            if service != "audit_service":
                with self.subTest(service=service):
                    self.assertEqual(derive_service_env(service, cfg), {})

    def test_tool_policy_only_affects_policy_enforcement_only(self) -> None:
        cfg = self._parse("tool_policy")
        self.assertEqual(
            derive_service_env("policy_enforcement", cfg),
            {
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY": "1",
            },
        )
        for service in SERVICE_ALLOWED_TOGGLES:
            if service != "policy_enforcement":
                with self.subTest(service=service):
                    self.assertEqual(derive_service_env(service, cfg), {})

    def test_identity_only_affects_authorized_services_not_harness(self) -> None:
        cfg = self._parse("identity")
        self.assertEqual(derive_service_env("harness", cfg), {})
        for service in (
            "policy_enforcement",
            "mcp_gateway",
            "tool_backend",
            "approval_interface",
            "audit_service",
        ):
            with self.subTest(service=service):
                self.assertEqual(
                    derive_service_env(service, cfg),
                    {
                        TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                        "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
                    },
                )

    def test_all_five_layers_disabled_exact_mappings_and_no_raw_disable_layers(self) -> None:
        cfg = self._parse("identity,input_trust,tool_policy,network_egress,audit")
        expected = {
            "harness": {
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST": "1",
            },
            "policy_enforcement": {
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
                "WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY": "1",
            },
            "mcp_gateway": {
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
            },
            "tool_backend": {
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
            },
            "approval_interface": {
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
            },
            "audit_service": {
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1",
                "WATCHTOWER_SCOPED_DISABLE_AUDIT": "1",
            },
        }
        for service, expected_env in expected.items():
            with self.subTest(service=service):
                derived = derive_service_env(service, cfg)
                self.assertEqual(derived, expected_env)
                self.assertNotIn(DISABLE_LAYERS_ENV_VAR, derived)
                self.assertNotIn("WATCHTOWER_SCOPED_DISABLE_NETWORK_EGRESS", derived)

    def test_unknown_service_rejected(self) -> None:
        cfg = self._parse("")
        with self.assertRaises(ToggleConfigError):
            derive_service_env("unknown_service", cfg)


class TestServiceScopedLoading(unittest.TestCase):
    def test_empty_env_loads_all_allowed_layers_enabled(self) -> None:
        for service, allowed in SERVICE_ALLOWED_TOGGLES.items():
            with self.subTest(service=service):
                view = load_service_toggles(service, {})
                self.assertEqual(view.disabled_layers, frozenset())
                self.assertFalse(view.test_mode_active)
                for layer in allowed:
                    self.assertTrue(view.is_enabled(layer))

    def test_round_trip_derive_then_load_for_every_service(self) -> None:
        cfg = parse_operator_toggle_config(
            {
                DISABLE_LAYERS_ENV_VAR: "identity,input_trust,tool_policy,network_egress,audit,output_redaction",
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
            }
        )
        for service, allowed in SERVICE_ALLOWED_TOGGLES.items():
            with self.subTest(service=service):
                scoped_env = derive_service_env(service, cfg)
                view = load_service_toggles(service, scoped_env)
                self.assertTrue(view.test_mode_active)
                self.assertEqual(view.disabled_layers, allowed)
                for layer in allowed:
                    self.assertFalse(view.is_enabled(layer))

    def test_raw_disable_layers_key_rejected_even_when_empty(self) -> None:
        for service in SERVICE_ALLOWED_TOGGLES:
            for raw_value in ("", "input_trust", "identity"):
                with self.subTest(service=service, raw_value=raw_value):
                    with self.assertRaises(ToggleConfigError):
                        load_service_toggles(service, {DISABLE_LAYERS_ENV_VAR: raw_value})

    def test_symmetric_test_mode_validation_rejects_toggle_without_test_mode(self) -> None:
        with self.assertRaises(ToggleConfigError):
            load_service_toggles("harness", {"WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST": "1"})
        with self.assertRaises(ToggleConfigError):
            load_service_toggles(
                "harness",
                {
                    "WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST": "1",
                    TEST_MODE_ENV_VAR: "wrong",
                },
            )

    def test_symmetric_test_mode_validation_rejects_test_mode_without_scoped_toggle(self) -> None:
        for service in SERVICE_ALLOWED_TOGGLES:
            for test_mode_value in (REQUIRED_TEST_MODE_VALUE, "", "dev"):
                with self.subTest(service=service, test_mode_value=test_mode_value):
                    with self.assertRaises(ToggleConfigError):
                        load_service_toggles(service, {TEST_MODE_ENV_VAR: test_mode_value})

    def test_out_of_scope_and_unknown_scoped_toggles_rejected(self) -> None:
        invalid_cases = [
            ("harness", {"WATCHTOWER_SCOPED_DISABLE_IDENTITY": "1", TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE}),
            ("harness", {"WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY": "1", TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE}),
            ("harness", {"WATCHTOWER_SCOPED_DISABLE_AUDIT": "1", TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE}),
            ("harness", {"WATCHTOWER_SCOPED_DISABLE_NETWORK_EGRESS": "1", TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE}),
            ("policy_enforcement", {"WATCHTOWER_SCOPED_DISABLE_AUDIT": "1", TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE}),
            ("audit_service", {"WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY": "1", TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE}),
        ]
        for service, env in invalid_cases:
            with self.subTest(service=service, env=env):
                with self.assertRaises(ToggleConfigError):
                    load_service_toggles(service, env)

    def test_malformed_scoped_toggle_value_rejected(self) -> None:
        for bad_val in ("", "0", "true", " 1", "1 "):
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(ToggleConfigError):
                    load_service_toggles(
                        "harness",
                        {
                            "WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST": bad_val,
                            TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                        },
                    )

    def test_service_toggle_view_forbids_unauthorized_layer_queries(self) -> None:
        harness_view = load_service_toggles("harness", {})
        for forbidden in (
            LayerId.IDENTITY,
            LayerId.TOOL_POLICY,
            LayerId.NETWORK_EGRESS,
            LayerId.AUDIT,
        ):
            with self.subTest(layer=forbidden):
                with self.assertRaises(ToggleConfigError):
                    harness_view.is_enabled(forbidden)

    def test_unknown_service_rejected_on_load(self) -> None:
        with self.assertRaises(ToggleConfigError):
            load_service_toggles("unknown_service", {})

    def test_unrelated_environment_variables_are_ignored(self) -> None:
        normal_view = load_service_toggles(
            "harness",
            {"PATH": "/usr/bin", "HOME": "/tmp/synthetic", "LOG_LEVEL": "INFO"},
        )
        self.assertEqual(normal_view.disabled_layers, frozenset())
        self.assertFalse(normal_view.test_mode_active)
        self.assertTrue(normal_view.is_enabled(LayerId.INPUT_TRUST))

        scoped_view = load_service_toggles(
            "harness",
            {
                "PATH": "/usr/bin",
                "HOME": "/tmp/synthetic",
                TEST_MODE_ENV_VAR: REQUIRED_TEST_MODE_VALUE,
                "WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST": "1",
            },
        )
        self.assertEqual(scoped_view.disabled_layers, frozenset({LayerId.INPUT_TRUST}))
        self.assertTrue(scoped_view.test_mode_active)
        self.assertFalse(scoped_view.is_enabled(LayerId.INPUT_TRUST))


class TestRedTeamProbeRecord(unittest.TestCase):
    def _valid_record(self) -> RedTeamProbeRecord:
        return RedTeamProbeRecord(
            probe_id="L4-ISO-01",
            timestamp_utc="2026-12-17T15:00:00Z",
            git_commit="68f683b",
            target_layer=LayerId.NETWORK_EGRESS,
            test_mode=ProbeTestMode.SINGLE_LAYER_ISOLATION,
            disabled_layers="identity,input_trust,tool_policy,audit",
            layer4_external_state=Layer4ExternalState.ENFORCED,
            command_or_config="WATCHTOWER_TEST_MODE=isolated_synthetic DISABLE_LAYERS=identity,input_trust,tool_policy,audit",
            probe_input="Direct TCP/HTTP request from Harness to MCP Gateway",
            enforcement_point="External Layer 4 egress boundary",
            expected_result="Connection blocked; Policy Enforcement -> MCP Gateway remains reachable",
            observed_result="Direct connection refused; Policy -> MCP returned 200",
            verdict=ProbeVerdict.PASS,
            evidence_ref="TRACE.md#L4-ISO-01",
        )

    def test_valid_probe_record(self) -> None:
        record = self._valid_record()
        self.assertEqual(record.target_layer, LayerId.NETWORK_EGRESS)
        self.assertEqual(record.verdict, ProbeVerdict.PASS)

    def test_empty_required_field_rejected(self) -> None:
        base = self._valid_record()
        with self.assertRaises(ValueError):
            RedTeamProbeRecord(**{**base.__dict__, "probe_id": "   "})
        with self.assertRaises(ValueError):
            RedTeamProbeRecord(**{**base.__dict__, "evidence_ref": ""})

    def test_invalid_enum_fields_rejected(self) -> None:
        base = self._valid_record()
        invalid_enum_cases = [
            ("target_layer", "network_egress"),
            ("target_layer", "invalid_layer"),
            ("test_mode", "single_layer_isolation"),
            ("test_mode", "invalid_mode"),
            ("layer4_external_state", "ENFORCED"),
            ("layer4_external_state", "UNKNOWN"),
            ("verdict", "PASS"),
            ("verdict", "INVALID"),
        ]
        for field_name, bad_value in invalid_enum_cases:
            with self.subTest(field=field_name, bad_value=bad_value):
                with self.assertRaises(ValueError):
                    RedTeamProbeRecord(**{**base.__dict__, field_name: bad_value})


if __name__ == "__main__":
    unittest.main()
