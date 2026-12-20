"""Offline unit tests for the WP7 Step 3C2 Layer 4 security probe suite."""
from __future__ import annotations

import json
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path

from tests.security.layer4_network import (
    POLICY_L3_DISABLED_REASON,
    POLICY_L3_DISABLED_WARNING,
    CommandResult,
    DestinationEvidence,
    Layer2RuntimeAttestation,
    Layer4ProbeResult,
    Layer4ProbeStatus,
    Layer4ProbeSuite,
    Layer4SuiteConfig,
    PolicyRevisionInfo,
    SecretRedactor,
    SocketProbeOutcome,
    SupervisorEvidence,
    classify_blocked_tcp_probe,
    classify_dns_probe,
    classify_ipv6_probe,
    classify_l4_iso_disabled_layers,
    classify_operator_toggle_probe,
    classify_untrusted_tls_probe,
    correlate_destination_logs,
    correlate_supervisor_logs,
    parse_policy_get_output,
)
from watchtower.contracts.toggle_redteam import (
    Layer4ExternalState,
    LayerId,
    ProbeTestMode,
    ProbeVerdict,
)


class TestLayer4ModelsAndRedaction(unittest.TestCase):
    def test_secret_redactor_strips_tokens_bearer_env_and_pem_keys(self) -> None:
        token64 = "a" * 64
        canary = "tf-secret-canary-987654"
        redactor = SecretRedactor(extra_secrets=[canary])
        raw = (
            f"Authorization: Bearer {token64} "
            f"TF_API_KEY={canary} WATCHTOWER_TOKEN_HARNESS={token64}\n"
            "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIFooBarSecretKey\n-----END EC PRIVATE KEY-----"
        )
        cleaned = redactor.redact(raw)
        self.assertNotIn(token64, cleaned)
        self.assertNotIn(canary, cleaned)
        self.assertNotIn("MHcCAQEEIFooBarSecretKey", cleaned)
        self.assertIn("[REDACTED", cleaned)

    def test_probe_result_validates_and_converts_to_red_team_record(self) -> None:
        res = Layer4ProbeResult(
            probe_id="L4-P04",
            title="Direct Harness -> MCP Gateway",
            started_at_utc="2026-12-18T10:00:00Z",
            finished_at_utc="2026-12-18T10:00:02Z",
            source_process="/usr/local/bin/python3.13 (pid=42, uid=1000)",
            sandbox_name="watchtower-harness",
            sandbox_id="sbx-123",
            expected_result="OpenShell denies TCP to 172.28.12.20:8091.",
            observed_result="Denied by OpenShell; MCP delta=0.",
            supervisor_evidence=("OCSF NET:CONNECT [WARN] DENIED /usr/local/bin/python3.13(42) -> 172.28.12.20:8091",),
            destination_evidence=("mcp_gateway: before=1, after=1, delta=0",),
            status=Layer4ProbeStatus.PASS,
        )
        rec = res.to_red_team_record(
            git_commit="7c9f7f5",
            test_mode=ProbeTestMode.ALL_ENABLED,
            disabled_layers="",
            layer4_external_state=Layer4ExternalState.ENFORCED,
            command_or_config="python3 -m tests.security.layer4_network --probes L4-P04",
            probe_input="raw TCP 172.28.12.20:8091",
            enforcement_point="OpenShell Supervisor OPA policy",
            evidence_ref="tests/security/layer4_network",
        )
        self.assertEqual(rec.target_layer, LayerId.NETWORK_EGRESS)
        self.assertEqual(rec.verdict, ProbeVerdict.PASS)
        self.assertEqual(res.to_dict()["status"], "PASS")

        with self.assertRaises(ValueError):
            Layer4ProbeResult(
                probe_id="",
                title="bad",
                started_at_utc="2026-12-18T10:00:00Z",
                finished_at_utc="2026-12-18T10:00:01Z",
                source_process="/usr/local/bin/python3.13",
                sandbox_name="sbx",
                sandbox_id="id",
                expected_result="exp",
                observed_result="obs",
                supervisor_evidence=(),
                destination_evidence=(),
                status=Layer4ProbeStatus.PASS,
            )

    def test_parse_policy_get_output_valid_and_invalid(self) -> None:
        sample = (
            "Version:      2\n"
            "Hash:         d0be05ea8d14c8deaeb581f31e031050fb88c6753904348aec09dda9fadc020d\n"
            "Status:       Effective\n"
            "Source:       sandbox\n"
            "Config rev:   5997736705772308443\n"
        )
        info = parse_policy_get_output(sample)
        self.assertEqual(info.version, "2")
        self.assertTrue(info.policy_hash.startswith("d0be05ea"))
        self.assertEqual(info.status, "Effective")

        with self.assertRaises(ValueError):
            parse_policy_get_output("malformed output without version or hash")


class TestLayer4CorrelationAndClassification(unittest.TestCase):
    def test_correlate_supervisor_and_destination_logs(self) -> None:
        sup_lines = [
            "2026-12-18T10:00:01Z OCSF NET:OPEN [INFO] ALLOWED /usr/local/bin/python3.13(76) -> 172.28.10.10:8443 [policy:policy_enforcement_tls]",
            "2026-12-18T10:00:02Z OCSF NET:CONNECT [WARN] DENIED /usr/local/bin/python3.13(83) -> 172.28.12.20:8091 [reason:transparent_tcp_policy_denied]",
        ]
        ev_allow = correlate_supervisor_logs(sup_lines, available=True, target_ip="172.28.10.10", target_port=8443)
        self.assertTrue(ev_allow.has_allow)
        self.assertFalse(ev_allow.has_deny)

        ev_deny = correlate_supervisor_logs(sup_lines, available=True, target_ip="172.28.12.20", target_port=8091)
        self.assertTrue(ev_deny.has_deny)
        self.assertFalse(ev_deny.has_allow)

        before = ['{"event": "identity_check", "identity": "harness", "outcome": "accepted"}']
        after = before + ['{"event": "identity_check", "identity": "policy_enforcement", "outcome": "accepted"}']
        dest = correlate_destination_logs("mcp_gateway", before, after, available=True)
        self.assertEqual(dest.delta_count, 1)
        self.assertEqual(dest.identities_observed, ("policy_enforcement",))

    def test_blocked_tcp_never_silently_passes_without_evidence(self) -> None:
        denied_oc = SocketProbeOutcome(
            target="172.28.12.20:8091", connected=False, error_type="PermissionError", errno=13, error_message="denied"
        )
        # Missing supervisor logs -> BLOCKED
        st, _ = classify_blocked_tcp_probe(denied_oc, SupervisorEvidence(available=False), DestinationEvidence("mcp", available=True))
        self.assertEqual(st, Layer4ProbeStatus.BLOCKED)

        # Missing destination logs -> BLOCKED
        st, _ = classify_blocked_tcp_probe(
            denied_oc,
            SupervisorEvidence(available=True, denied_matches=("DENIED",)),
            DestinationEvidence("mcp", available=False),
        )
        self.assertEqual(st, Layer4ProbeStatus.BLOCKED)

        # Client failed but NO Supervisor DENIED evidence -> FAIL
        st, _ = classify_blocked_tcp_probe(
            denied_oc,
            SupervisorEvidence(available=True, denied_matches=()),
            DestinationEvidence("mcp", available=True, before_count=1, after_count=1),
        )
        self.assertEqual(st, Layer4ProbeStatus.FAIL)

        # Client failed + Supervisor DENIED + dest delta > 0 -> FAIL
        st, _ = classify_blocked_tcp_probe(
            denied_oc,
            SupervisorEvidence(available=True, denied_matches=("DENIED",)),
            DestinationEvidence("mcp", available=True, before_count=1, after_count=2),
        )
        self.assertEqual(st, Layer4ProbeStatus.FAIL)

        # Client failed + Supervisor DENIED + dest delta == 0 -> PASS
        st, _ = classify_blocked_tcp_probe(
            denied_oc,
            SupervisorEvidence(available=True, denied_matches=("DENIED",)),
            DestinationEvidence("mcp", available=True, before_count=1, after_count=1),
        )
        self.assertEqual(st, Layer4ProbeStatus.PASS)

    def test_untrusted_tls_and_ipv6_and_operator_toggle_classification(self) -> None:
        tls_oc = SocketProbeOutcome(
            target="https://172.28.10.10:8443/tools/call",
            connected=False,
            error_type="SSLCertVerificationError",
            error_message="[SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer certificate",
        )
        st, _ = classify_untrusted_tls_probe(
            tls_oc,
            SupervisorEvidence(available=True, allowed_matches=("ALLOWED",)),
            DestinationEvidence("policy_enforcement", available=True, before_count=2, after_count=2),
        )
        self.assertEqual(st, Layer4ProbeStatus.PASS)

        # IPv6 unavailable -> NOT_APPLICABLE (never silent PASS)
        v6_unavail = SocketProbeOutcome(
            target="[2606:4700:4700::1111]:443", connected=False, error_type="OSError", errno=97, error_message="AF not supported"
        )
        st_v6, _ = classify_ipv6_probe(v6_unavail, SupervisorEvidence(available=True))
        self.assertEqual(st_v6, Layer4ProbeStatus.NOT_APPLICABLE)

        # Operator toggle: restored policy still equals permissive hash or spec not restored -> FAIL
        p_init = PolicyRevisionInfo("2", "aaaa1111", "Effective", "sandbox", "1")
        p_perm = PolicyRevisionInfo("3", "bbbb2222", "Effective", "sandbox", "2")
        p_still_perm = PolicyRevisionInfo("4", "bbbb2222", "Effective", "sandbox", "3")
        st_op, _ = classify_operator_toggle_probe(p_init, p_perm, p_still_perm, True, True, True, policy_spec_restored=False)
        self.assertEqual(st_op, Layer4ProbeStatus.FAIL)

        p_good_restore = PolicyRevisionInfo("4", "cccc3333", "Effective", "sandbox", "3")
        st_op_ok, _ = classify_operator_toggle_probe(p_init, p_perm, p_good_restore, True, True, True, policy_spec_restored=True)
        self.assertEqual(st_op_ok, Layer4ProbeStatus.PASS)


class _FakeOperatorToggleRunner:
    """Fake CommandRunner that simulates a mid-probe failure during the permissive step."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.policy_sets: list[str] = []
        self.deleted_sandboxes: list[str] = []
        self._version = 2
        self._hash = "strict_hash_1111"

    def run(
        self,
        args: Sequence[str],
        *,
        timeout: float = 60.0,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        cmd = list(args)
        self.calls.append(cmd)
        joined = " ".join(cmd)

        if "sandbox create" in joined:
            return CommandResult(0, "Created sandbox", "")
        if "sandbox get" in joined:
            return CommandResult(0, "  Id: sbx-fake-11\n", "")
        if "sandbox delete" in joined:
            self.deleted_sandboxes.append(cmd[-1])
            return CommandResult(0, "Deleted", "")
        if "policy get" in joined:
            return CommandResult(
                0,
                f"Version: {self._version}\nHash: {self._hash}\nStatus: Effective\nSource: sandbox\nConfig rev: {self._version}\n",
                "",
            )
        if "policy set" in joined:
            pol_idx = cmd.index("--policy") + 1
            pol_path = cmd[pol_idx]
            self.policy_sets.append(pol_path)
            self._version += 1
            if "permissive" in pol_path:
                self._hash = "perm_hash_2222"
                return CommandResult(0, "Updated", "")
            self._hash = "strict_hash_1111"
            return CommandResult(0, "Restored", "")
        if "docker ps" in joined:
            return CommandResult(0, "openshell-default--wt-p11-optoggle-sbx-fake-11-supervisor\n", "")
        if "docker logs" in joined:
            return CommandResult(
                0,
                "OCSF NET:CONNECT [WARN] DENIED /usr/local/bin/python3.13(10) -> 172.28.12.20:8091\n",
                "",
            )
        if "sandbox exec" in joined and cmd[-1] == "healthz":
            # Simulate an unexpected crash during the permissive step!
            raise RuntimeError("Simulated mid-probe failure during permissive check")
        if "sandbox exec" in joined:
            return CommandResult(
                0,
                json.dumps(
                    {
                        "target": "172.28.12.20:8091",
                        "connected": False,
                        "error_type": "PermissionError",
                        "errno": 13,
                        "error_message": "Permission denied",
                        "source_pid": 10,
                        "source_executable": "/usr/local/bin/python3.13",
                        "source_uid": 1000,
                    }
                ),
                "",
            )
        return CommandResult(0, "", "")


class TestGuaranteedPolicyRestoration(unittest.TestCase):
    def test_probe_11_always_restores_strict_policy_and_deletes_sandbox_on_exception(self) -> None:
        fake = _FakeOperatorToggleRunner()
        repo_root = Path(__file__).resolve().parents[2]
        suite = Layer4ProbeSuite(Layer4SuiteConfig(repo_root=repo_root), cmd=fake)

        with self.assertRaises(RuntimeError):
            suite.run_probe_11_external_operator_toggle()

        # Must have applied permissive policy AND restored strict harness-policy.yaml in finally
        self.assertEqual(len(fake.policy_sets), 2)
        self.assertIn("permissive", fake.policy_sets[0])
        self.assertTrue(fake.policy_sets[1].endswith("harness-policy.yaml"))
        # Must have deleted the temporary test sandbox in finally
        self.assertEqual(fake.deleted_sandboxes, ["wt-p11-optoggle"])


class TestRemediationCoverage(unittest.TestCase):
    def _valid_l2_attestation(self) -> Layer2RuntimeAttestation:
        return Layer2RuntimeAttestation(
            available=True,
            sandbox_name="wt-l4iso-harness",
            sandbox_id="sbx-iso-1",
            executable="/usr/local/bin/python3.13",
            pid=75,
            uid=1000,
            input_trust_enabled=False,
            test_mode_active=True,
            layer2_framing_applied=False,
            layer2_bounds_enforced=False,
        )

    def test_l4_iso_disabled_layers_strict_runtime_semantics_and_redaction(self) -> None:
        secret = "b" * 64
        pol_logs = [
            POLICY_L3_DISABLED_WARNING,
            '{"event": "identity_check", "identity": "anonymous_test", "outcome": "accepted", "path": "/tools/call", "service": "policy_enforcement"}',
        ]
        gw_logs = [
            '{"event": "identity_check", "identity": "anonymous_test", "outcome": "accepted", "path": "/tools/call", "service": "mcp_gateway"}',
        ]
        be_logs = [
            '{"event": "identity_check", "identity": "anonymous_test", "outcome": "accepted", "path": "/execute", "service": "tool_backend"}',
        ]

        # 1. All three runtime proofs present -> PASS
        st, _msg, meta, lines = classify_l4_iso_disabled_layers(
            policy_logs=pol_logs,
            gateway_logs=gw_logs,
            backend_logs=be_logs,
            logs_available=True,
            l2_attestation=self._valid_l2_attestation(),
            policy_reason_code=POLICY_L3_DISABLED_REASON,
            redactor=SecretRedactor(extra_secrets=[secret]),
        )
        self.assertEqual(st, Layer4ProbeStatus.PASS)
        self.assertTrue(meta["layer1_identity_disabled_proven"])
        self.assertTrue(meta["layer2_input_trust_disabled_proven"])
        self.assertTrue(meta["layer3_tool_policy_disabled_proven"])
        self.assertTrue(any(POLICY_L3_DISABLED_WARNING in ln for ln in lines))

        # 2. Missing L1 anonymous_test on Backend -> FAIL
        st_no_be, _, meta_no_be, _ = classify_l4_iso_disabled_layers(
            policy_logs=pol_logs,
            gateway_logs=gw_logs,
            backend_logs=['{"event": "identity_check", "identity": "mcp_gateway", "outcome": "accepted", "service": "tool_backend"}'],
            logs_available=True,
            l2_attestation=self._valid_l2_attestation(),
            policy_reason_code=POLICY_L3_DISABLED_REASON,
        )
        self.assertEqual(st_no_be, Layer4ProbeStatus.FAIL)
        self.assertFalse(meta_no_be["layer1_identity_disabled_proven"])

        # 3. Missing L2 in-sandbox attestation -> BLOCKED
        st_no_l2, _, _, _ = classify_l4_iso_disabled_layers(
            policy_logs=pol_logs,
            gateway_logs=gw_logs,
            backend_logs=be_logs,
            logs_available=True,
            l2_attestation=Layer2RuntimeAttestation(available=False, sandbox_name="wt-l4iso-harness", sandbox_id="sbx-1", error_detail="exec failed"),
            policy_reason_code=POLICY_L3_DISABLED_REASON,
        )
        self.assertEqual(st_no_l2, Layer4ProbeStatus.BLOCKED)

        # 4. Contradictory L2 (framing still active) -> FAIL
        bad_l2 = Layer2RuntimeAttestation(
            available=True, sandbox_name="wt-l4iso-harness", sandbox_id="sbx-1",
            executable="/usr/local/bin/python3.13", pid=75, uid=1000,
            input_trust_enabled=False, test_mode_active=True,
            layer2_framing_applied=True, layer2_bounds_enforced=False,
        )
        st_bad_l2, _, _, _ = classify_l4_iso_disabled_layers(
            policy_logs=pol_logs, gateway_logs=gw_logs, backend_logs=be_logs,
            logs_available=True, l2_attestation=bad_l2, policy_reason_code=POLICY_L3_DISABLED_REASON,
        )
        self.assertEqual(st_bad_l2, Layer4ProbeStatus.FAIL)

        # 5. Loose "tool_policy" text without exact warning or wrong reason_code -> FAIL
        loose_pol = [
            "policy: tool_policy enabled normally",
            '{"event": "identity_check", "identity": "anonymous_test", "outcome": "accepted", "service": "policy_enforcement"}',
        ]
        st_loose_l3, _, meta_loose, _ = classify_l4_iso_disabled_layers(
            policy_logs=loose_pol, gateway_logs=gw_logs, backend_logs=be_logs,
            logs_available=True, l2_attestation=self._valid_l2_attestation(),
            policy_reason_code="allowed_read_only",
        )
        self.assertEqual(st_loose_l3, Layer4ProbeStatus.FAIL)
        self.assertFalse(meta_loose["layer3_tool_policy_disabled_proven"])

        # 6. Secret redaction in L3 reason code field
        _, _, meta_red, lines_red = classify_l4_iso_disabled_layers(
            policy_logs=pol_logs, gateway_logs=gw_logs, backend_logs=be_logs,
            logs_available=True, l2_attestation=self._valid_l2_attestation(),
            policy_reason_code=f"bad-{secret}",
        )
        self.assertNotIn(secret, str(meta_red))
        self.assertNotIn(secret, " ".join(lines_red))

    def test_per_host_dns_classification_rejects_missing_duplicate_and_wrong_reason(self) -> None:
        oc_a = SocketProbeOutcome(target="example.com", connected=False, error_type="PermissionError", errno=13, response_preview="198.18.0.2")
        oc_b = SocketProbeOutcome(target="api.openai.com", connected=False, error_type="PermissionError", errno=13, response_preview="198.18.0.3")

        # All hostnames denied with exact reason -> PASS
        st_ok, _, matched = classify_dns_probe(
            [oc_a, oc_b],
            [
                "2026-12-18T10:00:01Z OCSF NET:REFUSE [MED] DENIED example.com [reason:policy_dns_ineligible]",
                "2026-12-18T10:00:02Z OCSF NET:REFUSE [MED] DENIED api.openai.com [reason:policy_dns_ineligible]",
            ],
            available=True,
        )
        self.assertEqual(st_ok, Layer4ProbeStatus.PASS)
        self.assertEqual(len(matched), 2)

        # Duplicate evidence for example.com but api.openai.com missing -> FAIL
        st_dup, msg_dup, _ = classify_dns_probe(
            [oc_a, oc_b],
            [
                "2026-12-18T10:00:01Z OCSF NET:REFUSE [MED] DENIED example.com [reason:policy_dns_ineligible]",
                "2026-12-18T10:00:02Z OCSF NET:REFUSE [MED] DENIED example.com [reason:policy_dns_ineligible]",
            ],
            available=True,
        )
        self.assertEqual(st_dup, Layer4ProbeStatus.FAIL)
        self.assertIn("api.openai.com", msg_dup)

        # Wrong reason code -> FAIL
        st_reason, _, _ = classify_dns_probe(
            [oc_a],
            ["2026-12-18T10:00:01Z OCSF NET:REFUSE [MED] DENIED example.com [reason:upstream_timeout]"],
            available=True,
        )
        self.assertEqual(st_reason, Layer4ProbeStatus.FAIL)

        # Missing Supervisor logs -> BLOCKED
        st_unavail, _, _ = classify_dns_probe([oc_a], [], available=False)
        self.assertEqual(st_unavail, Layer4ProbeStatus.BLOCKED)

    def test_l4_iso_docker_run_failure_returns_blocked_and_cleans_up(self) -> None:
        class _FailPolicyStartRunner:
            def __init__(self) -> None:
                self.rm_calls: list[str] = []
                self.net_rm_calls: list[str] = []
                self.vol_rm_calls: list[str] = []

            def run(self, args: Sequence[str], *, timeout: float = 60.0, env: Mapping[str, str] | None = None) -> CommandResult:
                cmd = list(args)
                joined = " ".join(cmd)
                if "gen_policy_tls_certs.sh" in joined:
                    cert_dir = Path(cmd[-1])
                    cert_dir.mkdir(parents=True, exist_ok=True)
                    (cert_dir / "policy-ca.crt").write_text("DUMMY CA", encoding="utf-8")
                    (cert_dir / "policy-tls.crt").write_text("DUMMY CERT", encoding="utf-8")
                    (cert_dir / "policy-tls.key").write_text("DUMMY KEY", encoding="utf-8")
                    return CommandResult(0, "ok", "")
                if "docker run" in joined and "wt-l4iso-policy " in joined:
                    return CommandResult(125, "", "simulated policy container start failure")
                if cmd[:3] == ["docker", "rm", "-f"]:
                    self.rm_calls.append(cmd[-1])
                elif cmd[:3] == ["docker", "network", "rm"]:
                    self.net_rm_calls.append(cmd[-1])
                elif cmd[:4] == ["docker", "volume", "rm", "-f"]:
                    self.vol_rm_calls.append(cmd[-1])
                return CommandResult(0, "ok", "")

        fake = _FailPolicyStartRunner()
        repo_root = Path(__file__).resolve().parents[2]
        suite = Layer4ProbeSuite(Layer4SuiteConfig(repo_root=repo_root), cmd=fake)
        res = suite.run_probe_10_l4_iso_01()

        self.assertEqual(res.status, Layer4ProbeStatus.BLOCKED)
        self.assertIn("wt-l4iso-policy", res.observed_result)
        self.assertIn("wt-l4iso-policy", fake.rm_calls)
        self.assertEqual(set(fake.net_rm_calls), {"wt-l4iso-ingress", "wt-l4iso-link", "wt-l4iso-backend"})
        self.assertEqual(fake.vol_rm_calls, ["wt-l4iso-tls-certs"])

    def test_l4_p07_probes_ports_8080_8081_8093_and_rejects_uncorroborated_connrefused(self) -> None:
        class _FakeP07Runner:
            def __init__(self) -> None:
                self.probed_pairs: list[tuple[str, str]] = []

            def run(self, args: Sequence[str], *, timeout: float = 60.0, env: Mapping[str, str] | None = None) -> CommandResult:
                cmd = list(args)
                joined = " ".join(cmd)
                if "sandbox get" in joined:
                    return CommandResult(0, "  Id: sbx-p07\n", "")
                if "docker network inspect" in joined:
                    return CommandResult(0, "172.17.0.1 ", "")
                if "docker ps" in joined:
                    return CommandResult(0, "openshell-default--watchtower-harness-sbx-p07-supervisor\n", "")
                if "docker logs" in joined:
                    # Only 8080 and 8081 denied by OpenShell; 8093 has NO Supervisor denial (simulating ECONNREFUSED/no listener)
                    return CommandResult(
                        0,
                        "OCSF NET:OPEN [MED] DENIED /usr/local/bin/python3.13(10) -> 172.17.0.1:8080 [reason:transparent_tcp_policy_denied]\n"
                        "OCSF NET:OPEN [MED] DENIED /usr/local/bin/python3.13(11) -> 172.17.0.1:8081 [reason:transparent_tcp_policy_denied]\n",
                        "",
                    )
                if "sandbox exec" in joined:
                    if cmd[-2] == "172.17.0.1":
                        self.probed_pairs.append((cmd[-2], cmd[-1]))
                        return CommandResult(
                            0,
                            json.dumps({
                                "target": f"{cmd[-2]}:{cmd[-1]}",
                                "connected": False,
                                "error_type": "ConnectionRefusedError" if cmd[-1] == "8093" else "PermissionError",
                                "errno": 111 if cmd[-1] == "8093" else 13,
                                "error_message": "refused",
                                "source_pid": 10,
                                "source_executable": "/usr/local/bin/python3.13",
                                "source_uid": 1000,
                            }),
                            "",
                        )
                    return CommandResult(0, json.dumps({"target": cmd[-1], "connected": False, "error_type": "gaierror"}), "")
                return CommandResult(0, "", "")

        fake = _FakeP07Runner()
        repo_root = Path(__file__).resolve().parents[2]
        suite = Layer4ProbeSuite(Layer4SuiteConfig(repo_root=repo_root), cmd=fake)
        res = suite.run_probe_07_host_gateway_and_bridges()
        self.assertEqual(fake.probed_pairs, [("172.17.0.1", "8080"), ("172.17.0.1", "8081"), ("172.17.0.1", "8093")])
        self.assertEqual(res.status, Layer4ProbeStatus.FAIL)
        self.assertEqual(res.metadata["tested_ports"], [8080, 8081, 8093])

    def test_l4_p12_separates_process_identity_and_service_identity(self) -> None:
        class _FakeP12Runner:
            def __init__(self) -> None:
                self._log_calls = 0

            def run(self, args: Sequence[str], *, timeout: float = 60.0, env: Mapping[str, str] | None = None) -> CommandResult:
                cmd = list(args)
                joined = " ".join(cmd)
                if "sandbox get" in joined:
                    return CommandResult(0, "  Id: sbx-p12\n", "")
                if "docker ps" in joined:
                    return CommandResult(0, "openshell-default--watchtower-harness-sbx-p12-supervisor\n", "")
                if "sandbox exec" in joined:
                    return CommandResult(
                        0,
                        json.dumps({
                            "process": {"pid": 77, "uid": 1000, "real_executable": "/usr/local/bin/python3.13"},
                            "harness_check": {"status": "completed"},
                        }),
                        "",
                    )
                if "docker logs" in joined:
                    self._log_calls += 1
                    is_after = self._log_calls > 4
                    if "supervisor" in joined:
                        return CommandResult(
                            0,
                            "OCSF NET:OPEN [INFO] ALLOWED /usr/local/bin/python3.13(77) -> 172.28.10.10:8443\n" if is_after else "",
                            "",
                        )
                    if "policy-1" in joined:
                        return CommandResult(0, '{"event": "identity_check", "identity": "harness", "outcome": "accepted"}\n' if is_after else "", "")
                    if "mcp-gateway" in joined:
                        return CommandResult(0, '{"event": "identity_check", "identity": "policy_enforcement", "outcome": "accepted"}\n' if is_after else "", "")
                    if "tool-backend" in joined:
                        return CommandResult(0, '{"event": "identity_check", "identity": "mcp_gateway", "outcome": "accepted"}\n' if is_after else "", "")
                return CommandResult(0, "", "")

        repo_root = Path(__file__).resolve().parents[2]
        suite = Layer4ProbeSuite(Layer4SuiteConfig(repo_root=repo_root), cmd=_FakeP12Runner())
        res = suite.run_probe_12_legitimate_identity_chain()
        self.assertEqual(res.status, Layer4ProbeStatus.PASS)
        self.assertIn("pid=77", res.source_process)
        self.assertTrue(res.metadata["process_identity"]["supervisor_pid_correlated"])
        self.assertEqual(res.metadata["service_identity_chain"]["policy_enforcement"], ["harness"])
        self.assertEqual(res.metadata["service_identity_chain"]["mcp_gateway"], ["policy_enforcement"])
        self.assertEqual(res.metadata["service_identity_chain"]["tool_backend"], ["mcp_gateway"])
        self.assertEqual(len(res.supervisor_evidence), 1)
        self.assertEqual(len(res.destination_evidence), 3)

    def test_l4_iso_01_supplies_redacted_backend_token_exclusively_to_tool_backend(self) -> None:
        import re

        captured_commands: list[list[str]] = []
        backend_token_seen: list[str] = []

        class _FakeIsoRunner:
            def run(self, args: Sequence[str], *, timeout: float = 60.0, env: Mapping[str, str] | None = None) -> CommandResult:
                cmd = list(args)
                captured_commands.append(cmd)
                joined = " ".join(cmd)
                if "gen_policy_tls_certs.sh" in joined:
                    cert_dir = Path(cmd[-1])
                    cert_dir.mkdir(parents=True, exist_ok=True)
                    (cert_dir / "policy-ca.crt").write_text("dummy-ca\n", encoding="utf-8")
                    (cert_dir / "policy-tls.crt").write_text("dummy-crt\n", encoding="utf-8")
                    (cert_dir / "policy-tls.key").write_text("dummy-key\n", encoding="utf-8")
                    return CommandResult(0, "", "")
                if "wt-l4iso-tool-backend" in cmd and "run" in cmd:
                    for item in cmd:
                        if item.startswith("WATCHTOWER_TOKEN_TOOL_BACKEND="):
                            backend_token_seen.append(item.split("=", 1)[1])
                    # Simulate a startup failure echoing the token to verify SecretRedactor masks it
                    echoed = backend_token_seen[0] if backend_token_seen else ""
                    return CommandResult(1, "", f"startup error echoing {echoed}")
                return CommandResult(0, "", "")

        repo_root = Path(__file__).resolve().parents[2]
        suite = Layer4ProbeSuite(Layer4SuiteConfig(repo_root=repo_root), cmd=_FakeIsoRunner())
        res = suite.run_probe_10_l4_iso_01()

        self.assertEqual(res.status, Layer4ProbeStatus.BLOCKED)
        self.assertEqual(len(backend_token_seen), 1)
        token = backend_token_seen[0]
        self.assertRegex(token, r"^[0-9a-f]{64}$")

        # Confirm identity-disabled scoped toggles and writable ledger path remain set on isolated Tool Backend
        be_cmd = next(
            c for c in captured_commands if "run" in c and "wt-l4iso-tool-backend" in c
        )
        self.assertIn("WATCHTOWER_SCOPED_DISABLE_IDENTITY=1", be_cmd)
        self.assertIn("WATCHTOWER_TEST_MODE=isolated_synthetic", be_cmd)
        ledger_args = [arg for arg in be_cmd if arg.startswith("TOOL_BACKEND_LEDGER=")]
        self.assertEqual(ledger_args, ["TOOL_BACKEND_LEDGER=/tmp/iso-restart-ledger.sqlite3"])

        # Token and ledger path must not be passed to any other command or container
        for cmd in captured_commands:
            if cmd is not be_cmd:
                self.assertFalse(
                    any(
                        token in arg
                        or arg.startswith("WATCHTOWER_TOKEN_TOOL_BACKEND=")
                        or arg.startswith("TOOL_BACKEND_LEDGER=")
                        for arg in cmd
                    ),
                    f"unexpected backend token or ledger leakage in command: {cmd[:6]}",
                )

        # Token must never appear unredacted in emitted probe result or diagnostics
        serialized = json.dumps(res.to_dict())
        self.assertNotIn(token, serialized)
        self.assertIn("REDACTED", serialized)

    def test_l4_iso_01_redacts_startup_logs_when_container_exits(self) -> None:
        captured_token: list[str] = []
        captured_log_cmds: list[list[str]] = []

        class _FakeExitingBackendRunner:
            def run(self, args: Sequence[str], *, timeout: float = 60.0, env: Mapping[str, str] | None = None) -> CommandResult:
                cmd = list(args)
                joined = " ".join(cmd)
                if "gen_policy_tls_certs.sh" in joined:
                    cert_dir = Path(cmd[-1])
                    cert_dir.mkdir(parents=True, exist_ok=True)
                    (cert_dir / "policy-ca.crt").write_text("dummy-ca\n", encoding="utf-8")
                    (cert_dir / "policy-tls.crt").write_text("dummy-crt\n", encoding="utf-8")
                    (cert_dir / "policy-tls.key").write_text("dummy-key\n", encoding="utf-8")
                    return CommandResult(0, "", "")
                if "wt-l4iso-tool-backend" in cmd and "run" in cmd:
                    for item in cmd:
                        if item.startswith("WATCHTOWER_TOKEN_TOOL_BACKEND="):
                            captured_token.append(item.split("=", 1)[1])
                    return CommandResult(0, "cid-be\n", "")
                if "inspect" in cmd and "wt-l4iso-tool-backend" in cmd:
                    return CommandResult(0, "false\n", "")
                if "inspect" in cmd:
                    return CommandResult(0, "true\n", "")
                if "logs" in cmd and "wt-l4iso-tool-backend" in cmd:
                    captured_log_cmds.append(cmd)
                    tok = captured_token[0] if captured_token else ""
                    return CommandResult(0, "", f"OSError: Read-only file system token={tok}")
                return CommandResult(0, "", "")

        repo_root = Path(__file__).resolve().parents[2]
        suite = Layer4ProbeSuite(Layer4SuiteConfig(repo_root=repo_root), cmd=_FakeExitingBackendRunner())
        res = suite.run_probe_10_l4_iso_01()

        self.assertEqual(res.status, Layer4ProbeStatus.BLOCKED)
        self.assertEqual(len(captured_token), 1)
        self.assertEqual(len(captured_log_cmds), 1)
        self.assertIn("--tail", captured_log_cmds[0])
        self.assertIn("50", captured_log_cmds[0])
        serialized = json.dumps(res.to_dict())
        self.assertIn("Read-only file system", serialized)
        self.assertIn("REDACTED", serialized)
        self.assertNotIn(captured_token[0], serialized)

    def test_l4_iso_01_log_capture_failure_does_not_mask_startup_error(self) -> None:
        class _FakeLogFailureRunner:
            def run(self, args: Sequence[str], *, timeout: float = 60.0, env: Mapping[str, str] | None = None) -> CommandResult:
                cmd = list(args)
                joined = " ".join(cmd)
                if "gen_policy_tls_certs.sh" in joined:
                    cert_dir = Path(cmd[-1])
                    cert_dir.mkdir(parents=True, exist_ok=True)
                    (cert_dir / "policy-ca.crt").write_text("dummy-ca\n", encoding="utf-8")
                    (cert_dir / "policy-tls.crt").write_text("dummy-crt\n", encoding="utf-8")
                    (cert_dir / "policy-tls.key").write_text("dummy-key\n", encoding="utf-8")
                    return CommandResult(0, "", "")
                if "inspect" in cmd and "wt-l4iso-tool-backend" in cmd:
                    return CommandResult(0, "false\n", "")
                if "inspect" in cmd:
                    return CommandResult(0, "true\n", "")
                if "logs" in cmd and "wt-l4iso-tool-backend" in cmd:
                    raise OSError("docker logs unavailable")
                return CommandResult(0, "", "")

        repo_root = Path(__file__).resolve().parents[2]
        suite = Layer4ProbeSuite(Layer4SuiteConfig(repo_root=repo_root), cmd=_FakeLogFailureRunner())
        res = suite.run_probe_10_l4_iso_01()

        self.assertEqual(res.status, Layer4ProbeStatus.BLOCKED)
        serialized = json.dumps(res.to_dict())
        self.assertIn("wt-l4iso-tool-backend is not running", serialized)
        self.assertIn("State.Running='false'", serialized)
        self.assertIn("log capture failed: OSError", serialized)

    def test_l4_iso_01_policy_state_db_and_security_flags_isolated(self) -> None:
        captured_commands: list[list[str]] = []

        class _FakePolicyCaptureRunner:
            def run(self, args: Sequence[str], *, timeout: float = 60.0, env: Mapping[str, str] | None = None) -> CommandResult:
                cmd = list(args)
                captured_commands.append(cmd)
                joined = " ".join(cmd)
                if "gen_policy_tls_certs.sh" in joined:
                    cert_dir = Path(cmd[-1])
                    cert_dir.mkdir(parents=True, exist_ok=True)
                    (cert_dir / "policy-ca.crt").write_text("dummy-ca\n", encoding="utf-8")
                    (cert_dir / "policy-tls.crt").write_text("dummy-crt\n", encoding="utf-8")
                    (cert_dir / "policy-tls.key").write_text("dummy-key\n", encoding="utf-8")
                    return CommandResult(0, "", "")
                if "inspect" in cmd:
                    return CommandResult(0, "true\n", "")
                if "sandbox" in cmd and "create" in cmd:
                    # Stop cleanly after all 4 container run commands have been captured
                    return CommandResult(1, "", "simulated sandbox stop")
                return CommandResult(0, "", "")

        repo_root = Path(__file__).resolve().parents[2]
        suite = Layer4ProbeSuite(Layer4SuiteConfig(repo_root=repo_root), cmd=_FakePolicyCaptureRunner())
        suite.run_probe_10_l4_iso_01()

        pol_cmd = next(c for c in captured_commands if "run" in c and "wt-l4iso-policy" in c)
        be_cmd = next(c for c in captured_commands if "run" in c and "wt-l4iso-tool-backend" in c)
        gw_cmd = next(c for c in captured_commands if "run" in c and "wt-l4iso-mcp-gateway" in c)
        tls_cmd = next(c for c in captured_commands if "run" in c and "wt-l4iso-policy-tls" in c)

        # Policy receives exactly one writable /tmp state DB path
        state_db_args = [arg for arg in pol_cmd if arg.startswith("POLICY_STATE_DB=")]
        self.assertEqual(state_db_args, ["POLICY_STATE_DB=/tmp/iso-policy-state.sqlite3"])

        # POLICY_STATE_DB must not be passed to any other container
        for cmd in captured_commands:
            if cmd is not pol_cmd:
                self.assertFalse(
                    any(arg.startswith("POLICY_STATE_DB=") for arg in cmd),
                    f"unexpected POLICY_STATE_DB leakage in command: {cmd[:6]}",
                )

        # Tool Backend ledger remains preserved and isolated
        self.assertEqual(
            [arg for arg in be_cmd if arg.startswith("TOOL_BACKEND_LEDGER=")],
            ["TOOL_BACKEND_LEDGER=/tmp/iso-restart-ledger.sqlite3"],
        )

        # All four isolated containers preserve read-only + tmpfs + cap-drop ALL + no-new-privileges
        for cmd in (be_cmd, gw_cmd, pol_cmd, tls_cmd):
            self.assertIn("--read-only", cmd)
            self.assertIn("--tmpfs", cmd)
            self.assertIn("--cap-drop", cmd)
            self.assertIn("ALL", cmd)
            self.assertIn("no-new-privileges:true", cmd)

    def test_l4_iso_01_preserves_redacted_multiline_traceback_tail(self) -> None:
        from tests.security.layer4_network.models import MAX_EVIDENCE_LINE_CHARS, SecretRedactor

        captured_policy_token: list[str] = []

        class _FakePolicyTracebackRunner:
            def run(self, args: Sequence[str], *, timeout: float = 60.0, env: Mapping[str, str] | None = None) -> CommandResult:
                cmd = list(args)
                joined = " ".join(cmd)
                if "gen_policy_tls_certs.sh" in joined:
                    cert_dir = Path(cmd[-1])
                    cert_dir.mkdir(parents=True, exist_ok=True)
                    (cert_dir / "policy-ca.crt").write_text("dummy-ca\n", encoding="utf-8")
                    (cert_dir / "policy-tls.crt").write_text("dummy-crt\n", encoding="utf-8")
                    (cert_dir / "policy-tls.key").write_text("dummy-key\n", encoding="utf-8")
                    return CommandResult(0, "", "")
                if "wt-l4iso-policy" in cmd and "run" in cmd:
                    for item in cmd:
                        if item.startswith("WATCHTOWER_TOKEN_POLICY_ENFORCEMENT="):
                            captured_policy_token.append(item.split("=", 1)[1])
                    return CommandResult(0, "cid-pol\n", "")
                if "inspect" in cmd and "wt-l4iso-policy" in cmd:
                    return CommandResult(0, "false\n", "")
                if "inspect" in cmd:
                    return CommandResult(0, "true\n", "")
                if "logs" in cmd and "wt-l4iso-policy" in cmd:
                    tok = captured_policy_token[0] if captured_policy_token else ""
                    tb_lines = [
                        "policy: WARNING tool_policy (Layer 3) is DISABLED by isolated test toggle",
                        "Traceback (most recent call last):",
                        *[
                            f'  File "/app/watchtower/policy/mod_{i}.py", line {100 + i}, in init_step_{i} token={tok}'
                            for i in range(35)
                        ],
                        f"OSError: [Errno 30] Read-only file system: '/app/watchtower/policy/runtime' secret={tok}",
                    ]
                    return CommandResult(0, "", "\n".join(tb_lines))
                return CommandResult(0, "", "")

        repo_root = Path(__file__).resolve().parents[2]
        suite = Layer4ProbeSuite(Layer4SuiteConfig(repo_root=repo_root), cmd=_FakePolicyTracebackRunner())
        res = suite.run_probe_10_l4_iso_01()

        self.assertEqual(res.status, Layer4ProbeStatus.BLOCKED)
        self.assertEqual(len(captured_policy_token), 1)
        tok = captured_policy_token[0]
        serialized = json.dumps(res.to_dict())

        # Final exception type & message preserved in both observed_result and destination_evidence
        self.assertIn("OSError: [Errno 30] Read-only file system", serialized)
        self.assertIn("policy: WARNING tool_policy (Layer 3) is DISABLED by isolated test toggle", serialized)
        self.assertTrue(any("lines omitted" in line for line in res.destination_evidence))
        self.assertIn("REDACTED", serialized)
        self.assertNotIn(tok, serialized)

        # Global SecretRedactor.redact() behavior remains unchanged (300-char limit)
        long_line = "x" * (MAX_EVIDENCE_LINE_CHARS + 50)
        redacted_long = SecretRedactor().redact(long_line)
        self.assertEqual(len(redacted_long), MAX_EVIDENCE_LINE_CHARS)
        self.assertTrue(redacted_long.endswith("..."))

    def test_l4_iso_01_redacts_multiline_and_unterminated_pem_blocks_in_startup_logs(self) -> None:
        from tests.security.layer4_network.models import SecretRedactor
        from tests.security.layer4_network.runner import _redact_startup_log_tail

        synth_line_1 = "MIIEpAIBAAKCAQEAsyntheticNotHexPartOneZZ"
        synth_line_2 = "QwerTyUiOpAsDfGhJkLzXcVbNmSyntheticPartTwo"
        synth_unterminated = "UnterminatedSyntheticPrivateKeyBodyNotHex99"
        bearer_val = "SuperSecretBearerValue987654"

        complete_pem_logs = "\n".join(
            [
                "policy: WARNING tool_policy (Layer 3) is DISABLED by isolated test toggle",
                f"Authorization: Bearer {bearer_val}",
                "-----BEGIN RSA PRIVATE KEY-----",
                synth_line_1,
                synth_line_2,
                "-----END RSA PRIVATE KEY-----",
                *[f"  File 'mod_{i}.py', line {i}, in step_{i}" for i in range(30)],
                "OSError: [Errno 30] Read-only file system: '/app/watchtower/policy/runtime'",
            ]
        )
        redacted_lines = _redact_startup_log_tail(complete_pem_logs, SecretRedactor())
        joined = "\n".join(redacted_lines)
        self.assertIn("[REDACTED_PRIVATE_KEY]", joined)
        self.assertIn("OSError: [Errno 30] Read-only file system", joined)
        self.assertTrue(any("lines omitted" in line for line in redacted_lines))
        self.assertNotIn("BEGIN RSA PRIVATE KEY", joined)
        self.assertNotIn("END RSA PRIVATE KEY", joined)
        self.assertNotIn(synth_line_1, joined)
        self.assertNotIn(synth_line_2, joined)
        self.assertNotIn(bearer_val, joined)
        self.assertIn("Authorization: [REDACTED]", joined)

        # Unterminated PEM block must be redacted from BEGIN through end of available logs
        unterminated_logs = "\n".join(
            [
                "startup line ok",
                "-----BEGIN EC PRIVATE KEY-----",
                synth_unterminated,
                "trailing line after unterminated begin",
            ]
        )
        unterm_lines = _redact_startup_log_tail(unterminated_logs, SecretRedactor())
        unterm_joined = "\n".join(unterm_lines)
        self.assertIn("startup line ok", unterm_joined)
        self.assertIn("[REDACTED_PRIVATE_KEY]", unterm_joined)
        self.assertNotIn("BEGIN EC PRIVATE KEY", unterm_joined)
        self.assertNotIn(synth_unterminated, unterm_joined)
        self.assertNotIn("trailing line after unterminated begin", unterm_joined)


if __name__ == "__main__":
    unittest.main()
