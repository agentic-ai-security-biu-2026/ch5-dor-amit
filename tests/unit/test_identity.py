"""Unit tests for Layer 1 identity logic (WP6). Stdlib only, no sockets.

Covers token format and lookup, rejection of unknown/missing/malformed tokens,
per-receiver tables, startup refusals (toggles and tokens), identity-disabled
mode, the token generator, and the identity log line.
"""
import contextlib
import io
import json
import re
import secrets
import unittest

from watchtower.identity import __main__ as identity_cli
from watchtower.identity.registry import (
    ANONYMOUS_TEST_IDENTITY,
    CALL_EDGES,
    TOKEN_ENV,
    IdentityConfigError,
    Inbound,
    build_inbound,
    callers_of,
    load_receiver_auth,
    load_token,
)
from watchtower.identity.request_log import log_identity_check

A = secrets.token_hex(32)
B = secrets.token_hex(32)
C = secrets.token_hex(32)
TEST_MODE = {"WATCHTOWER_TEST_MODE": "isolated_synthetic"}


class TokenFormatTests(unittest.TestCase):
    def test_valid_token_is_loaded(self) -> None:
        self.assertEqual(load_token("harness", {"WATCHTOWER_TOKEN_HARNESS": A}), A)

    def test_missing_or_malformed_tokens_are_rejected(self) -> None:
        bad_values = [
            None,
            "",
            "lab-gateway-token",
            "changeme",
            "a" * 63,
            "a" * 65,
            A.upper(),          # uppercase hex is not the convention
            A[:-1] + "g",       # non-hex character
            " " + A,            # whitespace
        ]
        for value in bad_values:
            env = {} if value is None else {"WATCHTOWER_TOKEN_HARNESS": value}
            with self.subTest(value=value), self.assertRaises(IdentityConfigError):
                load_token("harness", env)

    def test_unknown_identity_is_rejected(self) -> None:
        with self.assertRaises(IdentityConfigError):
            load_token("audit_service", {"WATCHTOWER_TOKEN_HARNESS": A})


class InboundResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.inbound = Inbound("policy_enforcement", {A: "harness"})

    def test_known_token_resolves_to_its_identity(self) -> None:
        self.assertEqual(self.inbound.identify(f"Bearer {A}"), "harness")

    def test_unknown_missing_or_malformed_headers_resolve_to_none(self) -> None:
        for header in (None, "", f"Bearer {B}", f"Basic {A}", A, f"Bearer {A}x", f"Bearer ", "Bearer  " + A):
            with self.subTest(header=header):
                self.assertIsNone(self.inbound.identify(header))

    def test_token_of_another_identity_is_not_accepted(self) -> None:
        # The table only holds this receiver's allowed callers. A valid token for a
        # different identity (e.g. the gateway's own token) is rejected here.
        inbound = Inbound("policy_enforcement", {A: "harness"})
        self.assertIsNone(inbound.identify(f"Bearer {C}"))

    def test_disabled_identity_is_anonymous_and_ignores_headers(self) -> None:
        inbound = Inbound("policy_enforcement", {}, disabled=True)
        self.assertEqual(inbound.identify(None), ANONYMOUS_TEST_IDENTITY)
        self.assertEqual(inbound.identify("Bearer garbage"), ANONYMOUS_TEST_IDENTITY)


class ReceiverTableTests(unittest.TestCase):
    def test_call_edges_match_the_contract(self) -> None:
        self.assertEqual(callers_of("policy_enforcement"), ("harness",))
        self.assertEqual(callers_of("mcp_gateway"), ("policy_enforcement",))
        self.assertEqual(callers_of("tool_backend"), ("mcp_gateway",))
        self.assertEqual(set(callers_of("approval_interface")), {"oncall_engineer", "policy_enforcement"})
        self.assertEqual(callers_of("harness"), ())

    def test_audit_callers_are_the_four_service_producers(self) -> None:
        # Layer 5 edges (Phase 1). harness -> audit_service is NOT added here: it is an open item
        # for Owner A's allowlist (audit contract 3.2/3.3), not a registry decision.
        self.assertEqual(set(callers_of("audit_service")),
                         {"policy_enforcement", "mcp_gateway", "tool_backend", "approval_interface"})
        self.assertEqual(set(CALL_EDGES["tool_backend"]), {"audit_service"})

    def test_gateway_loads_inbound_policy_and_outbound_own_token(self) -> None:
        env = {"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": A, "WATCHTOWER_TOKEN_MCP_GATEWAY": B}
        inbound, outbound = build_inbound("mcp_gateway", env, identity_disabled=False)
        self.assertEqual(inbound.identify(f"Bearer {A}"), "policy_enforcement")
        self.assertIsNone(inbound.identify(f"Bearer {B}"))
        self.assertEqual(outbound, B)

    def test_tool_backend_has_inbound_gateway_and_outbound_own_token(self) -> None:
        env = {"WATCHTOWER_TOKEN_MCP_GATEWAY": A, "WATCHTOWER_TOKEN_TOOL_BACKEND": B}
        inbound, outbound = build_inbound("tool_backend", env, False)
        self.assertEqual(inbound.identify(f"Bearer {A}"), "mcp_gateway")
        self.assertIsNone(inbound.identify(f"Bearer {B}"))  # its own token is not an inbound credential
        self.assertEqual(outbound, B)

    def test_tool_backend_without_its_own_token_is_a_startup_error(self) -> None:
        with self.assertRaises(IdentityConfigError):
            build_inbound("tool_backend", {"WATCHTOWER_TOKEN_MCP_GATEWAY": A}, False)

    def test_identity_tokens_must_be_pairwise_distinct(self) -> None:
        env = {"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": A, "WATCHTOWER_TOKEN_MCP_GATEWAY": A}
        with self.assertRaises(IdentityConfigError):
            build_inbound("mcp_gateway", env, False)

    def test_missing_inbound_token_is_a_startup_error(self) -> None:
        with self.assertRaises(IdentityConfigError):
            build_inbound("tool_backend", {"WATCHTOWER_TOKEN_TOOL_BACKEND": B}, identity_disabled=False)

    def test_identity_disabled_needs_no_inbound_tokens(self) -> None:
        inbound, outbound = build_inbound("tool_backend", {"WATCHTOWER_TOKEN_TOOL_BACKEND": B},
                                          identity_disabled=True)
        self.assertTrue(inbound.disabled)
        self.assertEqual(outbound, B)

    def test_anonymous_identity_is_never_a_configured_identity(self) -> None:
        from watchtower.identity import registry
        self.assertNotIn(ANONYMOUS_TEST_IDENTITY, registry.TOKEN_ENV)
        self.assertNotIn(ANONYMOUS_TEST_IDENTITY, registry.CALL_EDGES)
        for receivers in registry.CALL_EDGES.values():
            self.assertNotIn(ANONYMOUS_TEST_IDENTITY, receivers)

    def test_identity_disabled_still_requires_outbound_token(self) -> None:
        with self.assertRaises(IdentityConfigError):
            build_inbound("mcp_gateway", {}, identity_disabled=True)


class TokenScopeTests(unittest.TestCase):
    """Who may present each token (identity_contract.md, 'Token scope'). Checked against the real registry."""

    def setUp(self) -> None:
        self.env = {name: secrets.token_hex(32) for name in TOKEN_ENV.values()}
        self.tool_backend_token = self.env["WATCHTOWER_TOKEN_TOOL_BACKEND"]
        self.gateway_token = self.env["WATCHTOWER_TOKEN_MCP_GATEWAY"]

    def table(self, receiver: str) -> dict:
        inbound, _ = build_inbound(receiver, self.env, identity_disabled=False)
        return dict(inbound.table)

    def test_mcp_gateway_is_the_only_caller_tool_backend_accepts(self) -> None:
        self.assertEqual(self.table("tool_backend"), {self.gateway_token: "mcp_gateway"})

    def test_tool_backend_token_never_authorizes_a_call_to_tool_backend(self) -> None:
        inbound, _ = build_inbound("tool_backend", self.env, identity_disabled=False)
        self.assertIsNone(inbound.identify(f"Bearer {self.tool_backend_token}"))
        self.assertEqual(inbound.identify(f"Bearer {self.gateway_token}"), "mcp_gateway")

    def test_tool_backend_token_is_accepted_only_by_audit_service(self) -> None:
        receivers = {receiver for receivers in CALL_EDGES.values() for receiver in receivers}
        accepting = {r for r in receivers if self.tool_backend_token in self.table(r)}
        self.assertEqual(accepting, {"audit_service"})
        self.assertIn(self.tool_backend_token, self.table("audit_service"))

    def test_tool_backend_token_is_outbound_only_from_tool_backend(self) -> None:
        _, outbound = build_inbound("tool_backend", self.env, identity_disabled=False)
        self.assertEqual(outbound, self.tool_backend_token)
        for receiver in CALL_EDGES:
            if receiver != "tool_backend":
                _, other = build_inbound(receiver, self.env, identity_disabled=False)
                self.assertNotEqual(other, self.tool_backend_token)


class StartupToggleTests(unittest.TestCase):
    def gateway_env(self, **extra: str) -> dict:
        env = {"WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": A, "WATCHTOWER_TOKEN_MCP_GATEWAY": B}
        env.update(extra)
        return env

    def test_normal_mode_loads_inbound_and_outbound(self) -> None:
        inbound, outbound = load_receiver_auth("mcp_gateway", self.gateway_env())
        self.assertFalse(inbound.disabled)
        self.assertEqual(outbound, B)

    def test_raw_disable_layers_key_is_refused_even_when_empty(self) -> None:
        with self.assertRaises(IdentityConfigError):
            load_receiver_auth("mcp_gateway", self.gateway_env(DISABLE_LAYERS=""))

    def test_identity_disable_with_test_mode_is_anonymous(self) -> None:
        env = self.gateway_env(WATCHTOWER_SCOPED_DISABLE_IDENTITY="1", **TEST_MODE)
        inbound, outbound = load_receiver_auth("mcp_gateway", env)
        self.assertTrue(inbound.disabled)
        self.assertEqual(inbound.identify(None), ANONYMOUS_TEST_IDENTITY)
        self.assertEqual(outbound, B)  # outbound credential is not a Layer 1 check

    def test_identity_disable_without_test_mode_is_refused(self) -> None:
        with self.assertRaises(IdentityConfigError):
            load_receiver_auth("mcp_gateway", self.gateway_env(WATCHTOWER_SCOPED_DISABLE_IDENTITY="1"))

    def test_test_mode_without_a_disable_is_refused(self) -> None:
        with self.assertRaises(IdentityConfigError):
            load_receiver_auth("mcp_gateway", self.gateway_env(**TEST_MODE))

    def test_disable_value_other_than_one_is_refused(self) -> None:
        with self.assertRaises(IdentityConfigError):
            load_receiver_auth("mcp_gateway", self.gateway_env(WATCHTOWER_SCOPED_DISABLE_IDENTITY="true",
                                                               **TEST_MODE))

    def test_out_of_scope_toggle_is_refused(self) -> None:
        with self.assertRaises(IdentityConfigError):
            load_receiver_auth("mcp_gateway", self.gateway_env(WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY="1",
                                                               **TEST_MODE))

    def test_tool_policy_toggle_loads_on_policy_only_in_test_mode(self) -> None:
        # Rev 6: tool_policy is implemented for policy_enforcement in isolated test mode.
        env = {"WATCHTOWER_TOKEN_HARNESS": A, "WATCHTOWER_TOKEN_POLICY_ENFORCEMENT": B,
               "WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY": "1", **TEST_MODE}
        inbound, outbound = load_receiver_auth("policy_enforcement", env)
        self.assertEqual(outbound, B)
        with self.assertRaises(IdentityConfigError):
            load_receiver_auth("policy_enforcement",
                               {k: v for k, v in env.items() if k != "WATCHTOWER_TEST_MODE"})


class TokenGeneratorTests(unittest.TestCase):
    def test_generate_prints_one_token_per_identity(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = identity_cli.main(["generate"])
        self.assertEqual(code, 0)
        lines = out.getvalue().strip().splitlines()
        self.assertEqual(len(lines), len(TOKEN_ENV))
        pattern = re.compile(r"^(WATCHTOWER_TOKEN_[A-Z_]+)=([0-9a-f]{64})$")
        names = set()
        values = set()
        for line in lines:
            match = pattern.match(line)
            self.assertIsNotNone(match, line)
            names.add(match.group(1))
            values.add(match.group(2))
        self.assertEqual(names, set(TOKEN_ENV.values()))
        self.assertEqual(len(values), len(lines))  # each identity gets its own token

    def test_unknown_arguments_are_rejected(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(identity_cli.main(["rotate"]), 2)


class RequestLogTests(unittest.TestCase):
    def test_identity_check_line_is_json_with_outcome(self) -> None:
        with self.assertLogs("watchtower.identity.requests", level="INFO") as logs:
            log_identity_check("mcp_gateway", "/tools/call", "policy_enforcement")
            log_identity_check("mcp_gateway", "/tools/call", None)
        accepted, rejected = (json.loads(r.getMessage()) for r in logs.records)
        self.assertEqual(accepted["identity"], "policy_enforcement")
        self.assertEqual(accepted["outcome"], "accepted")
        self.assertIsNone(rejected["identity"])
        self.assertEqual(rejected["outcome"], "rejected")


if __name__ == "__main__":
    unittest.main()
